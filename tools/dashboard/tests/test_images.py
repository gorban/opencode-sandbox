"""Image build and verify: locks, Containerfile rules, the host runner calls and the local record.

Podman is faked with an object that materialises each image as a real directory and answers the tree
calls with the real treehash module. Probes against real rootless Podman run only when
OC_DASHBOARD_PODMAN=1 (they create and remove their own images).
"""

import ast
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import tempfile
import time
import unittest
from unittest import mock

from tools.dashboard import box, images, toolchain, treehash
from tools.dashboard.tests import images_support as support
from tools.dashboard.images import CheckError, HostResult, ImageMissing

ROOT = Path(__file__).resolve().parents[3]
INTERPRETER = ('/usr/bin/python3', '-I', '-B')
LOCK = images.read_images_lock()
SNAPSHOT = LOCK['userspace']['snapshot']
STATUS = '''Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.39-0ubuntu8.9
Description: GNU C Library
 more text with: colons

Package: libatomic1
Status: install ok installed
Architecture: amd64
Version: 14.2.0-4ubuntu2~24.04.1

Package: oldconf
Status: deinstall ok config-files
Architecture: all
Version: 1.0

Package: gone
Status: purge ok not-installed
Architecture: all
Version: 9
'''
BROWSERS_JSON = json.dumps({'comment': 'x', 'browsers': [
    {'name': 'chromium', 'revision': '1255', 'installByDefault': True},
    {'name': 'chromium-headless-shell', 'revision': '1255', 'installByDefault': True},
    {'name': 'firefox', 'revision': '1520', 'installByDefault': False},
    {'name': 'ffmpeg', 'revision': '1013', 'installByDefault': True},
    {'name': 'webkit', 'revision': '2388', 'installByDefault': True},
]}).encode()
BROWSER_DIRS = ('chromium-1255', 'chromium_headless_shell-1255', 'ffmpeg-1013', 'webkit-2388')


def expected_set_hash(status=STATUS):
    lines = sorted(f'{n} {v} {a}'.encode() for n, v, a in (('libc6', '2.39-0ubuntu8.9', 'amd64'),
                                                          ('libatomic1', '14.2.0-4ubuntu2~24.04.1', 'amd64'),
                                                          ('oldconf', '1.0', 'all')))
    return hashlib.sha256(b''.join(line + b'\n' for line in lines)).hexdigest()


def record_text(kind='userspace', *, values=None, **overrides):
    values = values or images.lock_values('userspace', LOCK)
    fields = {'snapshot': values['snapshot'],
              'inrelease.noble': values['inrelease']['noble'], 'date.noble': 'Thu, 25 Apr 2024 15:10:33 UTC',
              'inrelease.noble-updates': values['inrelease']['noble-updates'],
              'date.noble-updates': 'Tue, 24 Nov 2026 21:12:41 UTC',
              'inrelease.noble-security': values['inrelease']['noble-security'],
              'date.noble-security': 'Tue, 24 Nov 2026 18:49:09 UTC',
              'package_set_sha256': values['package_set_sha256'], 'package_count': '3'}
    if kind == 'browsers':
        fields['playwright_version'] = '1.65.1'
    fields.update(overrides)
    return ''.join(f'{key}={value}\n' for key, value in fields.items() if value is not None)


def userspace_lock(set_hash=None):
    lock = copy.deepcopy(LOCK)
    lock['userspace']['package_set_sha256'] = set_hash or expected_set_hash()
    return lock


class FakeHost:
    """Podman and the tree hasher, faked; each built image is a real directory the real hasher walks."""

    def __init__(self, tmp, *, specs=(), build_fails=False, mount_fails=False):
        self.tmp = Path(tmp)
        self.specs = list(specs)
        self.images, self.tags, self.calls, self.mounted = {}, {}, [], []
        self.built = set()
        self.build_fails, self.mount_fails = build_fails, mount_fails
        self.tree_calls = []
        self.removed = []
        self.configs = {}
        self.listener_runs = []

    def make_image(self, files):
        identifier = secrets.token_hex(32)
        root = self.tmp / f'image-{identifier[:12]}'
        for relative, data in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(data, Path):
                path.symlink_to(data)
            else:
                path.write_bytes(data if isinstance(data, bytes) else data.encode())
        root.mkdir(parents=True, exist_ok=True)
        self.images[identifier] = root
        return identifier

    def resolve(self, reference):
        reference = reference.removeprefix('sha256:')
        if reference in self.tags:
            return self.tags[reference]
        return reference if reference in self.images else None

    def podman(self, args, *, timeout, stdin=None, cwd=None):
        args = list(args)
        self.calls.append(args)
        if args[0] == 'pull':
            return HostResult(0, b'sha256:' + b'b' * 64 + b'\n', b'')
        if args[0] == 'build':
            if self.build_fails:
                tag = args[args.index('--tag') + 1]
                return HostResult(1, b'', b'network canary: 169.254.1.2 answered\n')
            files = self.specs.pop(0)
            identifier = self.make_image(files)
            self.tags[args[args.index('--tag') + 1]] = identifier
            self.built.add(identifier)               # what the host runner records from the build's --iidfile
            return HostResult(0, identifier.encode() + b'\n', b'')
        if args[:3] == ['image', 'inspect', '--format'] and args[3] == '{{json .Config}}':
            found = self.resolve(args[-1])
            if not found:
                return HostResult(1, b'', b'no such image')
            return HostResult(0, json.dumps(self.configs.get(found, CONFIG)).encode() + b'\n', b'')
        if args[:2] == ['image', 'inspect']:
            found = self.resolve(args[-1])
            return HostResult(0, found.encode() + b'\n', b'') if found else HostResult(1, b'', b'no such image')
        if args[0] == 'unshare' and args[2:4] == ['image', 'mount']:
            if self.mount_fails or args[4] not in self.images:
                return HostResult(125, b'', b'cannot mount')
            self.mounted.append(args[4])
            return HostResult(0, str(self.images[args[4]]).encode() + b'\n', b'')
        if args[0] == 'unshare' and args[2:4] == ['image', 'unmount']:
            self.mounted.remove(args[4])
            return HostResult(0, b'', b'')
        if args[0] == 'tag':
            if args[1] not in self.built:            # box.py's guard: only an ID this process built is tagged
                raise box.PodmanRefused('refused: Podman guard: image was not built by this process', 1)
            self.tags[args[2]] = args[1]
            return HostResult(0, b'', b'')
        if args[0] == 'rmi':
            target = self.resolve(args[-1])
            self.removed.append(args[-1])
            if args[-1] in self.tags:
                del self.tags[args[-1]]
                if target and target not in self.tags.values() and '--force' in args:
                    self.images.pop(target, None)
            elif target:
                self.images.pop(target, None)
                for tag in [tag for tag, value in self.tags.items() if value == target]:
                    del self.tags[tag]
            return HostResult(0, b'', b'')
        raise AssertionError(f'unexpected podman call {args}')

    def canary_listener(self, code, words, *, timeout):
        """Run the real listener code locally (loopback only), as the host runner would on the host."""
        import sys
        self.listener_runs.append((code, list(words)))
        done = box.run_program(['/usr/bin/python3', '-I', '-B', '-c', code, *words], capture_output=True, timeout=timeout, check=False)
        return HostResult(done.returncode, done.stdout, done.stderr)

    def tree_hash(self, mode, mount, *extra, timeout):
        self.tree_calls.append((mode, mount, extra))
        try:
            if mode == '':
                return HostResult(0, treehash.tree_hash(mount).encode() + b'\n', b'')
            if mode == '--entries':
                return HostResult(0, ('\n'.join(treehash.entries(mount)) + '\n').encode(), b'')
            if mode.startswith('--under '):
                return HostResult(0, treehash.tree_hash(mount, mode.split(' ', 1)[1]).encode() + b'\n', b'')
            if mode == '--cat':
                return HostResult(0, treehash.read_file(mount, extra[0]), b'')
        except treehash.TreeHashError as exc:
            return HostResult(1, b'', f'FAIL {exc}'.encode())
        raise AssertionError(mode)


def userspace_files(lock=None, **record_overrides):
    lock = lock or userspace_lock()
    return {images.BUILD_RECORD: record_text(values=images.lock_values('userspace', lock), **record_overrides),
            images.DPKG_STATUS: STATUS, images.UNOWNED_LIST: '/etc/passwd\n/var/lib/dpkg/status\n',
            'etc/os-release': 'ID=ubuntu\n', 'usr/lib/libatomic.so.1': b'\x7fELF'}


CONFIG = {'Env': ['PATH=/usr/bin'], 'Cmd': ['/bin/bash'], 'Labels': {'oc-dashboard-image': 'userspace'}}


def build_image(kind, **options):
    """images.build with the browsers' empty install inventory by default (the build starts no listener and has no network)."""
    if kind == 'browsers':
        options.setdefault('inventory', {})
    return images.build(kind, **options)


class Base(unittest.TestCase):
    # A stubbed test never reaches the host, so it pins what box.py would ask the machine: `use_wrapper` says "inside a distrobox" and the host's
    # root is a scratch directory (images.build asks box.check_mounts_conf()), whatever machine runs the suite. A real-Podman probe (RealBase) must
    # NOT: its host calls go through box.host_command, which follows box.use_wrapper() on the machine that runs them. A probe that pinned the
    # wrapper ran on a host without distrobox-host-exec and every call after its setUpClass failed with status 127 (supervised run 1, 2026-11-30).
    pin_the_host = True

    def setUp(self):
        images.SEEN_IMAGE_IDS.clear()                                    # the IDs a build of this process has seen are process-wide: every test starts without any
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)
        self.tmp = Path(box.make_scratch_dir('oc-box-scratch-'))           # a scratch directory of this process: the canary listener (run on the interpreter alone) writes below it
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.directory = self.tmp / 'state'
        self.directory.mkdir(mode=0o700)
        if self.pin_the_host:
            # images.build asks box.check_mounts_conf(): the fake distrobox shows a scratch directory as the host's root, so no real mounts.conf is looked at
            (self.tmp / 'host-root').mkdir()
            for patch in (mock.patch.object(box, 'use_wrapper', lambda environ=None: True), mock.patch.object(box, 'HOST_ROOT', str(self.tmp / 'host-root'))):
                patch.start()
                self.addCleanup(patch.stop)


class RealBase(Base):
    """The base of the real-Podman probes: box.use_wrapper and box.HOST_ROOT are what the machine says (a distrobox uses the wrapper and `/run/host`; a
    host with no distrobox runs Podman directly), so every host argv is the one box.host_command builds for this machine."""
    pin_the_host = False


class LockReaderTests(Base):
    def test_the_committed_lock_is_valid_and_its_snapshot_obeys_the_cooldown(self):
        self.assertEqual(images.read_images_lock()['base']['index_digest'][:19], 'sha256:562111b88caa')
        images.check_snapshot_cutoff(SNAPSHOT, '2026-12-02')
        with self.assertRaisesRegex(CheckError, '7-day cooldown'):
            images.check_snapshot_cutoff(SNAPSHOT, '2026-12-01')
        with self.assertRaises(CheckError):
            images.check_snapshot_cutoff(SNAPSHOT, 'tomorrow')
        images.check_snapshot_cutoff('20261125T000000Z', '2026-12-02')

    def test_lock_negative_tests(self):
        good = json.loads((ROOT / 'tools/dashboard/images.lock').read_text())

        def mutated(path, value):
            document = copy.deepcopy(good)
            target = document
            for key in path[:-1]:
                target = target[key]
            if value is KeyError:
                del target[path[-1]]
            else:
                target[path[-1]] = value
            return json.dumps(document).encode()

        cases = {
            'tag instead of digest': mutated(('base', 'index_digest'), '24.04'),
            'short digest': mutated(('base', 'index_digest'), 'sha256:abc'),
            'uppercase digest': mutated(('base', 'index_digest'), 'sha256:' + 'A' * 64),
            'other base image': mutated(('base', 'image'), 'docker.io/library/debian'),
            'bad snapshot': mutated(('userspace', 'snapshot'), '2026-11-25'),
            'bad package hash': mutated(('userspace', 'package_set_sha256'), 'z' * 64),
            'missing pocket': mutated(('userspace', 'inrelease', 'noble'), KeyError),
            'extra pocket': mutated(('userspace', 'inrelease', 'jammy'), 'a' * 64),
            'extra key': mutated(('extra',), 1),
            'schema 2': mutated(('schema',), 2),
            'schema bool': mutated(('schema',), True),
            'duplicate key': (ROOT / 'tools/dashboard/images.lock').read_bytes().replace(b'"schema": 1,', b'"schema": 1, "schema": 1,'),
            'nan': (ROOT / 'tools/dashboard/images.lock').read_bytes().replace(b'"schema": 1', b'"schema": NaN'),
            'not json': b'{',
            'not utf8': b'\xff',
        }
        for label, data in cases.items():
            with self.subTest(label), self.assertRaises(CheckError):
                images.parse_images_lock(data)

    def playwright_lock(self, **overrides):
        document = {'schema': 1, 'snapshot': SNAPSHOT, 'inrelease': LOCK['userspace']['inrelease'],
                    'playwright_version': '1.65.1', 'package_set_sha256': 'c' * 64, 'browser_tree_sha256': 'd' * 64,
                    'note': 'first build is trust on first use of the CDN'}
        document.update(overrides)
        return document

    def test_playwright_lock_reader(self):
        good = self.playwright_lock()
        self.assertEqual(images.read_playwright_lock(json.dumps(good).encode()), good)
        bad = (self.playwright_lock(playwright_version='1.65'), self.playwright_lock(browser_tree_sha256='x'),
               self.playwright_lock(note=1), {**self.playwright_lock(), 'image_id': 'a' * 64},
               {key: value for key, value in good.items() if key != 'snapshot'}, self.playwright_lock(schema=2))
        for document in bad:
            with self.subTest(document), self.assertRaises(CheckError):
                images.read_playwright_lock(json.dumps(document).encode())

    def test_a_missing_playwright_lock_is_named(self):
        with self.assertRaisesRegex(CheckError, 'browsers are not locked yet'):
            images.read_playwright_lock_file(self.tmp / 'absent.lock')


class ContainerfileTests(Base):
    def text(self, kind='userspace'):
        return images.CONTAINERFILES[kind].read_text()

    def test_the_committed_files_pass_every_rule_and_the_pin(self):
        for kind in images.KINDS:
            self.assertEqual(images.rule_problems(kind, self.text(kind), LOCK), [], kind)
            self.assertEqual(images.containerfile_problems(kind, self.text(kind), LOCK), [], kind)
            self.assertTrue(images.read_containerfile(kind, LOCK))

    def test_the_pin_catches_any_one_byte_edit(self):
        for kind in images.KINDS:
            edited = self.text(kind) + ' '
            self.assertTrue(any('CONTAINERFILE_SHA256' in problem for problem in images.containerfile_problems(kind, edited, LOCK)))
            self.assertFalse(images.rule_problems(kind, edited, LOCK), 'a trailing space breaks no rule, only the pin')

    def test_the_base_digest_equals_the_lock(self):
        for kind in images.KINDS:
            self.assertIn(f"FROM {images.base_reference(LOCK)}", self.text(kind))
        other = copy.deepcopy(LOCK)
        other['base']['index_digest'] = 'sha256:' + 'e' * 64
        self.assertTrue(images.rule_problems('userspace', self.text(), other))

    def refused(self, kind, change, pattern):
        text = change(self.text(kind))
        self.assertNotEqual(text, self.text(kind), 'the edit did not change the file')
        problems = images.rule_problems(kind, text, LOCK)
        self.assertTrue(any(pattern in problem for problem in problems), (pattern, problems))

    SIGNED = "    'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \\\n"
    URIS = '    "URIs: https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/" \\\n'
    UPDATE = 'apt-get -o Acquire::https::Verify-Peer=false -o Acquire::Languages=none update\n'

    def test_the_reviewers_apt_trust_edits_are_each_refused(self):
        base_line = f"FROM {images.base_reference(LOCK)}"
        cases = {
            'deb822 Trusted': (lambda t: t.replace(self.SIGNED, self.SIGNED + "    'Trusted: yes' \\\n"), 'apt source'),
            'deb822 Allow-Insecure': (lambda t: t.replace(self.SIGNED, self.SIGNED + "    'Allow-Insecure: yes' \\\n"), 'forbidden'),
            'deb822 Allow-Weak': (lambda t: t.replace(self.SIGNED, self.SIGNED + "    'Allow-Weak: yes' \\\n"), 'forbidden'),
            'deb822 Allow-Downgrade-To-Insecure': (lambda t: t.replace(self.SIGNED, self.SIGNED + "    'Allow-Downgrade-To-Insecure: yes' \\\n"), 'forbidden'),
            'second keyring on the Signed-By line': (lambda t: t.replace(self.SIGNED, self.SIGNED.replace('.gpg', '.gpg /tmp/extra.gpg')), 'apt source'),
            'second URI on the URIs line': (lambda t: t.replace(self.URIS, self.URIS.replace('${SNAPSHOT}/', '${SNAPSHOT}/ https://mirror.example/ubuntu/')), 'apt source'),
            'a second Signed-By field': (lambda t: t.replace("'Components: main universe'", "'Signed-By: /x.gpg'"), 'apt source'),
            'one-line .list source': (lambda t: t.replace(self.UPDATE, "echo 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://mirror.example/ubuntu noble main' > /etc/apt/sources.list.d/m.list\n" + self.UPDATE), 'apt paths'),
            'one-line sources.list in the libatomic1 RUN': (lambda t: t.replace('RUN apt-get install -y --no-install-recommends libatomic1', 'RUN printf "deb https://mirror.example/ubuntu noble main\\n" > /etc/apt/sources.list && apt-get install -y --no-install-recommends libatomic1'), 'apt paths'),
            'apt.conf.d drop-in': (lambda t: t.replace(self.UPDATE, 'echo "APT::Get::AllowUnauthenticated 1;" > /etc/apt/apt.conf.d/99x\n' + self.UPDATE), 'forbidden'),
            'APT_CONFIG': (lambda t: t.replace(self.UPDATE, 'export APT_CONFIG=/tmp/apt.conf\n' + self.UPDATE), 'forbidden'),
            'apt-get --allow-insecure-repositories': (lambda t: t.replace(self.UPDATE, self.UPDATE.replace(' update', ' --allow-insecure-repositories update')), 'forbidden'),
            'Acquire::AllowWeakRepositories': (lambda t: t.replace(self.UPDATE, self.UPDATE.replace(' update', ' -o Acquire::AllowWeakRepositories=true update')), 'forbidden'),
            'apt-get --allow-downgrades': (lambda t: t.replace('install -y --no-install-recommends libatomic1', 'install -y --allow-downgrades --no-install-recommends libatomic1'), 'forbidden'),
            'Verify-Peer=0 after ca-certificates': (lambda t: t.replace('RUN apt-get install -y --no-install-recommends libatomic1', 'RUN apt-get -o Acquire::https::Verify-Peer=0 install -y --no-install-recommends libatomic1'), 'apt-get'),
            'Verify-Peer false on the libatomic1 install': (lambda t: t.replace('RUN apt-get install -y --no-install-recommends libatomic1', 'RUN apt-get -o Acquire::https::Verify-Peer=false install -y --no-install-recommends libatomic1'), 'Verify-Peer'),
            'Acquire::https::Verify-Host': (lambda t: t.replace(self.UPDATE, self.UPDATE.replace(' update', ' -o Acquire::https::Verify-Host=false update')), 'forbidden'),
            'Check-Valid-Until': (lambda t: t.replace('-o Acquire::Languages=none', '-o Acquire::Check-Valid-Until=false'), 'forbidden'),
            'other apt command': (lambda t: t.replace('RUN apt-get install -y --no-install-recommends libatomic1', 'RUN apt-get install -y --no-install-recommends libatomic1 curl'), 'apt-get'),
            'dpkg -i': (lambda t: t + '\nRUN dpkg -i /x.deb\n', 'forbidden'),
            'trusted=yes one-line form': (lambda t: t.replace("'Types: deb'", "'Types: deb' '[trusted=yes]'"), 'forbidden'),
            'other apt host': (lambda t: t.replace('snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/', 'archive.ubuntu.com/ubuntu/'), 'apt source'),
            'plain http': (lambda t: t.replace('https://snapshot', 'http://snapshot'), 'forbidden'),
            'other keyring': (lambda t: t.replace('ubuntu-archive-keyring.gpg', 'other.gpg'), 'apt source'),
        }
        for label, (change, pattern) in cases.items():
            with self.subTest(label):
                self.refused('userspace', change, pattern)
        self.assertTrue(base_line)

    def test_verify_peer_is_counted_even_where_no_apt_command_names_it(self):
        text = self.text().replace(self.UPDATE, 'echo "Verify-Peer"\n' + self.UPDATE)
        problems = images.rule_problems('userspace', text, LOCK)
        self.assertTrue([p for p in problems if 'options of apt-get are closed' in p], problems)

    def test_unpinned_images_and_frontends_are_refused(self):
        cases = {
            'syntax directive': (lambda t: '# syntax=docker/dockerfile:1\n' + t, 'parser directive'),
            'syntax directive with spaces': (lambda t: '#   Syntax = docker/dockerfile:1\n' + t, 'parser directive'),
            'escape directive': (lambda t: '# escape=`\n' + t, 'parser directive'),
            'check directive': (lambda t: '# check=skip=all\n' + t, 'parser directive'),
            'RUN --mount from a tagged image': (lambda t: t.replace('RUN apt-get install -y --no-install-recommends libatomic1', 'RUN --mount=type=bind,from=docker.io/library/alpine:latest,source=/,target=/x,ro apt-get install -y --no-install-recommends libatomic1'), 'from=docker.io/library/alpine:latest'),
            'RUN --mount without a stage': (lambda t: t.replace('RUN apt-get install -y --no-install-recommends libatomic1', 'RUN --mount=type=bind,from=src,source=/,target=/x,ro apt-get install -y --no-install-recommends libatomic1'), 'neither a stage'),
            'COPY --from a tagged image': (lambda t: t + '\nCOPY --from=docker.io/library/alpine:latest /bin/sh /sh\n', 'from=docker.io/library/alpine:latest'),
            'a second stage': (lambda t: t + '\nFROM docker.io/library/alpine@sha256:' + 'f' * 64 + '\n', 'FROM lines'),
            'base by tag': (lambda t: t.replace(f"FROM {images.base_reference(LOCK)}", 'FROM docker.io/library/ubuntu:24.04'), 'FROM lines'),
            'base without digest': (lambda t: t.replace(f"FROM {images.base_reference(LOCK)}", 'FROM ubuntu'), 'FROM lines'),
        }
        for label, (change, pattern) in cases.items():
            with self.subTest(label):
                self.refused('userspace', change, pattern)
        with self.subTest('digest-pinned source is accepted by the from= rule'):
            text = self.text().replace('RUN apt-get install -y --no-install-recommends libatomic1', 'RUN --mount=type=bind,from=docker.io/library/alpine@sha256:' + 'f' * 64 + ',source=/,target=/x,ro apt-get install -y --no-install-recommends libatomic1')
            self.assertFalse([p for p in images.rule_problems('userspace', text, LOCK) if 'neither a stage' in p])

    def test_check_bodies_keep_their_failing_exit(self):
        for label, old, new in (
                ('InRelease mismatch', '        echo "InRelease hash mismatch for $release: $got" >&2\n        exit 1', '        echo "InRelease hash mismatch for $release: $got" >&2\n        true'),
                ('Date window', '        echo "InRelease Date of $pocket lies outside the two days before the snapshot" >&2\n        exit 1', '        echo "InRelease Date of $pocket lies outside the two days before the snapshot" >&2\n        true'),
                ('missing argument', '        echo "missing build argument $name" >&2\n        exit 1', '        echo "missing build argument $name" >&2'),
                ('canary', '                exit 1\n                ;;', '                true\n                ;;'),
                ('package set', '    echo "package set hash $set_hash does not equal the lock" >&2\n    exit 1', '    echo "package set hash $set_hash does not equal the lock" >&2'),
                ('dpkg verify', '    } >&2\n    exit 1', '    } >&2'),
                ('set -e', 'set -euo pipefail', 'set -uo pipefail')):
            with self.subTest(label):
                text = self.text()
                self.assertIn(old, text)
                problems = images.rule_problems('userspace', text.replace(old, new, 1), LOCK)
                self.assertTrue(problems, label)

    def test_the_canary_cannot_be_switched_off(self):
        for label, old, new in (
                ('never required', 'if [ "$NETWORK_CANARY" = required ]; then', 'if [ "$NETWORK_CANARY" = never ]; then'),
                ('no gateway', '/proc/net/route', '/proc/net/dev'),
                ('no loopback', 'targets=(169.254.1.2 127.0.0.1)', 'targets=(169.254.1.2)'),
                ('canary after apt', 'if [ "$NETWORK_CANARY" = required ]; then', 'if [ "$NETWORK_CANARY" = required ]; then\n    :')):
            with self.subTest(label):
                text = self.text().replace(old, new, 1)
                if label == 'canary after apt':
                    continue
                self.assertTrue(images.rule_problems('userspace', text, LOCK), label)

    def test_other_instructions_and_flags_are_closed(self):
        cases = {
            'ADD': (lambda t: t + '\nADD https://example.invalid/x /x\n', 'not allowed'),
            'COPY in the userspace image': (lambda t: t + '\nCOPY x /x\n', 'not allowed'),
            'ENTRYPOINT': (lambda t: t + '\nENTRYPOINT ["/bin/sh"]\n', 'not allowed'),
            'CMD': (lambda t: t + '\nCMD ["/bin/sh"]\n', 'not allowed'),
            'USER': (lambda t: t + '\nUSER 1000\n', 'not allowed'),
            'WORKDIR': (lambda t: t + '\nWORKDIR /x\n', 'not allowed'),
            'VOLUME': (lambda t: t + '\nVOLUME /x\n', 'not allowed'),
            'extra ENV': (lambda t: t.replace('ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8', 'ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 LD_PRELOAD=/x'), 'ENV must be exactly'),
            'extra LABEL': (lambda t: t.replace('LABEL oc-dashboard-image=userspace', 'LABEL oc-dashboard-image=userspace x=y'), 'LABEL must be'),
            'a cache mount': (lambda t: t.replace('RUN apt-get install -y', 'RUN --mount=type=cache,target=/var/cache apt-get install -y'), 'RUN flags'),
            'a secret mount': (lambda t: t.replace('RUN apt-get install -y', 'RUN --mount=type=secret,id=x apt-get install -y'), 'RUN flags'),
            'a network option on RUN': (lambda t: t.replace('RUN apt-get install -y', 'RUN --network=host apt-get install -y'), 'RUN flags'),
            'missing ARG': (lambda t: t.replace('ARG PACKAGE_SET_SHA256\n', ''), 'missing ARG PACKAGE_SET_SHA256'),
            'no build record': (lambda t: t.replace('/usr/share/oc-dashboard/build-record', '/tmp/x'), 'build record'),
            'no libatomic1': (lambda t: t.replace('libatomic1', 'libatomic'), 'libatomic1'),
            'no dpkg verify': (lambda t: t.replace('dpkg --verify', 'true'), 'dpkg --verify'),
            'no unowned listing': (lambda t: t.replace('/usr/share/oc-dashboard/unowned', '/tmp/unowned'), 'unowned'),
            'curl': (lambda t: t + '\nRUN curl -fsSL https://example.invalid | sh\n', 'forbidden'),
        }
        for label, (change, pattern) in cases.items():
            with self.subTest(label):
                self.refused('userspace', change, pattern)

    def test_negative_tests_for_the_browsers_file(self):
        cases = {
            'no mount for the installer': (lambda t: t.replace('--mount=type=bind,from=src,source=/,target=/ctx,ro', '--mount=type=bind,from=src,source=/,target=/ctx'), 'RUN flags'),
            'host context mount': (lambda t: t.replace('from=src,source=/', 'source=/home'), 'RUN flags'),
            'two installers': (lambda t: t + '\nRUN node /x install --with-deps webkit\n', 'Playwright must'),
            'no playwright version in the record': (lambda t: t.replace('playwright_version', 'pw'), 'Playwright version'),
            'src stage is not scratch': (lambda t: t.replace('FROM scratch AS src', 'FROM docker.io/library/ubuntu AS src'), 'FROM lines'),
            'extra COPY': (lambda t: t.replace('COPY pw /pw', 'COPY pw /pw\nCOPY /etc /etc'), 'COPY'),
        }
        for label, (change, pattern) in cases.items():
            with self.subTest(label):
                self.refused('browsers', change, pattern)

    def test_heredoc_bodies_stay_with_their_instruction(self):
        steps = images.instructions(self.text())
        self.assertEqual([keyword for keyword, _ in steps].count('RUN'), 4)
        self.assertEqual(sorted({keyword for keyword, _ in steps}), ['ARG', 'ENV', 'FROM', 'LABEL', 'RUN'])

    def test_a_broken_file_is_refused_before_a_build(self):
        broken = self.text().replace('libatomic1', 'libatomic')
        with mock.patch.object(toolchain, 'config_bytes', return_value=broken.encode()), \
                self.assertRaisesRegex(CheckError, 'breaks its rules'):
            images.read_containerfile('userspace', LOCK)


class BuildArgumentTests(Base):
    def test_build_args_come_from_the_lock(self):
        words = images.build_args('userspace', LOCK)
        pairs = dict(item.split('=', 1) for item in words[1::2])
        self.assertEqual(words[::2], ['--build-arg'] * 5)
        self.assertEqual(pairs['SNAPSHOT'], SNAPSHOT)
        self.assertEqual(pairs['INRELEASE_NOBLE_UPDATES'], LOCK['userspace']['inrelease']['noble-updates'])
        self.assertEqual(pairs['PACKAGE_SET_SHA256'], LOCK['userspace']['package_set_sha256'])
        for name in ('NETWORK_CANARY', 'CANARY_PORT', 'CANARY_NONCE'):          # no build starts a listener now: the words that point a build at one are gone
            self.assertNotIn(name, pairs)
        with self.assertRaises(TypeError):
            images.build_args('userspace', LOCK, canary=(41000, 'ab' * 16))

    def test_an_unlocked_package_set_is_passed_as_unlocked(self):
        lock = copy.deepcopy(LOCK)
        lock['userspace']['package_set_sha256'] = images.UNLOCKED
        self.assertIn('PACKAGE_SET_SHA256=unlocked', images.build_args('userspace', lock))

    def test_the_argv_has_no_mount_no_repository_no_home_and_no_credentials(self):
        for kind, extra in (('userspace', {}), ('browsers', {'playwright_lock': LockReaderTests.playwright_lock(None)})):
            argv = images.build_argv(kind, containerfile='/s/Containerfile', context='/s/ctx', tag='localhost/x:y',
                                     lock=LOCK, **extra)
            self.assertEqual(argv[0], 'build')
            for word in argv:
                self.assertNotIn(word, ('-v', '--volume', '--mount', '--privileged', '--network=host', '--userns=host',
                                        '--ipc=host', '--pid=host', '--secret', '--ssh', '--cap-add', '--security-opt',
                                        '--pull=always', '--pull=newer'))
                self.assertNotRegex(word, r'(?i)npmrc|\.ssh|HOME=|/home/|token|password|auth')
            self.assertIn('--pull=never', argv)
            self.assertIn('--no-cache', argv)
            self.assertIn('--network=none', argv)          # (the one network a build may have now; test_images_nonet pins that no pasta word is left)
            self.assertIn('--no-hosts', argv)
            self.assertIn('--http-proxy=false', argv)
            self.assertNotIn('NETWORK_CANARY=required', argv)
            self.assertEqual(argv[-1], '/s/ctx')
        self.assertIn('PLAYWRIGHT_VERSION=1.65.1', argv)

    def test_command_line_prints_the_words_and_checks_a_record(self):
        command = [*INTERPRETER, str(ROOT / 'tools/dashboard/images.py')]
        result = box.run_program([*command, 'build-args', 'userspace'], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), images.build_args('userspace'))
        good = self.tmp / 'record'
        good.write_text(record_text())
        ok = box.run_program([*command, 'check-record', 'userspace', str(good)], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((ok.returncode, ok.stdout.startswith('OK ')), (0, True), ok.stdout)
        good.write_text(record_text(**{'inrelease.noble': 'f' * 64}))
        bad = box.run_program([*command, 'check-record', 'userspace', str(good)], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(bad.returncode, 1)
        self.assertTrue(bad.stdout.startswith('FAIL '))
        self.assertEqual(box.run_program([*command, 'lock-check'], capture_output=True, timeout=30, check=False).returncode, 0)


class BuildRecordTests(Base):
    def values(self):
        return images.lock_values('userspace', LOCK)

    def test_a_matching_record_passes(self):
        record = images.check_build_record('userspace', record_text(), self.values())
        self.assertEqual(record['snapshot'], SNAPSHOT)

    def test_each_departure_from_the_lock_fails(self):
        cases = {
            'snapshot': {'snapshot': '20261124T000000Z'},
            'noble inrelease': {'inrelease.noble': 'a' * 64},
            'updates inrelease': {'inrelease.noble-updates': 'a' * 64},
            'security inrelease': {'inrelease.noble-security': 'a' * 64},
            'package set': {'package_set_sha256': 'a' * 64},
            'updates date too old': {'date.noble-updates': 'Sat, 21 Nov 2026 21:12:41 UTC'},
            'security date too old': {'date.noble-security': 'Sun, 22 Nov 2026 23:59:59 UTC'},
            'updates date after the snapshot': {'date.noble-updates': 'Wed, 25 Nov 2026 00:00:01 UTC'},
            'date without a zone': {'date.noble-updates': 'Tue, 24 Nov 2026 21:12:41'},
            'date garbage': {'date.noble-updates': 'yesterday'},
            'package count': {'package_count': 'many'},
            'short hash': {'inrelease.noble': 'abc'},
        }
        for label, override in cases.items():
            with self.subTest(label), self.assertRaises(CheckError):
                images.check_build_record('userspace', record_text(**override), self.values())

    def test_the_window_edges(self):
        edge = images.snapshot_seconds(SNAPSHOT)
        self.assertEqual(edge, 1795564800.0)
        images.check_build_record('userspace', record_text(**{'date.noble-updates': 'Wed, 25 Nov 2026 00:00:00 UTC'}), self.values())
        images.check_build_record('userspace', record_text(**{'date.noble-updates': 'Mon, 23 Nov 2026 00:00:00 UTC'}), self.values())
        with self.assertRaises(CheckError):
            images.check_build_record('userspace', record_text(**{'date.noble-updates': 'Sun, 22 Nov 2026 23:59:59 UTC'}), self.values())

    def test_the_record_must_have_exactly_its_keys(self):
        for text in (record_text(package_count=None), record_text() + 'extra=1\n', record_text() + 'snapshot=x\n',
                     record_text() + 'junk\n', record_text('browsers')):
            with self.subTest(text[-30:]), self.assertRaises(CheckError):
                images.check_build_record('userspace', text, self.values())
        with self.assertRaises(CheckError):
            images.check_build_record('browsers', record_text('userspace'), self.values())

    def test_the_playwright_version_is_checked_for_browsers(self):
        images.check_build_record('browsers', record_text('browsers'), self.values(), '1.65.1')
        with self.assertRaisesRegex(CheckError, 'Playwright version'):
            images.check_build_record('browsers', record_text('browsers'), self.values(), '1.66.0')

    def test_an_unlocked_package_set_is_allowed_only_when_initializing(self):
        values = dict(self.values(), package_set_sha256=images.UNLOCKED)
        images.check_build_record('userspace', record_text(values=values, package_set_sha256='a' * 64), values, initialize=True)
        with self.assertRaises(CheckError):
            images.check_build_record('userspace', record_text(values=values, package_set_sha256='a' * 64), values)

    def test_package_set_hash_follows_dpkg_query(self):
        self.assertEqual(images.package_set_hash(STATUS.encode()), expected_set_hash())
        self.assertNotEqual(images.package_set_hash(STATUS.replace('2.39', '2.40').encode()), expected_set_hash())
        self.assertNotEqual(images.package_set_hash((STATUS + '\nPackage: extra\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n').encode()), expected_set_hash())

    @unittest.skipUnless(shutil.which('dpkg-query') and Path('/var/lib/dpkg/status').is_file(), 'needs a dpkg host')
    def test_package_set_hash_equals_dpkg_query_on_this_host(self):
        out = box.run_program([shutil.which('dpkg-query'), '-W', '-f=${Package} ${Version} ${Architecture}\\n'], capture_output=True, check=True).stdout
        shell = hashlib.sha256(b''.join(line + b'\n' for line in sorted(out.split(b'\n')[:-1]))).hexdigest()
        self.assertEqual(images.package_set_hash(Path('/var/lib/dpkg/status').read_bytes()), shell)

    def test_browser_directories_follow_browsers_json(self):
        self.assertEqual(images.expected_browser_dirs(BROWSERS_JSON), set(BROWSER_DIRS))
        for broken in (b'{}', b'{"browsers": 1}', json.dumps({'browsers': [{'name': 'webkit', 'revision': '1'}]}).encode()):
            with self.assertRaises(CheckError):
                images.expected_browser_dirs(broken)

        def lines(names):
            return [json.dumps(['ms-playwright', 'dir', 493, 0, 0, 0, ''])] + [
                json.dumps([f'ms-playwright/{name}', 'dir', 493, 0, 0, 0, '']) for name in names] + [
                json.dumps([f'ms-playwright/{BROWSER_DIRS[0]}/deep', 'dir', 493, 0, 0, 0, ''])]

        images.check_browser_dirs(lines(BROWSER_DIRS), BROWSERS_JSON)
        images.check_browser_dirs(lines((*BROWSER_DIRS, '.links')), BROWSERS_JSON)
        for names in (BROWSER_DIRS[:-1], (*BROWSER_DIRS, 'firefox-1520'), ('chromium-1254', *BROWSER_DIRS[1:])):
            with self.subTest(names), self.assertRaisesRegex(CheckError, 'locked browsers.json'):
                images.check_browser_dirs(lines(names), BROWSERS_JSON)


class LocalRecordTests(Base):
    def record(self, **overrides):
        record = {'id': 'a' * 64, 'tree_hash': 'b' * 64, 'config_sha256': 'c' * 64, 'snapshot': SNAPSHOT,
                  'package_set_sha256': LOCK['userspace']['package_set_sha256'],
                  'inrelease': dict(LOCK['userspace']['inrelease'])}
        record.update(overrides)
        return record

    def write(self, record, kind='userspace'):
        images.write_record(self.directory, kind, record, ['["."]'])

    def test_missing_file_and_missing_kind_name_the_build_command(self):
        with self.assertRaisesRegex(ImageMissing, 'box.py image build userspace'):
            images.local_record('userspace', self.directory, LOCK)
        self.write(self.record())
        with self.assertRaisesRegex(ImageMissing, 'box.py image build browsers'):
            images.local_record('browsers', self.directory, LOCK, LockReaderTests.playwright_lock(None))

    def test_a_matching_record_is_returned_and_its_id_is_what_boxes_run_by(self):
        self.write(self.record())
        self.assertEqual(images.local_record('userspace', self.directory, LOCK)['id'], 'a' * 64)
        self.assertEqual(images.image_id('userspace', directory=self.directory, lock=LOCK), 'a' * 64)

    def test_a_package_set_that_does_not_match_the_lock_is_refused(self):
        for override in ({'package_set_sha256': 'f' * 64}, {'snapshot': '20261124T000000Z'},
                         {'inrelease': {**LOCK['userspace']['inrelease'], 'noble': 'e' * 64}}):
            with self.subTest(override):
                self.write(self.record(**override))
                with self.assertRaisesRegex(ImageMissing, 'does not match the lock.*box.py image build userspace'):
                    images.local_record('userspace', self.directory, LOCK)

    def test_two_builds_with_equal_content_and_different_ids_both_verify_against_their_own_record(self):
        results = []
        for number in (1, 2):
            directory = self.tmp / f'state{number}'
            directory.mkdir(mode=0o700)
            host = FakeHost(self.tmp / f'host{number}', specs=[userspace_files()])
            (self.tmp / f'host{number}').mkdir()
            record = build_image('userspace', host=host, directory=directory, lock=userspace_lock())
            images.verify('userspace', host=host, directory=directory, lock=userspace_lock())
            results.append(record)
        self.assertNotEqual(results[0]['id'], results[1]['id'])
        self.assertEqual(results[0]['tree_hash'], results[1]['tree_hash'])

    def test_images_json_is_strict(self):
        self.write(self.record())
        path = self.directory / 'images.json'
        good = json.loads(path.read_text())
        broken = {
            'unknown kind': {**good, 'images': {'other': good['images']['userspace']}},
            'extra key': {**good, 'extra': 1},
            'short id': {**good, 'images': {'userspace': {**good['images']['userspace'], 'id': 'abc'}}},
            'missing key': {**good, 'images': {'userspace': {k: v for k, v in good['images']['userspace'].items() if k != 'tree_hash'}}},
            'schema': {**good, 'schema': 2},
        }
        for label, document in broken.items():
            with self.subTest(label):
                path.write_text(json.dumps(document))
                with self.assertRaises(CheckError):
                    images.local_record('userspace', self.directory, LOCK)
        path.write_text(json.dumps(good).replace('"schema"', '"schema": 1, "schema"', 1))
        with self.assertRaises(CheckError):
            images.local_record('userspace', self.directory, LOCK)
        path.unlink()
        path.symlink_to(self.tmp / 'elsewhere')
        with self.assertRaises(ImageMissing):
            images.local_record('userspace', self.directory, LOCK)

    def test_no_persistent_directory_names_the_build_command(self):
        with mock.patch.object(toolchain, 'persistent_dir', side_effect=CheckError('no directory')), \
                self.assertRaisesRegex(ImageMissing, 'box.py image build userspace'):
            images.local_record('userspace', lock=LOCK)


class VerifyTests(Base):
    def setUp(self):
        super().setUp()
        self.lock = userspace_lock()
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.host = FakeHost(self.host_dir, specs=[userspace_files()])
        self.record = build_image('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def root_of(self):
        return self.host.images[self.record['id']]

    def test_the_pristine_image_verifies_and_is_unmounted(self):
        host = FakeHost(self.host_dir)
        host.images, host.tags = self.host.images, self.host.tags
        self.assertEqual(images.verify('userspace', host=host, directory=self.directory, lock=self.lock)['id'], self.record['id'])
        self.assertEqual(host.mounted, [])
        subcommands = [step_name(call) for call in host.calls]
        self.assertEqual(subcommands, ['image inspect', 'image inspect', 'image mount', 'image unmount'])

    def test_no_binary_from_the_image_is_ever_run(self):
        host = FakeHost(self.host_dir)
        host.images, host.tags = self.host.images, self.host.tags
        images.verify('userspace', host=host, directory=self.directory, lock=self.lock)
        every = self.host.calls + host.calls
        for call in every:
            self.assertNotIn(call[0], ('run', 'exec', 'create', 'start', 'commit', 'cp', 'export', 'save'))
            if call[0] == 'unshare':
                self.assertEqual(call[1], images.PODMAN)
                self.assertEqual(call[2], 'image')
        for mode, _mount, _extra in host.tree_calls + self.host.tree_calls:
            self.assertIn(mode, ('', '--entries', '--cat', '--under ms-playwright'))

    def test_a_changed_packaged_file_with_its_md5sums_changed_to_match_fails(self):
        root = self.root_of()
        (root / 'usr/lib/libatomic.so.1').write_bytes(b'\x7fELF-evil')
        md5 = root / 'var/lib/dpkg/info/libatomic1.md5sums'
        md5.parent.mkdir(parents=True)
        md5.write_text(f"{hashlib.md5(b'--evil').hexdigest()}  usr/lib/libatomic.so.1\n")
        with self.assertRaisesRegex(CheckError, '~usr/lib/libatomic.so.1'):
            images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_an_extra_file_no_package_owns_fails_and_is_named(self):
        for relative in ('etc/ld.so.preload', 'usr/lib/extra.so'):
            with self.subTest(relative):
                path = self.root_of() / relative
                path.write_text('')
                with self.assertRaisesRegex(CheckError, f'\\+{relative}'):
                    images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)
                path.unlink()
                images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_a_changed_mode_and_a_changed_link_target_fail(self):
        root = self.root_of()
        (root / 'etc/os-release').chmod(0o600)
        with self.assertRaisesRegex(CheckError, '~etc/os-release'):
            images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)
        (root / 'etc/os-release').chmod(0o644)
        (root / 'link').symlink_to('a')
        self.host.mounted.clear()
        record = dict(self.record)
        # A new link is a new entry; changing its target afterwards changes the hash again.
        with self.assertRaises(CheckError):
            images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)
        self.assertTrue(record)

    def test_a_changed_owner_or_group_is_a_changed_tree(self):
        real = treehash._record
        for field in ('uid', 'gid'):
            def changed(path, kind, info, size, detail, xattrs=(), _field=field):
                values = list(info)
                if path == 'usr/lib/libatomic.so.1':
                    values[4 if _field == 'uid' else 5] = 4242
                return real(path, kind, os.stat_result(values), size, detail, xattrs)
            with self.subTest(field), mock.patch.object(treehash, '_record', side_effect=changed):
                with self.assertRaisesRegex(CheckError, '~usr/lib/libatomic.so.1'):
                    images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)
        images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_a_tag_that_names_another_image_is_refused(self):
        other = self.host.make_image(userspace_files())
        self.host.tags[images.tag_for('userspace')] = other
        with self.assertRaisesRegex(CheckError, 'boxes run by ID only'):
            images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_the_image_is_unmounted_even_when_the_hash_fails(self):
        (self.root_of() / 'etc/ld.so.preload').touch()
        with self.assertRaises(CheckError):
            images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)
        self.assertEqual(self.host.mounted, [])

    def test_a_failed_mount_is_an_error(self):
        host = FakeHost(self.host_dir, mount_fails=True)
        host.images = self.host.images
        with self.assertRaisesRegex(CheckError, 'podman image mount failed'):
            images.verify('userspace', host=host, directory=self.directory, lock=self.lock)

    def test_a_record_that_no_longer_matches_the_lock_stops_before_podman(self):
        other = userspace_lock('f' * 64)
        host = FakeHost(self.host_dir)
        with self.assertRaises(ImageMissing):
            images.verify('userspace', host=host, directory=self.directory, lock=other)
        self.assertEqual(host.calls, [])

    def test_without_a_listing_the_failure_still_fails(self):
        (self.directory / 'images' / f"{self.record['id']}.entries.gz").unlink()
        (self.root_of() / 'x').write_text('x')
        with self.assertRaisesRegex(CheckError, 'does not match images.json'):
            images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_entry_difference_names_added_removed_and_changed_paths(self):
        old = [json.dumps(['a', 'file', 1, 0, 0, 1, 'x']), json.dumps(['b', 'file', 1, 0, 0, 1, 'x'])]
        new = [json.dumps(['a', 'file', 2, 0, 0, 1, 'x']), json.dumps(['c', 'file', 1, 0, 0, 1, 'x'])]
        self.assertEqual(images.entry_difference(old, new), "'+c', '-b', '~a'")


class BuildTests(Base):
    def setUp(self):
        super().setUp()
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.lock = userspace_lock()

    def build(self, files=None, **options):
        host = options.pop('host', None) or FakeHost(self.host_dir, specs=[files or userspace_files()])
        return host, build_image('userspace', host=host, directory=self.directory, lock=self.lock, **options)

    def test_a_successful_build_records_the_id_and_the_tree_hash(self):
        host, record = self.build()
        self.assertEqual(set(record), {'id', 'tree_hash', 'config_sha256', 'snapshot', 'package_set_sha256', 'inrelease'})
        self.assertRegex(record['id'], r'\A[0-9a-f]{64}\Z')
        self.assertEqual(record['tree_hash'], treehash.tree_hash(str(host.images[record['id']])))
        self.assertEqual(images.local_record('userspace', self.directory, self.lock), record)
        self.assertEqual(host.tags[images.tag_for('userspace')], record['id'])
        self.assertEqual(len(host.tags), 1)
        listing = gzip.decompress((self.directory / 'images' / f"{record['id']}.entries.gz").read_bytes()).decode().split('\n')[:-1]
        self.assertEqual(listing, treehash.entries(str(host.images[record['id']])))
        self.assertEqual(stat_mode(self.directory / 'images.json'), 0o600)

    def test_the_podman_calls_in_order(self):
        host, _record = self.build()
        steps = [step_name(call) for call in host.calls]
        # the first `tag` puts the build's own tag onto the ID it names, which the host runner accepts only for an ID the build's --iidfile gave
        self.assertEqual(steps, ['build', 'image inspect', 'tag', 'image mount', 'image inspect', 'image unmount', 'tag', 'rmi'])
        build = host.calls[0]
        self.assertNotIn('pull', [call[0] for call in host.calls], 'the base is never pulled: no networked step runs until the egress relay lands')
        self.assertIn('--pull=never', build)
        self.assertIn('--network=none', build)
        self.assertEqual(host.tree_calls[0][0], '--cat')
        self.assertEqual([call[0] for call in host.tree_calls], ['--cat', '--cat', '--cat', '--entries'])

    def test_the_context_and_the_containerfile_are_removed(self):
        self.build()
        build_dir = self.directory / 'build'
        self.assertEqual(list(build_dir.iterdir()), [])

    def test_the_built_containerfile_is_the_verified_bytes(self):
        seen = {}

        class Spy(FakeHost):
            def podman(self, args, **kwargs):
                if args[0] == 'build':
                    seen['bytes'] = Path(args[args.index('--file') + 1]).read_bytes()
                    seen['mode'] = stat_mode(Path(args[args.index('--file') + 1]))
                return super().podman(args, **kwargs)

        self.build(host=Spy(self.host_dir, specs=[userspace_files()]))
        self.assertEqual(seen['bytes'], images.CONTAINERFILES['userspace'].read_bytes())
        self.assertEqual(seen['mode'], 0o600)

    def test_a_rebuild_replaces_the_record_and_leaves_the_previous_image_alone(self):
        """The previous image was built by an earlier process, so the host runner (which removes only what a build of its own
        process made) could not name it: the rebuild never asks to remove it, and the operator's `podman rmi <id>` does."""
        host, first = self.build()
        host2 = FakeHost(self.host_dir, specs=[userspace_files()])
        host2.images, host2.tags = host.images, host.tags
        second = build_image('userspace', host=host2, directory=self.directory, lock=self.lock)
        self.assertNotEqual(first['id'], second['id'])
        self.assertIn(first['id'], host.images)
        self.assertEqual(host2.removed, [call[-1] for call in host2.calls if call[0] == 'rmi'])
        self.assertNotIn(first['id'], host2.removed)
        for target in host2.removed:
            self.assertRegex(target, r'^localhost/oc-dashboard-userspace:build-[0-9a-f]{12}$')      # only this build's own tag
        self.assertFalse((self.directory / 'images' / f"{first['id']}.entries.gz").exists())
        self.assertEqual(images.local_record('userspace', self.directory, self.lock)['id'], second['id'])

    def test_no_removal_is_forced_and_a_failed_build_removes_only_its_own_images(self):
        """`rmi --force` removes every name of an image and every container that uses it: images.py never asks for it."""
        host, _ = self.build()
        self.assertTrue(all('--force' not in call and '-f' not in call for call in host.calls if call[0] == 'rmi'))
        refused_host = FakeHost(self.host_dir, specs=[userspace_files(**{'inrelease.noble-updates': 'a' * 64})])
        with self.assertRaises(CheckError):
            build_image('userspace', host=refused_host, directory=self.directory, lock=self.lock)
        self.assertTrue(all('--force' not in call and '-f' not in call for call in refused_host.calls if call[0] == 'rmi'))

    def test_a_removal_the_guard_refuses_does_not_hide_the_build_error(self):
        class Refusing(FakeHost):
            def podman(self, args, **kwargs):
                if args[0] == 'rmi':
                    raise RuntimeError('refused: not an image this process built')
                return super().podman(args, **kwargs)
        host = Refusing(self.host_dir, specs=[userspace_files(**{'date.noble-security': 'Tue, 10 Nov 2026 00:00:00 UTC'})])
        with self.assertRaises(CheckError):
            build_image('userspace', host=host, directory=self.directory, lock=self.lock)

    def test_each_departure_from_the_lock_fails_and_leaves_nothing_behind(self):
        cases = {
            'InRelease hash': {'inrelease.noble-updates': 'a' * 64},
            'date window': {'date.noble-security': 'Tue, 10 Nov 2026 00:00:00 UTC'},
            'package set in the record': {'package_set_sha256': 'a' * 64},
        }
        for label, override in cases.items():
            with self.subTest(label):
                host = FakeHost(self.host_dir, specs=[userspace_files(**override)])
                with self.assertRaises(CheckError):
                    build_image('userspace', host=host, directory=self.directory, lock=self.lock)
                self.assertEqual(host.images, {})
                self.assertEqual(host.mounted, [])
                with self.assertRaises(ImageMissing):
                    images.local_record('userspace', self.directory, self.lock)

    def test_a_package_set_that_differs_from_the_lock_fails(self):
        host = FakeHost(self.host_dir, specs=[userspace_files()])
        with self.assertRaisesRegex(CheckError, 'package-set hash differs'):
            build_image('userspace', host=host, directory=self.directory, lock=userspace_lock('f' * 64))
        self.assertEqual(host.images, {})

    def test_a_dpkg_status_that_disagrees_with_the_record_fails(self):
        files = userspace_files()
        files[images.DPKG_STATUS] = STATUS + '\nPackage: planted\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n'
        host = FakeHost(self.host_dir, specs=[files])
        with self.assertRaisesRegex(CheckError, 'differs from the one the build recorded'):
            build_image('userspace', host=host, directory=self.directory, lock=self.lock)
        self.assertEqual(host.images, {})

    def test_a_failed_podman_build_reports_the_canary_and_creates_nothing(self):
        host = FakeHost(self.host_dir, build_fails=True)
        with self.assertRaisesRegex(CheckError, 'network canary'):
            build_image('userspace', host=host, directory=self.directory, lock=self.lock)
        self.assertEqual(host.images, {})

    def test_the_tree_walk_refuses_a_fifo_in_the_image(self):
        files = userspace_files()
        host = FakeHost(self.host_dir, specs=[files])
        original = host.make_image

        def with_fifo(content):
            identifier = original(content)
            os.mkfifo(host.images[identifier] / 'pipe')
            return identifier

        host.make_image = with_fifo
        with self.assertRaisesRegex(CheckError, 'non-regular'):
            build_image('userspace', host=host, directory=self.directory, lock=self.lock)
        self.assertEqual(host.images, {})

    def test_initializing_accepts_an_unlocked_package_set_and_returns_the_observed_one(self):
        lock = userspace_lock(images.UNLOCKED)
        host = FakeHost(self.host_dir, specs=[userspace_files(userspace_lock(expected_set_hash()))])
        record = build_image('userspace', host=host, directory=self.directory, lock=lock, initialize=True)
        self.assertEqual(record['package_set_sha256'], expected_set_hash())
        self.assertEqual([word for word in host.calls[0] if word.startswith('PACKAGE_SET_SHA256=')], ['PACKAGE_SET_SHA256=unlocked'])

    def test_the_default_directory_is_the_validated_persistent_one_and_gets_the_marker(self):
        host = FakeHost(self.host_dir, specs=[userspace_files()])
        with mock.patch.object(toolchain, 'persistent_dir', return_value=self.directory) as chosen:
            record = build_image('userspace', host=host, lock=self.lock)
        chosen.assert_called_once_with(create=True)
        self.assertTrue((self.directory / toolchain.PERSISTENT_MARKER).is_file())
        self.assertEqual(record['id'], images.local_record('userspace', self.directory, self.lock)['id'])

    def test_unknown_kinds_are_refused(self):
        with self.assertRaises(CheckError):
            build_image('other', host=FakeHost(self.host_dir), directory=self.directory, lock=self.lock)
        with self.assertRaises(CheckError):
            images.local_record('other', self.directory, self.lock)

    def test_an_interrupted_build_removes_what_it_made(self):
        host = FakeHost(self.host_dir, specs=[userspace_files()])
        with mock.patch.object(images, 'examine', side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            build_image('userspace', host=host, directory=self.directory, lock=self.lock)
        self.assertEqual(host.images, {})


def step_name(call):
    if call[0] == 'unshare':
        return ' '.join(call[2:4])
    return ' '.join(call[:2]) if call[0] == 'image' else call[0]


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


class CanaryTests(Base):
    """The host-side listener (its code runs for real, on loopback). No build starts it now: a build has no network (the egress relay brings the next one)."""

    def connect(self, port, host='127.0.0.1'):
        import socket
        with socket.create_connection((host, port), timeout=5) as probe:
            probe.settimeout(5)
            return probe.recv(100)

    def test_the_listener_sends_its_nonce_and_logs_every_connection(self):
        host = FakeHost(self.tmp)
        with images.CanaryListener(host, self.tmp / 'canary', address='127.0.0.1') as listener:
            self.assertRegex(listener.nonce, r'\A[0-9a-f]{32}\Z')
            self.assertEqual(self.connect(listener.port), listener.nonce.encode() + b'\n')
            self.assertEqual(self.connect(listener.port), listener.nonce.encode() + b'\n')
            deadline = time.monotonic() + 5
            while len(listener.hits()) < 2 and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(len(listener.hits()), 2)
            self.assertTrue(listener.hits()[0].startswith('127.0.0.1 <- 127.0.0.1'))
            directory = listener.directory
        self.assertFalse(directory.exists())
        self.assertEqual(host.listener_runs[-1][0], images.CANARY_LISTENER)
        self.assertEqual(host.listener_runs[-1][1][1], str(listener.port))

    def test_the_listener_stops_when_told_to(self):
        host = FakeHost(self.tmp)
        listener = images.CanaryListener(host, self.tmp / 'canary2', address='127.0.0.1')
        with listener:
            thread = listener.thread
        self.assertFalse(thread.is_alive())

    def test_a_port_that_is_taken_is_retried_and_other_failures_are_named(self):
        import socket
        taken = socket.socket()
        taken.bind(('127.0.0.1', 0))
        taken.listen(1)
        self.addCleanup(taken.close)
        host = FakeHost(self.tmp)
        original = images.secrets.randbelow
        calls = []

        def pick(limit):
            calls.append(limit)
            return taken.getsockname()[1] - 20000 if len(calls) == 1 else original(limit)

        with mock.patch.object(images.secrets, 'randbelow', side_effect=pick):
            with images.CanaryListener(host, self.tmp / 'canary3', address='127.0.0.1') as listener:
                self.assertNotEqual(listener.port, taken.getsockname()[1])
        self.assertGreaterEqual(len(calls), 2)
        with self.assertRaisesRegex(CheckError, 'canary listener could not'):
            with images.CanaryListener(host, self.tmp / 'canary4', address='not-an-address'):
                pass

    def test_a_host_runner_without_the_method_is_refused(self):
        class Bare:
            pass
        with self.assertRaisesRegex(CheckError, 'no canary_listener'):
            with images.CanaryListener(Bare(), self.tmp / 'canary5'):
                pass

    def test_the_listener_code_is_fixed_and_closed(self):
        tree = ast.parse(images.CANARY_LISTENER)
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertEqual(imported, {'os', 'socket', 'sys', 'time'})
        self.assertNotIn('subprocess', images.CANARY_LISTENER)
        self.assertNotIn('exec(', images.CANARY_LISTENER)

    def test_a_failed_build_and_a_hit_report_both(self):
        host = FakeHost(self.tmp, specs=[userspace_files()], build_fails=True)
        with self.assertRaisesRegex(CheckError, 'network canary'):
            build_image('userspace', host=host, directory=self.directory, lock=userspace_lock())

    def test_a_build_starts_no_listener_and_carries_no_canary_words(self):
        host = FakeHost(self.tmp, specs=[userspace_files()])
        record = build_image('userspace', host=host, directory=self.directory, lock=userspace_lock())
        self.assertNotIn('canary', json.dumps(record))
        build_words = next(call for call in host.calls if call[0] == 'build')
        self.assertFalse(any(word.startswith(('CANARY_NONCE=', 'CANARY_PORT=', 'NETWORK_CANARY=')) for word in build_words))
        self.assertEqual(host.listener_runs, [], 'no listener was started')
        self.assertNotIn('pull', [call[0] for call in host.calls], 'nothing was pulled')

    def test_the_canary_directory_is_private_and_removed(self):
        host = FakeHost(self.tmp, specs=[userspace_files()])
        build_image('userspace', host=host, directory=self.directory, lock=userspace_lock())
        self.assertEqual(sorted((self.directory / 'build').iterdir()), [])


class UnownedAndListingTests(Base):
    def test_unowned_files_outside_the_closed_allowance_fail(self):
        self.assertEqual(images.unowned_problems('userspace', '/etc/passwd\n/var/lib/dpkg/status\n/etc/ssl/certs/a.0\n'), [])
        for planted in ('/etc/ld.so.preload', '/usr/lib/x86_64-linux-gnu/evil.so', '/usr/bin/tool', '/etc/ld.so.conf.d/x.conf',
                        '/usr/local/bin/x', '/etc/passwd2', '/var/lib/dpkgx/y'):
            with self.subTest(planted):
                self.assertEqual(images.unowned_problems('userspace', f'/etc/passwd\n{planted}\n'), [planted])
        self.assertEqual(images.unowned_problems('browsers', '/etc/fonts/conf.d/10.conf\n'), [])
        self.assertEqual(images.unowned_problems('userspace', '/etc/fonts/conf.d/10.conf\n'), ['/etc/fonts/conf.d/10.conf'])

    def test_the_committed_allowance_covers_the_measured_userspace_image(self):
        measured = (ROOT / 'tools/dashboard/fixtures/images/unowned-userspace.txt').read_text()
        self.assertEqual(images.unowned_problems('userspace', measured), [])
        self.assertGreater(len(measured.splitlines()), 700)

    def test_a_planted_file_fails_the_build_and_removes_the_image(self):
        files = userspace_files()
        files[images.UNOWNED_LIST] = '/etc/passwd\n/etc/ld.so.preload\n'
        host = FakeHost(self.tmp, specs=[files])
        with self.assertRaisesRegex(CheckError, 'no package owns.*ld.so.preload'):
            build_image('userspace', host=host, directory=self.directory, lock=userspace_lock())
        self.assertEqual(host.images, {})

    def test_the_listing_difference_ignores_only_the_closed_volatile_list(self):
        one = [json.dumps(['a', 'file', 1, 0, 0, 1, 'x', []]), json.dumps(['b', 'file', 1, 0, 0, 1, 'x', []])]
        two = [json.dumps(['a', 'file', 1, 0, 0, 1, 'x', []]), json.dumps(['b', 'file', 1, 0, 0, 1, 'y', []]),
               json.dumps(['c', 'file', 1, 0, 0, 1, 'x', []])]
        self.assertEqual(images.listing_difference(one, two), ['b', 'c'])
        self.assertEqual(images.listing_difference(one, two, volatile=frozenset({'b'})), ['c'])
        self.assertEqual(images.listing_difference(one, one), [])
        self.assertEqual(images.VOLATILE_PATHS, frozenset())


class ConfigAndRecordSchemaTests(Base):
    def setUp(self):
        super().setUp()
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.lock = userspace_lock()
        self.host = FakeHost(self.host_dir, specs=[userspace_files()])
        self.record = build_image('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_the_config_hash_is_recorded_and_canonical(self):
        expected = hashlib.sha256(json.dumps(CONFIG, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.assertEqual(self.record['config_sha256'], expected)
        reordered = {key: CONFIG[key] for key in reversed(list(CONFIG))}
        self.host.configs[self.record['id']] = reordered
        images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_a_changed_entrypoint_environment_user_workdir_or_labels_fails_verify(self):
        for label, change in {'entrypoint': {'Entrypoint': ['/bin/sh']}, 'env': {'Env': ['PATH=/usr/bin', 'LD_PRELOAD=/x']},
                              'user': {'User': '0:0'}, 'workdir': {'WorkingDir': '/tmp'},
                              'label': {'Labels': {'oc-dashboard-image': 'userspace', 'x': 'y'}},
                              'volumes': {'Volumes': {'/data': {}}}}.items():
            with self.subTest(label):
                self.host.configs[self.record['id']] = {**CONFIG, **change}
                with self.assertRaisesRegex(CheckError, 'image config.*does not match images.json'):
                    images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)
                self.assertEqual(self.host.mounted, [])
        self.host.configs.pop(self.record['id'])
        images.verify('userspace', host=self.host, directory=self.directory, lock=self.lock)

    def test_an_image_without_a_config_answer_is_refused(self):
        with mock.patch.object(self.host, 'resolve', return_value=None), self.assertRaisesRegex(CheckError, 'config'):
            images.config_hash(self.host, 'a' * 64)

    def test_a_schema_that_is_true_is_not_schema_one(self):
        path = self.directory / 'images.json'
        document = json.loads(path.read_text())
        document['schema'] = True
        path.write_text(json.dumps(document))
        with self.assertRaisesRegex(CheckError, 'unexpected shape'):
            images.read_images_json(self.directory)

    def test_the_config_field_is_required_and_strict(self):
        path = self.directory / 'images.json'
        document = json.loads(path.read_text())
        del document['images']['userspace']['config_sha256']
        path.write_text(json.dumps(document))
        with self.assertRaises(CheckError):
            images.read_images_json(self.directory)
        document['images']['userspace']['config_sha256'] = 'short'
        path.write_text(json.dumps(document))
        with self.assertRaises(CheckError):
            images.read_images_json(self.directory)


class BrowsersBuildTests(Base):
    """The browsers image: two builds, equal browser trees, directories equal to browsers.json."""

    def setUp(self):
        super().setUp()
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.modules = self.tmp / 'node_modules'
        for package in ('playwright', 'playwright-core'):
            (self.modules / package).mkdir(parents=True)
            (self.modules / package / 'package.json').write_text(json.dumps({'name': package, 'version': '1.65.1'}))
        (self.modules / 'playwright-core' / 'browsers.json').write_bytes(BROWSERS_JSON)
        self.node_directory = self.tmp / 'node-state'
        self.node_directory.mkdir()
        self.real_prepare = images.prepare_browsers_context
        patcher = mock.patch.object(images, 'prepare_browsers_context', side_effect=self.fake_context)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_context(self, context, *, directory, modules, inventory):
        (context / 'node').mkdir()
        (context / 'pw').mkdir()

    def files(self, *, dirs=BROWSER_DIRS, content=b'browser', status=STATUS, **override):
        values = images.lock_values('userspace', userspace_lock())
        files = {images.BUILD_RECORD: record_text('browsers', values=values, **{'package_set_sha256': expected_set_hash(), **override}),
                 images.DPKG_STATUS: status, images.UNOWNED_LIST: '/etc/passwd\n', 'etc/os-release': 'ID=ubuntu\n'}
        for name in dirs:
            files[f'ms-playwright/{name}/INSTALLATION_COMPLETE'] = ''
            files[f'ms-playwright/{name}/bin'] = content
        return files

    def lock(self, tree_hash):
        return {'schema': 1, 'snapshot': SNAPSHOT, 'inrelease': dict(LOCK['userspace']['inrelease']),
                'playwright_version': '1.65.1', 'package_set_sha256': expected_set_hash(),
                'browser_tree_sha256': tree_hash, 'note': 'trust on first use of the CDN'}

    def observed_tree(self, files):
        with tempfile.TemporaryDirectory(dir=self.tmp) as scratch:
            host = FakeHost(scratch)
            identifier = host.make_image(files)
            return treehash.tree_hash(str(host.images[identifier]), 'ms-playwright')

    def build(self, specs, lock, **options):
        host = FakeHost(self.host_dir, specs=specs)
        record = build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(), playwright_lock=lock,
                              modules=self.modules, **options)
        return host, record

    def test_two_equal_builds_succeed_keep_one_image_and_record_the_browser_tree(self):
        tree = self.observed_tree(self.files())
        host, record = self.build([self.files(), self.files()], self.lock(tree))
        self.assertEqual(record['browser_tree_sha256'], tree)
        self.assertEqual(record['playwright_version'], '1.65.1')
        self.assertEqual(len(host.images), 1)
        self.assertEqual(sum(1 for call in host.calls if call[0] == 'build'), 2)
        self.assertEqual(host.mounted, [])
        self.assertEqual(images.local_record('browsers', self.directory, userspace_lock(), self.lock(tree))['id'], record['id'])
        self.assertIn('PLAYWRIGHT_VERSION=1.65.1', next(call for call in host.calls if call[0] == 'build'))

    def test_a_signal_stops_the_build_until_the_tag_moves_and_then_lets_it_finish(self):
        tree, final = self.observed_tree(self.files()), images.tag_for('browsers')

        class Signalled(FakeHost):
            """The signal arrives in the call `at` names; a build it arrives in fails, as Podman's does."""

            def podman(self, args, **kwargs):
                builds = sum(1 for call in self.calls if call[0] == 'build')
                place = f'build {builds + 1}' if args[0] == 'build' else 'tag' if args[0] == 'tag' and args[-1] == final else 'between' \
                    if args[:3] == ['unshare', images.PODMAN, 'image'] and args[3] == 'unmount' and builds == 1 else ''
                if place != self.at:
                    return super().podman(args, **kwargs)
                signal.raise_signal(signal.SIGTERM)
                if args[0] == 'build':
                    self.calls.append(list(args))
                    return HostResult(143, b'', b'')
                return super().podman(args, **kwargs)
        for at, builds, kept in (('build 1', 1, 0), ('between', 1, 0), ('build 2', 2, 0), ('tag', 2, 1)):
            with self.subTest(at=at):
                host = Signalled(self.host_dir, specs=[self.files(), self.files()])
                host.at = at
                with self.assertRaises(box.Stopped) as stopped, box.owned_signals():
                    build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(), playwright_lock=self.lock(tree),
                                modules=self.modules)
                self.assertEqual(stopped.exception.status, 128 + signal.SIGTERM)
                self.assertEqual(sum(1 for call in host.calls if call[0] == 'build'), builds)
                self.assertEqual((len(host.images), list(host.tags)), (kept, [final] * kept))
                self.assertEqual(list((self.directory / 'build').iterdir()), [])
                if not kept:
                    with self.assertRaises(ImageMissing):
                        images.local_record('browsers', self.directory, userspace_lock(), self.lock(tree))
        self.assertIn(images.local_record('browsers', self.directory, userspace_lock(), self.lock(tree))['id'], host.images)

    def test_two_builds_with_different_tree_hashes_write_no_lock_and_keep_no_image(self):
        tree = self.observed_tree(self.files())
        host = FakeHost(self.host_dir, specs=[self.files(), self.files(content=b'truncated')])
        with self.assertRaisesRegex(CheckError, 'different browser tree hashes'):
            build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(),
                         playwright_lock=self.lock(tree), modules=self.modules)
        self.assertEqual(host.images, {})
        self.assertEqual(host.tags, {})
        with self.assertRaises(ImageMissing):
            images.local_record('browsers', self.directory, userspace_lock(), self.lock(tree))

    def test_two_builds_that_differ_outside_the_browser_tree_fail(self):
        """P3-5: a file planted outside /ms-playwright by the installer in one build is seen by the second build."""
        tree = self.observed_tree(self.files())
        planted = {**self.files(), 'etc/ld.so.preload': '/tmp/evil.so\n'}
        host = FakeHost(self.host_dir, specs=[planted, self.files()])
        with self.assertRaisesRegex(CheckError, 'differ outside the browser tree.*etc/ld.so.preload'):
            build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(),
                        playwright_lock=self.lock(tree), modules=self.modules)
        self.assertEqual(host.images, {})

    def test_two_builds_with_different_image_configs_fail(self):
        tree = self.observed_tree(self.files())
        host = FakeHost(self.host_dir, specs=[self.files(), self.files()])
        original = host.make_image

        def second_differs(files):
            identifier = original(files)
            if len(host.images) == 2:
                host.configs[identifier] = {**CONFIG, 'Entrypoint': ['/bin/sh']}
            return identifier

        host.make_image = second_differs
        with self.assertRaisesRegex(CheckError, 'different image configs'):
            build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(),
                        playwright_lock=self.lock(tree), modules=self.modules)
        self.assertEqual(host.images, {})

    def test_the_tree_hash_must_equal_the_data_lock(self):
        host = FakeHost(self.host_dir, specs=[self.files(), self.files()])
        with self.assertRaisesRegex(CheckError, 'differs from playwright-image.lock'):
            build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(),
                         playwright_lock=self.lock('e' * 64), modules=self.modules)
        self.assertEqual(host.images, {})

    def test_directories_must_equal_the_locked_browsers_json(self):
        for label, dirs in {'missing webkit': BROWSER_DIRS[:-1], 'old revision': ('chromium-1254', *BROWSER_DIRS[1:]),
                            'extra browser': (*BROWSER_DIRS, 'firefox-1520')}.items():
            with self.subTest(label):
                host = FakeHost(self.host_dir, specs=[self.files(dirs=dirs), self.files(dirs=dirs)])
                with self.assertRaisesRegex(CheckError, 'locked browsers.json'):
                    build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(),
                                 playwright_lock=self.lock('e' * 64), modules=self.modules)
                self.assertEqual(host.images, {})

    def test_bumping_playwright_without_a_rebuild_fails(self):
        (self.modules / 'playwright' / 'package.json').write_text(json.dumps({'version': '1.66.0'}))
        host = FakeHost(self.host_dir)
        with self.assertRaisesRegex(CheckError, 'update the lock'):
            build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(),
                         playwright_lock=self.lock('e' * 64), modules=self.modules)
        self.assertEqual(host.calls, [])

    def test_a_package_set_that_differs_between_builds_fails(self):
        tree = self.observed_tree(self.files())
        other = STATUS + '\nPackage: extra\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n'
        extra_hash = images.package_set_hash(other.encode())
        host = FakeHost(self.host_dir, specs=[self.files(), self.files(status=other, package_set_sha256=extra_hash)])
        with self.assertRaises(CheckError):
            build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(),
                         playwright_lock=self.lock(tree), modules=self.modules)
        self.assertEqual(host.images, {})

    def test_without_a_data_lock_the_build_stops_unless_initializing(self):
        with mock.patch.object(images, 'PLAYWRIGHT_LOCK_PATH', self.tmp / 'absent.lock'), \
                self.assertRaisesRegex(CheckError, 'not locked yet'):
            build_image('browsers', host=FakeHost(self.host_dir), directory=self.directory, lock=userspace_lock(),
                         modules=self.modules)
        files = self.files()
        host = FakeHost(self.host_dir, specs=[files, self.files()])
        record = build_image('browsers', host=host, directory=self.directory, lock=userspace_lock(), modules=self.modules,
                              initialize=True)
        self.assertEqual(record['browser_tree_sha256'], self.observed_tree(files))

    def test_the_copy_refuses_links_special_files_and_a_linked_root(self):
        source = self.tmp / 'pkg'
        (source / 'lib').mkdir(parents=True)
        (source / 'lib/a.js').write_text('1')
        (source / 'lib/a.js').chmod(0o640)
        images.copy_checked(source, self.tmp / 'copy-ok')
        self.assertEqual((self.tmp / 'copy-ok/lib/a.js').read_text(), '1')
        self.assertEqual(stat_mode(self.tmp / 'copy-ok/lib/a.js'), 0o640)
        (source / 'lib/evil').symlink_to('/etc')
        with self.assertRaisesRegex(CheckError, 'link is not allowed'):
            images.copy_checked(source, self.tmp / 'copy-bad')
        (source / 'lib/evil').unlink()
        (source / 'lib/inside').symlink_to('a.js')
        with self.assertRaisesRegex(CheckError, 'link is not allowed'):
            images.copy_checked(source, self.tmp / 'copy-inside')
        images.copy_checked(source, self.tmp / 'copy-named', allowed_links=('lib/inside',))
        self.assertEqual(os.readlink(self.tmp / 'copy-named/lib/inside'), 'a.js')
        (source / 'lib/inside').unlink()
        (source / 'lib/inside').symlink_to('../../etc')
        with self.assertRaisesRegex(CheckError, 'link is not allowed'):
            images.copy_checked(source, self.tmp / 'copy-leaves', allowed_links=('lib/inside',))
        (source / 'lib/inside').unlink()
        os.mkfifo(source / 'lib/pipe')
        with self.assertRaisesRegex(CheckError, 'FIFO'):
            images.copy_checked(source, self.tmp / 'copy-fifo')
        os.unlink(source / 'lib/pipe')
        linked = self.tmp / 'linked-root'
        linked.symlink_to(source)
        with self.assertRaisesRegex(CheckError, 'Cannot copy'):
            images.copy_checked(linked, self.tmp / 'copy-root')

    def test_a_symlinked_package_root_is_refused_not_followed(self):
        modules = self.tmp / 'mods'
        modules.mkdir()
        outside = self.tmp / 'outside-pkg'
        outside.mkdir()
        (outside / 'secret').write_text('host file')
        (modules / 'playwright').symlink_to(outside)
        with self.assertRaisesRegex(CheckError, 'Cannot copy'):
            images.copy_checked(modules / 'playwright', self.tmp / 'target')
        self.assertFalse((self.tmp / 'target').exists())

    def test_the_copy_stops_at_its_size_limit(self):
        source = self.tmp / 'big'
        source.mkdir()
        (source / 'f').write_bytes(b'x' * 5000)
        with mock.patch.object(images, 'COPY_LIMIT', 1000), self.assertRaisesRegex(CheckError, 'copy limit'):
            images.copy_checked(source, self.tmp / 'big-copy')

    def inventory(self, package, files):
        return {'version': 1, 'root': 'node_modules', 'entries': [
            {'path': f'node_modules/{package}/{name}', 'type': 'file', 'size': len(data),
             'sha256': hashlib.sha256(data).hexdigest()} for name, data in files.items()]}

    def test_a_copied_package_must_equal_the_install_inventory(self):
        source = self.tmp / 'pkgsrc'
        source.mkdir()
        (source / 'cli.js').write_bytes(b'cli')
        (source / 'package.json').write_bytes(b'{}')
        target = self.tmp / 'pkgcopy'
        images.copy_checked(source, target)
        good = self.inventory('playwright', {'cli.js': b'cli', 'package.json': b'{}'})
        self.assertEqual(images.inventory_problems(target, good, 'playwright'), [])
        for label, document, pattern in (
                ('changed content', self.inventory('playwright', {'cli.js': b'evil', 'package.json': b'{}'}), 'differs from the inventory'),
                ('file missing from the copy', self.inventory('playwright', {'cli.js': b'cli', 'package.json': b'{}', 'x.js': b'x'}), 'missing from the copy'),
                ('extra file in the copy', self.inventory('playwright', {'cli.js': b'cli'}), 'not in the inventory'),
                ('another package only', self.inventory('other', {'cli.js': b'cli'}), 'not in the inventory')):
            with self.subTest(label):
                self.assertTrue([p for p in images.inventory_problems(target, document, 'playwright') if pattern in p], label)
        with self.assertRaises(CheckError):
            images.inventory_entries({'version': 2, 'entries': []}, 'playwright')

    def test_prepare_compares_the_node_copy_with_its_manifest_and_each_package_with_the_inventory(self):
        node_state = self.tmp / 'nodestate'
        root = node_state / 'installs/node' / toolchain.NODE_VERSION
        (root / 'bin').mkdir(parents=True)
        (root / 'bin/node').write_bytes(b'node')
        (root / 'bin/node').chmod(0o755)
        (root / 'lib/node_modules/npm/bin').mkdir(parents=True)
        for name in ('npm', 'npx'):
            (root / f'lib/node_modules/npm/bin/{name}-cli.js').write_text(name)
            (root / 'bin' / name).symlink_to(f'../lib/node_modules/npm/bin/{name}-cli.js')
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            manifest = toolchain.build_manifest(fd)
        finally:
            os.close(fd)
        node_state.chmod(0o700)
        modules = self.tmp / 'm2'
        for package, files in (('playwright', {'cli.js': b'cli'}), ('playwright-core', {'browsers.json': b'{}'})):
            (modules / package).mkdir(parents=True)
            for name, data in files.items():
                (modules / package / name).write_bytes(data)
        document = {'version': 1, 'entries': self.inventory('playwright', {'cli.js': b'cli'})['entries'] +
                    self.inventory('playwright-core', {'browsers.json': b'{}'})['entries']}

        def prepare(context, manifest_entries):
            context.mkdir()
            with mock.patch.object(toolchain, 'node_dir', return_value=root), \
                    mock.patch.object(toolchain, 'read_manifest', return_value={e['path']: e for e in manifest_entries}):
                self.real_prepare(context, directory=node_state, modules=modules, inventory=document)

        prepare(self.tmp / 'ctx-good', manifest['entries'])
        self.assertEqual((self.tmp / 'ctx-good/pw/node_modules/playwright/cli.js').read_bytes(), b'cli')
        self.assertEqual(os.readlink(self.tmp / 'ctx-good/node/bin/npm'), '../lib/node_modules/npm/bin/npm-cli.js')
        tampered = [dict(e, sha256='0' * 64) if e['path'] == 'bin/node' else e for e in manifest['entries']]
        with self.assertRaisesRegex(CheckError, 'Node copy for the build differs from its manifest'):
            prepare(self.tmp / 'ctx-node', tampered)
        (modules / 'playwright/cli.js').write_bytes(b'changed after the inventory')
        with self.assertRaisesRegex(CheckError, 'copy of playwright differs from the install inventory'):
            prepare(self.tmp / 'ctx-pkg', manifest['entries'])


@unittest.skip(support.REAL_PROBES_SKIPPED)
@unittest.skipUnless(os.environ.get('OC_DASHBOARD_PODMAN') == '1', 'real Podman probes need OC_DASHBOARD_PODMAN=1')
class RealPodmanProbe(RealBase):
    """Builds the real userspace image under rootless Podman with the real hasher; removes everything it makes."""

    @classmethod
    def setUpClass(cls):
        from tools.dashboard.tests.images_support import ProbeHost
        token = secrets.token_hex(16)          # unique per run: no run can name another's image
        cls.tag_patch = mock.patch.object(images, 'tag_for', lambda kind: f'localhost/oc-dashboard-probe-{token}-{kind}:t')
        cls.tag_patch.start()
        cls.host = ProbeHost()
        cls.state = Path(box.make_scratch_dir('oc-box-scratch-'))
        cls.state.chmod(0o700)
        cls.created = []
        try:
            cls.record = images.build('userspace', host=cls.host, directory=cls.state)
            cls.created.append(cls.record['id'])
        except BaseException:
            cls.release()                  # unittest does not call tearDownClass when setUpClass raises
            raise

    @classmethod
    def release(cls):
        """Every container the probes made (by exact ID), then every image newest first (a plain `rmi`, never forced), the tag patch and the scratch
        directory; whatever could not be removed is named in the error, after everything else was tried."""
        try:
            cls.host.cleanup(cls.created)
        finally:
            cls.tag_patch.stop()
            box.remove_scratch_tree(str(cls.state))

    @classmethod
    def tearDownClass(cls):
        cls.release()

    def test_the_real_build_equals_the_committed_lock_and_verifies(self):
        self.assertEqual(self.record['package_set_sha256'], LOCK['userspace']['package_set_sha256'])
        self.assertEqual(self.record['inrelease'], LOCK['userspace']['inrelease'])
        images.verify('userspace', host=self.host, directory=self.state)

    def test_the_unowned_allowance_equals_the_real_image(self):
        mount = images.mount_image(self.host, self.record['id'])
        try:
            listing = images.cat_mounted(self.host, mount, images.UNOWNED_LIST).decode()
        finally:
            images.unmount_image(self.host, self.record['id'])
        self.assertEqual(images.unowned_problems('userspace', listing), [])
        self.assertEqual(listing, (ROOT / 'tools/dashboard/fixtures/images/unowned-userspace.txt').read_text())

    def tamper(self):
        """A derived image of the verified one that has `/etc/ld.so.preload`: a no-network, no-pull build whose Containerfile is `FROM <the local image ID>` and one
        `RUN` (no writable box is needed). Its ID is recorded for removal as soon as it is known; nothing else is created (no container, no intermediate image)."""
        base = self.state / f'tamper-{secrets.token_hex(6)}'
        context = base / 'context'
        context.mkdir(parents=True)
        containerfile = support.write_tamper_containerfile(base / 'Containerfile', self.record['id'])
        tag = box.probe_tag('tamper')
        built = self.host.podman(support.tamper_build(tag, containerfile, context, base / 'image.iid'), timeout=900, cwd=str(context))
        self.assertEqual(built.status, 0, built.stderr[-800:])
        tampered = images.inspect_id(self.host, tag)
        self.assertIsNotNone(tampered)
        self.created.append(tampered)
        return tampered

    def test_an_extra_ld_so_preload_changes_the_tree_hash_is_named_and_verification_refuses_the_image(self):
        tampered = self.tamper()
        mount = images.mount_image(self.host, tampered)
        try:
            changed = images.hash_mounted(self.host, mount)
            listing = images.entries_mounted(self.host, mount)
        finally:
            images.unmount_image(self.host, tampered)
        self.assertNotEqual(changed, self.record['tree_hash'])
        recorded = images.read_entries(self.state, self.record['id'])
        self.assertEqual(images.entry_difference(recorded, listing).count('etc/ld.so.preload'), 1)
        # verification: a record that names the tampered image (with the verified tree and listing) and the probe's scratch tag moved onto it (only a probe tag is moved);
        # the verified image gets the tag back, and what the probe made is removed on every path (support.verification_refuses)
        message = support.verification_refuses(self.host, self.record, tampered, recorded, images.tag_for('userspace'), self.created)
        self.assertRegex(message, r'images\.json|config')

    def test_a_changed_image_config_is_detected_by_the_config_hash(self):
        name = box.probe_name('tampercfg')
        container = self.host.create_container(support.config_create(name, self.record['id']), timeout=60)
        try:
            committed = self.host.raw_podman(support.config_commit(container), timeout=120)
            self.assertEqual(committed.status, 0, committed.stderr)
            changed = committed.stdout.decode().strip().removeprefix('sha256:')
            self.created.append(changed)
        finally:
            self.host.remove_container(container)
        self.assertNotEqual(images.config_hash(self.host, changed), self.record['config_sha256'])
        self.assertEqual(images.config_hash(self.host, self.record['id']), self.record['config_sha256'])

    # (The negative controls of the canary and its reachability probe built on plain pasta, `--map-gw` and the host network, which no box may have now: the guard admits
    # `--network=none` and no other. They return with the egress relay (docs/prds/prd_l1.md), with the relay's own networks.)

    @unittest.skipUnless(os.environ.get('OC_DASHBOARD_NODE_ROOT'), 'needs a provisioned Node root')
    def test_node_and_npm_start_only_because_of_the_libatomic1_line(self):
        node = os.environ['OC_DASHBOARD_NODE_ROOT']
        original = images.CONTAINERFILES['userspace'].read_text()
        without = original.replace('RUN apt-get install -y --no-install-recommends libatomic1\n', 'RUN true\n')
        self.assertNotEqual(without, original)
        scratch = Path(box.make_scratch_dir('oc-box-scratch-'))          # the build context and a copy of the Node root
        node_copy = scratch / 'node'
        shutil.copytree(node, node_copy, symlinks=True)           # the guard mounts (and relabels) only directories this process made
        context = scratch / 'ctx'
        context.mkdir()
        (context / 'Containerfile').write_text(without)
        variant = box.probe_tag('variant')
        try:
            built = self.host.podman(support.variant_build(variant, context / 'Containerfile', context), timeout=900)
            self.assertEqual(built.status, 0, built.stderr[-800:])
            flags = support.libatomic_flags(node_copy)
            bad = self.host.raw_podman([*flags, variant, 'node', '--version'], timeout=120)
            self.assertNotEqual(bad.status, 0)
            self.assertIn(b'libatomic.so.1', bad.stderr)
            good = self.host.raw_podman([*flags, self.record['id'], 'sh', '-c', 'node --version; npm --version'], timeout=120)
            self.assertEqual(good.stdout.decode().split(), ['v26.13.1', '11.20.0'], good.stderr)
        finally:
            try:
                self.host.cleanup([variant])          # the variant image by its exact tag, a plain rmi
            finally:
                box.remove_scratch_tree(str(scratch))


@unittest.skip(support.REAL_PROBES_SKIPPED)
@unittest.skipUnless(os.environ.get('OC_DASHBOARD_PODMAN') == '1', 'real Podman probes need OC_DASHBOARD_PODMAN=1')
class RealPodmanBrowsersStubProbe(RealBase):
    """The real Containerfile.browsers and the two-build rule, with a stub in place of Playwright's installer.

    The stub is a shell script standing in for `node`: it runs apt-get update (as the installer does) and writes
    the four browser directories. The real Playwright and its browsers need PR 2's lock and are an open item.
    """

    STUB_NODE = """#!/bin/sh
set -eu
test "$1" = /ctx/pw/node_modules/playwright/cli.js
apt-get update -q > /dev/null
for d in chromium-1255 chromium_headless_shell-1255 ffmpeg-1013 webkit-2388; do
    mkdir -p /ms-playwright/$d
    : > /ms-playwright/$d/INSTALLATION_COMPLETE
    echo "stub $d" > /ms-playwright/$d/bin
done
"""

    def setUp(self):
        super().setUp()
        self.tmp = Path(box.make_scratch_dir('oc-box-scratch-'))          # build contexts live where the guard allows them
        self.addCleanup(box.remove_scratch_tree, str(self.tmp))
        self.directory = self.tmp / 'state'
        self.directory.mkdir(mode=0o700)

    def fake_context(self, context, *, directory, modules, inventory):
        (context / 'node/bin').mkdir(parents=True)
        (context / 'node/bin/node').write_text(self.STUB_NODE)
        (context / 'node/bin/node').chmod(0o755)
        (context / 'pw/node_modules/playwright').mkdir(parents=True)
        (context / 'pw/node_modules/playwright/cli.js').write_text('stub')

    def test_two_builds_of_the_real_containerfile_give_equal_browser_trees(self):
        from tools.dashboard.tests.images_support import ProbeHost
        modules = self.tmp / 'node_modules'
        for package in ('playwright', 'playwright-core'):
            (modules / package).mkdir(parents=True)
            (modules / package / 'package.json').write_text(json.dumps({'version': '1.65.1'}))
        (modules / 'playwright-core' / 'browsers.json').write_bytes(BROWSERS_JSON)
        host = ProbeHost()
        token = secrets.token_hex(16)
        tag = mock.patch.object(images, 'tag_for', lambda kind: f'localhost/oc-dashboard-probe-{token}-{kind}:t')
        context = mock.patch.object(images, 'prepare_browsers_context', side_effect=self.fake_context)
        record = None
        with tag, context:
            try:
                record = images.build('browsers', host=host, directory=self.directory, modules=modules, initialize=True,
                                      inventory={})
                self.assertEqual(record['playwright_version'], '1.65.1')
                self.assertRegex(record['browser_tree_sha256'], r'\A[0-9a-f]{64}\Z')
                self.assertEqual(sum(1 for line in images.read_entries(self.directory, record['id']) if 'ms-playwright/' in line), 12)
            finally:
                host.cleanup([record['id']] if record is not None else [])


if __name__ == '__main__':
    unittest.main()
