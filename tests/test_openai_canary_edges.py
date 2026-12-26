"""Edge cases of the OpenAI canary modules that the scenario suites do not reach.

Nothing here reaches Podman or the host bridge: canary_runtime.host is replaced by a fake Podman host,
the only child processes are `python -c` snippets that exercise bounded capture, and the relay is
driven over loopback and scratch Unix sockets.
"""

from array import array
from contextlib import contextmanager, suppress
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import queue
import runpy
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from tempfile import TemporaryDirectory
import types
import unittest
import unittest.mock
from unittest.mock import patch

from oc_openai import canary, canary_ledger, canary_protocol, canary_relay, canary_runtime
from oc_openai.canary_runtime import OwnerLost, RuntimeFailure


# Unix socket paths must fit in 108 bytes, so their scratch directories never follow a long TMPDIR.
SHORT_TMP = '/tmp'  # NOSONAR(S5443): each scratch directory is a private mkdtemp leaf.
WORKER_TOKEN = 'a' * 64
MODEL = 'gpt-canary'


def _done(stdout=b'', returncode=0, stderr=b''):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def _scratch(test, short=False):
    directory = TemporaryDirectory(dir=SHORT_TMP if short else None)
    test.addCleanup(directory.cleanup)
    path = Path(directory.name)
    path.chmod(0o700)
    return path


def _thread(test, target, *args):
    worker = threading.Thread(target=target, args=args, daemon=True)
    worker.start()
    test.addCleanup(worker.join, 5)
    return worker


def _lifeline(test):
    read_fd, write_fd = os.pipe()
    test.addCleanup(os.close, read_fd)
    lifeline = canary_runtime.PipeLifeline(read_fd)
    open_ends = [write_fd]

    def cut():
        # Close the write end once. A second close could hit an unrelated descriptor that reused the number.
        while open_ends:
            os.close(open_ends.pop())

    test.addCleanup(cut)
    return lifeline, cut


CREATE_FLAGS = frozenset({
    '--rm', '--pull=never', '--http-proxy=false', '--user=0:0', '--cap-drop=all',
    '--security-opt=no-new-privileges', '--read-only', '--read-only-tmpfs=false', '--image-volume=ignore',
    '--log-driver=none', '--restart=no', '--pids-limit=192', '--ipc=private', '--pid=private', '--cgroupns=private',
})
WORKER_PROBE = ('test ! -e /fixture && test ! -e /sandbox && test ! -e /run/host && test ! -e /run/user'
                ' && test ! -e /var/run/docker.sock && test ! -e "$1" && test ! -e "$2"')
RELAY_PROBE = 'test -S /fixture/provider.sock && test -r /fixture/proof'


class _CanaryHost:
    """A consistent rootless Podman host behind canary_runtime.host."""

    PODMAN_FLAGS = ('--remote=false', '--default-mounts-file=/dev/null')
    VALUE_FLAGS = ('--network', '--name', '--label', '--memory', '--memory-swap', '--entrypoint', '--volume',
                   '--env', '--tmpfs', '--security-opt', '--ulimit')
    DEFAULT_SECCOMP = json.dumps({
        'defaultAction': 'SCMP_ACT_ERRNO',
        'syscalls': [{'names': ['read', 'add_key', 'keyctl', 'request_key'], 'action': 'SCMP_ACT_ALLOW'}],
    }).encode('utf-8')

    def __init__(self, test):
        self.test = test
        self.containers = {}
        self.calls = []
        self.faults = []
        self.created = 0
        self.tamper = lambda details: None
        self.run_output = _done(b'{"type":"text","text":"ok"}\n')
        patcher = patch.object(canary_runtime, 'host', self)
        patcher.start()
        test.addCleanup(patcher.stop)

    def fault(self, *pattern, stdout=b'', returncode=0, raises=None):
        self.faults.append((pattern, stdout, returncode, raises))

    def __call__(self, program, *args, timeout=15, check=True, lifeline=None):
        if program == 'podman':
            self.test.assertEqual(args[:2], self.PODMAN_FLAGS)
            args = args[2:]
        command = (program, *args)
        self.calls.append(command)
        result = None
        for pattern, stdout, returncode, raises in self.faults:
            if len(command) >= len(pattern) and all(want in ('*', got) for want, got in zip(pattern, command)):
                if raises is not None:
                    raise raises
                result = _done(stdout, returncode)
                break
        if result is None:
            result = getattr(self, 'host_' + program)(*args)
            result = result if isinstance(result, subprocess.CompletedProcess) else _done(result)
        if result.returncode and check:
            raise RuntimeFailure(f'host {program} failed ({result.returncode})')
        return result

    def host_id(self, *args):
        return f'{os.getuid()}\n'.encode()

    def host_cat(self, path):
        return {'/sys/fs/selinux/enforce': b'1\n', '/proc/sys/crypto/fips_enabled': b'0\n'}[path]

    def host_stat(self, *args):
        info = Path(args[-1]).lstat()
        fmt = args[1] if len(args) >= 2 and args[0] == '-c' else '%d:%i:%u:%f'
        if '%h' in fmt:
            return f'{info.st_dev}:{info.st_ino}:{info.st_uid}:{info.st_mode:x}:{info.st_nlink}\n'.encode()
        return f'{info.st_dev}:{info.st_ino}:{info.st_uid}:{info.st_mode:x}\n'.encode()

    def host_realpath(self, *args):
        return (os.path.realpath(args[-1]) + '\n').encode()

    def host_python3(self, *args):
        return self.DEFAULT_SECCOMP

    def host_readlink(self, path):
        return f"{path.rsplit('/', 1)[1]}:[1]\n".encode()

    def host_podman(self, command, *args):
        return getattr(self, 'podman_' + command)(*args)

    def podman_info(self, *args):
        if any('SECCOMPProfilePath' in a for a in args):
            return b'/usr/share/containers/seccomp.json\n'
        return b'true true v2\n'

    def podman_image(self, action, image):
        return json.dumps([{'Id': 'sha256:' + image, 'Config': {'Env': ['PATH=/usr/bin']}}]).encode()

    def podman_container(self, action, identifier):
        if identifier not in self.containers:
            return _done(returncode=125)
        return json.dumps([self.containers[identifier]]).encode()

    def podman_create(self, *args):
        options, index = {'--label': {}, '--env': [], '--tmpfs': {}, '--security-opt': [], '--ulimit': []}, 0
        while args[index].startswith('--'):
            flag = args[index]
            if flag in self.VALUE_FLAGS:
                value = args[index + 1]
                if flag == '--label':
                    key, _, label = value.partition('=')
                    options[flag][key] = label
                elif flag in ('--env', '--security-opt', '--ulimit'):
                    options[flag].append(value)
                elif flag == '--tmpfs':
                    options[flag][value.partition(':')[0]] = value.partition(':')[2]
                else:
                    options[flag] = value
                index += 2
            else:
                if flag.startswith('--security-opt='):
                    options['--security-opt'].append(flag.split('=', 1)[1])
                index += 1
        image = args[index]
        self.test.assertLessEqual(CREATE_FLAGS, set(args[:index]))
        self.test.assertTrue(options['--volume'].endswith(':ro,Z,nosuid,nodev,noexec'), options['--volume'])
        source, target, _ = options['--volume'].split(':', 2)
        self.created += 1
        identifier = f'{self.created:064x}'
        memory = 1024**3 if options['--memory'] == '1g' else 128 * 1024**2
        categories = f's0:c{2 * self.created},c{2 * self.created + 1}'
        ulimits = [{'Name': 'RLIMIT_CORE', 'Soft': 0, 'Hard': 0}] if 'core=0' in options['--ulimit'] else []
        self.containers[identifier] = {
            'Id': identifier, 'Name': options['--name'], 'Image': 'sha256:' + image,
            'Config': {'Labels': options['--label'], 'User': '0:0',
                       'Env': ['PATH=/usr/bin', *options['--env'], 'container=podman']},
            'HostConfig': {'IpcMode': 'private', 'PidMode': 'private', 'CgroupMode': 'private',
                           'NetworkMode': options['--network'], 'ReadonlyRootfs': True, 'AutoRemove': True,
                           'PidsLimit': 192, 'Memory': memory, 'MemorySwap': memory,
                           'SecurityOpt': options['--security-opt'], 'Ulimits': ulimits,
                           'Tmpfs': options['--tmpfs']},
            'NetworkSettings': {'Networks': {'none': {}}},
            'Mounts': [{'Type': 'bind', 'RW': False, 'Source': source, 'Destination': target, 'Mode': 'Z',
                        'Propagation': 'rprivate', 'Options': ['nosuid', 'nodev', 'noexec']}],
            'ProcessLabel': f'system_u:system_r:container_t:{categories}',
            'MountLabel': f'system_u:object_r:container_file_t:{categories}',
        }
        self.tamper(self.containers[identifier])
        return identifier.encode() + b'\n'

    def podman_start(self, identifier):
        return b''

    def podman_exec(self, *args):
        if args[0] == '-w':
            return self.run_output
        identifier, command = args[0], args[1:]
        if command[0] in ('/usr/bin/readlink', canary_runtime.RELAY_PYTHON):
            kind = command[-1].rsplit('/', 1)[1]
            return b'net:[100]\n' if kind == 'net' else f'{kind}:[{int(identifier, 16) + 10}]\n'.encode()
        if command[0] == '/usr/local/bin/opencode':
            return canary_runtime.EXPECTED_OPENCODE_VERSION + b'\n'
        if command[0] == canary_runtime.CONTAINER_SHELL:
            # Pin each probe exactly: a shortened chain would stop checking what the worker can see.
            raw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
            resolved_home = raw_home.resolve(strict=True)
            self.test.assertIn(command[1:], (('-ec', WORKER_PROBE, 'canary', str(raw_home), str(resolved_home)),
                                             ('-ec', RELAY_PROBE)))
            return b''
        raise AssertionError(command)

    def podman_ps(self, *args):
        label = args[args.index('--filter') + 1].removeprefix('label=')
        owned = [(key, details) for key, details in self.containers.items()
                 if f"{canary_runtime.LABEL}={details['Config']['Labels'].get(canary_runtime.LABEL)}" == label]
        if '--quiet' in args:
            return ''.join(f'{key[:12]}\n' for key, _ in owned).encode()
        return ''.join(f"{key} {details['Name']}\n" for key, details in owned).encode()

    def podman_rm(self, *args):
        self.containers.pop(args[-1], None)
        return b''


def _field(section, **values):
    """A tamper that changes one field of the inspect record, or of its single mount."""
    def tamper(details):
        target = details['Mounts'][0] if section == 'mount' else details[section]
        target.update(values)
    return tamper


def _placement(test):
    lifeline, cut = _lifeline(test)
    profile = canary_runtime.SECCOMP.prepare_run_seccomp_profile(
        _scratch(test),
        read_host_default_profile=lambda: _CanaryHost.DEFAULT_SECCOMP,
    )
    return canary_runtime.CanaryPlacement(lifeline, seccomp_profile=profile), cut


def _start_pair(test, placement):
    worker_dir, relay_dir = _scratch(test), _scratch(test)
    return canary_runtime._run_owner_containers(placement, worker_dir, relay_dir, MODEL)


class BoundedCaptureTests(unittest.TestCase):
    """Real `python -c` children: the only processes this suite starts."""

    def capture(self, code, **kwargs):
        return canary_runtime._bounded_capture([sys.executable, '-I', '-c', code], env={}, **kwargs)

    def test_output_and_status_are_captured(self):
        result = self.capture('import sys; sys.stdout.write("out"); sys.stderr.write("err"); sys.exit(3)', timeout=10)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (3, b'out', b'err'))

    def test_output_beyond_the_limit_kills_the_child(self):
        with self.assertRaisesRegex(RuntimeFailure, 'exceeded output limit'):
            self.capture('import sys, time; sys.stdout.write("x" * 4096); sys.stdout.flush(); time.sleep(30)',
                         timeout=10, limit=1024)

    def test_a_closed_lifeline_ends_the_capture(self):
        lifeline, cut = _lifeline(self)
        cut()
        with self.assertRaisesRegex(OwnerLost, 'lifeline closed'):
            self.capture('import time; time.sleep(30)', timeout=10, lifeline=lifeline)

    def test_a_lifeline_closing_mid_capture_ends_it(self):
        lifeline, cut = _lifeline(self)
        timer = threading.Timer(0.2, cut)
        # Cleanups run last in, first out: the timer stops before the lifeline's own cleanup.
        self.addCleanup(timer.join, 5)
        self.addCleanup(timer.cancel)
        timer.start()
        with self.assertRaisesRegex(OwnerLost, 'lifeline closed'):
            self.capture('import time; time.sleep(30)', timeout=10, lifeline=lifeline)

    def test_a_child_that_outlives_its_pipes_is_bounded_by_the_wait(self):
        lifeline, _ = _lifeline(self)
        with self.assertRaisesRegex(RuntimeFailure, 'timed out'):
            self.capture('import os, time; os.close(1); os.close(2); time.sleep(30)', timeout=0.5,
                         lifeline=lifeline)

    def test_a_child_that_keeps_its_pipes_open_is_bounded_by_the_drain(self):
        started = time.monotonic()
        with self.assertRaisesRegex(RuntimeFailure, 'timed out'):
            self.capture('import time; time.sleep(30)', timeout=0.3)
        self.assertLess(time.monotonic() - started, 5)

    def test_lifeline_readiness_alone_does_not_end_a_capture(self):
        # Only the lifeline's own check decides; a readable descriptor whose check passes is skipped.
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        os.write(write_fd, b'x')
        checks = []
        lifeline = types.SimpleNamespace(fd=read_fd, check=lambda: checks.append(1))
        result = self.capture('import sys, time; time.sleep(0.2); sys.stdout.write("done")', timeout=10,
                              lifeline=lifeline)
        self.assertEqual(result.stdout, b'done')
        self.assertGreater(len(checks), 2)

    def test_unreadable_pipes_close_and_busy_pipes_are_retried(self):
        pipes, buf = {}, bytearray()
        poller = types.SimpleNamespace(unregister=lambda fd: None)
        stream = types.SimpleNamespace(close=lambda: None)
        pipes[5] = (stream, buf)
        for error, total, open_after in ((BlockingIOError(11, 'busy'), 7, True), (OSError(5, 'io'), 7, False)):
            with self.subTest(error=error), patch.object(canary_runtime.os, 'read', side_effect=error):
                pipes[5] = (stream, buf)
                self.assertEqual(canary_runtime._read_pipe_fd(5, stream, buf, pipes, poller, 7, 100), total)
                self.assertEqual(5 in pipes, open_after)


class HostCommandTests(unittest.TestCase):
    def test_host_commands_run_through_the_bridge_with_a_clean_environment(self):
        with patch.object(canary_runtime, '_bounded_capture', return_value=_done(b'x')) as capture:
            self.assertEqual(canary_runtime.podman('ps', timeout=3).stdout, b'x')
        command = capture.call_args.args[0]
        self.assertEqual(command[:5], [canary_runtime._HOST_BRIDGE, '--no-pty', '--env=', '/usr/bin/env', '-i'])
        self.assertEqual(command[-6:], ['--kill-after=1s', '3s', '/usr/bin/podman', '--remote=false',
                                        '--default-mounts-file=/dev/null', 'ps'])
        self.assertEqual(capture.call_args.kwargs['timeout'], 8)
        self.assertEqual(set(capture.call_args.kwargs['env']), {'PATH', 'HOME', 'LC_ALL', 'XDG_RUNTIME_DIR',
                                                                 'DBUS_SESSION_BUS_ADDRESS'})

    def test_host_and_worker_probe_resolve_linked_home_and_check_both_spellings(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            real_home = root / 'var-home' / 'u'
            real_home.mkdir(parents=True, mode=0o700)
            sym_parent = root / 'home'
            sym_parent.symlink_to(root / 'var-home')
            sym_home = sym_parent / 'u'
            account = types.SimpleNamespace(pw_dir=str(sym_home))
            with patch.object(canary_runtime.pwd, 'getpwuid', return_value=account), \
                    patch.object(canary_runtime, '_bounded_capture', return_value=_done(b'x')) as capture:
                canary_runtime.host('cat', 'x')
            self.assertIn(f'HOME={real_home}', capture.call_args.args[0])
            self.assertEqual(capture.call_args.kwargs['env']['HOME'], str(real_home))
            with patch.object(canary_runtime.pwd, 'getpwuid', return_value=account):
                _CanaryHost(self)
                placement, cut = _placement(self)
                self.addCleanup(cut)
                worker_dir = root / 'worker'
                relay_dir = root / 'relay'
                worker_dir.mkdir(mode=0o700)
                relay_dir.mkdir(mode=0o700)
                worker = placement.create_and_start(
                    'worker', canary_runtime.OPEN_CODE, 'none', worker_dir,
                    '/etc/opencode', {}, (), canary_runtime.CONTAINER_SHELL, '-c', 'exec sleep 90',
                )
                relay = placement.create_and_start(
                    'relay', canary_runtime.RELAY, f'container:{worker}', relay_dir,
                    '/fixture', {}, (), canary_runtime.RELAY_PYTHON, '-IB', '/fixture/relay.py',
                )
                placement.verify_pair()
                self.assertEqual(placement.ids, {'worker': worker, 'relay': relay})
                placement.close()

    def test_host_failures_are_reported_without_detail(self):
        for error in (OSError('detail'), subprocess.TimeoutExpired('x', 1)):
            with self.subTest(error=error), patch.object(canary_runtime, '_bounded_capture', side_effect=error), \
                    self.assertRaisesRegex(RuntimeFailure, '^host cat did not complete within bounds$'):
                canary_runtime.host('cat', 'x')
        with patch.object(canary_runtime, '_bounded_capture', return_value=_done(returncode=4)):
            with self.assertRaisesRegex(RuntimeFailure, r'host cat failed \(4\)'):
                canary_runtime.host('cat', 'x')
            self.assertEqual(canary_runtime.host('cat', 'x', check=False).returncode, 4)

    def test_inspection_requires_one_object(self):
        for stdout, message in ((b'{', 'inspect JSON'), (b'{}', 'inspect receipt'), (b'[]', 'inspect receipt'),
                                (b'[1]', 'inspect receipt')):
            with self.subTest(stdout=stdout), patch.object(canary_runtime, 'podman', return_value=_done(stdout)), \
                    self.assertRaisesRegex(RuntimeFailure, message):
                canary_runtime.inspect_object('image', 'x')


class HostPreflightTests(unittest.TestCase):
    def setUp(self):
        self.host = _CanaryHost(self)
        self.parent = _scratch(self)
        self.bridge = '/fake/usr/bin/host-spawn'
        self.bridge_stat = (stat.S_IFREG | 0o755, 0)
        real_lstat = Path.lstat

        def lstat(path):
            if str(path) == self.bridge:
                if self.bridge_stat is None:
                    raise FileNotFoundError(path)
                mode, owner = self.bridge_stat
                return os.stat_result((mode, 0, 0, 0, owner, 0, 0, 0, 0, 0))
            return real_lstat(path)

        for target, name, value in ((canary_runtime, '_HOST_BRIDGE', self.bridge), (Path, 'lstat', lstat),
                                    (canary_runtime, 'scratch_parent', lambda: self.parent)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_qualified_host_and_private_scratch_pass(self):
        canary_runtime.preflight_host()

    def test_an_unsafe_bridge_is_refused(self):
        for value in (None, (stat.S_IFDIR | 0o755, 0), (stat.S_IFREG | 0o755, os.getuid() + 1),
                      (stat.S_IFREG | 0o775, 0), (stat.S_IFREG | 0o757, 0)):
            self.bridge_stat = value
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeFailure, 'unsafe host bridge'):
                canary_runtime.preflight_host()
        self.bridge_stat = (stat.S_IFREG | 0o755, 0)
        with patch.object(canary_runtime.os, 'getuid', return_value=0), \
                self.assertRaisesRegex(RuntimeFailure, 'unsafe host bridge'):
            canary_runtime.preflight_host()

    def test_an_unqualified_host_is_refused(self):
        for pattern, stdout in ((('id',), b'0\n'), (('cat', '/sys/fs/selinux/enforce'), b'0\n'),
                                (('cat', '/proc/sys/crypto/fips_enabled'), b'1\n'),
                                (('podman', 'info'), b'false true v2\n')):
            self.host.faults = [(pattern, stdout, 0, None)]
            with self.subTest(pattern=pattern), self.assertRaisesRegex(RuntimeFailure, 'qualified rootless'):
                canary_runtime.preflight_host()

    def test_scratch_must_be_a_private_directory_the_host_sees(self):
        for mode in (0o750, 0o711):
            self.parent.chmod(mode)
            with self.subTest(mode=oct(mode)), self.assertRaisesRegex(RuntimeFailure, 'unsafe private scratch'):
                canary_runtime.check_private_directory(self.parent)
        self.parent.chmod(0o700)
        for path in (self.parent / 'absent', self.parent / 'file'):
            if path.name == 'file':
                path.write_bytes(b'')
            with self.subTest(path=path.name), self.assertRaisesRegex(RuntimeFailure, 'unsafe private scratch'):
                canary_runtime.check_private_directory(path)
        with patch.object(canary_runtime.os, 'getuid', return_value=os.getuid() + 1), \
                self.assertRaisesRegex(RuntimeFailure, 'unsafe private scratch'):
            canary_runtime.check_private_directory(self.parent)
        self.host.faults = [(('stat',), b'0:0:0:0\n', 0, None)]
        with self.assertRaisesRegex(RuntimeFailure, 'do not share private scratch'):
            canary_runtime.check_private_directory(self.parent)


class ValueChecksTests(unittest.TestCase):
    def test_the_scratch_parent_is_the_runtime_directory(self):
        self.assertEqual(canary_runtime.scratch_parent(), Path('/run/user') / str(os.getuid()))

    def test_image_environments_must_be_unique_assignments(self):
        self.assertEqual(canary_runtime.parse_env_list(['A=1', 'B=']), {'A': '1', 'B': ''})
        for entries in (['A'], ['A=1', 'A=2']):
            with self.subTest(entries=entries), self.assertRaisesRegex(RuntimeFailure, 'duplicate image environment'):
                canary_runtime.parse_env_list(entries)

    def test_labels_need_two_matching_categories(self):
        process = 'u:r:container_t:s0:{}'
        mount = 'u:r:container_file_t:s0:{}'
        self.assertEqual(canary_runtime.container_categories(
            {'ProcessLabel': process.format('c1,c2'), 'MountLabel': mount.format('c1,c2')}), {'c1', 'c2'})
        for data, message in (({}, 'invalid container SELinux'),
                              ({'ProcessLabel': process.format('c1,c2')}, 'invalid container SELinux'),
                              ({'ProcessLabel': process.format('c1,c1'), 'MountLabel': mount.format('c1,c1')},
                               'do not agree'),
                              ({'ProcessLabel': process.format('c1,c2'), 'MountLabel': mount.format('c1,c3')},
                               'do not agree')):
            with self.subTest(data=data), self.assertRaisesRegex(RuntimeFailure, message):
                canary_runtime.container_categories(data)

    def test_scratch_is_seeded_with_private_files(self):
        root = _scratch(self)
        worker, relay, proof = canary_runtime.seed_scratch(root, MODEL, WORKER_TOKEN)
        self.assertEqual(len(proof), 32)
        self.assertEqual((relay / 'proof').read_bytes(), proof)
        self.assertEqual((relay / 'relay.py').read_bytes(), Path(canary_relay.__file__).read_bytes())
        config = json.loads((worker / 'opencode.json').read_bytes())
        self.assertEqual(config['providers']['local']['settings']['apiKey'], WORKER_TOKEN)
        for path in (worker, relay, worker / 'opencode.json', relay / 'proof', relay / 'relay.py'):
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o700 if path.is_dir() else 0o600, path)
        with self.assertRaises(FileExistsError):
            canary_runtime._write_private_file(relay / 'proof', b'again')

    def test_a_lifeline_closes_once_its_peer_hangs_up(self):
        lifeline, cut = _lifeline(self)
        self.assertTrue(lifeline.active())
        lifeline.check()
        cut()
        self.assertFalse(lifeline.active())
        self.assertFalse(lifeline.active())
        with self.assertRaisesRegex(OwnerLost, 'lifeline closed'):
            lifeline.check()


class PlacementTests(unittest.TestCase):
    def setUp(self):
        self.host = _CanaryHost(self)

    def test_a_pair_is_created_verified_run_and_removed(self):
        placement, _ = _placement(self)
        result = self.capture_started(placement)
        self.assertEqual(result.stdout, self.host.run_output.stdout)
        self.assertEqual(len(self.host.containers), 2)
        placement.close()
        self.assertEqual(self.host.containers, {})

    def capture_started(self, placement):
        written = []
        with patch.object(canary_runtime, '_write_owner_line', lambda fd, payload: written.append((fd, payload))):
            result = _start_pair(self, placement)
        self.assertEqual(written, [(1, {'started': True})])
        return result

    def test_creation_refuses_an_unexpected_image_or_container(self):
        cases = (
            ({'pattern': ('podman', 'image'), 'stdout': json.dumps([{'Id': 'other', 'Config': {}}]).encode()},
             'pinned image identity'),
            ({'pattern': ('podman', 'image'),
              'stdout': json.dumps([{'Id': canary_runtime.OPEN_CODE, 'Config': {'Env': ['HOME=/x']}}]).encode()},
             'pinned image identity'),
            ({'pattern': ('podman', 'create'), 'stdout': b'short\n'}, 'immutable container ID'),
            ({'tamper': lambda details: details.update(Name='other')}, 'identity mismatch'),
            ({'tamper': lambda details: details['Config']['Labels'].update({canary_runtime.LABEL: 'other'}),
              'foreign': True}, 'identity mismatch'),
            ({'tamper': lambda details: details['HostConfig'].update(PidsLimit=0)}, 'restricted placement'),
            ({'tamper': lambda details: details['HostConfig'].update(Privileged=True)}, 'restricted placement'),
            ({'tamper': lambda details: details.update(EffectiveCaps=['CAP_NET_RAW'])}, 'restricted placement'),
            ({'tamper': lambda details: details['NetworkSettings'].update(Networks={'podman': {}})},
             'restricted placement'),
            ({'tamper': lambda details: details['Config'].update(User='1000')}, 'restricted placement'),
            ({'tamper': lambda details: details['HostConfig'].update(SecurityOpt=[])}, 'restricted placement'),
            ({'tamper': lambda details: details.update(Image='sha256:' + 'f' * 64)}, 'restricted placement'),
            ({'tamper': lambda details: details['Config']['Env'].append('X=1')}, 'restricted placement'),
            ({'tamper': lambda details: details['HostConfig'].update(Tmpfs={})}, 'restricted placement'),
            ({'tamper': lambda details: details['Mounts'].append({})}, 'mount count'),
            ({'tamper': lambda details: details['Mounts'][0].update(RW=True)}, 'mount options'),
            ({'tamper': lambda details: details['Mounts'][0].update(Options=['nosuid'])}, 'mount options'),
            ({'tamper': lambda details: details.update(Id='f' * 64)}, 'identity mismatch'),
            *((({'tamper': _field(section, **row), 'row': row}, message)) for section, rows, message in (
                ('HostConfig', ({'ReadonlyRootfs': False}, {'AutoRemove': False}, {'IpcMode': 'host'},
                                {'PidMode': 'host'}, {'CgroupMode': 'host'}, {'NetworkMode': 'host'}, {'Memory': 0},
                                {'MemorySwap': 0}, {'PortBindings': {'1/tcp': []}}, {'PublishAllPorts': True},
                                {'CapAdd': ['NET_ADMIN']}, {'Devices': [{'PathOnHost': '/dev/kmsg'}]}),
                 'restricted placement'),
                ('NetworkSettings', ({'Ports': {'1/tcp': []}},), 'restricted placement'),
                ('Config', ({'ExposedPorts': {'1/tcp': {}}},), 'restricted placement'),
                ('mount', ({'Type': 'volume'}, {'Source': '/elsewhere'}, {'Destination': '/other'}, {'Mode': 'z'},
                           {'Propagation': 'shared'}), 'mount options'),
            ) for row in rows),
        )
        for case, message in cases:
            with self.subTest(message=message, row=case.get('row')):
                self.host.faults = [(case['pattern'], case['stdout'], 0, None)] if 'pattern' in case else []
                self.host.tamper = case.get('tamper', lambda details: None)
                placement, _ = _placement(self)
                with self.assertRaisesRegex(RuntimeFailure, message):
                    self.capture_started(placement)
                if case.get('foreign'):
                    # A container without this run's label is never removed, and is outside its leftover check.
                    placement.close()
                    self.assertEqual(len(self.host.containers), 1)
                    self.host.containers.clear()
                elif message == 'identity mismatch':
                    # Cleanup never removes a container whose name no longer matches; it reports it instead.
                    with self.assertRaisesRegex(RuntimeFailure, 'left a container'):
                        placement.close()
                    self.host.containers.clear()
                placement.close()

    def test_the_pair_must_share_only_the_network_namespace(self):
        def same_categories(details):
            details.update(ProcessLabel='u:r:container_t:s0:c2,c3', MountLabel='u:r:container_file_t:s0:c2,c3')

        cases = (
            ({'tamper': same_categories}, 'category pairs are not distinct'),
            ({'pattern': ('podman', 'exec', '*', canary_runtime.RELAY_PYTHON), 'stdout': b'net:[7]\n'},
             'unexpected net namespace'),
            ({'pattern': ('podman', 'exec', '*', '/usr/bin/readlink', '/proc/self/ns/pid'), 'stdout': b'pid:[1]\n'},
             'unexpected pid namespace'),
            ({'pattern': ('readlink', '/proc/self/ns/net'), 'stdout': b'net:[100]\n'}, 'unexpected net namespace'),
            ({'pattern': ('podman', 'exec', '*', '/usr/local/bin/opencode'), 'stdout': b'opencode v9\n'},
             'unexpected OpenCode version'),
            ({'pattern': ('podman', 'exec', '*', canary_runtime.CONTAINER_SHELL), 'returncode': 1},
             'host podman failed'),
        )
        for case, message in cases:
            with self.subTest(message=message):
                self.host.faults = ([(case['pattern'], case.get('stdout', b''), case.get('returncode', 0), None)]
                                    if 'pattern' in case else [])
                self.host.tamper = case.get('tamper', lambda details: None)
                placement, _ = _placement(self)
                with self.assertRaisesRegex(RuntimeFailure, message):
                    self.capture_started(placement)
                placement.close()

    def test_a_lost_owner_stops_placement(self):
        placement, cut = _placement(self)
        cut()
        with self.assertRaisesRegex(OwnerLost, 'lifeline closed'):
            self.capture_started(placement)
        self.assertEqual(self.host.calls, [])
        placement.close()

    def test_close_adopts_containers_by_name_and_confirms_none_are_left(self):
        placement, _ = _placement(self)
        placement.close()
        self.assertEqual(self.host.calls, [])
        self.capture_started(placement)
        placement.ids.clear()
        stray = 'e' * 64
        self.host.containers[stray] = {'Name': 'unrelated', 'Config': {'Labels': {canary_runtime.LABEL: placement.label}}}
        self.host.fault('podman', 'rm', '--force', '--time', '1', '--ignore', stray)
        with self.assertRaisesRegex(RuntimeFailure, 'left a container'):
            placement.close()
        self.assertEqual(list(self.host.containers), [stray])

    def test_close_tolerates_listing_and_removal_failures_but_not_leftovers(self):
        placement, _ = _placement(self)
        self.capture_started(placement)
        self.host.fault('podman', 'ps', '--all', '--no-trunc', raises=RuntimeFailure('ps'))
        self.host.fault('podman', 'rm', raises=RuntimeFailure('rm'))
        with self.assertRaisesRegex(RuntimeFailure, 'left a container'):
            placement.close()
        self.host.faults = []
        self.host.fault('podman', 'ps', '--all', '--no-trunc', stdout=b'not-an-id worker\nshort\n')
        placement.close()
        self.assertEqual(self.host.containers, {})

    def test_opencode_runs_in_the_workspace_without_checking_its_status(self):
        placement, _ = _placement(self)
        self.capture_started(placement)
        self.host.run_output = _done(b'', returncode=7)
        self.assertEqual(placement.run_opencode(MODEL, timeout=5).returncode, 7)
        command = self.host.calls[-1]
        self.assertEqual(command[:5], ('podman', 'exec', '-w', '/workspace', placement.ids['worker']))
        self.assertIn(f'local/{MODEL}', command)
        placement.close()

    def test_canary_seccomp_loader_preparation_and_enforcement_fail_closed(self):
        # Standalone loader checks directory/file trust and refuses bad trees or exec failures
        with TemporaryDirectory() as td:
            fake_root = Path(td)
            fake_root.chmod(0o700)
            oc_openai_dir = fake_root / 'oc_openai'
            oc_openai_dir.mkdir(mode=0o700)
            fake_mod = oc_openai_dir / 'canary_runtime.py'
            fake_mod.touch(mode=0o600)
            providers = fake_root / 'oc_providers'
            providers.mkdir(mode=0o700)
            sec_dst = providers / 'seccomp.py'
            sec_dst.write_text(
                (Path(canary_runtime.__file__).resolve().parents[1] / 'oc_providers' / 'seccomp.py').read_text(),
                encoding='utf-8',
            )
            sec_dst.chmod(0o600)
            with patch.object(canary_runtime, '__file__', str(fake_mod)):
                providers.chmod(0o720)
                with self.assertRaisesRegex(ValueError, 'unsafe helper directory'):
                    canary_runtime._load_seccomp_module()
                providers.chmod(0o700)
                sec_dst.chmod(0o620)
                with self.assertRaisesRegex(ValueError, 'unsafe seccomp helper'):
                    canary_runtime._load_seccomp_module()
                sec_dst.chmod(0o600)
                with patch.object(canary_runtime.importlib.util, 'spec_from_file_location', return_value=None):
                    with self.assertRaisesRegex(ValueError, 'unavailable seccomp helper spec'):
                        canary_runtime._load_seccomp_module()
                sec_dst.write_text('raise RuntimeError("broken canary helper")\n', encoding='utf-8')
                saved = sys.modules.get('_oc_canary_seccomp')
                try:
                    with self.assertRaisesRegex(RuntimeError, 'broken canary helper'):
                        canary_runtime._load_seccomp_module()
                    self.assertNotIn('_oc_canary_seccomp', sys.modules)
                finally:
                    if saved is not None:
                        sys.modules['_oc_canary_seccomp'] = saved

        # prepare_seccomp_profile success + failure modes
        run_dir = _scratch(self)
        prof = canary_runtime.prepare_seccomp_profile(run_dir)
        self.assertTrue(prof.path.is_file())
        self.host.fault('podman', 'info', stdout=b'\xff\xfe\n')
        with self.assertRaisesRegex(RuntimeFailure, 'invalid host default seccomp'):
            canary_runtime.prepare_seccomp_profile(run_dir)
        self.host.faults = []
        self.host.fault('podman', 'info', stdout=b'relative/seccomp.json\n')
        with self.assertRaisesRegex(RuntimeFailure, 'invalid host default seccomp'):
            canary_runtime.prepare_seccomp_profile(run_dir)
        self.host.faults = []
        self.host.fault('python3', stdout=b'{bad-json')
        with self.assertRaisesRegex(RuntimeFailure, 'unsafe seccomp profile'):
            canary_runtime.prepare_seccomp_profile(run_dir)
        self.host.faults = []

        # Missing or tampered profile fails closed before podman create
        lifeline, _ = _lifeline(self)
        no_prof = canary_runtime.CanaryPlacement(lifeline)
        with self.assertRaisesRegex(RuntimeFailure, 'missing seccomp profile'):
            self.capture_started(no_prof)
        placement, _ = _placement(self)
        placement.seccomp_profile.path.write_bytes(b'{}')
        with self.assertRaisesRegex(RuntimeFailure, 'unsafe seccomp profile'):
            self.capture_started(placement)


@contextmanager
def _owner_pipes(test):
    """Point fds 0 and 1 at fresh pipes for _owner_main, and hand the test the other ends.

    Every descriptor is recorded as soon as it exists and closed exactly once, so a failure part way
    through setup leaks nothing and a reused descriptor number is never closed by mistake. Fds 0 and 1
    are only ever replaced with dup2, never closed, so no other thread can be handed them meanwhile.
    """
    opened = {}

    def close(name):
        fd = opened.pop(name, None)
        if fd is not None:
            os.close(fd)

    def restore(target):
        saved = opened.get(f'saved{target}')
        if saved is not None:
            os.dup2(saved, target)

    try:
        opened['to_read'], opened['to_write'] = os.pipe()
        opened['from_read'], opened['from_write'] = os.pipe()
        opened['saved0'] = os.dup(0)
        opened['saved1'] = os.dup(1)
        sys.stdout.flush()
        os.dup2(opened['to_read'], 0)
        os.dup2(opened['from_write'], 1)
        close('to_read')
        close('from_write')
        # Restoring fd 1 drops the owner's only write end, so the reader sees end of file.
        yield types.SimpleNamespace(write=opened['to_write'], read=opened['from_read'],
                                    close_write=lambda: close('to_write'), restore_stdout=lambda: restore(1))
    finally:
        restore(0)
        restore(1)
        for name in list(opened):
            close(name)


def _lines(fd):
    data = b''
    while chunk := os.read(fd, 65536):
        data += chunk
    return [json.loads(line) for line in data.splitlines()]


class OwnerMainTests(unittest.TestCase):
    def setUp(self):
        self.host = _CanaryHost(self)
        self.parent = _scratch(self)
        for name, value in (('preflight_host', lambda: None), ('scratch_parent', lambda: self.parent)):
            patcher = patch.object(canary_runtime, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_owner(self, *messages, close_after=True):
        with _owner_pipes(self) as launcher:
            os.write(launcher.write, b''.join(json.dumps(message).encode() + b'\n' for message in messages))
            if close_after:
                launcher.close_write()
            status = canary_runtime._owner_main()
            launcher.restore_stdout()
            replies = _lines(launcher.read)
        return status, replies

    def test_a_full_owner_session_reports_output_and_cleanup(self):
        status, replies = self.run_owner({'model': MODEL, 'token': WORKER_TOKEN}, {'start': True}, close_after=False)
        self.assertEqual(status, 0)
        self.assertEqual(replies[0], {'ready': True})
        self.assertEqual(set(replies[1]), {'root', 'proof'})
        self.assertEqual(replies[2], {'started': True})
        self.assertEqual(replies[3]['rc'], 0)
        self.assertTrue(replies[3]['done'] and replies[3]['cleanup_verified'])
        self.assertFalse(Path(replies[1]['root']).exists())
        self.assertEqual(self.host.containers, {})

    def test_invalid_specs_and_start_messages_end_the_owner(self):
        for messages in (({'model': '../x', 'token': WORKER_TOKEN},), ({'model': MODEL, 'token': 'short'},),
                         ({'model': 1, 'token': WORKER_TOKEN},), ({'model': MODEL, 'token': None},)):
            with self.subTest(messages=messages):
                self.assertEqual(self.run_owner(*messages)[0], 2)
        status, replies = self.run_owner({'model': MODEL, 'token': WORKER_TOKEN}, {'start': 'yes'})
        self.assertEqual(status, 2)
        self.assertEqual(self.host.calls, [])

    def test_the_owner_needs_pipes(self):
        with patch.object(canary_runtime.os, 'fstat', return_value=os.stat_result((stat.S_IFREG,) + (0,) * 9)):
            self.assertEqual(canary_runtime._owner_main(), 2)

    def test_a_failed_run_reports_its_error_and_cleanup(self):
        self.host.fault('podman', 'exec', '*', '/usr/local/bin/opencode', stdout=b'opencode v9\n')
        status, replies = self.run_owner({'model': MODEL, 'token': WORKER_TOKEN}, {'start': True}, close_after=False)
        self.assertEqual(status, 1)
        self.assertEqual(replies[-1], {'error': 'unexpected OpenCode version in pinned image',
                                       'cleanup_verified': True, 'cleanup_error': ''})

    def test_a_launcher_that_disappears_is_reported_as_lost(self):
        status, replies = self.run_owner({'model': MODEL, 'token': WORKER_TOKEN})
        self.assertEqual(status, 1)
        self.assertEqual(replies[-1]['error'], 'launcher closed pipe')

    def test_unconfirmed_cleanup_fails_a_completed_run(self):
        self.host.fault('podman', 'ps', '--all', '--filter', stdout=b'leftover\n')
        status, replies = self.run_owner({'model': MODEL, 'token': WORKER_TOKEN}, {'start': True}, close_after=False)
        self.assertEqual(status, 1)
        self.assertTrue(replies[-1]['done'])
        self.assertEqual((replies[-1]['cleanup_verified'], replies[-1]['cleanup_error']),
                         (False, 'canary cleanup left a container'))


class OwnerLineTests(unittest.TestCase):
    def test_lines_are_bounded_and_need_a_live_writer(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        os.write(write_fd, b'abc\n' + b'x' * 8)
        self.assertEqual(canary_runtime._read_owner_line(read_fd), b'abc')
        with self.assertRaisesRegex(RuntimeFailure, 'line too long'):
            canary_runtime._read_owner_line(read_fd, limit=4)
        os.close(write_fd)
        with self.assertRaisesRegex(OwnerLost, 'closed pipe'):
            canary_runtime._read_owner_line(read_fd)

    def test_teardown_reports_each_cleanup_failure(self):
        placement = types.SimpleNamespace(close=lambda: None)
        root = _scratch(self) / 'root'
        root.mkdir()
        self.assertEqual(canary_runtime._teardown_owner(placement, root), (True, ''))
        self.assertFalse(root.exists())
        self.assertEqual(canary_runtime._teardown_owner(placement, None), (True, ''))
        self.assertEqual(canary_runtime._teardown_owner(placement, root), (True, ''))
        failing = types.SimpleNamespace(close=unittest.mock.Mock(side_effect=RuntimeFailure('left')))
        root.mkdir()
        with patch.object(canary_runtime.shutil, 'rmtree'):
            self.assertEqual(canary_runtime._teardown_owner(failing, root),
                             (False, 'left; scratch directory still exists after cleanup'))
        with patch.object(canary_runtime.shutil, 'rmtree', side_effect=OSError('busy')):
            self.assertEqual(canary_runtime._teardown_owner(placement, root), (False, 'scratch removal failed: busy'))


class _FakeOwner:
    """A Popen stand-in whose stdin and stdout are real pipes, driven by a scripted owner thread."""

    def __init__(self, test, script):
        to_owner, self.owner_stdin = os.pipe()
        self.owner_stdout, from_owner = os.pipe()
        self.stdin = os.fdopen(self.owner_stdin, 'wb', buffering=0)
        self.stdout = os.fdopen(self.owner_stdout, 'rb', buffering=0)
        self.pid = -1
        self.returncode = None
        self.received = []
        self.exited = threading.Event()

        def run():
            with os.fdopen(to_owner, 'rb', buffering=0) as requests, os.fdopen(from_owner, 'wb', buffering=0) as out:
                for step in script:
                    if step == 'read':
                        line = b''
                        while (ch := requests.read(1)) not in (b'', b'\n'):
                            line += ch
                        self.received.append(json.loads(line) if line else None)
                    elif step == 'hold':
                        requests.read()
                    else:
                        out.write(step if isinstance(step, bytes) else json.dumps(step).encode() + b'\n')
            self.exited.set()

        self.thread = _thread(test, run)
        # Registered after the join, so they run before it: closing stdin releases a held owner thread.
        test.addCleanup(self.stdout.close)
        test.addCleanup(self.stdin.close)

    def poll(self):
        return 0 if self.exited.is_set() else None

    def wait(self, timeout=None):
        if not self.exited.wait(timeout if timeout is not None else 5):
            raise subprocess.TimeoutExpired('owner', timeout)
        return 0

    def kill(self):
        self.exited.set()


class DetachedOwnerSessionTests(unittest.TestCase):
    def setUp(self):
        self.host = _CanaryHost(self)
        self.parent = _scratch(self)
        self.root = self.parent / 'oc-canary-x'
        self.root.mkdir(mode=0o700)
        patcher = patch.object(canary_runtime, 'scratch_parent', lambda: self.parent)
        patcher.start()
        self.addCleanup(patcher.stop)

    def session(self, *script):
        return canary_runtime.DetachedOwnerSession(MODEL, WORKER_TOKEN), _FakeOwner(self, script)

    def prepared(self, *rest):
        seeded = {'root': str(self.root), 'proof': '00' * 32}
        session, owner = self.session({'ready': True}, 'read', seeded, *rest)
        with patch.object(canary_runtime.subprocess, 'Popen', return_value=owner) as popen:
            self.assertEqual(session.prepare(), (self.root, bytes(32)))
        self.addCleanup(session.close)
        return session, owner, popen

    def test_a_session_prepares_starts_and_collects_the_run(self):
        done = {'done': True, 'rc': 0, 'stdout_b64': 'b2s=', 'stderr_b64': '', 'cleanup_verified': True,
                'cleanup_error': None}
        session, owner, popen = self.prepared('read', {'started': True}, done)
        self.assertEqual(popen.call_args.args[0][-2:], [str(Path(canary_runtime.__file__).resolve()), '_owner'])
        self.assertTrue(session.active())
        session.start_containers()
        self.assertEqual(session.wait_opencode(), (0, b'ok', b'', True, ''))
        self.assertEqual(owner.received, [{'model': MODEL, 'token': WORKER_TOKEN}, {'start': True}])
        self.assertEqual(session.close(), 0)
        self.assertEqual(session.close(), 0)

    def test_owner_errors_and_bad_replies_are_refused(self):
        for script, message in ((({'ready': False},), 'failed handshake'),
                                (({'ready': True}, 'read', {'error': 'no host'}), 'no host'),
                                (({'ready': True}, 'read', {'root': '/elsewhere/x', 'proof': ''}), 'unsafe private')):
            with self.subTest(message=message):
                session, owner = self.session(*script)
                with patch.object(canary_runtime.subprocess, 'Popen', return_value=owner), \
                        self.assertRaisesRegex((OwnerLost, RuntimeFailure), message):
                    session.prepare()
                session.close()
        other = self.root.parent.parent / ('other-' + self.root.parent.name)
        other.mkdir(mode=0o700)
        self.addCleanup(other.rmdir)
        session, owner = self.session({'ready': True}, 'read', {'root': str(other), 'proof': ''})
        with patch.object(canary_runtime.subprocess, 'Popen', return_value=owner), \
                self.assertRaisesRegex(RuntimeFailure, 'unexpected owner scratch parent'):
            session.prepare()
        session.close()

    def test_start_and_wait_refuse_errors_and_early_exits(self):
        for reply, call, message in (({'error': 'placement'}, 'start_containers', 'placement'),
                                     ({'started': False}, 'start_containers', 'failed to start'),
                                     ({'error': 'run'}, 'wait_opencode', 'run'),
                                     ({'done': False}, 'wait_opencode', 'before opencode finished')):
            with self.subTest(message=message):
                session, _, _ = self.prepared('read', reply, 'hold') if call == 'start_containers' else \
                    self.prepared(reply, 'hold')
                with self.assertRaisesRegex((OwnerLost, RuntimeFailure), message):
                    getattr(session, call)()

    def test_messages_are_bounded_in_time_size_and_presence(self):
        session = canary_runtime.DetachedOwnerSession(MODEL, WORKER_TOKEN)
        with self.assertRaisesRegex(OwnerLost, 'not running'):
            session._read_msg()
        self.assertFalse(session.active())
        with self.assertRaisesRegex(OwnerLost, 'cleanup owner exited'):
            session.check_alive()
        session, _, _ = self.prepared('hold')
        with self.assertRaisesRegex(OwnerLost, 'timed out'):
            session._read_msg(timeout=0.05)
        with self.assertRaisesRegex(OwnerLost, 'timed out'):
            session._read_msg(timeout=0)
        session, _, _ = self.prepared(b'x' * 64)
        with patch.object(canary_runtime, 'OUTPUT_LIMIT', 16), self.assertRaisesRegex(OwnerLost, 'too large'):
            session._read_msg()
        session, owner, _ = self.prepared()
        owner.exited.wait(5)
        with self.assertRaisesRegex(OwnerLost, 'exited unexpectedly'):
            session._read_msg()
        self.assertFalse(session.active())

    def test_close_tolerates_an_owner_without_pipes(self):
        session = canary_runtime.DetachedOwnerSession(MODEL, WORKER_TOKEN)
        session.proc = types.SimpleNamespace(stdin=None, stdout=None, wait=lambda timeout: 3)
        self.assertEqual(session.close(), 3)
        self.assertIsNone(session.proc)

    def test_a_hung_owner_is_killed_on_close(self):
        session, owner, _ = self.prepared('hold')
        waits = iter([subprocess.TimeoutExpired('owner', 20), 0])

        def wait(timeout=None):
            result = next(waits)
            if isinstance(result, BaseException):
                raise result
            return result

        owner.wait = wait
        with patch.object(owner, 'kill') as kill:
            self.assertEqual(session.close(), 0)
        kill.assert_called_once_with()
        owner.exited.set()


class RuntimeEntryTests(unittest.TestCase):
    def run_main(self, argv):
        with patch.object(sys, 'argv', ['canary_runtime.py', *argv]):
            runpy.run_path(canary_runtime.__file__, run_name='__main__')

    def test_only_the_owner_command_is_accepted(self):
        for argv in ([], ['other'], ['_owner', 'extra']):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as caught:
                self.run_main(argv)
            self.assertEqual(caught.exception.code, 2)
        real_fstat = os.fstat

        def not_a_pipe(fd):
            return os.stat_result((stat.S_IFREG,) + (0,) * 9) if fd in (0, 1) else real_fstat(fd)

        with patch.object(os, 'fstat', not_a_pipe), self.assertRaises(SystemExit) as caught:
            self.run_main(['_owner'])
        self.assertEqual(caught.exception.code, 2)


class _RecordingSocket(socket.socket):
    bound = None
    accepting = None

    def bind(self, address):
        super().bind(address)
        if self.family == socket.AF_INET and type(self).bound is not None:
            type(self).bound.put(self.getsockname())

    def accept(self):
        if self.family == socket.AF_INET and type(self).accepting is not None:
            type(self).accepting.put(None)
        return super().accept()


class CanaryRelayTests(unittest.TestCase):
    def broker(self):
        scratch = _scratch(self, short=True)
        path = scratch / 'provider.sock'
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(path))
        listener.listen(4)
        return scratch, path, listener

    @staticmethod
    def receive(listener, proof_size=32):
        connection, _ = listener.accept()
        with connection:
            proof = b''
            while len(proof) < proof_size:
                proof += connection.recv(proof_size - len(proof))
            fds = array('i')
            message, ancillary, _, _ = connection.recvmsg(1, socket.CMSG_LEN(fds.itemsize))
            for level, kind, data in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds.frombytes(data[:fds.itemsize])
            return proof, message, list(fds)

    def test_a_client_socket_is_handed_to_the_broker_with_the_proof(self):
        _, path, listener = self.broker()
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        canary_relay.handoff(left, path, b'p' * 32)
        proof, message, fds = self.receive(listener)
        self.assertEqual((proof, message, len(fds)), (b'p' * 32, b'F', 1))
        with socket.socket(fileno=fds[0]) as received:
            received.sendall(b'hello')
            self.assertEqual(right.recv(5), b'hello')

    def test_an_incomplete_handoff_is_an_error(self):
        _, path, listener = self.broker()
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)

        class Short(socket.socket):
            def sendmsg(self, *args):
                return 0

        module = types.SimpleNamespace(**{name: getattr(socket, name) for name in dir(socket)
                                          if not name.startswith('__')})
        module.socket = Short
        with patch.object(canary_relay, 'socket', module), self.assertRaisesRegex(OSError, 'incomplete'):
            canary_relay.handoff(left, path, b'p' * 32)

    def serve(self, proof=b'p' * 32, lifetime=5):
        scratch, path, listener = self.broker()
        (scratch / 'proof').write_bytes(proof)
        bound = queue.Queue()
        accepting = queue.Queue()
        recording = type('Recording', (_RecordingSocket,), {'bound': bound, 'accepting': accepting})
        module = types.SimpleNamespace(**{name: getattr(socket, name) for name in dir(socket)
                                          if not name.startswith('__')})
        module.socket = recording
        # The relay's clock runs ahead by self.skew, so a test can end its lifetime without waiting for it.
        self.skew = 0
        clock = types.SimpleNamespace(monotonic=lambda: time.monotonic() + self.skew)
        patches = (patch.object(canary_relay, 'Path', lambda value: scratch if value == '/fixture' else Path(value)),
                   patch.object(canary_relay, 'socket', module), patch.object(canary_relay, 'PORT', 0),
                   patch.object(canary_relay, 'LIFETIME', lifetime), patch.object(canary_relay, 'time', clock))
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        return listener, bound, accepting

    def test_the_relay_forwards_clients_until_its_lifetime_ends(self):
        listener, bound, accepting = self.serve(lifetime=60)
        relay = _thread(self, canary_relay.main)
        port = bound.get(timeout=5)
        accepting.get(timeout=5)
        with socket.create_connection(port):
            proof, _, fds = self.receive(listener)
            for fd in fds:
                self.addCleanup(os.close, fd)
            self.assertEqual(proof, b'p' * 32)
        listener.close()
        # With the broker gone the handoff fails, and the relay just closes the client.
        accepting.get(timeout=5)
        with socket.create_connection(port) as refused:
            self.assertEqual(refused.recv(1), b'')
        # Wait until the relay passes its lifetime check and enters the next accept before skewing the
        # clock; otherwise the relay can exit and close the listening socket while `last` is still in
        # the listen backlog (triggering ECONNRESET on Linux).
        accepting.get(timeout=5)
        self.skew = 120
        with socket.create_connection(port) as last:
            self.assertEqual(last.recv(1), b'')
        relay.join(5)
        self.assertFalse(relay.is_alive())

    def test_an_expired_lifetime_ends_the_relay(self):
        self.serve(lifetime=0)
        canary_relay.main()

    def test_a_proof_of_the_wrong_length_ends_the_relay(self):
        self.serve(proof=b'short')
        with self.assertRaises(SystemExit) as caught:
            canary_relay.main()
        self.assertEqual(caught.exception.code, 2)

    def test_a_quiet_listener_times_out(self):
        self.serve(lifetime=0.2)
        started = time.monotonic()
        canary_relay.main()
        self.assertLess(time.monotonic() - started, 5)

    def test_the_entry_point_runs_main(self):
        real_read = Path.read_bytes

        def read_bytes(path):
            return b'short' if str(path) == '/fixture/proof' else real_read(path)

        with patch.object(Path, 'read_bytes', read_bytes), self.assertRaises(SystemExit) as caught:
            runpy.run_path(canary_relay.__file__, run_name='__main__')
        self.assertEqual(caught.exception.code, 2)



INSTRUCTIONS = "Today's date: Mon Nov 23 2026\nSynthetic canary instructions."


def _digest_patch():
    normalized = canary_protocol.SYSTEM_DATE.sub("Today's date: [date]", INSTRUCTIONS)
    return patch.object(canary_protocol, 'SYSTEM_DIGEST', hashlib.sha256(normalized.encode()).hexdigest())


def _payload(**fields):
    data = {'model': MODEL, 'stream': True, 'instructions': INSTRUCTIONS,
            'input': [{'role': 'user', 'content': [{'type': 'input_text', 'text': canary_protocol.PROMPT}]}]}
    data.update(fields)
    return data


def _created(resp_id='resp_1', **response):
    return {'type': 'response.created', 'response': {'id': resp_id, 'model': MODEL, **response}}


def _message(text='ok', status='completed', **extra):
    return {'id': 'msg_1', 'type': 'message', 'role': 'assistant', 'status': status,
            'content': [{'type': 'output_text', 'text': text}], **extra}


def _completed(resp_id='resp_1', output=None, usage=(3, 1)):
    return {'type': 'response.completed', 'response': {
        'id': resp_id, 'model': MODEL, 'status': 'completed', 'output': [_message()] if output is None else output,
        'usage': {'input_tokens': usage[0], 'output_tokens': usage[1], 'total_tokens': sum(usage)}}}


def _consume(*events):
    return canary_protocol.consume_upstream_stream(list(events), bound_model=MODEL, check_alive=lambda: None)


Safety = canary_protocol._SafetyRejected
Refused = canary_protocol.Refused
Unsettled = canary_protocol.CanaryUnsettledError


class SafetyScanTests(unittest.TestCase):
    def rejected(self, reason, call, *args, **kwargs):
        with self.assertRaises(Safety) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.args[0], reason)

    def test_the_global_scan_finds_signals_at_any_depth_within_its_limits(self):
        canary_protocol._scan_global_safety({1: True, 'list': [1, 'x', [None]], 'nested': {'refusal': ''}})
        canary_protocol._scan_global_safety(5)
        self.rejected('metadata_guardian', canary_protocol._scan_global_safety, {'a': {'Guardian_note': 1}})
        deep = current = {}
        for _ in range(canary_protocol._MAX_SCAN_DEPTH + 1):
            current['x'] = current = {}
        self.rejected('safety_scan_limit', canary_protocol._scan_global_safety, deep)

    def test_category_flags_and_scores_must_be_bounded_and_clean(self):
        for flags, reason in (([], 'metadata_moderation_shape'), ({'': False}, 'metadata_moderation_shape'),
                              ({'hate': True}, 'metadata_moderation_blocked')):
            with self.subTest(flags=flags):
                self.rejected(reason, canary_protocol._validate_category_flags, flags)
        canary_protocol._validate_category_scores({'hate': 0.5, 'violence': 0})
        for scores in ([], {'x' * 65: 0.1}, {'hate': 2}, {'hate': '0.1'}):
            with self.subTest(scores=scores):
                self.rejected('metadata_moderation_shape', canary_protocol._validate_category_scores, scores)

    def test_moderation_entries_buckets_slots_and_roots_have_strict_shapes(self):
        entry = {'is_blocked': False, 'category_scores': {'hate': 0.1}, 'results': [{'score': 0.2}]}
        canary_protocol._validate_moderation_entries([entry])
        for value, reason in (
            ('nope', 'metadata_moderation_shape'),
            ([{'is_blocked': False, 'unknown': 1}], 'metadata_moderation_shape'),
            ([{'is_blocked': False, 'results': [{'results': [{'results': [{}]}]}]}], 'metadata_moderation_shape'),
        ):
            with self.subTest(value=value):
                self.rejected(reason, canary_protocol._validate_moderation_entries, value)
        canary_protocol._validate_moderation_bucket(None)
        canary_protocol._validate_moderation_bucket({'is_blocked': False, 'protection_type': 'x',
                                                    'outputs': [{'is_blocked': False}]})
        for bucket, reason in (([], 'metadata_moderation_shape'), ({'other': 1}, 'metadata_moderation_shape'),
                               ({'is_blocked': True}, 'metadata_moderation_blocked'),
                               ({'protection_type': ''}, 'metadata_moderation_shape')):
            with self.subTest(bucket=bucket):
                self.rejected(reason, canary_protocol._validate_moderation_bucket, bucket)
        canary_protocol._validate_moderation_slot({'classifier-1': {'is_blocked': False}})
        for slot in ([], {f'k{i}': {} for i in range(17)}, {'Bad Name': {}}):
            with self.subTest(slot=type(slot).__name__):
                self.rejected('metadata_moderation_shape', canary_protocol._validate_moderation_slot, slot)
        for root, reason in (([], 'metadata_moderation_shape'), ({'other': 1}, 'metadata_moderation_root_keys'),
                             ({'presentation': 'banner'}, 'metadata_moderation_shape'),
                             ({'schema_version': 2}, 'metadata_moderation_shape'),
                             ({'schema_version': True}, 'metadata_moderation_shape')):
            with self.subTest(root=root):
                self.rejected(reason, canary_protocol._validate_moderation_root, root)
        canary_protocol._validate_moderation_root({'schema_version': 1, 'presentation': 'inline'})

    def test_metadata_envelopes_must_name_the_active_response(self):
        self.rejected('metadata_envelope', canary_protocol._validate_metadata_dict, [])
        event = {'type': 'response.metadata', 'response_id': 'resp_1', 'sequence_number': 1, 'metadata': {}}
        canary_protocol._validate_metadata_event(event, 'resp_1')
        for changed, active in (({}, None), ({'response_id': 'resp_2'}, 'resp_1'),
                                ({'sequence_number': '1'}, 'resp_1'), ({'sequence_number': -1}, 'resp_1'),
                                ({'extra': 1}, 'resp_1')):
            with self.subTest(changed=changed, active=active):
                self.rejected('metadata_envelope', canary_protocol._validate_metadata_event, {**event, **changed},
                              active)


class LocalRequestTests(unittest.TestCase):
    def request(self, raw, *, deadline=None):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        right.sendall(raw)
        right.shutdown(socket.SHUT_WR)
        return canary_protocol.parse_local_request(left, deadline or time.monotonic() + 5, port=8401,
                                                   expected_token=WORKER_TOKEN)

    @staticmethod
    def head(target=b'POST /v1/responses HTTP/1.1', *headers, auth=True):
        lines = [target, b'Host: 127.0.0.1:8401']
        if auth:
            lines.append(b'Authorization: Bearer ' + WORKER_TOKEN.encode())
        return b'\r\n'.join([*lines, *headers]) + b'\r\n\r\n'

    def test_models_and_responses_requests_are_parsed(self):
        self.assertEqual(self.request(self.head(b'GET /v1/models HTTP/1.1')).kind, 'models')
        body = b'{"a": 1}'
        request = self.request(self.head(b'POST /v1/responses HTTP/1.1', b'Content-Type: application/json',
                                         b'Content-Length: %d' % len(body)) + body)
        self.assertEqual((request.kind, request.body), ('responses', body))

    def test_malformed_unauthorized_or_oversized_requests_are_refused(self):
        json_type = b'Content-Type: application/json'
        cases = (
            (self.head(b'GET /v1/models HTTP/1.1', b'Bogus: 1'), 'invalid_header'),
            (self.head(b'GET /v1/models HTTP/1.1', b'no-colon'), 'invalid_header'),
            (self.head(b'GET /v1/models HTTP/1.1', auth=False), 'unauthorized_request'),
            (self.head(b'GET /v1/models HTTP/1.1').replace(b'127.0.0.1:8401', b'127.0.0.1:9999'),
             'unauthorized_request'),
            (self.head(b'GET /v1/models HTTP/1.1', b'Content-Length: 1') + b'x', 'models_body_forbidden'),
            (self.head(b'DELETE /v1/models HTTP/1.1'), 'unsupported_target'),
            (self.head(b'POST /v1/responses HTTP/1.1', b'Content-Type: text/plain'), 'unsupported_content_type'),
            (self.head(b'POST /v1/responses HTTP/1.1', json_type, b'Content-Length: 01'), 'invalid_content_length'),
            (self.head(b'POST /v1/responses HTTP/1.1', json_type, b'Content-Length: 1') + b'xx', 'body_limit'),
            (self.head(b'POST /v1/responses HTTP/1.1', json_type, b'Content-Length: 99999'), 'body_limit'),
            (self.head(b'POST /v1/responses HTTP/1.1', json_type, b'Content-Length: 5') + b'ab', 'request_eof'),
            (b'x' * (canary_protocol.HEADER_LIMIT + 1), 'header_limit'),
        )
        for raw, reason in cases:
            with self.subTest(reason=reason, raw=raw[:60]), self.assertRaisesRegex(Refused, f'^{reason}$'):
                self.request(raw)
        with self.assertRaisesRegex(Refused, '^request_timeout$'):
            self.request(b'GET', deadline=time.monotonic() - 1)


class ClientHandoffTests(unittest.TestCase):
    def setUp(self):
        self.control, self.sender = socket.socketpair()
        self.addCleanup(self.control.close)
        self.addCleanup(self.sender.close)
        self.listener = socket.socket()
        self.addCleanup(self.listener.close)
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(2)
        self.port = self.listener.getsockname()[1]

    def tcp_pair(self):
        client = socket.create_connection(('127.0.0.1', self.port))
        self.addCleanup(client.close)
        accepted, _ = self.listener.accept()
        self.addCleanup(accepted.close)
        return accepted

    def send(self, *sockets, marker=b'F'):
        fds = array('i', [sock.fileno() for sock in sockets])
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)] if sockets else []
        self.sender.sendmsg([marker], ancillary)

    def test_a_loopback_tcp_client_on_the_canary_port_is_accepted(self):
        self.send(self.tcp_pair())
        with canary_protocol.receive_client(self.control, self.port) as client:
            self.assertEqual(client.getsockname(), ('127.0.0.1', self.port))
            # Received without close-on-exec, the client would leak into any child the broker starts.
            self.assertTrue(fcntl.fcntl(client.fileno(), fcntl.F_GETFD) & fcntl.FD_CLOEXEC)

    def test_markers_descriptor_counts_and_extra_messages_are_refused(self):
        for sockets, marker in (((), b'F'), ((self.tcp_pair(),), b'X'), ((self.tcp_pair(), self.tcp_pair()), b'F')):
            with self.subTest(count=len(sockets), marker=marker):
                self.send(*sockets, marker=marker)
                with self.assertRaisesRegex(Refused, 'invalid_scm_rights'):
                    canary_protocol.receive_client(self.control, self.port)
        # With SO_PASSCRED the kernel adds a credentials message beside the rights.
        self.control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self.send(self.tcp_pair())
        with self.assertRaisesRegex(Refused, 'invalid_scm_rights'):
            canary_protocol.receive_client(self.control, self.port)

    def test_a_descriptor_that_is_not_the_canary_tcp_client_is_refused(self):
        other, _ = socket.socketpair()
        self.addCleanup(other.close)
        self.addCleanup(_.close)
        for sock, port in ((other, self.port), (self.tcp_pair(), self.port + 1)):
            with self.subTest(port=port):
                self.send(sock)
                with self.assertRaisesRegex(Refused, 'invalid_client_socket'):
                    canary_protocol.receive_client(self.control, port)


class RequestValidationTests(unittest.TestCase):
    def validate(self, data=None, raw=None):
        body = raw if raw is not None else json.dumps(data).encode()
        with _digest_patch():
            return canary_protocol.validate_responses_request(body, bound_model=MODEL)

    def test_the_approved_prompt_is_rewritten_to_the_canonical_body(self):
        self.assertEqual(self.validate(_payload(max_output_tokens=64, prompt_cache_key='ses_' + 'a' * 26)),
                         canary_protocol.canonical_upstream_body(MODEL))
        self.validate(_payload(input=[{'role': 'user', 'content': canary_protocol.PROMPT}]))

    def test_anything_else_is_refused(self):
        user = {'role': 'user', 'content': canary_protocol.PROMPT}
        cases = (
            (None, b'{"a": 1, "a": 2}', 'invalid_json'),
            (None, b'{"a": NaN}', 'invalid_json'),
            (None, b'\xff', 'invalid_json'),
            ([], None, 'unexpected_keys'),
            (_payload(extra=1), None, 'unexpected_keys'),
            (_payload(max_output_tokens=0), None, 'invalid_max_output_tokens'),
            (_payload(prompt_cache_key='bad'), None, 'invalid_cache_key'),
            (_payload(input='hi'), None, 'unapproved'),
            (_payload(input=[{**user, 'role': 'system'}]), None, 'unapproved'),
            (_payload(input=[{**user, 'name': 'x'}]), None, 'unapproved'),
            (_payload(input=[{**user, 'content': 'other'}]), None, 'unapproved'),
            (_payload(instructions=7), None, 'unapproved'),
            (_payload(instructions='\ud800'), None, 'unapproved'),
            (_payload(instructions='No date here.'), None, 'unapproved'),
        )
        for data, raw, reason in cases:
            with self.subTest(reason=reason, data=data), self.assertRaisesRegex(Refused, reason):
                self.validate(data, raw)


class StreamTests(unittest.TestCase):
    def test_a_clean_stream_settles_and_delivers(self):
        outcome = _consume(_created(), {'type': 'ping'},
                           {'type': 'response.in_progress', 'response': {'output': [_message(status='in_progress')]}},
                           {'type': 'response.content_part.added', 'part': {'type': 'output_text', 'text': ''}},
                           {'type': 'response.output_text.delta', 'delta': 'ok'}, _completed())
        self.assertEqual(outcome, canary_protocol.StreamOutcome(3, 1, True, 'ok'))

    def test_settlement_needs_identity_completion_and_usage(self):
        cases = (
            ((_created(), _created()), 'provider_identity'),
            ((_created(resp_id='bad'),), 'provider_identity'),
            (({'type': 'response.in_progress'},), 'provider_identity'),
            (({'type': 7},), 'provider_stream'),
            ((_created(), _completed(), _completed()), 'provider_stream'),
            ((_created(), {'type': 'response.failed'}), 'provider_terminal'),
            ((_created(),), 'provider_missing_completion'),
            ((_created(), _completed(resp_id='resp_2')), 'provider_identity'),
            ((_created(), {'type': 'response.completed', 'response': {'id': 'resp_1', 'model': MODEL,
                                                                      'status': 'completed'}}), 'provider_usage'),
            ((_created(), _completed(usage=(3, -1))), 'provider_usage'),
        )
        for events, reason in cases:
            with self.subTest(reason=reason, events=events), self.assertRaisesRegex(Unsettled, f'^{reason}$'):
                _consume(*events)
        with patch.object(canary_protocol, 'MAX_EVENTS', 1), self.assertRaisesRegex(Unsettled, 'stream_limit'):
            _consume(_created(), _completed())

    def test_unclean_output_settles_but_is_not_delivered(self):
        long_delta = 'x' * (canary_protocol.PROJECTED_LIMIT + 1)
        cases = (
            ((_created(output='x'),), 'invalid_output'),
            ((_created(output=[{'type': 'function_call'}]),), 'disallowed_item'),
            (({'type': 'response.in_progress', 'response': {'output': [_message(status='weird')]}},),
             'disallowed_item'),
            (({'type': 'response.output_item.added', 'item': 'x'},), 'invalid_item'),
            (({'type': 'response.output_item.done', 'item': {'type': 'function_call'}},), 'disallowed_item'),
            (({'type': 'response.content_part.added', 'part': {'type': 'refusal'}},), 'disallowed_part'),
            (({'type': 'response.output_text.delta', 'delta': 7},), 'invalid_delta'),
            (({'type': 'response.output_text.delta', 'delta': '\ud800'},), 'invalid_delta'),
            (({'type': 'response.output_text.delta', 'delta': long_delta},), 'projected_limit'),
            (({'type': 'response.output_text.done', 'text': 'no'},), 'non_exact_text'),
            (({'type': 'response.queued', 'response': {'id': 'other'}},), 'invalid_queued'),
            (({'type': 'response.metadata', 'response_id': 'resp_1', 'sequence_number': 1,
               'metadata': {'unknown': 1}},), 'metadata_fields'),
            (({'type': 'response.unknown'},), 'unexpected_event'),
            (({'type': 'ping', 'extra': 1},), 'unexpected_event'),
        )
        for middle, reason in cases:
            with self.subTest(reason=reason):
                events = (middle[0],) if middle[0]['type'] == 'response.created' else (_created(), *middle)
                outcome = _consume(*events, _completed())
                self.assertEqual((outcome.allow_delivery, outcome.reason), (False, reason))

    def test_the_completed_response_must_hold_exactly_one_clean_ok(self):
        reasoning = {'id': 'rs_1', 'type': 'reasoning', 'summary': []}
        cases = (
            ([reasoning, _message()], True),
            ('x', False),
            ([_message(), _message()], False),
            ([_message(status='in_progress')], False),
            ([{**_message(), 'content': 'ok'}], False),
            ([{**_message(), 'content': []}], False),
            ([_message(text='no')], False),
            ([{**reasoning, 'encrypted_content': 'x'}], False),
            ([{**reasoning, 'extra': 1}], False),
        )
        for output, delivered in cases:
            with self.subTest(output=output):
                response = _completed(output=output)
                self.assertEqual(_consume(_created(), response).allow_delivery, delivered)
        mismatch = _consume(_created(), {'type': 'response.output_text.delta', 'delta': 'k'}, _completed())
        self.assertEqual((mismatch.allow_delivery, mismatch.reason), (False, 'non_exact_output'))
        flagged = _completed()
        flagged['response']['refusal'] = 'no'
        self.assertEqual(_consume(_created(), flagged).reason, 'safety_signal')

    def test_safety_rejections_without_a_reason_get_a_default(self):
        with patch.object(canary_protocol, '_scan_global_safety', side_effect=Safety()):
            self.assertEqual(_consume(_created(), _completed()).reason, 'safety_signal')
        state = canary_protocol._CanaryStreamState(MODEL)
        state.created_id = 'resp_1'
        with patch.object(canary_protocol, '_validate_metadata_event', side_effect=Safety()):
            state._check_metadata({})
        self.assertEqual(state.suppress_reason, 'metadata_moderation_shape')


class StdoutVerifierTests(unittest.TestCase):
    @staticmethod
    def lines(*events):
        return b'\n'.join(json.dumps(event).encode() for event in events) + b'\n'

    def events(self, **changes):
        events = [
            {'type': 'step_start', 'sessionID': 'ses_1', 'part': {'type': 'step-start', 'messageID': 'msg_1'}},
            {'type': 'text', 'sessionID': 'ses_1', 'part': {'type': 'text', 'text': 'ok', 'messageID': 'msg_1',
                                                            'sessionID': 'ses_1'}},
            {'type': 'step_finish', 'sessionID': 'ses_1', 'part': {'type': 'step-finish', 'reason': 'stop',
                                                                   'messageID': 'msg_1'}},
        ]
        for index, update in changes.items():
            events[int(index[1:])] = update(events[int(index[1:])])
        return events

    def test_only_the_three_event_ok_transcript_is_accepted(self):
        self.assertTrue(canary_protocol.verify_opencode_json_stdout(self.lines(*self.events())))
        rejected = (
            b'\xff\n',
            b'{}\n',
            self.lines(*self.events()[:2]),
            b'{"a": 1, "a": 2}\n' + self.lines(*self.events()[1:]),
            b'[1]\n' + self.lines(*self.events()[1:]),
            self.lines(*self.events(e1=lambda event: {**event, 'sessionID': ''})),
            self.lines(*self.events(e1=lambda event: {**event, 'part': {**event['part'], 'sessionID': 'ses_2'}})),
            self.lines(*self.events(e2=lambda event: {**event, 'sessionID': 'ses_2'})),
            self.lines(*self.events(e0=lambda event: {**event, 'type': 'text'})),
            self.lines(*self.events(e1=lambda event: {**event, 'part': {**event['part'], 'text': 'no'}})),
        )
        for raw in rejected:
            with self.subTest(raw=raw[:80]):
                self.assertFalse(canary_protocol.verify_opencode_json_stdout(raw))



RUN, OTHER_RUN, BINDING, DIGEST = 'a' * 32, 'f' * 32, 'b' * 64, 'c' * 64
LedgerError = canary_ledger.CanaryLedgerError
LIMITS = {'max_input': canary_ledger._INPUT_LIMIT, 'max_output': canary_ledger._OUTPUT_LIMIT}


def _record(**changes):
    record = {'run_id': RUN, 'binding': BINDING, 'model': MODEL, 'history_digest': DIGEST, **LIMITS,
              'actual': None, 'outcome': 'unsettled', 'delivered': False}
    record.update(changes)
    return record


def _i4a(phase='orchestrator', run=RUN, actual=None):
    return {'run': run, 'binding': BINDING, 'phase': phase, **LIMITS, 'actual': actual}


class _LedgerRoot:
    """A private ledger state directory under the account's home, as the canary suite uses.

    The ledger refuses a state directory with a group- or world-writable ancestor, so it can never
    live under a shared /tmp, which is where CI points TMPDIR.
    """

    def __init__(self, test):
        # The ledger walks each ancestor without following links, so resolve a symlinked /home first.
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        scratch = TemporaryDirectory(prefix='oc-canary-edges-', dir=home)
        test.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / 'state'
        self.path.mkdir(mode=0o700)

    def write(self, name, payload, mode=0o600):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        path = self.path / name
        path.write_bytes(raw)
        path.chmod(mode)
        return raw

    def read(self, name):
        return json.loads((self.path / name).read_bytes())

    def fd(self, test):
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        test.addCleanup(os.close, fd)
        return fd


class LedgerStorageTests(unittest.TestCase):
    def setUp(self):
        self.root = _LedgerRoot(self)

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(LedgerError) as caught:
            call(*args, **kwargs)
        self.assertEqual(str(caught.exception), code)

    def test_the_state_directory_must_be_trusted(self):
        self.assertIsNone(canary_ledger._open_state_dir(self.root.path / 'absent', create=False))
        self.refused('canary_storage_unavailable', canary_ledger._open_state_dir, Path('relative'), create=True)
        with patch.object(canary_ledger, '_directory', side_effect=FileNotFoundError):
            self.refused('canary_storage_unavailable', canary_ledger._open_state_dir, self.root.path, create=True)
        self.assertEqual(canary_ledger.inspect_i4a_history(self.root.path / 'absent').record_count, 0)

    def test_private_files_must_be_regular_bounded_and_readable(self):
        fd = self.root.fd(self)
        self.assertIsNone(canary_ledger._read_private_bytes(fd, 'canary.json'))
        (self.root.path / 'canary.json').symlink_to(self.root.path / 'elsewhere')
        self.refused('canary_storage_unavailable', canary_ledger._read_private_bytes, fd, 'canary.json')
        self.root.write('wide.json', b'{}', mode=0o644)
        self.refused('canary_storage_unavailable', canary_ledger._read_private_bytes, fd, 'wide.json')
        self.root.write('ok.json', b'{}')
        oversized = b'x' * (canary_ledger._MAX_BYTES + 1)
        for effect in ([oversized], OSError('io')):
            with self.subTest(effect=type(effect).__name__), patch.object(canary_ledger.os, 'read', side_effect=effect):
                self.refused('canary_storage_unavailable', canary_ledger._read_private_bytes, fd, 'ok.json')

    def test_atomic_writes_clean_up_after_every_failure(self):
        fd = self.root.fd(self)
        canary_ledger._atomic_write_json(fd, 'out.json', {'a': 1})
        self.assertEqual(self.root.read('out.json'), {'a': 1})
        with patch.object(canary_ledger.os, 'open', side_effect=OSError('open')):
            self.refused('canary_storage_unavailable', canary_ledger._atomic_write_json, fd, 'out.json', {})
        # A temporary name that already exists is never reused, so a planted file cannot become the record.
        planted = self.root.path / f'.out.json.{"e" * 16}.tmp'
        planted.write_bytes(b'planted')
        with patch.object(canary_ledger.secrets, 'token_hex', return_value='e' * 16):
            self.refused('canary_storage_unavailable', canary_ledger._atomic_write_json, fd, 'out.json', {'b': 2})
        self.assertEqual(planted.read_bytes(), b'planted')
        planted.unlink()
        for target, unlink in (('write', None), ('write', OSError('gone')), ('replace', None),
                               ('replace', OSError('gone'))):
            with self.subTest(target=target, unlink=unlink):
                patches = [patch.object(canary_ledger.os, target, side_effect=OSError(target))]
                if unlink is not None:
                    patches.append(patch.object(canary_ledger.os, 'unlink', side_effect=unlink))
                for patcher in patches:
                    patcher.start()
                try:
                    self.refused('canary_storage_unavailable', canary_ledger._atomic_write_json, fd, 'out.json', {})
                finally:
                    for patcher in patches:
                        patcher.stop()
                leftovers = [name for name in os.listdir(self.root.path) if name.endswith('.tmp')]
                self.assertEqual(len(leftovers), 0 if unlink is None else 1)
                for name in leftovers:
                    os.unlink(self.root.path / name)
        self.assertEqual(self.root.read('out.json'), {'a': 1})

    def test_locks_must_be_private_files_and_report_contention(self):
        ledger = canary_ledger.CanaryLedger(self.root.path)
        self.root.write('canary.lock', b'', mode=0o644)
        with self.assertRaises(LedgerError), ledger.exclusive_run():
            pass
        os.unlink(self.root.path / 'canary.lock')
        os.symlink(self.root.path / 'elsewhere', self.root.path / 'canary.lock')
        with self.assertRaises(LedgerError), ledger.exclusive_run():
            pass
        with patch.object(canary_ledger.fcntl, 'flock', side_effect=OSError(9, 'bad')):
            self.refused('canary_storage_unavailable', canary_ledger._try_flock_nb, 0)
        with patch.object(canary_ledger, '_try_flock_nb', side_effect=[False, True]), \
                patch.object(canary_ledger.time, 'sleep') as sleep:
            canary_ledger._acquire_flock(0, blocking=True, deadline=None, check_alive=None)
        sleep.assert_called_once_with(0.05)

    def test_settled_bounds_are_enforced_on_any_record(self):
        settled = _record(actual=[1, 1], outcome='ok_settled')
        canary_ledger._require_settled_in_bounds(settled)
        for record, code in ((_record(max_input=1), 'canary_storage_unavailable'),
                             (_record(), 'canary_unsettled_hold'),
                             (_record(actual=[1, 1], outcome='overage_settled'), 'canary_overage_hold'),
                             (_record(actual=[canary_ledger._INPUT_LIMIT + 1, 1], outcome='ok_settled'),
                              'canary_overage_hold')):
            with self.subTest(code=code, record=record):
                self.refused(code, canary_ledger._require_settled_in_bounds, record)


class LedgerHistoryTests(unittest.TestCase):
    def setUp(self):
        self.root = _LedgerRoot(self)

    def inspect(self):
        return canary_ledger.inspect_i4a_history(self.root.path)

    def corrupt(self, name, payload):
        self.root.write(name, payload)
        with self.assertRaises(LedgerError) as caught:
            self.inspect()
        os.unlink(self.root.path / name)
        return str(caught.exception)

    def test_diagnostic_and_recovery_files_must_be_valid(self):
        diagnostic = {'original_run': RUN, **_i4a('initial'), 'run': OTHER_RUN}
        cases = (
            ('diagnostic.json', {'run': RUN}),
            ('diagnostic.json', {**diagnostic, 'phase': 'unknown'}),
            ('diagnostic.json', {**diagnostic, 'original_run': 'bad'}),
            ('diagnostic-stream.json', {**diagnostic, 'previous_diagnostic_run': 'bad'}),
            ('recovery-proof.json', {'version': 2, 'prior': [], 'source': DIGEST, 'phases': []}),
            ('recovery-proof.json', {'version': 1, 'prior': ['nope'], 'source': DIGEST, 'phases': []}),
            ('recovery-proof.json', {'version': 1, 'prior': [], 'source': DIGEST, 'phases': [{'bad': 1}]}),
            ('recovery-proof.json', {'version': 1, 'prior': [], 'source': DIGEST, 'phases': []}),
            ('exposure.json', [{'bad': 1}]),
            ('exposure.json', b'{"a": NaN}'),
        )
        for name, payload in cases:
            with self.subTest(name=name, payload=payload):
                self.assertEqual(self.corrupt(name, payload), 'canary_history_corrupt')

    def test_valid_history_is_tallied_and_digested(self):
        self.root.write('exposure.json', [_i4a(actual=[5, 2]), _i4a('initial')])
        snapshot = self.inspect()
        self.assertEqual((snapshot.record_count, snapshot.unsettled_count, snapshot.settled_input,
                          snapshot.unsettled_input), (2, 1, 5, canary_ledger._INPUT_LIMIT))
        self.assertEqual(snapshot.present_files, ('exposure.json',))
        self.assertNotEqual(snapshot.digest, canary_ledger._EMPTY_HISTORY_DIGEST)

    def test_canary_records_have_exact_fields_and_consistent_outcomes(self):
        valid = canary_ledger._valid_canary_record
        self.assertTrue(valid(_record()))
        self.assertTrue(valid(_record(prior_canary_run_id=OTHER_RUN, prior_canary_digest=DIGEST), recovery=True))
        for record, recovery in (
            ([], False),
            ({**_record(), 'extra': 1}, False),
            (_record(delivered='no'), False),
            (_record(run_id='bad'), False),
            (_record(max_input=1), False),
            (_record(prior_canary_run_id=RUN, prior_canary_digest=DIGEST), True),
            (_record(prior_canary_run_id=OTHER_RUN, prior_canary_digest='bad'), True),
            (_record(actual=[1, 1]), False),
            (_record(outcome='other', actual=[1, 1]), False),
            (_record(outcome='refused_settled', actual=[1, 1], delivered=True), False),
            (_record(outcome='ok_settled', actual=[1]), False),
            (_record(outcome='overage_settled', actual=[1, 1]), False),
        ):
            with self.subTest(record=record, recovery=recovery):
                self.assertFalse(valid(record, recovery=recovery))


class CanaryLedgerTests(unittest.TestCase):
    def setUp(self):
        self.root = _LedgerRoot(self)
        self.ledger = canary_ledger.CanaryLedger(self.root.path)
        self.history = canary_ledger.inspect_i4a_history(self.root.path).digest

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(LedgerError) as caught:
            call(*args, **kwargs)
        self.assertEqual(str(caught.exception), code)

    def test_a_reservation_is_settled_once_and_marked_delivered_once(self):
        self.refused('canary_invalid_reservation', self.ledger.reserve, 'bad', BINDING, MODEL, self.history)
        self.refused('canary_history_changed', self.ledger.reserve, RUN, BINDING, MODEL, DIGEST)
        self.refused('canary_missing_reservation', self.ledger.settle, RUN, allow_delivery=True, input_tokens=1,
                     output_tokens=1)
        self.refused('canary_missing_reservation', self.ledger.mark_delivered, RUN)
        self.ledger.reserve(RUN, BINDING, MODEL, self.history)
        self.refused('canary_invalid_usage', self.ledger.settle, RUN, allow_delivery=True, input_tokens=-1,
                     output_tokens=1)
        self.refused('canary_unmatched_settlement', self.ledger.settle, OTHER_RUN, allow_delivery=True,
                     input_tokens=1, output_tokens=1)
        self.refused('canary_unmatched_settlement', self.ledger.mark_delivered, RUN)
        self.assertEqual(self.ledger.settle(RUN, allow_delivery=True, input_tokens=1, output_tokens=1), 'ok_settled')
        self.refused('canary_already_settled', self.ledger.settle, RUN, allow_delivery=True, input_tokens=1,
                     output_tokens=1)
        self.ledger.mark_delivered(RUN)
        self.assertTrue(self.root.read('canary.json')['delivered'])
        self.refused('canary_already_spent', self.ledger.preflight)

    def test_settlement_records_overage_and_refusal(self):
        for allow, tokens, outcome in ((False, 1, 'refused_settled'),
                                       (True, canary_ledger._INPUT_LIMIT + 1, 'overage_settled')):
            with self.subTest(outcome=outcome):
                with suppress(FileNotFoundError):
                    os.unlink(self.root.path / 'canary.json')
                self.ledger.reserve(RUN, BINDING, MODEL, self.history)
                self.assertEqual(self.ledger.settle(RUN, allow_delivery=allow, input_tokens=tokens,
                                                    output_tokens=1), outcome)

    def test_an_existing_recovery_slot_blocks_new_reservations(self):
        self.root.write('canary-recovery.json', _record(prior_canary_run_id=OTHER_RUN, prior_canary_digest=DIGEST))
        self.refused('canary_recovery_already_used', self.ledger.reserve, RUN, BINDING, MODEL, self.history)
        self.refused('canary_recovery_already_used', self.ledger.reserve_recovery, OTHER_RUN, BINDING, MODEL,
                     self.history, prior_run_id=RUN, prior_digest=DIGEST, expected_prior=(RUN, DIGEST))

    def test_recovery_needs_the_exact_reviewed_unsettled_predecessor(self):
        self.refused('canary_recovery_ineligible', self.ledger.preflight_recovery, 'bad', MODEL,
                     expected_prior=(RUN, DIGEST))
        self.refused('canary_recovery_ineligible', self.ledger.preflight_recovery, BINDING, MODEL)
        self.refused('canary_recovery_no_prior', self.ledger.preflight_recovery, BINDING, MODEL,
                     expected_prior=(RUN, DIGEST))
        self.refused('canary_recovery_ineligible', self.ledger.reserve_recovery, OTHER_RUN, BINDING, MODEL,
                     self.history, prior_run_id=RUN, prior_digest=DIGEST)
        for kwargs in ({'run_id': 'bad'}, {'run_id': RUN}, {'prior_digest': 'd' * 64}):
            arguments = {'run_id': OTHER_RUN, 'prior_digest': DIGEST, **kwargs}
            with self.subTest(kwargs=kwargs):
                self.refused('canary_invalid_reservation', self.ledger.reserve_recovery, arguments['run_id'],
                             BINDING, MODEL, self.history, prior_run_id=RUN, prior_digest=arguments['prior_digest'],
                             expected_prior=(RUN, DIGEST))
        raw = self.root.write('canary.json', _record(history_digest=self.history))
        pinned = (RUN, hashlib.sha256(raw).hexdigest())
        self.refused('canary_history_changed', self.ledger.reserve_recovery, OTHER_RUN, BINDING, MODEL, DIGEST,
                     prior_run_id=pinned[0], prior_digest=pinned[1], expected_prior=pinned)
        snapshot = self.ledger.preflight_recovery(BINDING, MODEL, expected_prior=pinned)
        self.assertEqual((snapshot.prior_run_id, snapshot.prior_digest), pinned)
        self.ledger.reserve_recovery(OTHER_RUN, BINDING, MODEL, self.history, prior_run_id=pinned[0],
                                     prior_digest=pinned[1], expected_prior=pinned)
        self.assertEqual(self.ledger.settle(OTHER_RUN, allow_delivery=True, input_tokens=1, output_tokens=1,
                                            recovery=True), 'ok_settled')
        self.ledger.mark_delivered(OTHER_RUN, recovery=True)


class E2ELedgerTests(unittest.TestCase):
    def setUp(self):
        self.root = _LedgerRoot(self)
        self.ledger = canary_ledger.E2ECanaryLedger(self.root.path)
        self.history = self.ledger.preflight().digest

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(LedgerError) as caught:
            call(*args, **kwargs)
        self.assertEqual(str(caught.exception), code)

    def test_a_repeatable_run_is_reserved_settled_and_delivered(self):
        self.refused('canary_invalid_reservation', self.ledger.reserve, RUN, 'bad', MODEL, self.history)
        self.refused('canary_history_changed', self.ledger.reserve, RUN, BINDING, MODEL, DIGEST)
        self.refused('canary_missing_reservation', self.ledger.settle, RUN, allow_delivery=True, input_tokens=1,
                     output_tokens=1)
        self.refused('canary_missing_reservation', self.ledger.mark_delivered, RUN)
        self.refused('canary_unmatched_settlement', self.ledger.mark_delivered, RUN, recovery=True)
        self.refused('canary_invalid_usage', self.ledger.settle, RUN, allow_delivery=True, input_tokens=1,
                     output_tokens=1, recovery=True)
        self.ledger.reserve(RUN, BINDING, MODEL, self.history)
        self.refused('canary_unmatched_settlement', self.ledger.settle, OTHER_RUN, allow_delivery=True,
                     input_tokens=1, output_tokens=1)
        self.refused('canary_unmatched_settlement', self.ledger.mark_delivered, RUN)
        self.assertEqual(self.ledger.settle(RUN, allow_delivery=True, input_tokens=1, output_tokens=1), 'ok_settled')
        self.refused('canary_already_settled', self.ledger.settle, RUN, allow_delivery=True, input_tokens=1,
                     output_tokens=1)
        self.ledger.mark_delivered(RUN)
        self.refused('canary_invalid_reservation', self.ledger.reserve, RUN, BINDING, MODEL, self.history)
        self.ledger.reserve(OTHER_RUN, BINDING, MODEL, self.history)

    def test_e2e_settlement_records_overage_and_refusal(self):
        for allow, tokens, outcome in ((False, 1, 'refused_settled'),
                                       (True, canary_ledger._INPUT_LIMIT + 1, 'overage_settled')):
            with self.subTest(outcome=outcome):
                with suppress(FileNotFoundError):
                    os.unlink(self.root.path / 'canary-e2e.json')
                self.ledger.reserve(RUN, BINDING, MODEL, self.history)
                self.assertEqual(self.ledger.settle(RUN, allow_delivery=allow, input_tokens=tokens,
                                                    output_tokens=1), outcome)

    def test_historic_canary_files_must_link_and_be_settled(self):
        raw = self.root.write('canary.json', _record(history_digest=self.history))
        self.refused('canary_unsettled_hold', self.ledger.preflight)
        recovery = _record(run_id=OTHER_RUN, prior_canary_run_id=RUN, actual=[1, 1], outcome='ok_settled',
                           prior_canary_digest=hashlib.sha256(raw).hexdigest(), history_digest=self.history)
        self.root.write('canary-recovery.json', recovery)
        self.ledger.preflight()
        self.root.write('canary-recovery.json', {**recovery, 'prior_canary_digest': DIGEST})
        self.refused('canary_storage_unavailable', self.ledger.preflight)
        os.unlink(self.root.path / 'canary.json')
        self.root.write('canary-recovery.json', recovery)
        self.refused('canary_storage_unavailable', self.ledger.preflight)



REVIEWED = canary.MODEL
EPOCH = 'c' * 43
NDJSON_OK = b''.join(json.dumps(event).encode() + b'\n' for event in (
    {'type': 'step_start', 'sessionID': 'ses_1', 'part': {'type': 'step-start', 'messageID': 'msg_1'}},
    {'type': 'text', 'sessionID': 'ses_1', 'part': {'type': 'text', 'text': 'ok', 'messageID': 'msg_1'}},
    {'type': 'step_finish', 'sessionID': 'ses_1', 'part': {'type': 'step-finish', 'reason': 'stop',
                                                          'messageID': 'msg_1'}},
))


def _ok_stream(model=REVIEWED):
    return [{'type': 'response.created', 'response': {'id': 'resp_1', 'model': model}},
            {'type': 'response.output_text.delta', 'delta': 'ok'},
            {'type': 'response.completed', 'response': {
                'id': 'resp_1', 'model': model, 'status': 'completed', 'output': [_message()],
                'usage': {'input_tokens': 12, 'output_tokens': 1, 'total_tokens': 13}}}]


class _Term:
    def __init__(self, attended=True, confirm=True):
        self.attended_value, self.confirm_value, self.output = attended, confirm, []

    def attended(self):
        return self.attended_value

    def confirm(self, message):
        self.output.append(message)
        return self.confirm_value

    def write(self, message):
        self.output.append(message)

    def error(self, message):
        self.output.append(message)

    def said(self, text):
        return any(text in line for line in self.output)


class _Binding:
    profile = 'a' * 43
    generation = 'b' * 43


class _Conn:
    def __init__(self, events=None, models=(REVIEWED,)):
        self.events = _ok_stream() if events is None else events
        self.listed = models
        self.calls = 0

    def models(self, binding):
        return self.listed

    @contextmanager
    def canary_responses(self, binding, body, *, before_write, **kwargs):
        self.calls += 1
        kwargs['observe_media']('sse')
        before_write()
        yield iter(self.events)


class _Backend:
    def __init__(self, state, conn=None, epochs=(EPOCH,)):
        self._state = state
        self.conn = conn or _Conn()
        self.epochs = list(epochs)
        self.binding = _Binding()

    def active_connection(self):
        epoch = self.epochs.pop(0) if len(self.epochs) > 1 else self.epochs[0]
        return 'personal', epoch, self.conn, self.binding

    @contextmanager
    def selected_fence(self, label, epoch):
        yield

    def canary_fenced_write(self, label, epoch, conn, binding, fn):
        return fn()


def _source_tree(test):
    tree = _scratch(test) / 'tree'
    for relative in ('oc-sandbox', 'oc-openai.py', 'oc_openai/a.py', 'oc_providers/b.py'):
        path = tree / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(relative.encode())
        path.chmod(0o644)
    for directory in (tree, tree / 'oc_openai', tree / 'oc_providers'):
        directory.chmod(0o755)
    return tree


class _Harness:
    """Routes one loopback TCP client to a CanaryBroker the way the canary relay would."""

    def __init__(self, test):
        self.test = test
        self.listener = socket.socket()
        test.addCleanup(self.listener.close)
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        real_config = canary.CanaryBrokerConfig

        def config(*args, **kwargs):
            kwargs.setdefault('port', self.port)
            return real_config(*args, **kwargs)

        for patcher in (patch.object(canary, 'CanaryBrokerConfig', side_effect=config), _digest_patch()):
            patcher.start()
            test.addCleanup(patcher.stop)

    def exchange(self, sock_path, proof, token, model, payload=None):
        client = socket.create_connection(('127.0.0.1', self.port))
        self.test.addCleanup(client.close)
        accepted, _ = self.listener.accept()
        with accepted, socket.socket(socket.AF_UNIX) as control:
            control.connect(str(sock_path))
            control.sendall(proof)
            control.sendmsg([b'F'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array('i', [accepted.fileno()]))])
        body = json.dumps(payload or _payload(model=model)).encode()
        client.sendall(b'POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\n'
                       b'Content-Type: application/json\r\nContent-Length: %d\r\n\r\n'
                       % (self.port, token.encode(), len(body)) + body)
        client.settimeout(10)
        response = b''
        with suppress(OSError):
            while chunk := client.recv(65536):
                response += chunk
        return response

    def owner_class(self, *, prepare_error=None, rc=0):
        harness = self

        class Owner:
            instances = []

            def __init__(self, model, worker_token):
                self.model, self.worker_token = model, worker_token
                self.root = _scratch(harness.test, short=True) / 'owner'
                self.proof = os.urandom(canary_protocol.PROOF_SIZE)
                self.response = b''
                Owner.instances.append(self)

            def prepare(self):
                if prepare_error is not None:
                    raise prepare_error
                (self.root / 'relay').mkdir(parents=True, mode=0o700)
                return self.root, self.proof

            def check_alive(self):
                return None

            def start_containers(self):
                return None

            def wait_opencode(self):
                self.response = harness.exchange(self.root / 'relay' / canary._RELAY_SOCK, self.proof,
                                                 self.worker_token, self.model)
                if rc or b'200 OK' not in self.response:
                    return rc or 1, b'', b'', True, ''
                return 0, NDJSON_OK, b'', True, ''

            def close(self):
                if self.root.exists():
                    import shutil
                    shutil.rmtree(self.root)
                return 0

        return Owner


class CanaryRunTests(unittest.TestCase):
    def setUp(self):
        self.root = _LedgerRoot(self)
        self.tree = _source_tree(self)
        self.digest = canary.canary_source_digest(self.tree)
        self.harness = _Harness(self)

    def run_canary(self, term=None, backend=None, **kwargs):
        term = term or _Term()
        backend = backend or _Backend(self.root.path)
        owner = kwargs.pop('owner', None) or self.harness.owner_class()
        status = canary.run_canary(term, backend_factory=lambda: backend, owner_factory=owner,
                                   source_root=self.tree, **kwargs)
        return status, term, backend, owner

    def test_an_authorized_canary_delivers_ok_once_and_records_it(self):
        status, term, backend, owner = self.run_canary(reviewed_source=self.digest)
        self.assertEqual(status, 0, term.output)
        self.assertTrue(term.said('ChatGPT canary succeeded'))
        self.assertTrue(term.said('no prior I4a hold files'))
        self.assertEqual(backend.conn.calls, 1)
        record = self.root.read('canary.json')
        self.assertEqual((record['outcome'], record['delivered']), ('ok_settled', True))
        self.assertIn(b'200 OK', owner.instances[0].response)
        status, term, _, _ = self.run_canary()
        self.assertEqual(status, 1)
        self.assertTrue(term.said('canary_already_spent'))

    def test_a_reviewed_recovery_reserves_its_own_slot(self):
        history = canary_ledger.inspect_i4a_history(self.root.path).digest
        binding = canary.binding_digest(_Binding.profile, _Binding.generation, EPOCH)
        raw = self.root.write('canary.json', _record(binding=binding, model=REVIEWED, history_digest=history))
        prior = (RUN, hashlib.sha256(raw).hexdigest())
        status, term, _, _ = self.run_canary(recover_unsettled=True, reviewed_source=self.digest, expected_prior=prior)
        self.assertEqual(status, 0, term.output)
        self.assertTrue(term.said('one-shot recovery'))
        self.assertEqual(self.root.read('canary.json')['outcome'], 'unsettled')
        self.assertTrue(self.root.read('canary-recovery.json')['delivered'])

    def test_unattended_unreviewed_or_declined_runs_send_nothing(self):
        cases = (
            ({'term': _Term(attended=False)}, 2, 'attended foreground'),
            ({'recover_unsettled': True}, 2, 'requires --reviewed-source'),
            ({'term': _Term(confirm=False)}, 1, 'Cancelled.'),
            ({'backend': _Backend(None, epochs=(EPOCH, 'd' * 43))}, 1, None),
            ({'recover_unsettled': True, 'reviewed_source': None, 'requested_model': 'gpt-other'}, 2, None),
            ({'requested_model': 'gpt-other'}, 1, None),
            ({'backend': _Backend(None, conn=_Conn(models=()))}, 1, None),
            ({'recover_unsettled': True, 'requested_model': 'gpt-other', 'reviewed_source': 'DIGEST'}, 1, None),
        )
        for kwargs, expected, message in cases:
            with self.subTest(kwargs=kwargs):
                if 'backend' in kwargs:
                    kwargs['backend']._state = self.root.path
                if kwargs.get('reviewed_source') == 'DIGEST':
                    kwargs['reviewed_source'] = self.digest
                status, term, backend, _ = self.run_canary(**kwargs)
                self.assertEqual(status, expected, term.output)
                if message:
                    self.assertTrue(term.said(message), term.output)
                self.assertEqual(backend.conn.calls, 0)
        self.assertFalse((self.root.path / 'canary.json').exists())

    def test_owner_failures_are_reported_without_detail(self):
        owner = self.harness.owner_class(prepare_error=RuntimeFailure('podman detail'))
        status, term, _, _ = self.run_canary(owner=owner)
        self.assertEqual(status, 1)
        self.assertTrue(term.said('ChatGPT canary refused: code=runtime_failure'))

    def test_an_unverified_cleanup_or_opencode_failure_keeps_the_ledger(self):
        status, term, _, _ = self.run_canary(owner=self.harness.owner_class(rc=3))
        self.assertEqual(status, 1)
        self.assertTrue(term.said('opencode_rc=3'), term.output)
        self.assertEqual(self.root.read('canary.json')['delivered'], False)


class CanarySourceTests(unittest.TestCase):
    def setUp(self):
        self.tree = _source_tree(self)

    def refused(self, message):
        with self.assertRaisesRegex(RuntimeFailure, message):
            canary.canary_source_digest(self.tree)

    def test_the_digest_covers_every_file_and_changes_with_content(self):
        before = canary.canary_source_digest(self.tree)
        (self.tree / 'oc_openai' / 'nested').mkdir(mode=0o755)
        (self.tree / 'oc_openai' / 'nested' / 'c.py').write_bytes(b'c')
        (self.tree / 'oc_openai' / 'nested' / 'c.py').chmod(0o644)
        self.assertNotEqual(canary.canary_source_digest(self.tree), before)

    def test_untrusted_files_and_directories_are_refused(self):
        (self.tree / 'oc_openai' / 'a.py').chmod(0o664)
        self.refused('untrusted canary source file')
        (self.tree / 'oc_openai' / 'a.py').chmod(0o644)
        (self.tree / 'oc_openai' / 'link.py').symlink_to(self.tree / 'oc_openai' / 'a.py')
        self.refused('untrusted canary source file')
        (self.tree / 'oc_openai' / 'link.py').unlink()
        os.link(self.tree / 'oc_openai' / 'a.py', self.tree / 'oc_openai' / 'twin.py')
        self.refused('untrusted canary source file')
        (self.tree / 'oc_openai' / 'twin.py').unlink()
        (self.tree / 'oc_openai' / 'big.py').write_bytes(b'x' * (1_048_576 + 1))
        (self.tree / 'oc_openai' / 'big.py').chmod(0o644)
        self.refused('exceeds size cap')
        (self.tree / 'oc_openai' / 'big.py').unlink()
        (self.tree / 'oc_providers').chmod(0o775)
        self.refused('untrusted canary source directory')
        (self.tree / 'oc_providers').chmod(0o755)
        (self.tree / 'oc_providers' / 'b.py').unlink()
        (self.tree / 'oc_providers').rmdir()
        self.refused('untrusted canary source directory')

    def test_arguments_are_strict(self):
        for argv in (['--model'], ['--model', 'a', '--model', 'b'], ['--reviewed-source', 'x']):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                canary.parse_canary_argv(argv)


class _BrokerConfig:
    @staticmethod
    def make(**changes):
        values = dict(proof=b'p' * 32, worker_token=WORKER_TOKEN, bound_model=REVIEWED, ledger=None, run_id=RUN,
                      binding_hash=BINDING, history_digest=DIGEST, upstream_stream=None,
                      fenced_client_write=lambda fn: fn(), check_alive=lambda: None)
        values.update(changes)
        return canary.CanaryBrokerConfig(**values)


class CanaryBrokerTests(unittest.TestCase):
    def broker(self, **changes):
        path = _scratch(self, short=True) / 'provider.sock'
        broker = canary.CanaryBroker(path, _BrokerConfig.make(**changes))
        self.addCleanup(broker.close)
        return broker

    def test_media_categories_are_closed(self):
        broker = self.broker()
        broker.observe_media('sse')
        broker.observe_media('<script>')
        self.assertEqual(broker.media_fallback, 'sse')

    def test_lifecycle_tolerates_a_failed_bind_and_an_unstarted_close(self):
        broker = canary.CanaryBroker(Path('/nonexistent-dir/provider.sock'), _BrokerConfig.make())
        with self.assertRaises(OSError):
            broker.start()
        broker.close()
        broker._serve()

    def test_the_accept_loop_survives_timeouts_and_handler_errors(self):
        broker = self.broker()
        with patch.object(broker, '_handle_control', side_effect=RuntimeError('handler')):
            broker.start()
            time.sleep(0.35)
            with socket.socket(socket.AF_UNIX) as control:
                control.connect(str(broker.sock_path))
            deadline = time.monotonic() + 5
            while broker.error is None and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(broker.error, 'handler')

    def test_a_control_peer_without_a_valid_proof_or_descriptor_is_dropped(self):
        broker = self.broker()
        for payload, handed in ((b'short', False), (b'q' * 32, False), (b'p' * 32, True)):
            with self.subTest(payload=payload), \
                    patch.object(canary, 'receive_client', wraps=canary.receive_client) as receive:
                left, right = socket.socketpair()
                with left, right:
                    right.sendall(payload + b'F')
                    right.shutdown(socket.SHUT_WR)
                    broker._handle_control(left)
                self.assertEqual(receive.called, handed)

    def test_replies_are_skipped_once_stopped_or_unattended(self):
        lost = self.broker(check_alive=unittest.mock.Mock(side_effect=OwnerLost('gone')))
        for broker in (lost, self.broker()):
            if broker is not lost:
                broker._stop.set()
            left, right = socket.socketpair()
            with left, right:
                broker._send_if_alive(left, b'reply')
                right.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    right.recv(10)

    def test_model_listings_are_bounded(self):
        broker = self.broker()
        broker.models_requests = canary.MAX_MODELS_REQUESTS
        left, right = socket.socketpair()
        with left, right:
            broker._serve_models(left)
            self.assertEqual(right.recv(4096), canary.REFUSAL_RESPONSE)

    def test_dispatch_requires_a_live_unexpired_uncancelled_turn(self):
        broker = self.broker()
        with self.assertRaisesRegex(OwnerLost, 'deadline expired'):
            broker._check_dispatch_authority(time.monotonic() - 1)
        broker._stop.set()
        with self.assertRaisesRegex(OwnerLost, 'cancelled'):
            broker._check_dispatch_authority(time.monotonic() + 5)

    def test_a_recovery_turn_reserves_the_recovery_slot(self):
        ledger = unittest.mock.Mock()
        after = unittest.mock.Mock()
        broker = self.broker(ledger=ledger, recovery_prior=(OTHER_RUN, DIGEST), expected_prior=(OTHER_RUN, DIGEST),
                             after_reserve=after)
        broker._reserve_before_write(time.monotonic() + 5)
        ledger.reserve_recovery.assert_called_once()
        self.assertEqual(ledger.reserve_recovery.call_args.kwargs['prior_run_id'], OTHER_RUN)
        after.assert_called_once_with()
        self.assertEqual(broker.ledger_outcome, 'unsettled')


class CanaryHelperTests(unittest.TestCase):
    def test_diagnostics_are_closed_codes(self):
        cases = (
            (canary.ConnectionError('expired_token'), 'code=expired_token'),
            (canary.ConnectionError('Bad Code!'), 'code=provider_error'),
            (canary.RouteUnavailable(canary.Reason.CONNECTION_CHANGED), 'code=connection_changed'),
            (LedgerError('Bad!'), 'code=canary_error'),
            (LedgerError(), 'code=canary_error'),
            (RuntimeFailure('detail'), 'code=runtime_failure'),
            (OwnerLost('detail'), 'code=owner_lost'),
            (OSError('detail'), 'code=io_error'),
        )
        for error, expected in cases:
            with self.subTest(error=error):
                self.assertEqual(canary._closed_diagnostic(error), expected)

    def test_the_disclosure_states_prior_history_and_recovery_ceilings(self):
        history = canary_ledger.HistorySnapshot(DIGEST, ('exposure.json',), 2, 1, 5, 2, 7, 3, 9, 4)
        recovery = canary_ledger.RecoverySnapshot(history, RUN, DIGEST, 100, 50)
        text = canary._format_disclosure('personal', REVIEWED, history, DIGEST, recovery=recovery)
        self.assertIn('1 prior I4a record file(s) (2 entries, 1 unsettled', text)
        self.assertIn(f'run_id={RUN}', text)
        self.assertIn(f'{9 + 100 + canary._INPUT_LIMIT:,} input', text)

    def test_identity_terminal_and_owner_checks(self):
        backend = _Backend(None, epochs=('d' * 43,))
        with self.assertRaises(canary.RouteUnavailable):
            canary._verify_live_identity(backend, 'personal', EPOCH, None)
        owner = unittest.mock.Mock()
        with self.assertRaisesRegex(OwnerLost, 'terminal lost'):
            canary._check_tty_and_owner(_Term(attended=False), owner)
        canary._check_tty_and_owner(_Term(), owner)
        owner.check_alive.assert_called_once_with()

    def test_completion_is_recorded_only_with_clean_ok_delivery(self):
        broker = types.SimpleNamespace(ledger_outcome='ok_settled', delivered_bytes=10, media_fallback=None,
                                       stream_outcome=canary_protocol.StreamOutcome(12, 1, True, 'ok'),
                                       diagnostic='')
        ledger = unittest.mock.Mock()
        term = _Term()
        absent = _scratch(self) / 'gone'
        common = dict(root=absent, stdout_bytes=NDJSON_OK, cleanup_verified=True, cleanup_error='', owner_rc=0)
        self.assertEqual(canary._verify_and_record_completion(term, ledger, broker, RUN, rc=0, **common), 0)
        ledger.mark_delivered.assert_called_once_with(RUN, recovery=False)
        broker.stream_outcome = canary_protocol.StreamOutcome(12, 1, False, 'unknown')
        broker.ledger_outcome = 'refused_settled'
        self.assertEqual(canary._verify_and_record_completion(term, ledger, broker, RUN, rc=0, **common), 1)
        self.assertTrue(term.said('reason=suppressed'))
        broker.stream_outcome, broker.diagnostic = None, 'code=owner_lost'
        self.assertEqual(canary._format_failure_details(broker), '; code=owner_lost')

    def test_signals_raise_interrupts_and_are_restored(self):
        before = signal.getsignal(signal.SIGTERM)
        with self.assertRaises(KeyboardInterrupt), canary._interrupt_signals():
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)
        with canary._interrupt_signals():
            pass
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)

    def test_main_routes_the_synthetic_check(self):
        with patch.object(canary, 'run_synthetic_check', return_value=7) as check:
            self.assertEqual(canary.main(['--synthetic-check'], terminal=_Term()), 7)
        self.assertEqual(check.call_args.kwargs, {'requested_model': None})


class SyntheticCheckTests(unittest.TestCase):
    def setUp(self):
        self.harness = _Harness(self)
        # The synthetic ledger lives in a temporary directory under this parent, so it needs trusted ancestors.
        self.parent = _LedgerRoot(self).path
        for name, value in (('scratch_parent', lambda: self.parent), ('check_private_directory', lambda path: None)):
            patcher = patch.object(canary, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def synthetic(self, owner, model=None):
        term = _Term()
        upstreams = []
        real_broker = canary.CanaryBroker

        def broker(path, config):
            upstreams.append(config.upstream_stream)
            return real_broker(path, config)

        with patch.object(canary, 'DetachedOwnerSession', owner), patch.object(canary, 'CanaryBroker', broker):
            status = canary.run_synthetic_check(term, requested_model=model)
        return status, term, upstreams

    def test_the_synthetic_check_runs_the_shipping_placement_with_zero_live_calls(self):
        status, term, upstreams = self.synthetic(self.harness.owner_class())
        self.assertEqual(status, 0, term.output)
        self.assertTrue(term.said('Synthetic ChatGPT canary check passed'))
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaisesRegex(OwnerLost, 'synthetic canary cancelled'), \
                upstreams[0](canary_protocol.canonical_upstream_body(REVIEWED), before_write=lambda: None,
                             deadline=time.monotonic() + 5, cancelled=cancelled):
            pass

    def test_synthetic_failures_are_reported(self):
        status, term, _ = self.synthetic(self.harness.owner_class(), model='gpt-other')
        self.assertEqual(status, 1)
        self.assertTrue(term.said('is not reviewed'))
        status, term, _ = self.synthetic(self.harness.owner_class(prepare_error=RuntimeFailure('boom')))
        self.assertEqual(status, 1)
        self.assertTrue(term.said('check failed: boom'))
        status, term, _ = self.synthetic(self.harness.owner_class(rc=4))
        self.assertEqual(status, 1)
        self.assertTrue(term.said('rc=4'), term.output)
        with patch.object(canary, 'check_private_directory', side_effect=RuntimeFailure('unsafe')):
            status, term, _ = self.synthetic(self.harness.owner_class())
        self.assertEqual(status, 1)
        self.assertTrue(term.said('check failed: unsafe'))


class LiveE2ETests(unittest.TestCase):
    def test_an_owner_that_cannot_prepare_leaves_no_broker(self):
        root = _LedgerRoot(self)
        owner = _Harness(self).owner_class(prepare_error=RuntimeFailure('boom'))
        with self.assertRaisesRegex(RuntimeFailure, 'boom'):
            canary.run_live_canary_e2e(requested_model=REVIEWED, backend_factory=lambda: _Backend(root.path),
                                       owner_factory=owner)


if __name__ == '__main__':
    unittest.main()
