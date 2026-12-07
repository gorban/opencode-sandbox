"""Test doubles for box.py: a fake Podman and distrobox wrapper on a scratch path, a scratch repository and HOME.

Nothing here touches real Podman, real HOME state or the sandbox directory. The fake wrapper and the fake Podman
are scripts in a scratch directory; box.py is pointed at them through its module constants, never through the
environment (box.py reads no override from the environment).
"""

import collections
import contextlib
import faulthandler
import hashlib
import json
import os
import pathlib
import pwd
import shutil
import stat
import sys
import signal
import tempfile
import textwrap
import threading
import types
import unittest
from unittest import mock

from tools.dashboard import box

INTERPRETER = '/usr/bin/python3'
GIT = '/usr/bin/git'
IMAGE = 'ab' * 32
PRELOAD_TEXT = b'// preload fixture\nexport {};\n'
TREEHASH_TEXT = b'import sys\nprint("0" * 64)\n'
# the source name the fake Podman gives each standard mount (FAKE_PODMAN `oci_doc`: the destination with `/` as `_`, in the container's static directory)
FAKE_OCI_SOURCES = {'/run/.containerenv': 'run_.containerenv', '/etc/hostname': 'etc_hostname', '/etc/hosts': 'etc_hosts',
                    '/etc/resolv.conf': 'etc_resolv.conf', '/dev/shm': 'dev_shm', '/run/secrets': 'secrets'}

FAKE_PODMAN = '''#!/usr/bin/python3
# oc-dashboard-fake-host
import json, os, signal, sys, time
CONF = '@CONF@'
STATE = '@STATE@'
LOG = '@LOG@'


def load(path, default):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def save(state):
    with open(STATE, 'w') as handle:
        json.dump(state, handle)


conf = load(CONF, {})
args = sys.argv[1:]
record = {'args': args, 'pid': os.getpid()}
if args[:1] == ['unshare']:
    record['stdin'] = sys.stdin.buffer.read().hex()
with open(LOG, 'a') as handle:
    handle.write(json.dumps(record) + '\\n')
signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
signal.alarm(120)          # a fake that outlives its test dies by itself
command = args[0] if args else ''


def flag_values(argv, flag):
    return [argv[i + 1] for i, w in enumerate(argv) if w == flag and i + 1 < len(argv)]


def parse_create(argv):
    rest = argv[1:]
    out = {'interactive': '-i' in rest, 'name': (flag_values(rest, '--name') or [''])[0],
           'label': (flag_values(rest, '--label') or [''])[0], 'env': flag_values(rest, '--env'),
           'mounts': flag_values(rest, '-v'), 'network': [w for w in rest if w.startswith('--network=')],
           'timeout': (flag_values(rest, '--timeout') or [''])[0], 'shm': [w for w in rest if w.startswith('--shm-size=')]}
    index = 0
    while index < len(rest) and rest[index].startswith('-'):
        index += 2 if rest[index] in ('--name', '--label', '--env', '-v', '--security-opt', '--tmpfs', '--pids-limit',
                                       '--memory', '--timeout', '-w') else 1
    out['image'] = rest[index] if index < len(rest) else ''
    out['command'] = rest[index + 1:]
    return out


def mount_info(parsed):
    out = {}
    for text in parsed['mounts']:
        src, dst, opts = text.split(':')
        entry = {'opts': opts, 'src': src}
        if dst == '/opt/mcp-cli-input' and os.path.isdir(src):
            entry['files'] = {n: open(os.path.join(src, n), 'rb').read().hex() for n in sorted(os.listdir(src))}
            entry['modes'] = {n: oct(os.stat(os.path.join(src, n)).st_mode & 0o777) for n in sorted(os.listdir(src))}
            entry['dirmode'] = oct(os.stat(src).st_mode & 0o777)
        out[dst] = entry
    return out


def inspect_doc(c):
    env = list(c['env']) + ['container=oci', 'OC_DASHBOARD_CANARY=1']
    network = c['network'][0].split('=', 1)[1] if c['network'] else 'bridge'
    base = os.path.dirname(STATE)
    doc = {
        'Id': c['id'], 'Image': c['image'], 'Name': c['name'], 'Path': c['command'][0], 'Args': c['command'][1:], 'OCIRuntime': 'crun',
        'StaticDir': base + '/oci/' + c['id'] + '/userdata', 'OCIConfigPath': base + '/oci/' + c['id'] + '/userdata/config.json',
        'ConmonPidFile': base + '/ocirun/' + c['id'] + '/userdata/conmon.pid',
        'ProcessLabel': 'system_u:system_r:container_t:s0:c1,c2', 'MountLabel': 'system_u:object_r:container_file_t:s0:c1,c2',
        'Mounts': [{'Type': 'bind', 'Source': m.split(':')[0], 'Destination': m.split(':')[1],
                    'Mode': ''.join(o for o in m.split(':')[2].split(',') if o in ('z', 'Z')),
                    'RW': 'rw' in m.split(':')[2].split(',')} for m in c['mounts'] if m.split(':')[2] != 'O'],
        'Config': {'Env': env, 'Labels': ({c['label'].split('=')[0]: c['label'].split('=')[1]} if c['label'] else {}),
                   'Annotations': {'io.podman.annotations.autoremove': 'TRUE'}, 'OpenStdin': c['interactive'],
                   'Cmd': c['command']},
        'HostConfig': {'Binds': [m.split(':')[0] + ':' + m.split(':')[1] + ':' + m.split(':')[2] + ',rprivate,nosuid,nodev,rbind' for m in c['mounts'] if m.split(':')[2] != 'O'], 'NetworkMode': 'none' if network == 'none' else 'pasta', 'AutoRemove': True,
                       'CapAdd': [], 'Devices': [], 'Dns': [], 'DnsOptions': None, 'DnsSearch': None, 'ExtraHosts': None,
                       'IpcMode': 'private', 'PidMode': 'private', 'UTSMode': 'private', 'CgroupMode': 'private',
                       'UsernsMode': '', 'Privileged': False, 'ReadonlyRootfs': True, 'SecurityOpt': ['no-new-privileges'],
                       'Tmpfs': {'/tmp': 'rw,size=2g,rprivate,nosuid,nodev,tmpcopyup'}, 'VolumesFrom': None,
                       'ShmSize': 2 * 1024 ** 3 if c['shm'] else 65536000, 'Memory': 4 * 1024 ** 3, 'PidsLimit': 1024},
    }
    for path, value in conf.get('inspect_patch', {}).items():
        node = doc
        keys = path.split('.')
        for key in keys[:-1]:
            node = node[key]
        node[keys[-1]] = value
    return doc


def oci_doc(c):
    base = os.path.dirname(STATE)
    userdata = base + '/oci/' + c['id'] + '/userdata'
    env = list(c['env']) + ['OC_DASHBOARD_CANARY=1', 'HOSTNAME=fake']
    mounts = [{'destination': d, 'type': t, 'source': t, 'options': ['nosuid']} for d, t in
              (('/tmp', 'tmpfs'), ('/run', 'tmpfs'), ('/proc', 'proc'), ('/dev', 'tmpfs'), ('/sys', 'sysfs'),
               ('/var/tmp', 'tmpfs'), ('/dev/pts', 'devpts'), ('/dev/mqueue', 'mqueue'), ('/sys/fs/cgroup', 'cgroup'))]
    for d in ('/run/.containerenv', '/etc/hostname', '/dev/shm'):
        mounts.append({'destination': d, 'type': 'bind', 'source': userdata + '/' + d.strip('/').replace('/', '_'),
                       'options': ['bind', 'rprivate', 'ro', 'nosuid']})
    for text in c['mounts']:
        src, dst, opts = text.split(':')
        if opts == 'O':
            mounts.append({'destination': dst, 'type': 'overlay', 'source': userdata + '/overlay/merge',
                           'options': ['lowerdir=' + src, 'upperdir=' + userdata + '/overlay/upper',
                                       'workdir=' + userdata + '/overlay/work', 'private', 'userxattr']})
        else:
            mounts.append({'destination': dst, 'type': 'bind', 'source': src,
                           'options': ['bind', 'rprivate'] + (['ro'] if 'ro' in opts.split(',') else []) + ['nosuid', 'nodev']})
    doc = {'ociVersion': '1.0.2', 'hostname': 'fake',
           'process': {'user': {'uid': 0, 'gid': 0, 'umask': 18}, 'args': c['command'], 'env': env, 'cwd': '/',
                       'capabilities': {}, 'noNewPrivileges': True,
                       'selinuxLabel': 'system_u:system_r:container_t:s0:c1,c2'},
           'root': {'path': '/fake/merged', 'readonly': True}, 'mounts': mounts,
           'annotations': {'io.container.manager': 'libpod', 'io.podman.annotations.autoremove': 'TRUE'},
           'linux': {'resources': {'memory': {'limit': 4 * 1024 ** 3, 'swap': 8 * 1024 ** 3}, 'pids': {'limit': 1024}},
                     'namespaces': [{'type': t} for t in ('pid', 'network', 'ipc', 'uts', 'mount', 'cgroup')],
                     'seccomp': {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': []}, 'maskedPaths': [],
                     'readonlyPaths': [], 'mountLabel': 'system_u:object_r:container_file_t:s0:c1,c2'}}
    if conf.get('plant_secrets') is not None:
        doc['mounts'].append({'destination': '/run/secrets', 'type': 'bind', 'source': userdata + '/secrets',
                              'options': ['bind', 'rprivate', 'ro', 'nosuid']})
    doc['mounts'] += conf.get('oci_extra_mounts', [])
    for path, value in conf.get('oci_patch', {}).items():
        node = doc
        keys = path.split('.')
        for key in keys[:-1]:
            node = node[key]
        node[keys[-1]] = value
    return doc


def containers():
    return load(STATE, {'containers': {}})


def find(state, word):
    for key, c in state['containers'].items():
        if word in (key, c['id']):
            return key
    return None


if command == 'create':
    if conf.get('create_fail'):
        sys.stderr.write('Error: create failed\\n')
        sys.exit(conf['create_fail'])
    parsed = parse_create(args)
    parsed['id'] = os.urandom(32).hex()
    parsed['mount_info'] = mount_info(parsed)
    state = containers()
    state['containers'][parsed['name']] = parsed
    save(state)
    with open(LOG, 'a') as handle:
        handle.write(json.dumps({'args': ['(create-parsed)'], 'parsed': parsed}) + '\\n')
    print(parsed['id'])
    sys.exit(0)
if command == 'build':
    if '--iidfile' in args and not conf.get('build_status', 0):
        with open(args[args.index('--iidfile') + 1], 'w') as handle:
            handle.write(conf.get('build_output', 'ab' * 32))
    print(conf.get('build_output', 'ab' * 32))
    sys.exit(conf.get('build_status', 0))
if command == 'info':
    sys.stdout.write(conf.get('info_output', 'true false /usr/bin/crun /usr/bin/conmon') + '\\n')
    sys.exit(conf.get('info_status', 0))
if command == 'unshare' and args[-1:] == ['placement']:
    st = os.stat('/proc/self/ns/net')
    default_out = json.dumps({'dev': st.st_dev, 'ino': st.st_ino, 'uid': os.getuid()})
    sys.stdout.write(conf.get('host_probe_output', default_out) + '\\n')
    sys.exit(conf.get('host_probe_status', 0))
if command == 'init':
    if conf.get('init_fail'):
        sys.stderr.write('Error: init failed\\n')
        sys.exit(conf['init_fail'])
    state = containers()
    key = find(state, args[-1])
    if key is None:
        sys.exit(125)
    c = state['containers'][key]
    base = os.path.dirname(STATE)
    userdata = base + '/oci/' + c['id'] + '/userdata'
    os.makedirs(userdata, exist_ok=True)
    os.makedirs(base + '/ocirun/' + c['id'] + '/userdata', exist_ok=True)
    with open(userdata + '/config.json', 'w') as handle:
        json.dump(oci_doc(c), handle)
    secrets = conf.get('plant_secrets')
    if secrets is not None:
        os.makedirs(userdata + '/secrets', exist_ok=True)
        for name in secrets:
            open(userdata + '/secrets/' + name, 'w').write('x')
    print(c['name'])
    sys.exit(0)
if command == 'inspect':
    state = containers()
    key = find(state, args[-1])
    if key is None:
        sys.exit(125)
    if conf.get('inspect_fail'):
        sys.exit(conf['inspect_fail'])
    print(json.dumps([inspect_doc(state['containers'][key])]))
    sys.exit(0)
if command == 'start':
    state = containers()
    key = find(state, args[-1])
    if key is None:
        sys.exit(125)
    c = state['containers'][key]
    if conf.get('run_fail'):
        sys.exit(conf['run_fail'])
    if '--interactive' in args:
        if conf.get('hang'):
            if conf.get('ignore_term'):
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
            while True:
                time.sleep(0.1)
        for raw in conf.get('server_lines', []):
            sys.stdout.buffer.write(raw.encode() + b'\\n')
            sys.stdout.buffer.flush()
        for line in sys.stdin.buffer:
            if conf.get('jsonrpc'):
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if message.get('method') == 'ping':
                    reply = {'jsonrpc': '2.0', 'id': message['id'], 'result': {}}
                    sys.stdout.write(json.dumps(reply, separators=(',', ':')) + '\\n')
                    sys.stdout.flush()
                continue
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
        if conf.get('ignore_eof'):
            while True:
                time.sleep(0.1)
        sys.exit(0)
    out = conf.get('stdout', '')
    sys.stdout.write(out) if isinstance(out, str) else None
    sys.stdout.flush()
    if conf.get('stdout_bytes'):
        sys.stdout.buffer.write(bytes.fromhex(conf['stdout_bytes']))
        sys.stdout.buffer.flush()
    for key_name, stream in (('stdout_repeat', sys.stdout), ('stderr_repeat', sys.stderr)):
        if conf.get(key_name):
            chunk = bytes.fromhex(conf[key_name]['hex']) if 'hex' in conf[key_name] else conf[key_name]['text'].encode()
            for _ in range(conf[key_name]['times']):
                stream.buffer.write(chunk)
            stream.buffer.flush()
    if conf.get('sleep'):
        time.sleep(conf['sleep'])
    sys.exit(conf.get('status', 0))
if command == 'ps':
    if conf.get('ps_sleep'):
        time.sleep(conf['ps_sleep'])
    wanted = None
    for word in args:
        if word.startswith('label='):
            wanted = word[len('label='):]
    for c in containers()['containers'].values():
        if c['label'] == wanted:
            print(c['id'])
    sys.exit(conf.get('ps_status', 0))
if command == 'rm':
    if conf.get('rm_sleep'):
        time.sleep(conf['rm_sleep'])
    state = containers()
    for word in args[1:]:
        if word.startswith('-') or word == '0':
            continue
        key = find(state, word)
        if key is not None:
            del state['containers'][key]
    save(state)
    sys.exit(conf.get('rm_status', 0))
sys.exit(0)
'''

FAKE_WRAPPER = '#!/bin/sh\n# oc-dashboard-fake-host\nexec "$@"\n'
QUIET_PODMAN = '#!/bin/sh\n# oc-dashboard-fake-host\nexit 0\n'          # a Podman that does nothing and succeeds


class BoundedTestCase(unittest.TestCase):
    """Every test has a hard bound that nothing in the process can defer. A watchdog thread runs the class's
    `hard_cleanup` (real-Podman classes remove their containers and scratch storage) and then exits the whole process
    with status 97, whatever signal handlers a launcher under test has installed; faulthandler's C watchdog (which exits
    without running Python) is the backstop HARD_CLEANUP_GRACE seconds later, in case the cleanup itself hangs."""

    HARD_LIMIT = 90
    HARD_CLEANUP_GRACE = 90

    def hard_cleanup(self):
        """Overridden by classes that own real resources."""

    def bail(self):
        sys.stderr.write(f'\nHARD LIMIT of {self.HARD_LIMIT}s reached by {self.id()}: cleaning up and exiting\n')
        sys.stderr.flush()
        try:
            self.hard_cleanup()
        finally:
            os._exit(97)

    def run(self, result=None):
        faulthandler.dump_traceback_later(self.HARD_LIMIT + self.HARD_CLEANUP_GRACE, exit=True)
        timer = threading.Timer(self.HARD_LIMIT, self.bail)
        timer.daemon = True
        timer.start()
        try:
            return super().run(result)
        finally:
            timer.cancel()
            timer.join()                # cancelled is not ended: the thread is gone when the test returns, not a moment later
            faulthandler.cancel_dump_traceback_later()


@contextlib.contextmanager
def restored_lane_modules():
    """For a test that pops lane modules (toolchain, images, svelte_docs, gate, mcp_filter) from sys.modules to import the real ones: at
    the end the very module objects that were there come back, in sys.modules AND as the attributes the import system sets on the package
    `tools.dashboard`. Restoring only sys.modules is not enough: `from tools.dashboard import toolchain` reads the package attribute, so a
    test file that imports it inside a function would get the re-imported module, while the executor judges the caller of a supervised run by
    the module in sys.modules, and then refuses every later run of the toolchain's. A pop that is never undone has the same effect."""
    box.record_lane_modules()
    from tools import dashboard
    from tools.dashboard import gate, images, mcp_filter, svelte_docs, toolchain          # all five exist as attributes of the package from here on
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.dict(sys.modules))
        # put back on exit, whatever the import system sets meanwhile; written out so that the Podman-safety scan sees each attribute
        stack.enter_context(mock.patch.object(dashboard, 'toolchain', toolchain, create=True))
        stack.enter_context(mock.patch.object(dashboard, 'images', images, create=True))
        stack.enter_context(mock.patch.object(dashboard, 'svelte_docs', svelte_docs, create=True))
        stack.enter_context(mock.patch.object(dashboard, 'gate', gate, create=True))
        stack.enter_context(mock.patch.object(dashboard, 'mcp_filter', mcp_filter, create=True))
        yield


@contextlib.contextmanager
def quiet_fake_host():
    """A fake host whose Podman does nothing and succeeds (box.fake_host, a registry of its own): for a test that only builds argv or
    finishes a session, so that no stubbed test ever reaches the real host. Yields the scratch directory it lives in."""
    with box.isolated_registry():
        top = box.make_scratch_dir('oc-box-scratch-')
        try:
            wrapper, podman = top + '/distrobox-host-exec', top + '/podman'
            with open(wrapper, 'w') as stream:
                stream.write(FAKE_WRAPPER)
            with open(podman, 'w') as stream:
                stream.write(QUIET_PODMAN)
            os.chmod(wrapper, 0o755)
            os.chmod(podman, 0o755)
            with box.fake_host(wrapper, podman):
                yield top
        finally:
            shutil.rmtree(top, ignore_errors=True)


# KEPT ONLY FOR test_svelte_docs_refresh.py (S5), which imports it (S2 -> S5 in requests.md asks for the import to go): no code of box.py reads a route table any more (no-network round), so nothing here uses it.
def route_text(v4=('eth0',), v6=('eth0',), *, extra4=(), extra6=()):
    """/proc/net/route and /proc/net/ipv6_route as a host with these default-route interfaces prints them (the other routes of a real table included: a subnet route, a global prefix, the reject
    default and the host route of `lo`): `v4` and `v6` name the interfaces that carry a default route, `extra4` and `extra6` are further lines."""
    table4 = ['Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT']
    for name in v4:
        table4.append(f'{name}\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0')
    table4.append('eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0')
    table4 += list(extra4)
    table6 = []
    for name in v6:
        table6.append(f'{"0" * 32} 00 {"0" * 32} 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 {name:>8}')
    table6.append(f'20010db8000000000000000000000000 40 {"0" * 32} 00 {"0" * 32} 00000100 00000001 00000000 00000001     eth0')
    table6.append(f'{"0" * 32} 00 {"0" * 32} 00 {"0" * 32} ffffffff 00000001 00000000 00200200       lo')
    table6.append(f'{"0" * 31}1 80 {"0" * 32} 00 {"0" * 32} 00000000 00000003 00000000 80200001       lo')
    table6 += list(extra6)
    return '\n'.join(table4) + '\n', '\n'.join(table6) + '\n'


class ScratchDir:
    """A directory under /tmp that the guard accepts as scratch (box.make_scratch_dir): the fake host lives in one."""

    def __init__(self):
        self.name = box.make_scratch_dir('oc-box-scratch-')

    def cleanup(self):
        shutil.rmtree(self.name, ignore_errors=True)


class Scratch:
    """A scratch tree: HOME with the persistent directory, a repository, a fake Podman and its log."""

    def __init__(self):
        self.patches = contextlib.ExitStack()
        self.patches.enter_context(box.isolated_registry())          # what this scratch records is not accepted outside it
        self.tmp = ScratchDir()
        self.root = pathlib.Path(os.path.realpath(self.tmp.name))
        self.home = self.root / 'home'
        self.bin = self.root / 'bin'
        self.base = self.home / '.local' / 'share' / 'oc-sandbox-dashboard'
        self.node = self.base / 'installs' / 'node' / '26.13.1'
        self.repo = self.root / 'repo'
        self.app = self.repo / 'apps' / 'dashboard'
        self.log = self.root / 'podman.log'
        self.state = self.root / 'podman.state'
        self.conf = self.root / 'podman.conf'
        self.modules = {}
        for path in (self.home, self.bin, self.node, self.base / 'sessions', self.base / 'run'):
            path.mkdir(parents=True, exist_ok=True)
        os.chmod(self.base, 0o700)
        os.chmod(self.base / 'sessions', 0o700)
        os.chmod(self.base / 'run', 0o700)
        self.podman = self.bin / 'podman'
        self.wrapper = self.bin / 'distrobox-host-exec'
        self.write_podman()
        self.wrapper.write_text(FAKE_WRAPPER)
        self.wrapper.chmod(0o755)
        self.set_conf({})
        self.state.write_text(json.dumps({'containers': {}}))
        self.log.write_text('')

    # -- the fake Podman
    def write_podman(self):
        self.podman.write_text(FAKE_PODMAN.replace('@CONF@', str(self.conf)).replace('@STATE@', str(self.state)).replace('@LOG@', str(self.log)))
        self.podman.chmod(0o755)

    def set_conf(self, conf):
        self.conf.write_text(json.dumps(conf))

    def calls(self):
        rows = [json.loads(line) for line in self.log.read_text().splitlines() if line]
        return rows

    def runs(self):
        """The `podman create` calls, each with the create argv, the parsed container and the mount details."""
        rows = self.calls()
        out = []
        for index, row in enumerate(rows):
            if row['args'][:1] == ['create']:
                parsed = next(r['parsed'] for r in rows[index + 1:] if r['args'] == ['(create-parsed)'])
                out.append({'args': row['args'], 'pid': row['pid'], 'parsed': parsed, 'mounts': parsed['mount_info']})
        return out

    def starts(self):
        return [row for row in self.calls() if row['args'][:1] == ['start']]

    def containers(self):
        return json.loads(self.state.read_text())['containers']

    def add_container(self, session):
        """A container of `session` that is still there (a box whose launcher died)."""
        state = json.loads(self.state.read_text())
        state['containers'][session.name] = {'id': 'c' * 64, 'label': session.label, 'name': session.name}
        self.state.write_text(json.dumps(state))

    # -- the scratch repository
    def make_repo(self, *, snapshot=None, preload=PRELOAD_TEXT, app_files=None, treehash=TREEHASH_TEXT):
        self.repo.mkdir(parents=True, exist_ok=True)
        files = {'tools/dashboard/svelte-docs-preload.mjs': preload, 'tools/dashboard/treehash.py': treehash,
                 'README': b'scratch\n'}
        for name, data in (app_files or {}).items():
            files['apps/dashboard/' + name] = data
        for name, data in (snapshot or {}).items():
            files['apps/dashboard/svelte-docs/' + name] = data
        for name, data in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.git('init', '-q', '-b', 'main')
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'x')
        self.app.mkdir(parents=True, exist_ok=True)

    def git(self, *args):
        box.run_git_writer(self.repo, args)

    def make_install(self, version='0.1.31', lock_version=None):
        """A scratch app with the installed @sveltejs/mcp, its .bin link and an app lock."""
        mcp = self.app / 'node_modules' / '@sveltejs' / 'mcp'
        (mcp / 'dist').mkdir(parents=True, exist_ok=True)
        (mcp / 'dist' / 'index.mjs').write_text('// server\n')
        (mcp / 'package.json').write_text(json.dumps({'name': '@sveltejs/mcp', 'version': version}))
        bin_dir = self.app / 'node_modules' / '.bin'
        bin_dir.mkdir(parents=True, exist_ok=True)
        link = bin_dir / 'svelte-mcp'
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to('../@sveltejs/mcp/dist/index.mjs')
        lock = {'lockfileVersion': 3, 'packages': {'node_modules/@sveltejs/mcp': {'version': lock_version or version}}}
        (self.app / 'package-lock.json').write_text(json.dumps(lock))

    def ready(self, *, repo=True, **repo_kwargs):
        """A repository, an installed app and its tree manifest, with the working directory at apps/dashboard."""
        if repo:
            self.make_repo(**repo_kwargs)
        self.make_install()
        self.write_tree_manifest()
        previous = os.getcwd()
        os.chdir(self.app)
        self.patches.callback(os.chdir, previous)

    def write_tree_manifest(self):
        """gate.py tree-inventory's manifest of node_modules, kept in the persistent directory."""
        entries = [{**e, 'path': 'node_modules/' + e['path']} for e in tree_entries(self.app / 'node_modules')]
        document = {'version': 1, 'root': 'node_modules', 'entries': entries}
        path = self.base / box.TREE_MANIFEST
        path.write_text(json.dumps(document))
        return path

    # -- patches
    def __enter__(self):
        box.record_lane_modules()                  # the real lane modules, before a stand-in takes their place in sys.modules: their frames stay the modules' own (box._frame_kind)
        pw = types.SimpleNamespace(pw_dir=str(self.home))
        stack = self.patches
        stack.enter_context(mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw))
        stack.enter_context(mock.patch.object(box, 'REPO_ROOT', self.repo))
        treehash = hashlib.sha256(TREEHASH_TEXT).hexdigest()
        stack.enter_context(box.fake_host(self.wrapper, self.podman, code_sha256=(treehash,),
                                          treehash=(self.repo / 'tools' / 'dashboard' / 'treehash.py', treehash)))
        stack.enter_context(mock.patch.object(box, 'PRELOAD_SHA256', hashlib.sha256(PRELOAD_TEXT).hexdigest()))
        stack.enter_context(mock.patch.object(box, 'use_wrapper', lambda environ=None: True))
        # the fake Podman names its standard-mount sources `<dir>/<destination with / as _>` (its pinned text cannot change), and a
        # fake distrobox shows a scratch directory as the host's root (so no real /usr/share or /etc/containers mounts.conf is looked at)
        (self.root / 'host-root').mkdir(exist_ok=True)
        stack.enter_context(mock.patch.object(box, 'HOST_ROOT', str(self.root / 'host-root')))
        stack.enter_context(mock.patch.dict(box.OCI_BIND_SOURCES, FAKE_OCI_SOURCES))
        stack.enter_context(mock.patch.dict(os.environ, {'HOME': str(self.home)}))
        self.install_fakes()
        for mount in (b'/mnt/i\n', b'/mnt/image\n'):
            box.confirm_plan(box.GuardPlan(kind='mount'), 0, mount)          # image mounts the fake Podman printed: the tree hasher may read them
        return self

    def kill_leftovers(self):
        """Kill every process the fake Podman logged that still runs from this scratch tree (a failed test's orphans)."""
        try:
            pids = {row['pid'] for row in self.calls() if row.get('pid')}
        except (OSError, ValueError):
            return
        for pid in pids:
            try:
                with open(f'/proc/{pid}/cmdline', 'rb') as handle:
                    if str(self.root).encode() not in handle.read():
                        continue
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def __exit__(self, *exc):
        self.kill_leftovers()
        self.patches.close()
        self.tmp.cleanup()

    def install_fakes(self, *, node_error=None, image_error=None, docs_problems=None):
        scratch = self

        class CheckError(RuntimeError):
            pass

        toolchain = types.ModuleType('tools.dashboard.toolchain')
        toolchain.CheckError = CheckError
        toolchain.NODE_VERSION = '26.13.1'
        toolchain.persistent_dir = lambda: scratch.base

        def node_dir(verify='full'):
            if scratch.node_error:
                raise CheckError(scratch.node_error)
            return scratch.node
        toolchain.node_dir = node_dir
        toolchain.node_identity = lambda path: scratch.node_identity(path)
        images = types.ModuleType('tools.dashboard.images')
        images.CheckError = CheckError
        images.BuildEgress = collections.namedtuple('BuildEgress', 'network proxy_args canary', defaults=('--network=none', (), False))
        images.verified = []

        def local_record(kind, **kwargs):
            if scratch.image_error:
                raise CheckError(scratch.image_error)
            return {'id': IMAGE, 'tree_hash': 'f' * 64}

        def verify(kind, *, host, **kwargs):
            if scratch.verify_error:
                raise CheckError(scratch.verify_error)
            images.verified.append(kind)
            return {'id': IMAGE}
        images.local_record = local_record
        images.verify = verify
        svelte_docs = types.ModuleType('tools.dashboard.svelte_docs')
        svelte_docs.calls = []
        svelte_docs.main_calls = []

        def gate_check(repo_root, **kwargs):
            svelte_docs.calls.append((repo_root, kwargs))
            return list(scratch.docs_problems)
        svelte_docs.gate_check = gate_check
        svelte_docs.main = lambda argv=None: svelte_docs.main_calls.append(list(argv or ())) or 0
        mcp_filter = types.ModuleType('tools.dashboard.mcp_filter')
        mcp_filter.relay = passthrough_relay
        self.node_error = node_error
        self.node_identity = lambda path: (os.lstat(path).st_dev, os.lstat(path).st_ino)
        self.image_error = image_error
        self.verify_error = None
        self.docs_problems = docs_problems or []
        self.toolchain, self.images, self.svelte_docs, self.mcp_filter = toolchain, images, svelte_docs, mcp_filter
        self.patches.enter_context(mock.patch.dict(sys.modules, {
            'tools.dashboard.toolchain': toolchain, 'tools.dashboard.images': images,
            'tools.dashboard.svelte_docs': svelte_docs, 'tools.dashboard.mcp_filter': mcp_filter}))


def passthrough_relay(client_in, client_out, server_in, server_out, on_kill=None, log=None):
    """A stand-in for the stdio filter: copy lines both ways, end when the client closes."""
    import threading

    def pump_back():
        try:
            for line in iter(server_out.readline, b''):
                client_out.write(line)
                client_out.flush()
        except (OSError, ValueError):
            pass

    back = threading.Thread(target=pump_back, daemon=True)
    back.start()
    try:
        for line in iter(client_in.readline, b''):
            server_in.write(line)
            server_in.flush()
    except (OSError, ValueError):
        return 1
    with contextlib.suppress(OSError, ValueError):
        server_in.close()
    back.join(1)
    return 0


def tree_entries(root):
    """The manifest entries of a tree, in the format toolchain.py writes for the Node root."""
    entries = []
    root = pathlib.Path(root)
    for path in sorted(root.rglob('*')):
        rel = path.relative_to(root).as_posix()
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            entries.append({'path': rel, 'type': 'symlink', 'target': os.readlink(path)})
        elif stat.S_ISDIR(info.st_mode):
            entries.append({'path': rel, 'type': 'dir'})
        else:
            data = path.read_bytes()
            entries.append({'path': rel, 'type': 'file', 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    return entries


def mcp_spec(scratch, session_id='1' * 32):
    return box.RunSpec(
        'mcp', IMAGE, (box.NODE_BIN, box.PRELOAD_IMPORT, box.SERVER_JS), label=f'{box.LABEL_KEY}={session_id}',
        name=f'{box.NAME_PREFIX}{session_id}',
        mounts=(box.Mount(str(scratch.base / 'run' / session_id), '/opt/svelte-docs', 'ro,Z'),
                box.Mount(str(scratch.node), '/opt/node', 'ro,z'), box.Mount(str(scratch.app), '/app', 'O')))


def run_dirs(scratch, session_id='1' * 32):
    """The directories mcp_spec mounts (the session's run directory) exist and are private, as the launcher makes them."""
    path = scratch.base / 'run' / session_id
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def bind_unix(sock, path):
    """Bind an AF_UNIX socket at `path` whatever its length: `sun_path` holds about 108 bytes, so a long temporary directory (a long TMPDIR) fails an absolute bind. From the socket's own directory the name is one short word."""
    directory, name = os.path.split(str(path))
    previous = os.getcwd()
    os.chdir(directory)
    try:
        sock.bind(name)
    finally:
        os.chdir(previous)


def use_long_temporary_directory(test, length=140):
    """For the rest of `test`, `tempfile` makes its directories below a path of at least `length` characters (a long TMPDIR), removed when the test ends: a test that binds a socket by an absolute path fails here."""
    base = tempfile.mkdtemp(prefix='long-tmp-')
    test.addCleanup(shutil.rmtree, base, True)
    long = base
    while len(long) < length:
        long = os.path.join(long, 'long-directory-name-0123456789')
    os.makedirs(long)
    patch = mock.patch.object(tempfile, 'tempdir', long)
    patch.start()
    test.addCleanup(patch.stop)
    return long
