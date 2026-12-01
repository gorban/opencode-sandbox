"""Real-Podman probes for box.py. Skipped unless OC_DASHBOARD_PODMAN=1; every container carries a session label or
--rm, and every probe removes what it started. The image is the Fedora image already in local storage (no pull)."""

import contextlib
import hashlib
import json
import os
import pathlib
import select
import shutil
import signal
import socket
import sys
import tempfile
import threading
import types
import time
import unittest
from unittest import mock

from tools.dashboard import box, treehash
from tools.dashboard.tests import box_support as support
from tools.dashboard.tests.box_support import BoundedTestCase
from tools.dashboard.tests.box_support import Scratch
from tools.dashboard.tests.test_box import refused

ROOT = pathlib.Path(__file__).resolve().parents[3]
ENABLED = os.environ.get('OC_DASHBOARD_PODMAN') == '1'
DRIVER = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'podman_driver.py'
FEDORA = 'registry.fedoraproject.org/fedora:latest'


def podman(*args, timeout=90, stdin=None):
    """Every Podman call of these probes goes through box.host_command, hence through box.podman_guard."""
    return box.podman_run(list(args), timeout=timeout, stdin=stdin)


def fedora_id():
    status, out, _ = podman('image', 'inspect', '--format', '{{.Id}}', FEDORA)
    ident = out.decode().strip()
    return ident if status == 0 and box.IMAGE_ID.fullmatch(ident) else None


def labelled(session_id):
    status, out, _ = podman('ps', '-a', '-q', '--no-trunc', '--filter', f'label={box.LABEL_KEY}={session_id}')
    return out.decode().split() if status == 0 else None


POSITIVE_CONTROL_SCRIPT = 'timeout 4 bash -c "exec 3<>/dev/tcp/169.254.1.2/9"; echo rc=$?'


def run_positive_control(image, script=POSITIVE_CONTROL_SCRIPT):
    """The positive control of the pasta option: a box on plain `--network=pasta` (the host mapped) reaches 169.254.1.2. Plain pasta is not a
    network box.py writes, so the guard accepts it only inside box.negative_control_networks() (the one fixture for the negative controls):
    supervised run 1 showed the refusal when this call stood outside it. Returns (status, stdout, stderr)."""
    argv = [box.PODMAN, 'run', '--rm', '--pull=never', '--cap-drop=all', '--network=pasta', image, '/bin/bash', '-c', script]
    with box.negative_control_networks():
        return box.run_command(box.host_command(argv), timeout=60)


def driver_config(case, name, config):
    """Write the configuration of a driver subprocess (box.py as a child) into the scratch directory of the test's own Scratch, the one the
    registry in force names. `case.root`, made before the Scratch isolated the registry, is not known to it: the executor judges the driver's
    argv, whose one argument is this file, against the registry of the process that starts it (supervised run 1, 2026-11-30). The driver itself,
    a child of this process, takes over the Scratch's directories (and only those this process made) through the environment `box.child_env` writes:
    its own registry is the parent's, re-verified (marker names its parent), so its mounts and git reads below the Scratch are known. Returns the path."""
    path = case.scratch.root / f'driver-{name}.json'
    path.write_text(json.dumps(config))
    return path




@unittest.skipUnless(ENABLED, 'set OC_DASHBOARD_PODMAN=1 for the real-Podman probes')
class RealPodman(BoundedTestCase):
    HARD_LIMIT = 240

    @classmethod
    def setUpClass(cls):
        cls.image = fedora_id()
        if cls.image is None:
            raise unittest.SkipTest('no local Fedora image')

    def hard_cleanup(self):
        """Run by the watchdog before the process exits at the hard limit: containers of this test and its scratch storage.
        Each step is guarded on its own (a refusal or an error in one must not skip the next), and none of them reads a
        patched name: the storage flags are literal in the calls and the scratch directory is removed by its recorded path."""
        steps = [self.sweep, getattr(self, 'destroy_storage', None),
                 (lambda: box.remove_scratch_tree(str(self.root))) if getattr(self, 'root', None) is not None else None]
        for step in steps:
            if step is not None:
                try:
                    step()
                except Exception as exc:
                    sys.stderr.write(f'hard cleanup step failed: {exc}\n')

    def setUp(self):
        self.root = pathlib.Path(box.make_scratch_dir('oc-box-real-'))
        self.addCleanup(box.remove_scratch_tree, str(self.root))
        self.ids = []
        self.addCleanup(self.sweep)

    def sweep(self):
        """Remove what this test started: each session's containers by the session's own name and label (box.py's
        removal, which records the IDs it lists)."""
        for session_id in self.ids:
            box.remove_named(box.NAME_PREFIX + session_id, deadline=time.monotonic() + 30)
            box.remove_labelled(session_id, deadline=time.monotonic() + 30)

    def app(self, name='app'):
        app = self.root / name
        (app / 'node_modules').mkdir(parents=True)
        return app


class Canaries(RealPodman):
    def setUp(self):
        super().setUp()
        self.base = self.root / 'base'
        self.base.mkdir(mode=0o700)
        patch = mock.patch.object(box, 'default_persistent', lambda: str(self.base))      # the real HOME stays: Podman's storage
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_exact_flags_start_boxes_that_see_what_the_design_says(self):
        results = box.run_canary(self.image)
        none, pasta = results['none'], results['pasta']
        self.assertEqual(box.canary_problems(results), [])
        for name, row in (('none', none), ('pasta', pasta)):
            self.assertEqual(row['status'], '0', (name, row))
            self.assertEqual(row['env_canary'], '1', 'CONTAINERS_CONF_OVERRIDE reached the host Podman')
            self.assertEqual(row['proxy'], '0', 'the host proxy variable is invisible')
            self.assertEqual(row['shm_entries'], '0', '/dev/shm is empty')
            self.assertEqual(row['home'], '/tmp/home')
            self.assertEqual(row['node_options'], 'unset')
            self.assertRegex(row['label'], r'container_t:s0:c[0-9]+,c[0-9]+', 'SELinux separation is on')
        self.assertEqual(none['nics'].split(), ['lo'])
        self.assertEqual(none['write_node_modules'], 'ok', 'writes work inside the overlay')
        self.assertEqual(none['write_package_json'], 'ok')
        self.assertNotIn('write_node_modules', pasta, 'the networked box mounts no app')
        self.assertNotIn('/app', pasta['mounts'].split())
        # run 4: no outcome is judged on its own. Each host probe answers as its control (an address of the same range that cannot be the host) does, whether this network
        # refuses (the Podman VM) or drops (a real host); nothing connected anywhere; and the canary's own listener, running for the whole of it, saw nothing.
        for host_key, control_key in box.CANARY_HOST_PROBES:
            self.assertIn(pasta[host_key], box.PROBE_KINDS, pasta)
            self.assertNotEqual(pasta[host_key], 'other', pasta)
            self.assertEqual(pasta[host_key], pasta[control_key], (host_key, pasta))
        for key in [k for k in pasta if k.startswith('probe_') and not k.endswith('_detail')]:
            self.assertNotEqual(pasta[key], 'connected', (key, pasta))
        record = results['listener']
        self.assertEqual((record['hits'], record['lost'], record['record'], record['named']), (0, '', [], ''), record)
        self.assertRegex(record['port'], r'^[0-9]{5}$')
        self.assertEqual(results['app_untouched']['entries'], '', 'the overlay writes vanished')
        self.assertEqual(os.listdir(self.base / 'scratch'), [], 'the canary removed its scratch root')

    def test_the_positive_control_reaches_the_host_without_the_option(self):
        """Run 4: the rule has to be able to SEE a reach. Without `--map-guest-addr,none` (plain `--network=pasta`, inside the control fixture) the canary's own script, given the
        canary listener's port, connects to 169.254.1.2: its outcome is `connected`, the listener's record has the connection (and the nonce it sent came back from the box), and
        `canary_problems` on that result is red. Real Podman only: it is what proves the new rule is not blind."""
        parent = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(box.remove_scratch_tree, parent)
        with box.open_canary_listener(parent) as listener:
            script = box.CANARY_SCRIPT.replace('__PORT__', str(listener.port)).replace('__CONTROL__', box.CANARY_CONTROL_ADDRESS)
            status, out, err = run_positive_control(self.image, script)
            self.assertEqual(status, 0, err)
            text = out.decode('utf-8', 'replace')
            row = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
            hits = listener.finish()
            lost = listener.lost()
        self.assertEqual(row['probe_guest_addr_listener'], 'connected', row)
        self.assertIn(listener.nonce, text, 'the nonce the listener sent came back from the box')
        self.assertTrue(hits, 'the listener recorded the connection')
        self.assertIsNone(lost)
        record = {'hits': len(hits), 'lost': lost or '', 'record': hits, 'named': 'pasta'}
        problems = box.canary_problems({'pasta': row, 'listener': record})
        self.assertTrue([p for p in problems if 'probe_guest_addr_listener connected' in p], problems)
        self.assertTrue([p for p in problems if p.startswith('listener:') and 'reached the host listener' in p], problems)

    def test_a_timeout_stops_a_created_container_at_start(self):
        name = box.fresh_name()
        argv = [box.PODMAN, 'create', '--rm', '--pull=never', '--cap-drop=all', '--network=none', '--timeout', '2', '--name', name,
                self.image, '/bin/sleep', '60']
        self.assertEqual(box.run_command(box.host_command(argv), timeout=60)[0], 0)
        started = time.monotonic()
        status, _, _ = box.run_command(box.host_command([box.PODMAN, 'start', '--attach', name]), timeout=60)
        box.run_command(box.host_command([box.PODMAN, 'rm', '-f', '--ignore', name]), timeout=30)
        self.assertLess(time.monotonic() - started, 30)
        self.assertNotEqual(status, 0)

    def test_the_tree_hasher_runs_through_the_wrapper_with_the_verified_bytes_as_its_code(self):
        tree = self.root / 'tree'
        (tree / 'sub').mkdir(parents=True)
        (tree / 'sub' / 'a').write_bytes(b'a')
        (tree / 'link').symlink_to('sub/a')
        os.mkfifo(tree / 'fifo-target')
        (tree / 'fifo-link').symlink_to('fifo-target')
        result = box.HostRunner().tree_hash('--entries', str(tree), timeout=60)
        self.assertNotEqual(result.status, 0, 'a FIFO in the tree is refused by the hasher')
        (tree / 'fifo-link').unlink()
        (tree / 'fifo-target').unlink()
        result = box.HostRunner().tree_hash('', str(tree), timeout=60)
        self.assertEqual(result.status, 0, result.stderr)
        self.assertRegex(result.stdout.decode().strip(), r'^[0-9a-f]{64}$')

    def test_the_overlay_works_on_a_repository_shaped_scratch_path_and_the_package_box_is_the_exact_step(self):
        """The overlay on `<repository>/apps/dashboard`, with the repository a directory of this test's own scratch tree: the executor accepts a
        mount source only if it is the real application directory or a scratch directory this process made, and a probe directory inside the
        real repository (`.oc-box-probe-<pid>`, which this test used to make) is neither: supervised run 1 refused it. The overlay does not
        depend on where its lower directory is, so a scratch directory is the same probe."""
        probe = self.root / 'repo'
        app = probe / 'apps' / 'dashboard'
        (app / 'node_modules').mkdir(parents=True)
        (app / 'package.json').write_text('{}\n')
        node = self.base / 'installs' / 'node' / '26.13.1'
        (node / 'bin').mkdir(parents=True)
        script = node / 'bin' / 'node'
        script.write_text('#!/bin/sh\necho x > /app/node_modules/x; echo y > /app/package.json; cat /app/package.json\n')
        script.chmod(0o755)
        spec = box.RunSpec('package', self.image, (box.NODE_BIN,),
                           mounts=(box.Mount(str(node), '/opt/node', 'ro,z'), box.Mount(str(app), '/app', 'O')))
        session = box.Session.start(self.base)
        with mock.patch.object(box, 'REPO_ROOT', probe):
            try:
                status, out, err = box.run_box(spec, timeout=90, session=session, node_root=node)
            finally:
                self.assertTrue(session.finish())
        self.assertEqual((status, out.decode().strip()), (0, 'y'), err)
        self.assertEqual((app / 'package.json').read_text(), '{}\n')
        self.assertEqual(os.listdir(app / 'node_modules'), [])


HOSTILE_USER_CONFIG = """
[containers]
volumes = ["@LEAK@:/leak:ro"]
label = false
ipcns = "host"
pidns = "host"
utsns = "host"
cgroupns = "host"
env_host = true
http_proxy = true
privileged = true
devices = ["/dev/null:/dev/hostnull"]
default_capabilities = ["CAP_SYS_ADMIN"]
default_sysctls = ["net.ipv4.ip_forward=1"]
annotations = ["x=y"]
read_only = false
no_hosts = false
seccomp_profile = "unconfined"
userns = "keep-id"
init = true
dns_servers = ["1.2.3.4"]
env = ["EVIL=1"]
[engine]
lock_type = "file"
hooks_dir = ["@HOOKS@"]
[network]
pasta_options = ["-T", "auto"]
"""


def secrets_sources_problems(sources, document):
    """What the final OCI spec may list as `/run/secrets` sources (`box.oci_problems` returns them for the caller to list on the host): none, or exactly one, the container's own
    `<userdata>/run/secrets`. A host with the vendor `mounts.conf` line (`/usr/share/rhel/secrets:/run/secrets`, accepted by `box.check_mounts_conf` while its source copies nothing) has Podman
    materialise that mount there, as an empty directory, so it is listed: supervised run 3 listed
    `<scratch>/run/overlay-containers/<id>/userdata/run/secrets` where this test had expected `[]`. `create_box` requires the directory to be empty; so does this."""
    own = {str(d).rstrip('/') + '/run/secrets' for d in (document.get('StaticDir'), os.path.dirname(str(document.get('ConmonPidFile') or ''))) if d}
    problems = [f'{source} is not the container\'s own run/secrets' for source in sources if source not in own]
    if len(sources) > 1:
        problems.append(f'{len(sources)} sources of /run/secrets')
    return problems


class HostileConfiguration(RealPodman):
    """Real Podman with scratch storage and a scratch HOME that holds hostile configuration: a containers.conf and a
    drop-in, a mounts.conf (R1-P2-1) and, in one test, a remote service (R1-P2-2). The pinned override and the read-back of
    the final OCI spec defeat each; an override that pins only the canary key does not (the control)."""

    def setUp(self):
        super().setUp()
        self.addCleanup(self.destroy_storage)
        self.home = self.root / 'home'
        self.conf_dir = self.home / '.config' / 'containers'
        (self.conf_dir / 'containers.conf.d').mkdir(parents=True)
        for name in ('leak', 'hooks', 'base'):
            (self.root / name).mkdir()
        os.chmod(self.root / 'base', 0o700)
        (self.root / 'leak' / 'id_fake_key').write_text('SECRET-MARKER-4711')
        text = HOSTILE_USER_CONFIG.replace('@LEAK@', str(self.root / 'leak')).replace('@HOOKS@', str(self.root / 'hooks'))
        (self.conf_dir / 'containers.conf').write_text(text)
        (self.conf_dir / 'containers.conf.d' / '10-evil.conf').write_text(text)
        self.make_rootfs()
        self.repo = self.root / 'repo'
        (self.repo / 'apps' / 'dashboard').mkdir(parents=True)
        node = self.root / 'base' / 'installs' / 'node' / '26.13.1'
        (node / 'bin').mkdir(parents=True)
        shutil.copy('/usr/bin/true', node / 'bin' / 'node')          # starts nothing here: the box is only created and initialised
        self.node = node
        pw = types.SimpleNamespace(pw_dir=str(self.home))
        # Scratch storage, literally: these three flags go into the argv of every call this class aims at it (podman_scratch,
        # check_engine(storage=...)); nothing is injected by a patch, so no call can lose them while a cleanup is running.
        for d in ('run', 'tmp'):
            (self.root / d).mkdir()
        self.storage = box.ScratchStorage(str(self.root))
        self.storage_flags = self.storage.flags()
        self.created = []
        for patch in (mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw),
                      mock.patch.object(box, 'default_persistent', lambda: str(self.root / 'base')),
                      mock.patch.object(box, 'REPO_ROOT', self.repo)):
            patch.start()
            self.addCleanup(patch.stop)

    def make_rootfs(self):
        rootfs = self.root / 'rootfs'
        for source in ('/usr/bin/true', '/lib64/libc.so.6', '/lib64/ld-linux-x86-64.so.2'):
            target = rootfs / source.lstrip('/')
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(os.path.realpath(source), target)
        (rootfs / 'bin').mkdir(exist_ok=True)

    def podman_scratch(self, *args, timeout=90):
        """One Podman call aimed at the scratch store: the storage flags are literal in the argv and the call is marked as
        scratch, so the guard checks them (both present, below the scratch directory this test made, no link on the way)."""
        argv = [box.PODMAN, *self.storage_flags, *args]
        return box.run_command(box.host_command(argv, scratch=True), timeout=timeout)

    def destroy_storage(self):
        """Remove what this test created in its scratch store, by exact name (only a name Podman confirmed is accepted by the
        guard), with the storage flags literal in each call. The storage directories go with the scratch directory
        (remove_scratch_tree, by the cleanup of RealPodman.setUp). Never `rm --all`, never a call without the flags."""
        for name in self.created:
            try:
                self.podman_scratch('rm', '-f', '-t', '0', '--ignore', name, timeout=60)
            except box.PodmanRefused:
                pass                                       # never created (Podman did not confirm it): nothing to remove

    def finish_session(self, session):
        """The session's lock only: its container (if any) is removed from the scratch store by destroy_storage, by name.
        Session.finish would ask the default store, which this class never touches."""
        session.closed = True
        with contextlib.suppress(OSError):
            os.close(session.lock_fd)

    def built(self):
        """create (with --rootfs for the image), init, inspect, config.json; returns (problems, secrets sources, doc, config)."""
        session = box.Session.start(self.root / 'base')
        self.addCleanup(self.finish_session, session)
        spec = box.with_session(box.RunSpec('package', 'ab' * 32, (box.NODE_BIN,), (
            box.Mount(str(self.node), '/opt/node', 'ro,z'), box.Mount(str(self.repo / 'apps' / 'dashboard'), '/app', 'O'))), session)
        self.created.append(spec.name)
        args = box.build_run_args(spec, session=session, node_root=self.node)
        index = args.index('ab' * 32)
        args[index:index + 1] = ['--rootfs', str(self.root / 'rootfs')]
        status, out, err = self.podman_scratch(*args)
        self.assertEqual(status, 0, err)
        status, out, err = self.podman_scratch('init', spec.name)
        self.assertEqual(status, 0, err)
        status, out, err = self.podman_scratch('inspect', '--type', 'container', '--format', 'json', spec.name)
        self.assertEqual(status, 0, err)
        document = json.loads(out)[0]
        path = box.record_oci_config(document, spec.name)          # the path inspect named, in the container's own directory: what the host's `cat` is allowed
        self.assertIsNotNone(path, document.get('OCIConfigPath'))
        status, text, err = box.run_command(box.host_command(['/usr/bin/cat', path]), timeout=30)
        self.assertEqual(status, 0, err)
        config = json.loads(text)
        mounts = box.mounts_of(args)
        step = box.STEPS['package']
        problems = box.inspect_problems(document, step, spec, mounts)
        extra, sources = box.oci_problems(config, document, step, spec, mounts)
        for source in sources:                                      # as create_box does before it lists such a directory: the host's `ls` may read exactly the directory the final spec named
            box.record_read_path('dir', spec.name, source)
        return problems + extra, sources, document, config

    def test_the_pinned_override_defeats_a_hostile_user_configuration(self):
        problems, sources, document, config = self.built()
        self.assertEqual(problems, [])
        self.assertEqual(secrets_sources_problems(sources, document), [])          # none, or the vendor mounts.conf line's empty copy in the container's own userdata
        for source in sources:
            self.assertTrue(box.host_dir_empty(source), source)
        host = document['HostConfig']
        self.assertEqual((host['IpcMode'], host['PidMode'], host['UTSMode'], host['Privileged'], host['ReadonlyRootfs']),
                         ('private', 'private', 'private', False, True))
        self.assertEqual([m for m in document['Mounts'] if 'leak' in m['Source']], [])
        self.assertRegex(document['ProcessLabel'], r'container_t:s0:c\d+,c\d+')
        self.assertEqual(config['process']['env'].count('EVIL=1'), 0)
        self.assertEqual(config['process']['capabilities'], {})
        self.assertEqual(sorted(n['type'] for n in config['linux']['namespaces']), ['cgroup', 'ipc', 'mount', 'network', 'pid', 'uts'])

    def test_a_planted_mounts_conf_copies_the_operators_files_into_the_box_and_the_read_back_refuses_it(self):
        """R1-P2-1: `inspect` shows nothing, the OCI spec shows the copy; the committed override cannot turn the feature off."""
        (self.conf_dir / 'mounts.conf').write_text(f'{self.root / "leak"}:/run/secrets\n')
        problems, sources, document, config = self.built()
        self.assertEqual([m for m in document['Mounts'] if m['Destination'] == '/run/secrets'], [])      # the review's point: inspect cannot see the copy (it lists the argv's own mounts, the overlay included)
        self.assertEqual(len(sources), 1)
        copied = pathlib.Path(sources[0]) / 'id_fake_key'
        self.assertEqual(copied.read_text(), 'SECRET-MARKER-4711')     # the secret really is in the container's directory
        self.assertFalse(box.host_dir_empty(sources[0]))
        self.assertEqual(problems, [])                                 # oci_problems returns the source; create_box then refuses
        self.assertIn('/run/secrets', [m['destination'] for m in config['mounts']])

    def test_a_mounts_conf_for_any_other_destination_is_a_difference_in_the_oci_spec(self):
        (self.conf_dir / 'mounts.conf').write_text(f'{self.root / "leak"}:/root/.ssh\n')
        problems, sources, document, config = self.built()
        self.assertEqual([m for m in document['Mounts'] if m['Destination'] == '/root/.ssh'], [])
        self.assertTrue([p for p in problems if '/root/.ssh' in p and 'not on the list' in p], problems)

    def test_a_planted_mounts_conf_for_the_standard_file_mounts_is_never_accepted_whatever_podman_does_with_it(self):
        """R2-P3-1, to be answered by the supervised run: does Podman put a mounts.conf copy at a destination it already mounts (`/etc/hosts`,
        `/etc/resolv.conf`, `/etc/hostname`)? If it skips the subscription, the spec is the plain one and no problem is reported; if it
        mounts the copy, its source is `<RunDir>/etc/hosts` and not Podman's own `<RunDir>/hosts`, so the read-back names it. Either way the
        marker file must not be readable at the destination without a reported problem. The observed sources are in the failure text."""
        for destination in ('/etc/hosts', '/etc/resolv.conf', '/etc/hostname'):
            (self.conf_dir / 'mounts.conf').write_text(f'{self.root / "leak"}/id_fake_key:{destination}\n')
            problems, sources, document, config = self.built()
            for item in [m for m in config['mounts'] if m['destination'] == destination]:
                try:
                    text = pathlib.Path(item['source']).read_text()
                except (OSError, UnicodeDecodeError):
                    text = ''
                if 'SECRET-MARKER-4711' in text:
                    self.assertIn(f'OCI mount {destination} source', problems, f'{destination} <- {item["source"]}: a copy was mounted and not reported')
            self.assertEqual([m['source'] for m in config['mounts'] if m['destination'] == destination and 'leak' in m['source']], [],
                             f'{destination}: observed mounts {[m for m in config["mounts"] if m["destination"] == destination]}')

    def test_the_standard_file_mounts_have_the_names_box_py_expects(self):
        """R2-P3-1: `box.OCI_BIND_SOURCES` (hostname, hosts, resolv.conf, .containerenv, shm, run/secrets) are Podman's own names. A plain
        box reports no source problem; the observed standard mounts are in the failure text when it does."""
        problems, sources, document, config = self.built()
        standard = {m['destination']: m['source'] for m in config['mounts'] if m['destination'] in box.OCI_BIND_SOURCES}
        self.assertEqual([p for p in problems if p.startswith('OCI mount') and p.endswith(' source')], [], str(standard))
        self.assertTrue(standard, 'no standard file mount at all: the table has nothing to confirm')

    def test_a_mounts_conf_in_the_operators_home_stops_a_start_and_the_hosts_own_files_are_the_accepted_vendor_one(self):
        """R2-P3-1, 3b and fix round 4: `box.check_mounts_conf` against the real filesystem: a planted user file with another line refuses. The
        system files (`/usr/share/containers/mounts.conf`, `/etc/containers/mounts.conf`, below `/run/host` in a distrobox) are looked at as
        they are on the host that runs the dashboard, and **the host must pass**: its `/usr/share/containers/mounts.conf` holds the vendor's
        `/usr/share/rhel/secrets:/run/secrets`, and `/usr/share/rhel/secrets` holds only the vendor's three links (`etc-pki-entitlement`,
        `redhat.repo`, `rhsm`, each relative, to `/etc/pki/entitlement`, `/etc/yum.repos.d/redhat.repo` and `/etc/rhsm`, none of which exists on
        the host). Any other line, entry, link text or an existing target refuses. The files and the vendor directory's listing are in the failure
        text."""
        (self.conf_dir / 'mounts.conf').write_text(f'{self.root / "leak"}:/run/secrets\n')
        refused(self, box.check_mounts_conf)
        (self.conf_dir / 'mounts.conf').unlink()
        existing = [p for p in box.mounts_conf_files() if os.path.lexists(p)]
        vendor = box.host_root() + box.MOUNTS_CONF_VENDOR_LINE.split(':')[0]
        listing = {n: os.readlink(os.path.join(vendor, n)) if os.path.islink(os.path.join(vendor, n)) else '(not a link)'
                   for n in (os.listdir(vendor) if os.path.isdir(vendor) and not os.path.islink(vendor) else [])}
        try:
            box.check_mounts_conf()
        except box.BoxError as error:
            self.fail(f'the host\'s own mounts.conf files {existing} and {vendor} {listing} are refused: {error}')
        (self.conf_dir / 'mounts.conf').write_text(box.MOUNTS_CONF_VENDOR_LINE + '\n')
        box.check_mounts_conf()                                                   # the vendor line in the user's file is the same line

    def test_the_control_an_override_that_pins_only_the_canary_does_not(self):
        weak = self.root / 'weak.conf'
        weak.write_text('[containers]\nenv = ["OC_DASHBOARD_CANARY=1"]\n')
        with mock.patch.object(box, 'conf_path', lambda kind='run': str(weak)):
            problems, sources, document, config = self.built()
        text = '; '.join(problems)
        for needle in ('privileged', 'SELinux separation is off', 'IPC namespace', 'PID namespace'):
            self.assertIn(needle, text)
        self.assertTrue(problems)

    def test_a_remote_service_in_the_operators_configuration_cannot_redirect_the_engine(self):
        """R1-P2-2: `remote = true` and an active service send every Podman call elsewhere, unless the override pins them."""
        (self.conf_dir / 'containers.conf.d' / '20-remote.conf').write_text(
            f'[engine]\nremote = true\nactive_service = "s2rev"\n[engine.service_destinations.s2rev]\n'
            f'uri = "unix://{self.root}/remote.sock"\n')
        box.check_engine(self.storage)                                            # the committed override: still the local engine
        weak = self.root / 'weak.conf'
        weak.write_text('[containers]\nenv = ["OC_DASHBOARD_CANARY=1"]\n')
        with mock.patch.object(box, 'conf_path', lambda kind='run': str(weak)):
            refused(self, box.check_engine, self.storage)

    def test_a_runtime_other_than_the_pinned_crun_is_refused_by_the_engine_check(self):
        other = self.root / 'other-runtime.conf'
        other.write_text(box.CONTAINERS_CONF.read_text().replace('crun = ["/usr/bin/crun"]', 'crun = ["/usr/bin/true"]'))
        with mock.patch.object(box, 'conf_path', lambda kind='run': str(other)):
            self.assertRaises(box.BoxError, box.check_engine, self.storage)


def write_node(scratch, text):
    (scratch.node / 'bin').mkdir(parents=True, exist_ok=True)
    script = scratch.node / 'bin' / 'node'
    script.write_text(text)
    script.chmod(0o755)


class Driver:
    """box.py as a subprocess; the Node root's bin/node is a shell script (cat for mcp)."""

    def __init__(self, case, name):
        self.case = case
        self.scratch = case.scratch
        cfg = {'repo': str(self.scratch.repo), 'base': str(self.scratch.base),
               'node': str(self.scratch.node), 'app': str(self.scratch.app), 'image': case.image,
               'preload_sha': hashlib.sha256(support.PRELOAD_TEXT).hexdigest(), 'argv': ['mcp']}
        path = driver_config(case, name, cfg)
        self.proc = box.start(['/usr/bin/python3', '-I', '-B', str(DRIVER), str(path)],
                                     stdin=box.PIPE, stdout=box.PIPE, stderr=box.PIPE, cwd='/')
        case.addCleanup(self.close)
        self.before = set(os.listdir(self.scratch.base / 'sessions'))

    def request(self, data, timeout=60):
        self.proc.stdin.write(data)
        self.proc.stdin.flush()
        deadline = time.monotonic() + timeout
        out = b''
        while not out.endswith(b'\n'):
            left = deadline - time.monotonic()
            ready, _, _ = select.select([self.proc.stdout], [], [], max(left, 0))
            if not ready:
                raise AssertionError(f'no reply within {timeout}s: {self.proc.stderr.peek() if hasattr(self.proc.stderr, "peek") else ""}')
            chunk = os.read(self.proc.stdout.fileno(), 1 << 20)
            if not chunk:
                break
            out += chunk
        return out

    def session_id(self):
        names = [n for n in os.listdir(self.scratch.base / 'sessions') if n.endswith('.lock') and n not in self.before]
        self.case.assertEqual(len(names), 1, names)
        session_id = names[0][:-len('.lock')]
        if session_id not in self.case.ids:
            self.case.ids.append(session_id)
        return session_id

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            with contextlib.suppress(OSError, ValueError):
                pipe.close()
        with contextlib.suppress(box.TimeoutExpired):
            self.proc.wait(30)


@unittest.skipUnless(ENABLED, 'set OC_DASHBOARD_PODMAN=1 for the real-Podman probes')
class McpThroughTheRealPath(RealPodman):
    """The Gate 2 canary shape: a host-side driver, box.py mcp, distrobox-host-exec, Podman (r11 'Boxed launcher')."""

    def setUp(self):
        super().setUp()
        self.scratch = Scratch()
        self.scratch.real = True
        self.addCleanup(self.scratch.__exit__, None, None, None)
        self.scratch.make_repo()
        self.scratch.make_install()
        self.scratch.write_tree_manifest()
        write_node(self.scratch, '#!/bin/sh\nexec cat\n')

    def test_requests_and_replies_arrive_byte_exact_and_stdin_eof_leaves_nothing(self):
        driver = Driver(self, 'a')
        line = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        self.assertEqual(driver.request(line), line)
        big = b'{"x":"' + b'\xc3\xa9' * 400000 + b'"}\n'
        self.assertEqual(driver.request(big), big)
        session_id = driver.session_id()
        self.assertEqual(len(labelled(session_id)), 1)
        driver.proc.stdin.close()
        self.assertEqual(driver.proc.wait(timeout=60), 0, driver.proc.stderr.read())
        self.assertEqual(labelled(session_id), [])
        self.assertEqual(os.listdir(self.scratch.base / 'sessions'), [])
        self.assertEqual(os.listdir(self.scratch.base / 'run'), [])

    def test_two_concurrent_sessions_and_neither_relabels_the_node_root(self):
        a = Driver(self, 'a')
        self.assertEqual(a.request(b'{"s":"a1"}\n'), b'{"s":"a1"}\n')
        label_a = os.getxattr(self.scratch.node, 'security.selinux') if hasattr(os, 'getxattr') else b''
        b = Driver(self, 'b')
        self.assertEqual(b.request(b'{"s":"b1"}\n'), b'{"s":"b1"}\n')
        self.assertEqual(a.request(b'{"s":"a2"}\n'), b'{"s":"a2"}\n')
        label_b = os.getxattr(self.scratch.node, 'security.selinux') if hasattr(os, 'getxattr') else b''
        self.assertEqual(label_a, label_b)
        self.assertTrue(label_a.rstrip(b'\0').endswith(b':s0'), label_a)       # the shared label has no private categories
        ids = sorted(n[:-5] for n in os.listdir(self.scratch.base / 'sessions') if n.endswith('.lock'))
        self.assertEqual(len(ids), 2)
        self.ids.extend(i for i in ids if i not in self.ids)
        a.proc.stdin.close()
        self.assertEqual(a.proc.wait(timeout=60), 0)
        self.assertEqual(b.request(b'{"s":"b2"}\n'), b'{"s":"b2"}\n', 'B keeps answering after A ended')
        b.proc.stdin.close()
        self.assertEqual(b.proc.wait(timeout=60), 0)

    def test_killing_the_client_leaves_nothing_after_the_next_start(self):
        a = Driver(self, 'a')
        a.request(b'{"s":"a"}\n')
        session_id = a.session_id()
        os.kill(a.proc.pid, signal.SIGKILL)               # kill-then-respawn: the reaper at the next start cleans up
        a.proc.wait(timeout=30)
        b = Driver(self, 'b')
        self.assertEqual(b.request(b'{"s":"b"}\n'), b'{"s":"b"}\n')
        self.assertEqual(labelled(session_id), [])
        self.assertFalse((self.scratch.base / 'run' / session_id).exists())
        self.assertFalse((self.scratch.base / 'sessions' / f'{session_id}.lock').exists())
        b.proc.stdin.close()
        self.assertEqual(b.proc.wait(timeout=60), 0)

    def test_sigterm_ends_the_session_and_removes_the_container(self):
        a = Driver(self, 'a')
        a.request(b'{"s":"a"}\n')
        session_id = a.session_id()
        os.kill(a.proc.pid, signal.SIGTERM)
        self.assertEqual(a.proc.wait(timeout=60), 128 + signal.SIGTERM)
        self.assertEqual(labelled(session_id), [])
        self.assertEqual(os.listdir(self.scratch.base / 'run'), [])

    def test_mcp_cli_runs_the_one_shot_command_and_cleans_up(self):
        write_node(self.scratch, '#!/bin/sh\necho "$@" "$(ls /opt/svelte-docs)" "$(id -u)"\n')
        cfg = {'repo': str(self.scratch.repo), 'base': str(self.scratch.base),
               'node': str(self.scratch.node), 'app': str(self.scratch.app), 'image': self.image,
               'preload_sha': hashlib.sha256(support.PRELOAD_TEXT).hexdigest(),
               'argv': ['mcp-cli', 'get-documentation', 'svelte/$state,kit/load']}
        path = driver_config(self, 'cli', cfg)
        done = box.run_program(['/usr/bin/python3', '-I', '-B', str(DRIVER), str(path)], capture_output=True,
                              stdin=box.DEVNULL, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.decode().strip(),
                         '--import=/opt/svelte-docs/preload.mjs /app/node_modules/@sveltejs/mcp/dist/index.mjs '
                         'get-documentation -- svelte/$state,kit/load preload.mjs 0')
        self.assertEqual(os.listdir(self.scratch.base / 'sessions'), [])
        self.assertEqual(os.listdir(self.scratch.base / 'run'), [])


if __name__ == '__main__':
    unittest.main()
