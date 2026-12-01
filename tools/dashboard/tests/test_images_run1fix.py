"""Fix round after supervised real-Podman run 1 (2026-11-30) for the image tooling.

Run 1 ran on a Fedora CoreOS host with rootless Podman and no distrobox. Every real-Podman probe of test_images that ran after
its setUpClass failed with status 127 (`No such file or directory: '/usr/bin/distrobox-host-exec'`): test_images.Base.setUp pinned
`box.use_wrapper` to True (and the host's root to a scratch directory) for every test, the real probes included, so their host
calls were built for a distrobox on a machine that has none. The probes now run on what the machine says, and these tests prove it
for both machines (outside a distrobox: no CONTAINER_ID and none of the container marker files; inside one) with the real guard and
the fake host of the guard tests: nothing here starts Podman.

Also here: the real probes' control networks (plain pasta, `--map-gw`, the host network) need `box.negative_control_networks()`, and
a host runner that refuses (or fails) in the canary listener's thread is named in the error instead of lost in a thread traceback.
"""

import ast
import contextlib
import copy
import json
import os
from pathlib import Path
import threading
import unittest
from unittest import mock

from tools.dashboard import box, images
from tools.dashboard.images import CheckError
from tools.dashboard.tests import images_support as support
from tools.dashboard.tests import test_images
from tools.dashboard.tests import test_podman_guard as guard
from tools.dashboard.tests.images_support import ProbeHost

MARKERS = ('/run/.containerenv', '/.dockerenv')
REAL_HOST_ROOT = box.HOST_ROOT
REAL_EXISTS = os.path.exists
IMAGE_ID = guard.IMAGE_ID


@contextlib.contextmanager
def machine(inside):
    """What box.use_wrapper() sees: inside a distrobox (CONTAINER_ID set) or on a host without one (no CONTAINER_ID, no marker file).
    The real function decides; only what it looks at changes. The block also declares the machine to the probe host (`support.declared_machine`), which
    otherwise refuses a changed answer: a real class that sets CONTAINER_ID or the marker files on its own is not declared."""
    def exists(path):
        return False if str(path) in MARKERS else REAL_EXISTS(path)
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.dict(os.environ, {}))               # restored on exit, whatever the block did to it
        os.environ.pop('CONTAINER_ID', None)
        if inside:
            os.environ['CONTAINER_ID'] = 'devbox'
        if not inside:
            stack.enter_context(mock.patch.object(os.path, 'exists', exists))
        stack.enter_context(support.declared_machine(inside))
        yield


class RealProbesFollowTheMachine(guard.Base):
    """The real probes' host argv is the one box.host_command builds for the machine that runs them."""

    @contextlib.contextmanager
    def case(self, cls):
        """An instance of a test class with its own setUp run (what every test of the class gets before it runs); its cleanups run on exit."""
        name = next(n for n in dir(cls) if n.startswith('test_'))
        case = cls(name)
        case.setUp()                                # the class's own chain (RealPodmanBrowsersStubProbe has a setUp of its own)
        try:
            yield case
        finally:
            case.doCleanups()

    def test_the_machine_helper_says_what_it_should(self):
        with machine(False):
            self.assertFalse(box.use_wrapper())
        with machine(True):
            self.assertTrue(box.use_wrapper())

    def test_a_real_probe_does_not_pin_the_wrapper_or_the_host_root(self):
        for inside in (False, True):
            for cls in (test_images.RealPodmanProbe, test_images.RealPodmanBrowsersStubProbe):
                with self.subTest(inside=inside, cls=cls.__name__), machine(inside), self.case(cls):
                    self.assertIs(box.use_wrapper(), inside)
                    self.assertEqual(box.HOST_ROOT, REAL_HOST_ROOT)
                    self.assertEqual(box.host_command([box.PODMAN, 'ps']).argv[0], self.wrapper if inside else box.ENV_BIN)

    def test_the_stubbed_tests_still_pin_the_wrapper_and_a_scratch_host_root(self):
        with machine(False), self.case(test_images.LockReaderTests) as case:
            self.assertTrue(box.use_wrapper())
            self.assertEqual(box.HOST_ROOT, str(case.tmp / 'host-root'))

    def every_probe_call(self, host):
        """Every host call the real probes of test_images make, through the probe host and the functions of images.py the probes call (config_hash,
        mount_image, hash_mounted, entries_mounted, cat_mounted, unmount_image, pull_base, build_one with build_argv and a canary, inspect_id) and the
        argv functions of images_support. The fake host answers what each call needs; the guard judges every call first and each must pass."""
        top = Path(self.top)
        (top / 'canary').mkdir(exist_ok=True)
        (top / 'node').mkdir(exist_ok=True)
        lock = images.read_images_lock()
        steps = []

        def step(label, call, *args, **kwargs):
            with self.subTest(label):
                steps.append(label)
                return call(*args, **kwargs)
        self.answer(json.dumps(test_images.CONFIG) + '\n')
        step('config hash', images.config_hash, host, IMAGE_ID)
        self.answer(self.top + '\n')
        mount = step('mount', images.mount_image, host, IMAGE_ID)
        self.answer('0' * 64 + '\n')
        step('tree hash', images.hash_mounted, host, mount)
        self.answer('etc/passwd\n')
        step('entries', images.entries_mounted, host, mount)
        self.answer('')
        step('read a file of the image', images.cat_mounted, host, mount, images.UNOWNED_LIST)
        step('unmount', images.unmount_image, host, IMAGE_ID)
        step('pull of the base', images.pull_base, host, lock)
        step('canary listener', host.canary_listener, images.CANARY_LISTENER, [str(top / 'canary'), '30000', 'ab' * 16, '127.0.0.1', '5'], timeout=20)
        with open(self.iid, 'w') as stream:                                           # the build: the real build_one, its --iidfile and its tag
            stream.write(IMAGE_ID + '\n')
        self.answer(IMAGE_ID + '\n')
        images.SEEN_IMAGE_IDS.clear()
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)
        created = images.Created(host)
        step('build', images.build_one, 'userspace', host, context=top, containerfile=top / 'Containerfile', lock=lock, playwright_lock=None,
             created=created, canary=(30000, 'ab' * 16))
        name = box.probe_name('tamper')                                                  # the tamper probe: create (its ID), start, commit, rm by ID, rmi the commit
        container = host.create_container(support.tamper_create(name, IMAGE_ID, ['/usr/bin/touch', '/etc/ld.so.preload']), timeout=20)
        results = [('tamper start', host.raw_podman(['start', '--attach', container], timeout=20))]
        results.append(('tamper commit', host.raw_podman(['commit', container], timeout=20)))
        results.append(('tamper rm', host.raw_podman(['rm', '--force', container], timeout=20)))
        host.containers.remove(container)
        results.append(('rmi of the commit', host.podman(['rmi', IMAGE_ID], timeout=20)))
        name = box.probe_name('tampercfg')                                               # the config probe: create, commit with changes, rm by ID
        container = host.create_container(support.config_create(name, IMAGE_ID), timeout=20)
        results.append(('config commit', host.raw_podman(support.config_commit(container), timeout=20)))
        results.append(('config rm', host.raw_podman(['rm', '--force', container], timeout=20)))
        host.containers.remove(container)
        variant = box.probe_tag('variant')                                               # the libatomic probe: a build, a run, an rmi
        results.append(('variant build', host.podman(support.variant_build(variant, top / 'Containerfile', top), timeout=20)))
        results.append(('libatomic run', host.raw_podman([*support.libatomic_flags(str(top / 'node')), variant, 'node', '--version'], timeout=20)))
        results.append(('variant rmi', host.raw_podman(['rmi', variant], timeout=20)))
        for label, result in results:
            with self.subTest(label):
                self.assertEqual(result.status, 0, result.stderr)
        self.assertEqual(len(steps), 9)

    def test_every_host_call_of_the_real_probes_is_built_for_the_machine_and_passes_the_guard(self):
        for inside in (False, True):
            with self.subTest(inside=inside), machine(inside), self.case(test_images.RealPodmanProbe):
                with box.observe_spawns() as seen:
                    self.every_probe_call(ProbeHost())
                self.assertTrue(seen)
                for argv, _ in seen:
                    self.assertEqual(argv[0], self.wrapper if inside else box.ENV_BIN, argv[:3])
                    if not inside:
                        self.assertNotIn(box.HOST_DISPATCH, argv)

    def test_the_variant_build_is_the_argv_images_py_builds(self):
        """RF1-P3-1: the libatomic probe's build is images.build_argv (flags, label, every build arg), with the package set unlocked and no canary."""
        lock = copy.deepcopy(images.read_images_lock())
        lock['userspace']['package_set_sha256'] = images.UNLOCKED
        argv = support.variant_build('localhost/oc-dashboard-probe-' + 'a' * 32 + ':t', Path(self.top) / 'Containerfile', Path(self.top))
        self.assertEqual(argv, images.build_argv('userspace', containerfile=Path(self.top) / 'Containerfile', context=Path(self.top),
                                                 tag='localhost/oc-dashboard-probe-' + 'a' * 32 + ':t', lock=lock))
        for word in ('--no-hosts', '--http-proxy=false', f'--network={images.BUILD_NETWORK}', '--label', 'oc-dashboard-image=userspace',
                     'PACKAGE_SET_SHA256=unlocked'):
            self.assertIn(word, argv)

    def test_the_control_networks_need_the_fixture_and_the_probe_host_passes_them_inside_it(self):
        host = ProbeHost()
        build = ['build', '--pull=never', '--no-cache', '--tag', guard.BUILD_TAG, '--file', self.top + '/Containerfile', self.top]
        reach = support.plain_pasta_reachability(images.base_reference(), 31000)
        for network in ('pasta', 'pasta:--map-guest-addr,none,--map-gw', 'host'):
            with self.subTest(network=network):
                with self.assertRaisesRegex(box.PodmanRefused, 'none'):
                    host.podman([*build[:3], f'--network={network}', *build[3:]], timeout=20)
                with box.negative_control_networks():
                    self.assertEqual(host.podman([*build[:3], f'--network={network}', *build[3:]], timeout=20).status, 0)
        with self.assertRaisesRegex(box.PodmanRefused, 'none'):
            host.raw_podman(reach, timeout=20)
        with box.negative_control_networks():
            self.assertEqual(host.raw_podman(reach, timeout=20).status, 0)

    def test_the_two_control_probes_run_inside_the_fixture(self):
        """The probes that use a control network are skipped without OC_DASHBOARD_PODMAN=1, so the stubbed suite reads their source: the call
        that starts the box (a build of images.build, or the raw_podman run) is inside `with box.negative_control_networks()`."""
        tree = ast.parse(Path(test_images.__file__).read_text())
        wanted = {'test_negative_controls_the_canary_catches_a_box_that_reaches_the_host': 'build',
                  'test_the_canary_listener_is_reachable_from_a_plain_box_so_the_controls_are_not_blind': 'raw_podman'}
        found = {}
        for function in (node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in wanted):
            for block in (node for node in ast.walk(function) if isinstance(node, ast.With)):
                fixture = any(isinstance(item.context_expr, ast.Call) and isinstance(item.context_expr.func, ast.Attribute)
                              and item.context_expr.func.attr == 'negative_control_networks' for item in block.items)
                calls = {call.func.attr for call in ast.walk(block) if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)}
                if fixture and wanted[function.name] in calls:
                    found[function.name] = True
        self.assertEqual(sorted(found), sorted(wanted))


    def test_no_setup_of_a_real_class_names_the_wrapper_or_the_host_root(self):
        """The real classes' own setUp, setUpClass and tearDown names never mention `use_wrapper` or `HOST_ROOT` (a patch of either brings the run-1 bug
        back for that class); the run of each class's own setUp above catches a pin as well, this reads what no machine can show."""
        tree = ast.parse(Path(test_images.__file__).read_text())
        checked = []
        for node in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and any(isinstance(b, ast.Name) and b.id == 'RealBase' for b in n.bases)):
            checked.append(node.name)
            for function in (f for f in node.body if isinstance(f, ast.FunctionDef) and f.name in ('setUp', 'setUpClass', 'tearDown', 'tearDownClass')):
                text = ast.dump(function)
                self.assertNotIn('use_wrapper', text, (node.name, function.name))
                self.assertNotIn('HOST_ROOT', text, (node.name, function.name))
        self.assertEqual(sorted(checked), ['RealPodmanBrowsersStubProbe', 'RealPodmanProbe'])


class ACanaryListenerThatFails(test_images.Base):
    def test_a_refusal_in_the_listener_thread_is_named_and_leaves_no_thread_traceback(self):
        host = test_images.FakeHost(self.tmp)
        unhandled = []
        with mock.patch.object(threading, 'excepthook', unhandled.append):
            with self.assertRaisesRegex(CheckError, r'canary listener could not start: .*canary listener words are not'):
                with images.CanaryListener(host, self.tmp / 'canary-refused', address='not-an-address'):
                    pass
        self.assertEqual(unhandled, [])

    def test_any_other_failure_of_the_host_runner_is_named_too(self):
        class Broken:
            def canary_listener(self, code, words, *, timeout):
                raise OSError('the host runner broke')
        unhandled = []
        with mock.patch.object(threading, 'excepthook', unhandled.append):
            with self.assertRaisesRegex(CheckError, 'canary listener could not start: .*the host runner broke'):
                with images.CanaryListener(Broken(), self.tmp / 'canary-broken'):
                    pass
        self.assertEqual(unhandled, [])

    def test_a_failure_of_one_attempt_is_not_reported_for_the_next(self):
        """A taken port is retried; the failure of the attempt before is forgotten (here a first attempt that raised, then one that works)."""
        calls = []

        class Flaky(test_images.FakeHost):
            def canary_listener(self, code, words, *, timeout):
                calls.append(words)
                if len(calls) == 1:
                    (Path(words[0]) / 'error').write_text('cannot listen on 127.0.0.1:1: Address already in use')
                    raise OSError('first attempt')
                return super().canary_listener(code, words, timeout=timeout)
        with images.CanaryListener(Flaky(self.tmp), self.tmp / 'canary-flaky', address='127.0.0.1') as listener:
            self.assertEqual(listener.failure, None)
        self.assertEqual(len(calls), 2)


if __name__ == '__main__':
    unittest.main()
