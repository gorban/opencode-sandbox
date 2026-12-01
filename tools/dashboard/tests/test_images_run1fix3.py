"""Run-1 fix round 3 (re-review RF2-P3-1): a pin of `box.use_wrapper` or `box.HOST_ROOT` is caught where the probe host uses it.

Round 2 looked for a pin in the source (the four setUp/tearDown methods, literal names) and ran each real class's own `setUp`. A pin that sits
elsewhere still brings run 1's failure back (a wrapped argv on a host that has no wrapper) without any stubbed test noticing: a class decorator,
a helper `setUpClass` calls, a name put together at run time. Reading source for every spelling cannot be complete, so `ProbeHost` asks at the point of
use: every call (`podman`, `raw_podman`, `canary_listener`, `tree_hash`) first checks that `box.use_wrapper` is the function box.py defined (the
identity captured when images_support was imported) and that `box.HOST_ROOT` is `/run/host`, and raises `ProbeHostPatched` otherwise.

A check at the point of use only fires when a real class runs, which the stubbed suite never does. So `RealClassesDryRun` runs each real class's
whole lifecycle (`setUpClass`, then `setUp`, the test method with its decorators, the cleanups, `tearDownClass`) against the fake host of the guard
tests, on both machines, and fails when the probe host refuses or when either name is not box.py's own after any step. The answers the fake gives make
the probes fail on their assertions, which is of no interest here; what counts is that no step ran with a pin and that real calls were made. Nothing
here starts Podman.
"""

import contextlib
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import box, images
from tools.dashboard.tests import images_support as support
from tools.dashboard.tests import test_images
from tools.dashboard.tests import test_podman_guard as guard
from tools.dashboard.tests.images_support import ProbeHost, ProbeHostPatched
from tools.dashboard.tests.test_images_run1fix import machine

IMAGE_ID = guard.IMAGE_ID


class ProbeHostAsksAtThePointOfUse(guard.Base):
    def calls_of(self, host):
        top = self.top
        return {
            'podman': lambda: host.podman(['image', 'inspect', '--format', '{{.Id}}', IMAGE_ID], timeout=20),
            'raw_podman': lambda: host.raw_podman(['ps'], timeout=20),
            'canary_listener': lambda: host.canary_listener(images.CANARY_LISTENER, [top, '30000', 'ab' * 16, '127.0.0.1', '5'], timeout=20),
            'tree_hash': lambda: host.tree_hash('', top, timeout=20),
        }

    def test_every_call_works_while_nothing_is_patched(self):
        for inside in (False, True):
            with machine(inside):
                for name, call in self.calls_of(ProbeHost()).items():
                    with self.subTest(name, inside=inside):
                        self.assertEqual(call().status, 0)

    def test_every_call_refuses_while_use_wrapper_is_not_boxs_own(self):
        before = self.calls()
        for answer in (True, False):
            with mock.patch.object(box, 'use_wrapper', lambda environ=None, answer=answer: answer):
                for name, call in self.calls_of(ProbeHost()).items():
                    with self.subTest(name, answer=answer), self.assertRaisesRegex(ProbeHostPatched, 'box.use_wrapper is not box.py'):
                        call()
        self.assertEqual(self.calls(), before, 'a refused call started a process')

    def test_every_call_refuses_while_the_host_root_is_not_run_host(self):
        before = self.calls()
        with mock.patch.object(box, 'HOST_ROOT', self.top + '/host-root'):
            for name, call in self.calls_of(ProbeHost()).items():
                with self.subTest(name), self.assertRaisesRegex(ProbeHostPatched, 'box.HOST_ROOT is'):
                    call()
        self.assertEqual(self.calls(), before)

    def test_every_call_refuses_while_the_machines_answer_is_not_the_one_the_process_started_with(self):
        """RF3-P3-1: CONTAINER_ID and the marker files are what `use_wrapper` reads; changing them with no declaration changes the argv's shape."""
        markers = {'/run/.containerenv', '/.dockerenv'}
        with contextlib.ExitStack() as stack, box.observe_spawns() as spawned:
            stack.enter_context(mock.patch.object(support, 'STARTED_INSIDE', False))      # this process started on a host without a distrobox
            stack.enter_context(mock.patch.dict(os.environ, {}))
            os.environ.pop('CONTAINER_ID', None)
            real_exists = os.path.exists
            stack.enter_context(mock.patch.object(os.path, 'exists', lambda p: False if str(p) in markers else real_exists(p)))
            for name, call in self.calls_of(ProbeHost()).items():
                with self.subTest(f'host, nothing changed: {name}'):
                    self.assertEqual(call().status, 0)
            os.environ['CONTAINER_ID'] = 'devbox'                                       # (a) the variable
            for name, call in self.calls_of(ProbeHost()).items():
                with self.subTest(f'CONTAINER_ID: {name}'), self.assertRaisesRegex(ProbeHostPatched, 'box.use_wrapper\\(\\) says True but this machine is False'):
                    call()
            os.environ.pop('CONTAINER_ID')
            stack.enter_context(mock.patch.object(os.path, 'exists', lambda p: True if p == '/run/.containerenv' else real_exists(p)))      # (b) a marker file
            for name, call in self.calls_of(ProbeHost()).items():
                with self.subTest(f'marker file: {name}'), self.assertRaisesRegex(ProbeHostPatched, 'box.use_wrapper\\(\\) says True but this machine is False'):
                    call()
            # the other direction: started inside, the markers hidden
            stack.enter_context(mock.patch.object(support, 'STARTED_INSIDE', True))
            stack.enter_context(mock.patch.dict(os.environ, {}))
            os.environ['CONTAINER_ID'] = 'devbox'
            for name, call in self.calls_of(ProbeHost()).items():
                with self.subTest(f'inside, nothing changed: {name}'):
                    self.assertEqual(call().status, 0)
            os.environ.pop('CONTAINER_ID')
            real_exists = os.path.exists
            stack.enter_context(mock.patch.object(os.path, 'exists', lambda p: False if str(p) in markers else real_exists(p)))
            for name, call in self.calls_of(ProbeHost()).items():
                with self.subTest(f'inside, hidden: {name}'), self.assertRaisesRegex(ProbeHostPatched, 'box.use_wrapper\\(\\) says False but this machine is True'):
                    call()
        self.assertEqual(len(spawned), 8, 'only the two unchanged cases (four calls each) started a process; every changed one was refused first')

    def test_a_declared_machine_is_what_the_probe_host_expects(self):
        with machine(False):
            self.assertEqual(ProbeHost().raw_podman(['ps'], timeout=20).status, 0)
            with support.declared_machine(True), self.assertRaisesRegex(ProbeHostPatched, 'says False but this machine is True'):
                ProbeHost().raw_podman(['ps'], timeout=20)
        with machine(True):
            self.assertEqual(ProbeHost().raw_podman(['ps'], timeout=20).status, 0)

    def test_a_wrapper_that_copies_the_name_and_a_different_code_are_refused(self):
        """`functools.wraps` copies the name, the module and sets `__wrapped__`; an in-place change of the function's code keeps its identity. Neither is
        box.py's own function to the probe host, which compares the bytecode too. (The in-place change itself cannot be written here: the scan of
        test_podman_safety bans `__code__`; a different recorded text stands for it.)"""
        import functools
        wrapper = functools.wraps(box.use_wrapper)(lambda environ=None: True)
        with mock.patch.object(box, 'use_wrapper', wrapper), self.assertRaisesRegex(ProbeHostPatched, 'not box.py\'s own function'):
            ProbeHost().raw_podman(['ps'], timeout=20)
        self.assertEqual(support.disassembly(box.use_wrapper), support.REAL_USE_WRAPPER_TEXT)
        self.assertNotEqual(support.disassembly(lambda environ=None: True), support.REAL_USE_WRAPPER_TEXT)
        with mock.patch.object(support, 'REAL_USE_WRAPPER_TEXT', support.disassembly(lambda environ=None: True)), \
                self.assertRaisesRegex(ProbeHostPatched, 'not box.py\'s own function'):
            ProbeHost().raw_podman(['ps'], timeout=20)
        self.assertEqual(ProbeHost().raw_podman(['ps'], timeout=20).status, 0)

    def test_the_captured_function_is_the_one_box_py_defines(self):
        self.assertIs(support.REAL_USE_WRAPPER, box.use_wrapper)
        self.assertEqual((support.REAL_USE_WRAPPER.__module__, support.REAL_USE_WRAPPER.__qualname__), (box.__name__, 'use_wrapper'))
        self.assertEqual(support.REAL_HOST_ROOT, '/run/host')


class RealClassesDryRun(guard.Base):
    """The whole lifecycle of each real class, against the fake host. No step may run with a pin, and the probes must reach the host."""

    CLASSES = ('RealPodmanProbe', 'RealPodmanBrowsersStubProbe')

    def setUp(self):
        super().setUp()
        self.addCleanup(mock.patch.stopall)                          # a pin started with `.start()` and never stopped must not outlive the test
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(images.CanaryListener, 'START_WAIT', 0.3))
        self.stack.enter_context(mock.patch.object(images.CanaryListener, 'JOIN_WAIT', 0.3))
        self.seen = []

    def attempt(self, label, step):
        """One step of the lifecycle. Whatever it raises is noted (the fake's answers make the probes fail on their assertions); a refusal of the probe
        host, and a pin left behind, are failures."""
        try:
            step()
        except unittest.SkipTest:
            pass
        except Exception as exc:
            self.seen.append((label, exc))
            self.assertNotIsInstance(exc, ProbeHostPatched, f'{label}: {exc}')
        self.assertIs(box.use_wrapper, support.REAL_USE_WRAPPER, f'{label}: box.use_wrapper is pinned')
        self.assertEqual(box.HOST_ROOT, support.REAL_HOST_ROOT, f'{label}: box.HOST_ROOT is pinned')

    def run_class(self, cls):
        state = Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, str(state), True)
        defaults = {'host': ProbeHost(), 'state': state, 'created': [],
                    'record': {'id': IMAGE_ID, 'tree_hash': 'a' * 64, 'config_sha256': 'b' * 64,
                               'package_set_sha256': test_images.LOCK['userspace']['package_set_sha256'],
                               'inrelease': test_images.LOCK['userspace']['inrelease']}}
        self.attempt(f'{cls.__name__}.setUpClass', cls.setUpClass)
        added = [name for name in defaults if name not in vars(cls)]
        for name in added:
            setattr(cls, name, defaults[name])                       # what setUpClass would have left, for a class whose build failed against the fake
        try:
            for name in sorted(n for n in dir(cls) if n.startswith('test_')):
                case = cls(name)
                self.attempt(f'{cls.__name__}.setUp ({name})', case.setUp)
                self.attempt(f'{cls.__name__}.{name}', getattr(case, name))
                self.attempt(f'{cls.__name__}.cleanups ({name})', case.doCleanups)
            self.attempt(f'{cls.__name__}.tearDownClass', cls.tearDownClass)
        finally:
            for name in added:
                delattr(cls, name)
            made = vars(cls).get('state')                                # the scratch directory setUpClass made, when it got that far
            if made is not None:
                shutil.rmtree(str(made), ignore_errors=True)

    def test_no_step_of_a_real_class_runs_with_a_pin_and_the_probes_reach_the_host(self):
        for inside in (False, True):
            for name in self.CLASSES:
                before = len(self.calls())
                with self.subTest(inside=inside, cls=name), machine(inside), box.observe_spawns() as spawned:
                    self.run_class(getattr(test_images, name))
                    self.assertGreater(len(self.calls()), before, f'{name} made no host call: the dry run proved nothing')
                    self.assertTrue(spawned)
                    expected = self.wrapper if inside else box.ENV_BIN                # the first word of every command started, by machine
                    self.assertEqual({argv[0] for argv, _ in spawned}, {expected}, f'{name} on a machine {"with" if inside else "without"} a distrobox')

    def test_the_dry_run_sees_every_real_test(self):
        """The dry run covers every test method of both classes (a new real test is run too), skipped or not."""
        names = {cls: sorted(n for n in dir(getattr(test_images, cls)) if n.startswith('test_')) for cls in self.CLASSES}
        self.assertEqual({cls: len(v) for cls, v in names.items()}, {'RealPodmanProbe': 7, 'RealPodmanBrowsersStubProbe': 1})
        self.assertIn('test_two_builds_of_the_real_containerfile_give_equal_browser_trees', names['RealPodmanBrowsersStubProbe'])


if __name__ == '__main__':
    unittest.main()
