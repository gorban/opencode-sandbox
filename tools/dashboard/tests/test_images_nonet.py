"""The no-network round (2026-12-01, operator decision) and the post-review round: image builds have no network until the egress relay lands (docs/prds/prd_l1.md).

The pasta network, which images.py used to give every build, has no outbound filter. box.py refuses every network but `--network=none` for a build, a run and a
create, with one message (`box.NETWORKED_REFUSAL`), and `box.py image build` refuses before it calls images.py. images.py no longer names the pasta network,
no longer pulls the base and no longer starts a canary listener in a build (the listener class is kept for the relay's canary): a direct caller of
`images.build` does nothing networked. A build it makes is `--network=none` and `--pull=never`.

This file holds what is true now. The real-Podman probes that build an image are skipped with a reason that names the relay. What still works keeps its
tests where they were: `verify`, the local record, the listener's `lost()` logic.
"""

import contextlib
import io
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import box, egress, images
from tools.dashboard.tests import images_support as support
from tools.dashboard.tests import test_images
from tools.dashboard.tests import test_podman_guard as guard
from tools.dashboard.tests.box_support import BoundedTestCase, Scratch
from tools.dashboard.tests.images_support import ProbeHost
from tools.dashboard.tests.test_images import FakeHost
from tools.dashboard.tests.test_images_run1fix import machine

PASTA_BUILD = '--network=pasta:--map-guest-addr,none'          # what images.py used to write for a build: a hand-built word now


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), mock.patch.object(sys, 'stderr', err):
        status = box.main(argv)
    return status, out.getvalue(), err.getvalue()


class ABuildOfImagesPyHasNoNetworkAndAPastaBuildIsRefused(guard.Base):
    def argv(self):
        persistent = box.default_persistent() + '/build/image-abc'
        os.makedirs(persistent + '/context', exist_ok=True)
        support.write_containerfile(persistent + '.Containerfile')          # the guard reads the file the build names
        return images.build_argv('userspace', containerfile=persistent + '.Containerfile', context=persistent + '/context', tag=guard.BUILD_TAG,
                                 iidfile=persistent + '.iid')

    def test_images_py_writes_the_one_network_there_is_and_has_nothing_of_the_pasta_build(self):
        words = self.argv()
        self.assertEqual([w for w in words if w.startswith('--network')], ['--network=none'])
        self.assertFalse([w for w in words if 'pasta' in w], 'no pasta word in a build argv')
        for name in ('BUILD_NETWORK', 'pull_base', 'listener_limit', 'EXAMINE_ALLOWANCE', 'LISTENER_MARGIN'):
            self.assertFalse(hasattr(images, name), name)
        for call in (lambda: images.build_args('userspace', canary=(1, 'ab' * 16)),):
            with self.assertRaises(TypeError):
                call()
        self.assertIn('docs/prds/prd_l1.md', box.NETWORKED_REFUSAL)
        self.assertIn('egress relay', box.NETWORKED_REFUSAL)
        self.assertIn('--network=none', box.NETWORKED_REFUSAL)

    def test_a_pasta_build_is_refused_by_the_builder_the_host_runner_and_the_probe_host_and_starts_nothing(self):
        words = [PASTA_BUILD if w == '--network=none' else w for w in self.argv()]
        self.assertIn(PASTA_BUILD, words)
        before = self.calls()
        with machine(False):
            for label, call in (('host_command', lambda: box.host_command([box.PODMAN, *words], wrapper=True)),
                                ('HostRunner', lambda: box.HostRunner().podman(words, timeout=10)),
                                ('ProbeHost', lambda: ProbeHost().podman(words, timeout=10))):
                with self.subTest(label), self.assertRaisesRegex(box.BoxError, 'egress relay'):
                    call()
        self.assertEqual(self.calls(), before, 'no process was started')

    def test_every_other_network_is_refused_for_a_build_too_with_the_same_text(self):
        for network in ('pasta', 'pasta:--map-guest-addr,none,--map-gw', 'host', 'bridge', 'slirp4netns'):
            words = ['build', '--pull=never', f'--network={network}', '--tag', guard.BUILD_TAG, '--file', self.top + '/Containerfile', self.top]
            with self.subTest(network), machine(False):
                for call in (lambda: box.HostRunner().podman(words, timeout=10), lambda: ProbeHost().podman(words, timeout=10)):
                    with self.assertRaisesRegex(box.BoxError, 'egress relay'):          # (the host runner's allowlist and the guard: BoxError and its subclass PodmanRefused)
                        call()

    def test_a_build_on_none_is_still_judged_and_accepted_by_both_hosts_and_carries_layers_false_once(self):
        words = self.argv()
        self.assertIn('--network=none', words)
        with open(self.iid, 'w') as stream:
            stream.write(guard.IMAGE_ID + '\n')
        self.answer('')
        with machine(False):
            self.assertEqual(box.HostRunner().podman(words, timeout=20).status, 0)
        self.assertEqual(self.calls()[-1].split(' ').count('--layers=false'), 1)
        self.assertIn(guard.IMAGE_ID, box.registry_contents()['images'])
        with open(self.iid, 'w') as stream:
            stream.write(guard.IMAGE_ID + '\n')
        with machine(False):
            self.assertEqual(ProbeHost().podman(words, timeout=20).status, 0)


class ADirectCallerOfImagesBuildDoesNothingNetworked(test_images.Base):
    """`images.build` itself: no pull of the base, no listener, no network word but `none` (the stand-in host records every call)."""

    def build(self, kind='userspace', **options):
        host = FakeHost(self.tmp, specs=[test_images.userspace_files()])
        record = test_images.build_image(kind, host=host, directory=self.directory, lock=test_images.userspace_lock(), **options)
        return host, record

    def test_a_build_pulls_nothing_and_starts_no_listener_and_has_no_network(self):
        host, record = self.build()
        self.assertIn(record['id'], host.built)
        self.assertNotIn('pull', [call[0] for call in host.calls], 'the base is never pulled')
        self.assertEqual(host.listener_runs, [], 'no listener was started')
        build = next(call for call in host.calls if call[0] == 'build')
        self.assertEqual([w for w in build if w.startswith('--network')], ['--network=none'])
        self.assertIn('--pull=never', build)
        self.assertEqual(list((self.directory / 'build').iterdir()), [], 'no listener directory, no context left')

    def test_the_old_keywords_of_the_networked_build_are_gone(self):
        with self.assertRaises(TypeError):
            images.build('userspace', host=FakeHost(self.tmp), directory=self.directory, canary_address='127.0.0.1')


class ImageBuildRefuses(BoundedTestCase):
    """`box.py image build KIND` routes builds exclusively through the confined Placement 4-D egress relay and build shim; `image verify` is not touched."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def test_image_build_opens_confined_relay_and_passes_recorded_build_egress(self):
        calls, relays = [], []

        class FakeRelay:
            def __init__(self, box_mod, step_name, session, *, with_build_shim=False):
                self.step_name = step_name
                self.with_build_shim = with_build_shim
                self.build_network_arg = '--network=ns:/run/user/1000/netns/netns-abc123'
                self.shim_port = 18080

            def __enter__(self):
                relays.append((self.step_name, self.with_build_shim))
                return self

            def __exit__(self, *exc):
                return False

        self.s.images.build = lambda kind, **kw: calls.append((kind, kw['egress'])) or {'id': 'x' * 64}
        with mock.patch.object(egress, 'RelaySession', FakeRelay), \
                mock.patch.object(box, 'check_install_tree', lambda *a, **kw: None):
            for kind in ('userspace', 'browsers'):
                with self.subTest(kind):
                    status, out, err = run_main(['image', 'build', kind])
                    self.assertEqual(status, 0, err)
                    self.assertIn(f'build {kind}: ok id={"x" * 64}', out)
        self.assertEqual(relays, [('image-build-userspace', True), ('image-build-browsers', True)])
        self.assertEqual([c[0] for c in calls], ['userspace', 'browsers'])
        for _, build_egress in calls:
            self.assertEqual(build_egress.network, '--network=ns:/run/user/1000/netns/netns-abc123')
            self.assertTrue(build_egress.canary)


class TheRealProbesThatBuildAreSkippedWithAReasonThatPointsToTheRelay(unittest.TestCase):
    def test_both_classes_are_skipped_and_say_why(self):
        for cls in (test_images.RealPodmanProbe, test_images.RealPodmanBrowsersStubProbe):
            with self.subTest(cls.__name__):
                self.assertTrue(getattr(cls, '__unittest_skip__', False))
                reason = cls.__unittest_skip_why__
                self.assertEqual(reason, support.REAL_PROBES_SKIPPED)
                self.assertIn('docs/prds/prd_l1.md', reason)
                self.assertIn('egress relay', reason)

    def test_nothing_that_still_works_is_skipped_by_it(self):
        """The skip is on the two classes that build an image, nothing else: the stubbed classes of test_images are not skipped."""
        for cls in (test_images.BuildTests, test_images.VerifyTests, test_images.LocalRecordTests, test_images.CanaryTests, test_images.BrowsersBuildTests):
            with self.subTest(cls.__name__):
                self.assertFalse(getattr(cls, '__unittest_skip__', False))


if __name__ == '__main__':
    unittest.main()
