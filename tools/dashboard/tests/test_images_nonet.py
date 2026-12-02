"""The no-network round (2026-12-01, operator decision): the image builds are refused until the egress relay lands (docs/prds/prd_l1.md).

The pasta network, which images.py gives every build (`images.BUILD_NETWORK`, `pasta:--map-guest-addr,none`), has no outbound filter. box.py now refuses a build
on it in the one builder (`host_command`), in `HostRunner.podman` and in the guard, with one message (`box.NETWORKED_REFUSAL`), and `box.py image build` refuses
before it calls images.py. images.py is unchanged: it still names the pasta network (the relay PR changes it) and it is the host that refuses.

This file holds what is true now. Tests that went through the real guard with a pasta build now take `--network=none` from `support.none_network_build()`
(the iidfile, the tags, the flags and the repeated IDs are still judged by the guard; nothing about them is weaker). The real-Podman probes that build an image are
skipped with a reason that names the relay. What still works keeps its tests where they were: `verify`, the local record, the listener's `lost()` logic.
"""

import contextlib
import io
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import box, images
from tools.dashboard.tests import images_support as support
from tools.dashboard.tests import test_images
from tools.dashboard.tests import test_podman_guard as guard
from tools.dashboard.tests.box_support import BoundedTestCase, Scratch
from tools.dashboard.tests.images_support import ProbeHost
from tools.dashboard.tests.test_images import FakeHost
from tools.dashboard.tests.test_images_run1fix import machine

PASTA_BUILD = '--network=pasta:--map-guest-addr,none'
EXACT = 'refused: Podman guard: ' + box.NETWORKED_REFUSAL + ' (asked for: an image build on the build network)'


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), mock.patch.object(sys, 'stderr', err):
        status = box.main(argv)
    return status, out.getvalue(), err.getvalue()


class ThePastaBuildOfImagesPyIsRefused(guard.Base):
    def argv(self):
        persistent = box.default_persistent() + '/build/image-abc'
        os.makedirs(persistent + '/context', exist_ok=True)
        support.write_containerfile(persistent + '.Containerfile')          # the guard reads the file the build names
        return images.build_argv('userspace', containerfile=persistent + '.Containerfile', context=persistent + '/context', tag=guard.BUILD_TAG,
                                 canary=(1234, 'ab' * 8), iidfile=persistent + '.iid')

    def test_images_py_still_names_the_pasta_network_and_the_message_names_the_plan(self):
        self.assertEqual(images.BUILD_NETWORK, 'pasta:--map-guest-addr,none')
        self.assertIn(PASTA_BUILD, self.argv())
        self.assertIn('docs/prds/prd_l1.md', box.NETWORKED_REFUSAL)
        self.assertIn('egress relay', box.NETWORKED_REFUSAL)
        self.assertIn('--network=none', box.NETWORKED_REFUSAL)

    def test_the_builder_the_host_runner_and_the_probe_host_refuse_it_with_the_exact_message_and_start_nothing(self):
        build = self.argv()
        before = self.calls()
        with machine(False):
            for label, call in (('host_command', lambda: box.host_command([box.PODMAN, *build], wrapper=True)),
                                ('HostRunner', lambda: box.HostRunner().podman(build, timeout=10)),
                                ('ProbeHost', lambda: ProbeHost().podman(build, timeout=10))):
                with self.subTest(label):
                    with self.assertRaises(box.PodmanRefused) as caught:
                        call()
                    self.assertEqual(str(caught.exception), EXACT)
        self.assertEqual(self.calls(), before, 'no process was started')

    def test_build_one_stops_at_the_refusal_and_leaves_nothing_behind(self):
        persistent = box.default_persistent() + '/build/image-abc'
        Path(persistent + '/context').mkdir(parents=True, exist_ok=True)
        images.SEEN_IMAGE_IDS.clear()
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)
        before = self.calls()
        for host in (box.HostRunner(), ProbeHost()):
            created = images.Created(host)
            with self.subTest(type(host).__name__), machine(False), self.assertRaises(box.PodmanRefused) as caught:
                images.build_one('userspace', host, context=Path(persistent + '/context'), containerfile=Path(persistent + '.Containerfile'),
                                 lock=images.read_images_lock(), playwright_lock=None, created=created, canary=(1234, 'ab' * 8))
            self.assertEqual(str(caught.exception), EXACT)
            self.assertEqual(created.ids, [])
        self.assertEqual(images.SEEN_IMAGE_IDS, set())
        self.assertEqual(self.calls(), before)

    def test_every_other_network_is_refused_for_a_build_too_with_the_same_text(self):
        for network in ('pasta', 'pasta:--map-guest-addr,none,--map-gw', 'host', 'bridge', 'slirp4netns'):
            words = ['build', '--pull=never', f'--network={network}', '--tag', guard.BUILD_TAG, '--file', self.top + '/Containerfile', self.top]
            with self.subTest(network), machine(False):
                for call in (lambda: box.HostRunner().podman(words, timeout=10), lambda: ProbeHost().podman(words, timeout=10)):
                    with self.assertRaisesRegex(box.BoxError, 'egress relay'):          # (the host runner's allowlist and the guard: BoxError and its subclass PodmanRefused)
                        call()

    def test_a_build_on_none_is_still_judged_and_accepted_by_both_hosts_and_carries_layers_false_once(self):
        with support.none_network_build():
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
    """`images.build` asks box.py's own judgement of its build network before anything else (no-network round 2): with the pasta network a direct caller
    gets the refusal with no pull of the base, no listener, no directory and no context. (The stubbed tests of the build model take `none` from Base.)"""

    def refused(self, kind, **options):
        host = FakeHost(self.tmp, specs=[test_images.userspace_files()])
        with mock.patch.object(images, 'BUILD_NETWORK', 'pasta:--map-guest-addr,none'):
            with self.assertRaises(box.PodmanRefused) as caught:
                images.build(kind, host=host, **options)
        self.assertEqual(str(caught.exception), EXACT)
        self.assertEqual(host.calls, [], 'the base was not pulled and nothing else was asked of the host')
        self.assertEqual(host.listener_runs, [], 'no listener was started')
        return host

    def test_a_direct_caller_gets_the_refusal_before_anything_is_done(self):
        self.refused('userspace', directory=self.directory, lock=test_images.userspace_lock())
        self.assertEqual(list(self.directory.iterdir()), [], 'no context, no record, no listener directory')

    def test_the_browsers_build_refuses_before_it_reads_its_inputs(self):
        self.refused('browsers', directory=self.directory, modules=self.tmp / 'no-such-node_modules', initialize=True)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_a_build_on_none_goes_on_as_before(self):
        host = FakeHost(self.tmp, specs=[test_images.userspace_files()])
        record = test_images.build_image('userspace', host=host, directory=self.directory, lock=test_images.userspace_lock())
        self.assertIn(record['id'], host.built)


class ImageBuildRefuses(BoundedTestCase):
    """`box.py image build KIND` refuses before it calls images.py, for both kinds; `image verify` is not touched."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def test_image_build_refuses_for_both_kinds_and_never_calls_images_py_build(self):
        calls = []
        self.s.images.build = lambda kind, **kw: calls.append(kind) or {'id': 'x'}
        for kind in ('userspace', 'browsers'):
            with self.subTest(kind):
                status, out, err = run_main(['image', 'build', kind])
                self.assertEqual(status, 1)
                self.assertEqual(out, '')
                self.assertIn(box.NETWORKED_REFUSAL, err)
                self.assertIn(f'image build {kind}', err)
        self.assertEqual(calls, [])
        self.assertEqual(self.s.calls(), [], 'no process was started')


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
