"""Run-2 fix round (supervised real-Podman run 2, 2026-12-01): a probe removes everything it creates, and its tamper really tampers.

Run 2 ran the real userspace build for the first time. It showed three things in `test_images`:
1. The tamper probe ran `touch /etc/ld.so.preload` in a container whose root is read-only (the pinned containers.conf says `read_only = true`); the
   command failed, an assertion fired before the `rm`, and the exited container `oc-dashboard-tamper-<hex>` held the probe image, so `tearDownClass`'s
   unforced `rmi` could not remove it either (and its status was never looked at).
2. The build left 45 untagged intermediate images (podman commits one image per instruction unless `--layers=false`, and the final image that would
   remove them was the one that could not be removed).
3. The tamper itself never happened (the same read-only root).

Fixes in the test support (`ProbeHost`, the real probes of test_images): the tamper container was created with `--read-only=false`, started with `--attach`, committed, and removed by its exact ID on every path (the guard has since refused `--read-only=false`: the tamper is now a no-network build of a derived image, `FROM` the local image ID, and makes no container; the config probe keeps the container flow) (`create_container` keeps the ID, `remove_container`, `cleanup`); images are removed newest first and
a failed removal is named, not ignored; the probes build with `--layers=false`; a `setUpClass` that fails releases what it started. Nothing here starts
Podman: the real probe methods run against the fake host of the guard tests.
"""

import contextlib
import os
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import box, images
from tools.dashboard.tests import images_support as support
from tools.dashboard.tests import test_images
from tools.dashboard.tests import test_podman_guard as guard
from tools.dashboard.tests.images_support import ProbeHost
from tools.dashboard.tests.test_images_run1fix import machine

CONTAINER = "e" * 64
ProbeLeftovers = getattr(support, "ProbeLeftovers", AssertionError)          # (the before-copy of images_support has none: the tests then fail on their assertions)


class Scripted(ProbeHost):
    """The probe host with chosen commands failing (status 1, no process): the others go to the fake host through the guard."""

    def __init__(self, *failing):
        super().__init__()
        self.failing = set(failing)
        self.seen = []

    def raw_podman(self, args, *, timeout):
        self.seen.append(list(args))
        if args[0] in self.failing:
            return box.HostResult(1, b'', b'scripted failure')
        return super().raw_podman(args, timeout=timeout)


class TheTamperProbes(guard.Base):
    def probe(self, name, host):
        case = test_images.RealPodmanProbe(name)
        case.host, case.created = host, []
        case.record = {'id': guard.IMAGE_ID, 'config_sha256': 'a' * 64, 'tree_hash': 'b' * 64}
        case.state = Path(self.top)
        self.answer(CONTAINER + '\n')
        return case

    def log_of(self, verb):
        return [line for line in self.calls() if line.split(' ')[0] == verb]

    TAMPER = 'test_an_extra_ld_so_preload_changes_the_tree_hash_is_named_and_verification_refuses_the_image'

    def prepare_tamper(self, host):
        case = self.probe(self.TAMPER, host)
        with open(self.iid, 'w') as stream:                                  # what the fake build writes to the --iidfile
            stream.write(guard.IMAGE_ID + '\n')
        self.answer(guard.IMAGE_ID + '\n')                                   # and what `image inspect` of the tag says
        return case

    def test_the_tamper_is_a_no_network_no_pull_build_from_the_local_image_id_and_makes_no_container(self):
        host = Scripted()
        case = self.prepare_tamper(host)
        with machine(False):
            tampered = case.tamper()
        self.assertEqual(tampered, guard.IMAGE_ID)
        self.assertEqual(case.created, [guard.IMAGE_ID], 'the ID is recorded for removal')
        self.assertEqual([line.split(' ')[0] for line in self.calls()], ['build', 'image'], 'a build and the inspect of its tag: no container, no start, no commit')
        build = self.calls()[0].split(' ')
        for word in ('--pull=never', '--network=none', '--layers=false', '--no-cache', '--iidfile'):
            self.assertIn(word, build)
        self.assertEqual([w for w in build if w.startswith('--network')], ['--network=none'])
        self.assertNotIn('--read-only=false', build)
        self.assertRegex(build[build.index('--tag') + 1], r'\Alocalhost/oc-dashboard-probe-[0-9a-f]{32}-tamper:t\Z')
        containerfile = Path(build[build.index('--file') + 1])
        self.assertEqual(containerfile.read_text(), support.tamper_containerfile(guard.IMAGE_ID))
        self.assertEqual(containerfile.read_text(), f'FROM {guard.IMAGE_ID}\nRUN : > /etc/ld.so.preload\n')
        self.assertEqual(host.containers, [])

    def test_a_tamper_build_that_fails_leaves_nothing_to_remove(self):
        class FailingBuild(ProbeHost):
            def podman(self, args, *, timeout, stdin=None, cwd=None):
                if args[0] == 'build':
                    return box.HostResult(1, b'', b'the build failed')
                return super().podman(args, timeout=timeout, stdin=stdin, cwd=cwd)
        host = FailingBuild()
        case = self.prepare_tamper(host)
        before = self.calls()
        with machine(False), self.assertRaises(AssertionError):
            case.tamper()
        self.assertEqual(case.created, [], 'no ID was made, so none is recorded')
        self.assertEqual(self.calls(), before, 'no removal was asked for: nothing exists')
        self.assertEqual(host.containers, [])

    def test_the_guard_reads_the_tamper_containerfile_and_accepts_a_from_the_local_image_id(self):
        """The one build the guard sees: its Containerfile is read (a FROM that is a local image ID is admitted; a network or security option, anywhere, is not)."""
        host = ProbeHost()
        top = Path(self.top)
        containerfile = support.write_tamper_containerfile(top / 'Tamper.Containerfile', guard.IMAGE_ID)
        words = support.tamper_build(box.probe_tag('tamper'), containerfile, top, top / 'tamper.iid')
        with machine(False):
            self.assertEqual(host.podman(words, timeout=20).status, 0)
            containerfile.write_text(support.tamper_containerfile(guard.IMAGE_ID) + 'RUN --network=host : > /x\n')
            with self.assertRaisesRegex(box.BoxError, 'network'):
                host.podman(words, timeout=20)


    def test_the_config_probe_removes_its_container_by_id_on_every_path(self):
        for failing in (None, 'commit'):
            with self.subTest(failing):
                before = len(self.calls())
                host = Scripted(failing) if failing else Scripted()
                case = self.probe('test_a_changed_image_config_is_detected_by_the_config_hash', host)
                with machine(False), self.assertRaises(Exception):                    # the fake's answer is no image config: the test ends in an error
                    case.test_a_changed_image_config_is_detected_by_the_config_hash()
                removed = [line for line in self.calls()[before:] if line.startswith('rm ')]
                self.assertEqual(removed, [f'rm --force {CONTAINER}'])
                self.assertEqual(host.containers, [])


class TheTamperProbesTagMove(guard.Base):
    """The probe's check that `images.verify` refuses the tampered image moves a tag onto it: only a probe tag, and whatever happens the scratch directory and the
    tampered image (by its exact ID) are removed."""
    ORIGINAL, TAMPERED = 'a' * 64, 'f' * 64
    PROBE_TAG = 'localhost/oc-dashboard-probe-' + '1' * 32 + '-userspace:t'

    def record(self):
        values = images.lock_values('userspace')
        return {'id': self.ORIGINAL, 'tree_hash': 'b' * 64, 'config_sha256': 'c' * 64, 'snapshot': values['snapshot'],
                'package_set_sha256': values['package_set_sha256'], 'inrelease': values['inrelease']}

    def host(self, fail_restore=False):
        original = self.ORIGINAL

        class Host(Recording):
            def podman(self, args, *, timeout, stdin=None, cwd=None):
                self.order.append(list(args))
                return box.HostResult(1 if fail_restore and list(args[:2]) == ['tag', original] else 0, b'', b'tag failed' if fail_restore else b'')
        return Host()

    @staticmethod
    def refusing(_kind, **_kw):
        raise images.CheckError('The userspace image tree does not match images.json: etc/ld.so.preload')

    def run_helper(self, host, tag, created):
        return support.verification_refuses(host, self.record(), self.TAMPERED, ['x'], tag, created, verify=self.refusing)

    def test_only_a_probe_tag_is_ever_moved_a_production_or_other_tag_is_refused_before_tagging(self):
        for tag in ('localhost/oc-dashboard-userspace:local', 'localhost/oc-dashboard-browsers:local', 'docker.io/library/ubuntu:24.04', '',
                    'localhost/oc-dashboard-probe-xyz-userspace:t', self.PROBE_TAG + ' '):
            with self.subTest(tag=tag):
                host, before = self.host(), box.registry_contents()['scratch']
                with self.assertRaisesRegex(AssertionError, 'not the probe\'s own scratch tag'):
                    self.run_helper(host, tag, [self.TAMPERED])
                self.assertEqual(host.order, [], 'nothing was tagged, nothing was asked of the host')
                self.assertEqual(box.registry_contents()['scratch'], before, 'no scratch directory was made')

    def test_a_probe_tag_is_moved_verification_is_refused_the_tag_goes_back_and_the_scratch_directory_goes(self):
        host, before, created = self.host(), box.registry_contents()['scratch'], [self.TAMPERED]
        with machine(False):
            message = self.run_helper(host, self.PROBE_TAG, created)
        self.assertIn('etc/ld.so.preload', message)
        self.assertEqual(host.order, [['tag', self.TAMPERED, self.PROBE_TAG], ['tag', self.ORIGINAL, self.PROBE_TAG]])
        self.assertEqual(created, [self.TAMPERED], 'the image is still listed for the class cleanup')
        self.assertEqual(box.registry_contents()['scratch'], before)

    def test_a_failed_restore_still_removes_the_scratch_directory_and_the_tampered_image_by_its_exact_id(self):
        host, before, created = self.host(fail_restore=True), box.registry_contents()['scratch'], [self.ORIGINAL, self.TAMPERED]
        with machine(False), self.assertRaisesRegex(images.CheckError, 'podman tag back onto the verified image'):
            self.run_helper(host, self.PROBE_TAG, created)
        self.assertEqual(host.order, [['tag', self.TAMPERED, self.PROBE_TAG], ['tag', self.ORIGINAL, self.PROBE_TAG],
                                      ['rmi', self.PROBE_TAG], ['rmi', self.TAMPERED]], 'the probe tag first (the image has two names), then the image by its ID')
        self.assertEqual(created, [self.ORIGINAL], 'the removed image is not listed for removal again')
        self.assertEqual(box.registry_contents()['scratch'], before, 'the scratch directory was removed')

    def test_an_exception_raised_while_verifying_does_not_skip_the_restore_or_the_cleanup(self):
        def broken(_kind, **_kw):
            raise RuntimeError('verify blew up')
        host, before = self.host(), box.registry_contents()['scratch']
        with machine(False), self.assertRaisesRegex(RuntimeError, 'verify blew up'):
            support.verification_refuses(host, self.record(), self.TAMPERED, ['x'], self.PROBE_TAG, [self.TAMPERED], verify=broken)
        self.assertEqual(host.order[-1], ['tag', self.ORIGINAL, self.PROBE_TAG])
        self.assertEqual(box.registry_contents()['scratch'], before)


class Recording(ProbeHost):
    def __init__(self, failing=()):
        super().__init__()
        self.failing, self.order = set(failing), []

    def podman(self, args, *, timeout, stdin=None, cwd=None):
        self.order.append(list(args))
        return box.HostResult(1 if args[-1] in self.failing else 0, b'', b'')

    def raw_podman(self, args, *, timeout):
        self.order.append(list(args))
        return box.HostResult(1 if args[-1] in self.failing else 0, b'', b'')


class TheCleanup(unittest.TestCase):
    def test_containers_go_first_then_images_newest_first_each_by_its_exact_id_and_never_forced(self):
        host = Recording()
        host.containers = ['c' * 64, 'd' * 64]
        host.cleanup(['1' * 64, '2' * 64, '3' * 64])
        self.assertEqual(host.order, [['rm', '--force', 'c' * 64], ['rm', '--force', 'd' * 64],
                                      ['rmi', '3' * 64], ['rmi', '2' * 64], ['rmi', '1' * 64]])
        self.assertEqual(host.containers, [])

    def test_everything_is_tried_and_what_is_left_is_named(self):
        host = Recording(failing={'d' * 64, '2' * 64})
        host.containers = ['c' * 64, 'd' * 64]
        with self.assertRaises(ProbeLeftovers) as caught:
            host.cleanup(['1' * 64, '2' * 64, '3' * 64])
        self.assertEqual(len(host.order), 5, 'a failed removal does not stop the others')
        message = str(caught.exception)
        self.assertIn('container ' + 'd' * 64, message)
        self.assertIn('image ' + '2' * 64, message)
        self.assertNotIn('c' * 64, message)
        self.assertNotIn('3' * 64, message)
        self.assertEqual(host.containers, ['d' * 64], 'the container that could not be removed stays on the list')

    def test_a_refusal_on_one_item_does_not_stop_the_others_and_is_named(self):
        class Refusing(Recording):
            def remove_container(self, identifier):
                if identifier == 'c' * 64:
                    raise box.PodmanRefused('refused: Podman guard: not a container this process created', 1)
                return super().remove_container(identifier)

            def podman(self, args, *, timeout, stdin=None, cwd=None):
                if args[-1] == '2' * 64:
                    raise box.PodmanRefused('refused: Podman guard: image was not built by this process', 1)
                return super().podman(args, timeout=timeout, stdin=stdin, cwd=cwd)
        host = Refusing()
        host.containers = ['c' * 64, 'd' * 64]
        with self.assertRaises(ProbeLeftovers) as caught:
            host.cleanup(['1' * 64, '2' * 64, '3' * 64])
        message = str(caught.exception)
        self.assertIn('container ' + 'c' * 64, message)
        self.assertIn('PodmanRefused', message)
        self.assertIn('image ' + '2' * 64, message)
        self.assertNotIn('container ' + 'd' * 64, message)
        self.assertEqual([words[-1] for words in host.order], ['d' * 64, '3' * 64, '1' * 64], 'the others were still removed, newest image first')

    def test_nothing_in_the_words_removes_by_filter_or_all(self):
        host = Recording()
        host.containers = ['c' * 64]
        host.cleanup(['1' * 64])
        for words in host.order:
            self.assertFalse({'--all', '-a', '--filter', 'prune', '--force=all'} & set(words), words)
            self.assertRegex(words[-1], r'\A[0-9a-f]{64}\Z')


class TheBuildsCommitNoIntermediateImages(guard.Base):
    """Production and the probes build the same way: `images.build_argv` carries `--layers=false` (once), and the guard accepts that argv from both the
    production host runner (`box.HostRunner`, which allows only the flags images.py writes) and the probe host."""

    def argv(self, **options):
        persistent = box.default_persistent() + '/build/image-abc'
        os.makedirs(persistent + '/context', exist_ok=True)
        support.write_containerfile(persistent + '.Containerfile')          # the guard reads the file the build names
        return images.build_argv('userspace', containerfile=persistent + '.Containerfile', context=persistent + '/context', tag=guard.BUILD_TAG,
                                 iidfile=persistent + '.iid', **options)

    def test_the_build_argv_carries_layers_false_once_among_the_plain_flags(self):
        words = self.argv()
        self.assertEqual(words.count('--layers=false'), 1)
        self.assertEqual(words[:4], ['build', '--pull=never', '--no-cache', '--layers=false'])
        self.assertNotIn('--layers', words)

    def test_the_production_host_runner_accepts_it_through_the_real_guard(self):
        words = self.argv()
        with open(self.iid, 'w') as stream:
            stream.write(guard.IMAGE_ID + '\n')
        self.answer('')
        with machine(False):
            result = box.HostRunner().podman(words, timeout=20)                  # check_host_podman -> check_build_args, then host_command and the guard
        self.assertEqual(result.status, 0, result.stderr)
        self.assertEqual(self.calls()[-1].split(' ').count('--layers=false'), 1)
        self.assertIn(guard.IMAGE_ID, box.registry_contents()['images'])
        # the same flag in another spelling, or twice, is not what images.py writes
        for other in (['--layers'], ['--layers=true'], ['--layers='], ['--layers=false', '--layers=false']):
            with self.subTest(other), machine(False), self.assertRaises(box.BoxError):
                box.HostRunner().podman([words[0], *other, *words[1:]], timeout=20)

    def test_the_probes_builds_all_go_through_it(self):
        """images.build_one and the libatomic variant build, through the probe host: both carry the flag, once."""
        host = ProbeHost()
        top = Path(self.top)
        with open(self.iid, 'w') as stream:
            stream.write(guard.IMAGE_ID + '\n')
        self.answer(guard.IMAGE_ID + '\n')
        images.SEEN_IMAGE_IDS.clear()
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)
        with machine(False):
            images.build_one('userspace', host, context=top, containerfile=top / 'Containerfile', lock=images.read_images_lock(), playwright_lock=None,
                             created=images.Created(host))
            host.podman(support.variant_build(box.probe_tag('variant'), top / 'Containerfile', top), timeout=20)
        builds = [line for line in self.calls() if line.startswith('build ')]
        self.assertEqual(len(builds), 2)
        for line in builds:
            self.assertEqual(line.split(' ').count('--layers=false'), 1, line)

    def test_the_probe_host_adds_nothing_of_its_own_to_a_build(self):
        host = ProbeHost()
        build = ['build', '--pull=never', '--no-cache', '--network=none', '--tag', guard.BUILD_TAG, '--file', self.top + '/Containerfile', self.top]
        with machine(False):
            self.assertEqual(host.podman(build, timeout=20).status, 0)
        self.assertEqual(self.calls()[-1].split(' ')[:4], build[:3] + ['--network=none'])


class ASetUpClassThatFailsReleasesWhatItStarted(guard.Base):
    def test_the_tag_patch_and_the_scratch_directory_do_not_outlive_a_failed_build(self):
        cls = test_images.RealPodmanProbe
        original = images.tag_for
        self.addCleanup(mock.patch.stopall)
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(images.CanaryListener, 'START_WAIT', 0.3))
            stack.enter_context(mock.patch.object(images.CanaryListener, 'JOIN_WAIT', 0.3))
            stack.enter_context(machine(False))
            with self.assertRaises(Exception):                         # the fake host never starts a listener: the build fails
                cls.setUpClass()
            state = vars(cls).get('state')
            self.assertIs(images.tag_for, original, 'the probe tag patch was left in place')
            self.assertIsNotNone(state)
            self.assertFalse(os.path.exists(state), 'the scratch directory was left')
            for name in ('host', 'state', 'created', 'record', 'tag_patch'):
                if name in vars(cls):
                    delattr(cls, name)


if __name__ == '__main__':
    unittest.main()
