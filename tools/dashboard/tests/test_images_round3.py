"""Fix round 3 for images.py (S1 re-review 2, RR2-P3-2): a build must prove it made its own image, not one an earlier build of the run made.

The guard accepts `podman tag ID TAG` for any ID the process built, so a tag that was moved onto an earlier build's image passes
`confirm_built_id`. In the browsers flow (two builds in one process, compared with each other) that would compare an image with itself.
`images.SEEN_IMAGE_IDS` holds every ID a build of this process confirmed; `build_one` refuses an ID it already holds. The coordinator decided
that the guard stays as it is and images.py does this.
"""

import os
from pathlib import Path
import unittest
from unittest import mock

from tools.dashboard import box, images
from tools.dashboard.tests.test_images import Base, FakeHost, build_image, userspace_files, userspace_lock
from tools.dashboard.tests import images_support as support
from tools.dashboard.tests import test_podman_guard as guard

D, E = 'd' * 64, 'e' * 64
CANARY = (1234, 'ab' * 8)


class Moved(FakeHost):
    """From the second build on, the build tag names the image of the first build (as if the tag had been moved)."""
    first = None

    def podman(self, args, **kwargs):
        result = super().podman(args, **kwargs)
        if args[0] == 'build':
            if self.first is None:
                self.first = result.stdout.decode().strip()
            else:
                self.tags[args[args.index('--tag') + 1]] = self.first
        return result


class ModelledGuardTests(Base):
    def setUp(self):
        super().setUp()
        images.SEEN_IMAGE_IDS.clear()
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.lock = userspace_lock()

    def one(self, host, created):
        context = self.tmp / 'context'
        context.mkdir(exist_ok=True)
        return images.build_one('userspace', host, context=context, containerfile=self.tmp / 'context.Containerfile', lock=self.lock,
                                playwright_lock=None, created=created, canary=CANARY)

    def test_two_builds_with_two_images_are_recorded_as_two(self):
        host = FakeHost(self.host_dir, specs=[userspace_files(), userspace_files()])
        created = images.Created(host)
        (first, _), (second, _) = self.one(host, created), self.one(host, created)
        self.assertNotEqual(first, second)
        self.assertEqual(created.ids, [first, second])
        self.assertEqual(images.SEEN_IMAGE_IDS, {first, second})

    def test_a_second_build_whose_tag_names_the_first_builds_image_is_refused(self):
        host = Moved(self.host_dir, specs=[userspace_files(), userspace_files()])
        created = images.Created(host)
        first, _tag = self.one(host, created)
        with self.assertRaisesRegex(images.CheckError, 'an earlier build of this run already made'):
            self.one(host, created)
        self.assertEqual(created.ids, [first])                            # the repeat is not recorded as a second image
        self.assertEqual(images.SEEN_IMAGE_IDS, {first})
        self.assertEqual(len(host.built), 2)                              # the second build did make an image, which is left for `podman rmi`

    def test_the_whole_flow_of_two_builds_fails_when_the_second_names_the_first_image_and_writes_no_record(self):
        host = Moved(self.host_dir, specs=[userspace_files(), userspace_files()])
        with self.assertRaisesRegex(images.CheckError, 'an earlier build of this run already made'):
            build_image('userspace', host=host, directory=self.directory, lock=self.lock, builds=2)
        self.assertFalse((self.directory / 'images.json').exists())

    def test_two_distinct_builds_in_the_whole_flow_succeed(self):
        host = FakeHost(self.host_dir, specs=[userspace_files(), userspace_files()])
        record = build_image('userspace', host=host, directory=self.directory, lock=self.lock, builds=2)
        self.assertIn(record['id'], host.built)
        self.assertEqual(len(host.built), 2)

    def test_a_build_the_guard_refused_is_not_remembered(self):
        class Foreign(FakeHost):
            def podman(self, args, **kwargs):
                result = super().podman(args, **kwargs)
                if args[0] == 'build':
                    self.tags[args[args.index('--tag') + 1]] = self.make_image({'foreign': 'not built by this process'})
                return result
        host = Foreign(self.host_dir, specs=[userspace_files()])
        with self.assertRaisesRegex(images.CheckError, 'not the image this build wrote to its --iidfile'):
            self.one(host, images.Created(host))
        self.assertEqual(images.SEEN_IMAGE_IDS, set())


class MountsConfTests(Base):
    """S2 -> S1 (fix round 3b): `podman build` applies the host's mounts.conf to RUN steps, so `images.build` asks `box.check_mounts_conf()` first."""

    def conf_home(self, text):
        directory = self.tmp / 'xdg' / 'containers'
        directory.mkdir(parents=True)
        (directory / 'mounts.conf').write_text(text)
        return mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.tmp / 'xdg')})          # the user's mounts.conf is one of the files Podman reads

    def test_a_mounts_conf_that_adds_a_mount_stops_the_build_before_any_podman_call(self):
        (self.tmp / 'host').mkdir()
        host = FakeHost(self.tmp / 'host', specs=[userspace_files()])
        with self.conf_home(f'{self.tmp}/leak:/run/secrets\n'), self.assertRaisesRegex(box.BoxError, 'mounts.conf'):
            build_image('userspace', host=host, directory=self.directory, lock=userspace_lock())
        self.assertEqual(host.calls, [])
        self.assertFalse((self.directory / 'images.json').exists())
        self.assertFalse((self.directory / 'build').exists(), "a build context was made before the check")

    def test_a_clean_mounts_conf_lets_the_build_go_on(self):
        host_dir = self.tmp / 'host'
        host_dir.mkdir()
        host = FakeHost(host_dir, specs=[userspace_files()])
        with self.conf_home('# nothing\n\n'):
            record = build_image('userspace', host=host, directory=self.directory, lock=userspace_lock())
        self.assertIn(record['id'], host.built)


class RealGuardTests(guard.Base):
    """The re-review's probe: through box.HostRunner and the real guard, build 2 writes E to its iidfile but its tag names D (build 1's image)."""

    def setUp(self):
        super().setUp()
        patch = support.none_network_build()          # a build on the pasta network is refused (no-network round, test_images_nonet); what is tested here is the repeated ID
        patch.start()
        self.addCleanup(patch.stop)
        images.SEEN_IMAGE_IDS.clear()
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)

    def run_build(self, iid_text, inspect_answer, name='abc'):
        persistent = box.default_persistent() + f'/build/image-{name}'
        os.makedirs(persistent + '/context', exist_ok=True)
        support.write_containerfile(persistent + '.Containerfile')          # the guard reads the file the build names: it is written first, as images.build does
        with open(self.iid, 'w') as stream:
            stream.write(iid_text + '\n')
        self.answer(inspect_answer + '\n')
        host = box.HostRunner()
        created = images.Created(host)
        return created, images.build_one('userspace', host, context=Path(persistent + '/context'), containerfile=Path(persistent + '.Containerfile'),
                                         lock=images.read_images_lock(), playwright_lock=None, created=created, canary=CANARY)

    def test_the_guard_alone_accepts_the_repeat_and_images_py_refuses_it(self):
        _created, (first, _tag) = self.run_build(D, D, 'one')
        self.assertEqual(first, D)
        with self.assertRaisesRegex(images.CheckError, 'an earlier build of this run already made'):
            self.run_build(E, D, 'two')                                   # the guard knows both D and E; only images.py can tell the tag is not build 2's
        self.assertEqual(box.registry_contents()['images'], frozenset({D, E}))
        self.assertEqual(images.SEEN_IMAGE_IDS, {D})

    def test_two_builds_with_two_ids_are_accepted(self):
        self.run_build(D, D, 'one')
        created, (second, _tag) = self.run_build(E, E, 'two')
        self.assertEqual(second, E)
        self.assertEqual(images.SEEN_IMAGE_IDS, {D, E})
        self.assertEqual(created.ids, [E])


if __name__ == '__main__':
    unittest.main()
