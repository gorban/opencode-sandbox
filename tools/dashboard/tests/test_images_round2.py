"""Fix round 2 for images.py (S1 re-review 1, RR1-P3-3): the image a build records is the one its own --iidfile named, not whatever its tag names later.

The host runner (box.py) reads the build's --iidfile itself, records that ID as made by this process and removes the file, so images.py asks the
runner whether the ID the tag names now is one of those: `podman tag ID TAG` of the build's own tag, which the guard allows only for an ID of this process.
Two tests prove it: one with the stand-in host of test_images (which models the guard's rule), one with the real guard and a fake Podman binary.
"""

import os
from pathlib import Path
import unittest

from tools.dashboard import box, images
from tools.dashboard.tests.test_images import Base, FakeHost, build_image, userspace_files, userspace_lock
from tools.dashboard.tests import images_support as support
from tools.dashboard.tests import test_podman_guard as guard

D, E = 'd' * 64, 'e' * 64


class ModelledGuardTests(Base):
    def setUp(self):
        super().setUp()
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.lock = userspace_lock()

    def test_a_tag_that_was_moved_to_another_image_fails_the_build_and_nothing_is_mounted(self):
        class Moved(FakeHost):
            def podman(self, args, **kwargs):
                result = super().podman(args, **kwargs)
                if args[0] == 'build':
                    self.tags[args[args.index('--tag') + 1]] = self.make_image({'foreign': 'not built by this process'})
                return result
        host = Moved(self.host_dir, specs=[userspace_files()])
        with self.assertRaisesRegex(images.CheckError, 'not the image this build wrote to its --iidfile'):
            build_image('userspace', host=host, directory=self.directory, lock=self.lock)
        self.assertEqual(host.mounted, [])
        self.assertFalse([call for call in host.calls if call[:2] == ['unshare', '/usr/bin/podman'] or call[0] == 'rmi'], host.calls)
        self.assertFalse((self.directory / 'images.json').exists())

    def test_the_image_of_a_normal_build_is_confirmed_and_recorded(self):
        host = FakeHost(self.host_dir, specs=[userspace_files()])
        record = build_image('userspace', host=host, directory=self.directory, lock=self.lock)
        self.assertIn(record['id'], host.built)
        build_tag = next(call[-1] for call in host.calls if call[0] == 'tag')
        self.assertRegex(build_tag, r'\Alocalhost/oc-dashboard-userspace:build-[0-9a-f]{12}\Z')


class RealGuardTests(guard.Base):
    """images.build_one through box.HostRunner and the real guard, with the fake Podman binary of the guard tests."""

    def setUp(self):
        super().setUp()
        patch = support.none_network_build()          # a build on the pasta network is refused (no-network round, test_images_nonet); what is tested here is the iidfile and the tag
        patch.start()
        self.addCleanup(patch.stop)
        images.SEEN_IMAGE_IDS.clear()                                    # the same IDs (D, E) are used by every test: a repeat is refused in one process (round 3)
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)

    def run_build(self, iid_text, inspect_answer):
        persistent = box.default_persistent() + '/build/image-abc'
        os.makedirs(persistent + '/context', exist_ok=True)
        support.write_containerfile(persistent + '.Containerfile')          # the guard reads the file the build names: it is written first, as images.build does
        with open(self.iid, 'w') as stream:
            stream.write(iid_text + '\n')
        self.answer(inspect_answer + '\n')
        host = box.HostRunner()
        created = images.Created(host)
        lock = images.read_images_lock()
        return created, images.build_one('userspace', host, context=Path(persistent + '/context'), containerfile=Path(persistent + '.Containerfile'),
                                         lock=lock, playwright_lock=None, created=created, canary=(1234, 'ab' * 8))

    def test_a_tag_that_names_the_iidfile_image_is_accepted(self):
        created, (identifier, tag) = self.run_build(D, D)
        self.assertEqual(identifier, D)
        self.assertEqual(created.ids, [D])
        self.assertIn(f'tag {D} {tag}', self.calls())

    def test_a_tag_that_names_another_image_is_refused_by_the_guard_and_reported(self):
        created = None
        with self.assertRaisesRegex(images.CheckError, 'not the image this build wrote to its --iidfile'):
            created, _ = self.run_build(D, E)
        self.assertNotIn(f'tag {E}', ' '.join(self.calls()))              # the refusal came before any process
        self.assertEqual(box.registry_contents()['images'], frozenset({D}))

    def test_a_build_with_no_iidfile_id_confirms_nothing(self):
        with self.assertRaisesRegex(images.CheckError, 'not the image this build wrote to its --iidfile'):
            self.run_build('not an id', D)


if __name__ == '__main__':
    unittest.main()
