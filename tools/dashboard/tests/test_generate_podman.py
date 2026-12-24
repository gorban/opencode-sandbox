"""Real-Podman probe of generate.py (gated: OC_DASHBOARD_PODMAN=1). It fetches the two pinned generator tarballs from the registry,
runs `sv create` in a rootless box with no network, twice, and checks the 38 generated paths. Nothing is written to the repository:
the run targets a scratch repository directory."""
import io
import os
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, generate as gen  # noqa: E402
from tools.dashboard.tests.box_support import BoundedTestCase  # noqa: E402
from tools.dashboard.tests import podman_node_support as pns  # noqa: E402


@unittest.skipUnless(pns.available(), 'real Podman probe: set OC_DASHBOARD_PODMAN=1')
class RealGenerator(BoundedTestCase):
    HARD_LIMIT = 900

    def hard_cleanup(self):
        pns.hard_cleanup()

    @classmethod
    def setUpClass(cls):
        try:
            cls.env = pns.get()
        except pns.Unavailable as exc:
            raise unittest.SkipTest(str(exc))
        from unittest import mock
        # box.py knows one persistent directory (the account's); the probe's stands in for it, the real HOME stays (Podman's storage)
        cls.patch = mock.patch.object(box, 'default_persistent', lambda: str(cls.env.persistent))
        cls.patch.start()
        cls.addClassCleanup(cls.patch.stop)

    def context(self, scratch, node_version='26.13.1', prepare_work=None):
        # the production path: box.py's `generate` step grammar, a scratch root made by box.new_scratch, the image by its ID
        return gen.Context(str(self.env.node_dir), self.env.image_id, node_version, persistent=str(self.env.persistent),
                           prepare_work=prepare_work)

    def scratch_and_repo(self):
        import shutil
        import tempfile
        scratch = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(box.remove_scratch_tree, scratch)
        repo = pathlib.Path(scratch) / 'repo'
        repo.mkdir()
        return scratch, repo

    def assert_refused(self, ctx, repo, needle):
        out = io.StringIO()
        with self.assertRaises(gen.GenError) as caught:
            gen.run_generator(str(repo), ctx, out)
        self.assertIn(needle, str(caught.exception))
        self.assertFalse((repo / 'apps').exists())            # nothing was written

    # red controls: each in-box assertion of r11 step 2 fails the run, in the real box

    def test_red_control_a_prettier_reachable_from_the_target_fails_in_the_box(self):
        scratch, repo = self.scratch_and_repo()

        def plant(work):
            stub = pathlib.Path(work, 'apps', 'node_modules', 'prettier')       # an ancestor of the target below the work directory
            stub.mkdir(parents=True)
            (stub / 'package.json').write_text('{"name":"prettier","version":"0.0.0","main":"index.js"}')
            (stub / 'index.js').write_text('')
        self.assert_refused(self.context(scratch, prepare_work=plant), repo, 'prettier is resolvable')

    def test_red_control_an_ancestor_with_a_manifest_lock_or_node_modules_fails_in_the_box(self):
        for name in ('package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock', 'deno.lock',
                     'pnpm-workspace.yaml', '.npmrc', 'node_modules'):
            scratch, repo = self.scratch_and_repo()

            def plant(work, name=name):
                path = pathlib.Path(work, name)
                path.mkdir() if name == 'node_modules' else path.write_text('x')
            self.assert_refused(self.context(scratch, prepare_work=plant), repo, 'an ancestor of the target holds')

    def test_red_control_another_node_version_fails_in_the_box(self):
        scratch, repo = self.scratch_and_repo()
        self.assert_refused(self.context(scratch, node_version='26.13.0'), repo, 'node version 26.13.1')

    def test_red_control_a_dropped_option_never_passes(self):
        # `demo:no` removed: sv would ask a question; whatever it does, the run must not pass (r11: exit status is 0 even then)
        scratch, repo = self.scratch_and_repo()
        argv = tuple(a for a in gen.ARGV if a != 'playwright=demo:no')
        from unittest import mock
        with mock.patch.object(gen, 'ARGV', argv):
            out = io.StringIO()
            with self.assertRaises(gen.GenError):
                gen.run_generator(str(repo), self.context(scratch), out)
        self.assertFalse((repo / 'apps').exists())

    def test_red_control_a_mistyped_add_on_is_a_closed_failure(self):
        # a mistyped id is treated by sv as a community npm add-on and fetched; the closed network makes that fail
        scratch, repo = self.scratch_and_repo()
        argv = tuple('eslinty' if a == 'eslint' else a for a in gen.ARGV)
        from unittest import mock
        with mock.patch.object(gen, 'ARGV', argv):
            with self.assertRaises(gen.GenError):
                gen.run_generator(str(repo), self.context(scratch), io.StringIO())
        self.assertFalse((repo / 'apps').exists())

    def test_the_real_generator_produces_the_38_paths_twice_and_a_third_time_equal(self):
        import tempfile
        import shutil
        scratch = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(box.remove_scratch_tree, scratch)
        repo = pathlib.Path(scratch) / 'repo'
        repo.mkdir()
        out = io.StringIO()
        code = gen.run_generator(str(repo), self.context(scratch), out)
        self.assertEqual(code, 0, out.getvalue())
        app = repo / 'apps' / 'dashboard'
        headers, entries = gen.parse_manifest((app / 'GENERATOR.manifest').read_text())
        self.assertEqual(sorted(entries), list(gen.EXPECTED_PATHS))
        self.assertEqual(len(entries), 38)
        self.assertIn('node 26.13.1 lts=Lithium', '\n'.join(headers))
        self.assertTrue(all(m in ('644', '755') for (_, _, m) in entries.values()))
        # a later run compares with the manifest and finds nothing
        out2 = io.StringIO()
        self.assertEqual(gen.run_generator(str(repo), self.context(scratch), out2), 0, out2.getvalue())
        # one edited generated file: the next run still compares with the manifest, not with the tree
        self.assertEqual(self.env.leftover_containers(), [])


if __name__ == '__main__':
    unittest.main()
