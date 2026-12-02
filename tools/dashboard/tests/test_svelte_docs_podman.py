"""Real-Podman probes for the refresh boxes. Skipped unless OC_DASHBOARD_PODMAN=1 (the pnpm probe, which needs the install box, is skipped always: no networked step runs until the egress relay lands, docs/prds/prd_l1.md). Every container runs with --rm and a
unique name (the argv builder's fixed flags) and nothing is pulled or built: the images are the Fedora and node:24-alpine
images already in local storage. The argv comes from box.py's `refresh-install` and `refresh-sync` steps; only the
trailing command (and, for the pnpm probe, the entrypoint and the network) is swapped, because the stock images carry
no pinned Node. The pnpm probe also needs OC_DASHBOARD_PNPM_DIR, a directory holding an extracted pnpm 11.5.3 package
(`bin/pnpm.mjs`); it never uses the network."""

import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

from tools.dashboard import box, svelte_docs as sd
from tools.dashboard.tests.box_support import Scratch as BoxScratch

ENABLED = os.environ.get('OC_DASHBOARD_PODMAN') == '1'
FEDORA = 'registry.fedoraproject.org/fedora:latest'
NODE_ALPINE = 'docker.io/library/node:24-alpine'
PNPM_DIR = os.environ.get('OC_DASHBOARD_PNPM_DIR', '')


def podman(*args, timeout=120):
    return box.run_command(box.host_command([box.PODMAN, *args]), timeout=timeout)


def image_id(name):
    status, out, _ = podman('image', 'inspect', '--format', '{{.Id}}', name)
    ident = out.decode().strip()
    return ident if status == 0 and box.IMAGE_ID.fullmatch(ident) else None


@unittest.skipUnless(ENABLED, 'set OC_DASHBOARD_PODMAN=1 for the real-Podman probes')
class Probe(unittest.TestCase):
    image_name = FEDORA

    @classmethod
    def setUpClass(cls):
        cls.image = image_id(cls.image_name)
        if cls.image is None:
            raise unittest.SkipTest('no local image ' + cls.image_name)

    def setUp(self):
        self.root = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))          # a directory the guard accepts as a mount source
        self.addCleanup(box.remove_scratch_tree, str(self.root))
        self.persistent = self.root / 'persist'
        self.persistent.mkdir(mode=0o700)
        self.node = self.persistent / 'installs' / 'node' / '26.13.1'
        self.node.mkdir(parents=True)
        # box.py takes the persistent directory from the password database; the probe points it at a scratch one
        patcher = mock.patch.object(box, 'default_persistent', lambda: str(self.persistent))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.session = box.Session.start(str(self.persistent))
        self.addCleanup(self.session.finish)
        self.scratch = pathlib.Path(box.new_scratch(self.session))
        self.name = self.session.name

    def args(self, kind):
        spec = sd.box_spec(kind, self.image, self.scratch, self.node, 'bin/pnpm.mjs')
        args = sd.box_argv(spec, self.node, str(self.persistent), self.session)
        assert args[0] == 'create'
        return ['run'] + args[1:]          # the probe runs the same argv attached; the real runner creates, inspects, starts

    def launch(self, args):
        return box.run_command(box.host_command([box.PODMAN, *args]), timeout=150)


class SyncBoxLayout(Probe):
    """The exact mount layout of the sync box (an overlay checkout, four read-only checkouts nested under it, one
    writable output directory nested under it, no network) behaves as the design says."""

    def setUp(self):
        super().setUp()
        dev = self.scratch / 'src' / 'svelte.dev' / 'apps' / 'svelte.dev'
        (dev / 'content' / 'docs').mkdir(parents=True)
        (dev / 'content' / 'docs' / 'committed.md').write_text('committed\n')
        for name in sd.REPO_LINK.values():
            (dev / 'repos' / name).mkdir(parents=True)
        for key in sd.REPO_LINK:
            (self.scratch / 'src' / key).mkdir(parents=True, exist_ok=True)
            (self.scratch / 'src' / key / 'doc.md').write_text('doc of %s\n' % key)
        (self.scratch / 'out').mkdir()
        (self.scratch / 'pnpm').mkdir()
        self.dev = dev

    def probe(self, script):
        args = self.args('sync')
        at = args.index(self.image)
        args[at + 1:] = ['/bin/bash', '-c', script]
        return self.launch(args)

    def test_overlay_readonly_output_and_no_network(self):
        script = '\n'.join([
            'set -u',
            'cd /work/svelte.dev/apps/svelte.dev',
            'test "$(cat repos/kit/doc.md)" = "doc of kit" || { echo repos-missing; exit 11; }',
            'if echo x > repos/kit/new.md 2>/dev/null; then echo ro-writable; exit 12; fi',
            'echo overlay > scripts-new.txt || { echo overlay-not-writable; exit 13; }',
            'echo out > content/docs/out.md || { echo out-not-writable; exit 14; }',
            'test -e content/docs/committed.md && { echo output-not-empty; exit 15; }',
            'if (exec 3<>/dev/tcp/1.1.1.1/53) 2>/dev/null; then echo network; exit 16; fi',
            'if echo x > /elsewhere 2>/dev/null; then echo rootfs-writable; exit 17; fi',
            'echo ok',
        ])
        status, out, err = self.probe(script)
        self.assertEqual(status, 0, (out + err)[-400:])
        self.assertTrue(out.decode().rstrip().endswith('ok'))
        # the overlay's write did not reach the host checkout; the output directory's did reach the host
        self.assertFalse((self.dev / 'scripts-new.txt').exists())
        self.assertEqual((self.scratch / 'out' / 'out.md').read_text(), 'out\n')
        self.assertFalse((self.scratch / 'src' / 'kit' / 'new.md').exists())
        self.assertTrue((self.dev / 'content' / 'docs' / 'committed.md').exists())

    def test_the_container_is_removed_after_the_run(self):
        self.probe('echo hi')
        status, out, _ = podman('ps', '-a', '-q', '--filter', 'name=' + self.name)
        self.assertEqual(out.decode().split(), [])


# The pnpm probe builds the install box's argv, the box with a network. box.py refuses that step (`refresh-install`) until the egress relay lands, so the
# probe cannot run, and setting OC_DASHBOARD_PODMAN=1 does not change that. TheInstallProbeIsRefused (below) pins the refusal and this reason.
PNPM_SKIP_REASON = ('the install box has a network and box.py refuses `refresh-install`: no networked step runs until the egress relay lands '
                    '(docs/prds/prd_l1.md); rewrite this probe for the relay')


@unittest.skip(PNPM_SKIP_REASON)
class PnpmFlags(Probe):
    """The install form is accepted by pnpm 11.5.3 and `--pm-on-fail=ignore` is the setting that turns its version
    management off: a project whose packageManager differs from the running pnpm starts only with it. The project has no
    dependencies and the box has no network, so nothing is fetched. (The run without the setting retries the registry
    for about 90 s before it fails.)"""
    image_name = NODE_ALPINE

    def setUp(self):
        super().setUp()
        self.project = self.scratch / 'src' / 'svelte.dev'
        self.project.mkdir(parents=True)
        (self.project / 'package.json').write_text(json.dumps({'name': 'x', 'version': '1.0.0', 'packageManager': 'pnpm@11.5.2'}))
        (self.project / 'pnpm-workspace.yaml').write_text('packages:\n  - apps/*\n')
        (self.project / 'pnpm-lock.yaml').write_text(
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\n"
            "importers:\n\n  .: {}\n")

    def run_install(self, drop=()):
        # the pnpm package is mounted from a copy below the scratch root, as in the real refresh
        import shutil
        shutil.copytree(PNPM_DIR, str(self.scratch / 'pnpm'), symlinks=False, dirs_exist_ok=True)
        args = self.args('install')
        command = [w for w in sd.install_command('bin/pnpm.mjs') if w not in drop]
        at = args.index(self.image)
        args[at:] = ['--entrypoint=/usr/local/bin/node', self.image, *command[1:]]      # the stock image's own node
        args = ['--network=none' if w.startswith('--network=') else w for w in args]    # nothing to fetch
        return self.launch(args)

    def test_the_install_form_runs_when_version_management_is_off(self):
        status, out, err = self.run_install()
        self.assertEqual(status, 0, (out + err)[-600:])

    def test_without_the_setting_a_differing_package_manager_does_not_start(self):
        status, out, err = self.run_install(drop=('--pm-on-fail=ignore',))
        self.assertNotEqual(status, 0, 'pnpm ran without --pm-on-fail=ignore; the setting would be unproven')


class TheInstallProbeIsRefused(unittest.TestCase):
    """Runs always, on box.py's recording fake Podman (never the real one, whatever OC_DASHBOARD_PODMAN says): the argv the pnpm probe
    needs is refused with the one message and no process starts, and the probe's skip reason names the plan and the relay."""

    def test_the_skip_reason_names_the_plan_and_the_relay_and_is_the_probes(self):
        self.assertIn('docs/prds/prd_l1.md', PNPM_SKIP_REASON)
        self.assertIn('egress relay', PNPM_SKIP_REASON)
        self.assertIn('refresh-install', PNPM_SKIP_REASON)
        self.assertTrue(PnpmFlags.__unittest_skip__)
        self.assertEqual(PnpmFlags.__unittest_skip_why__, PNPM_SKIP_REASON)

    def test_the_install_argv_is_refused_with_the_one_message_and_nothing_starts(self):
        with BoxScratch() as host:
            session = box.Session.start(host.base)
            scratch = pathlib.Path(box.new_scratch(session))
            spec = sd.box_spec('install', 'ab' * 32, scratch, host.node, 'bin/pnpm.mjs')
            with self.assertRaises(box.BoxError) as caught:
                sd.box_argv(spec, host.node, str(host.base), session)
            self.assertIn(box.NETWORKED_REFUSAL, str(caught.exception))
            self.assertIn('refresh-install', str(caught.exception))
            self.assertEqual((host.calls(), host.runs(), host.starts()), ([], [], []))
            session.finish()


if __name__ == '__main__':
    unittest.main()
