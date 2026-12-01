"""box.py fix round 2 (resumed 2026-11-30): the closed command forms of the networked steps (R1-P2-3, S6's pnpm entry point), the allowlist
of `podman build` (R1-P3-1), the canary listener of the host runner (S1), and the hard bound that cleans up real resources first
(R1-P3-6). Every test here runs on the fake host only; nothing starts real Podman."""

import contextlib
import copy
import hashlib
import io
import os
import signal
import sys
import threading
import time
import tomllib
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests import box_support as support
from tools.dashboard.tests.box_support import BoundedTestCase
from tools.dashboard.tests.box_support import IMAGE, Scratch
from tools.dashboard.tests import test_box_steps
from tools.dashboard.tests.box_support import mcp_spec
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_hardening import NOEXEC_WRAPPER, wait_dead
from tools.dashboard.tests.test_box_launch import start_mcp_cli
from tools.dashboard.tests.test_box_steps import NPM_INSTALL, PNPM_INSTALL, StepCase

NPM = '/opt/node/bin/npm'
NODE = '/opt/node/bin/node'
NPM_CI = [NPM, 'ci', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund']


class NetworkedNpmForms(StepCase):
    """R1-P2-3: `resolve` is npm only, with the subcommands r11 names and --ignore-scripts wherever it applies. Nothing else runs with the
    network on and a writable scratch that the host later publishes."""

    def accepted(self, command):
        box.check_command('resolve', tuple(command))

    def rejected(self, command):
        with self.subTest(command=command):
            refused(self, box.check_command, 'resolve', tuple(command))

    def test_the_forms_r11_names_are_accepted(self):
        for command in (NPM_INSTALL,
                        [*NPM_INSTALL, '--min-release-age-exclude=@sveltejs/mcp', '--min-release-age-exclude=left-pad'],
                        [*NPM_INSTALL, '--engine-strict=false'],
                        NPM_CI,
                        [NPM, 'audit', 'signatures', '--workspaces=false'],
                        [NPM, 'ls', '--all', '--package-lock-only', '--workspaces=false'],
                        [NPM, 'ls', '--all', '--package-lock-only', '--workspaces=false', '--engine-strict=false'],
                        [NPM, 'config', 'ls']):
            with self.subTest(command=command):
                self.accepted(command)

    def test_a_node_script_and_every_npm_subcommand_that_runs_code_are_refused(self):
        for command in ([NODE, '/work/w/evil.js'], [NODE], [NPM, 'exec', '--', 'some-bin'], [NPM, 'x', 'pkg'], [NPM, 'run', 'postinstall'],
                        [NPM, 'run-script', 'build'], [NPM, 'start'], [NPM, 'test'], [NPM, 'rebuild'], [NPM, 'explore', 'x'],
                        [NPM, 'init', 'x'], [NPM, 'publish'], [NPM, 'pack'], [NPM, 'dlx', 'x'], ['/opt/node/bin/npx', 'x'],
                        ['/opt/node/bin/corepack', 'enable'], ['/bin/sh', '-c', 'npm install'], [NPM], [NPM, 'config', 'set', 'x', 'y'],
                        [NPM, 'config', 'ls', '-l'], [NPM, 'audit'], [NPM, 'audit', 'fix', '--workspaces=false'],
                        [NPM, 'audit', 'signatures', '--workspaces=false', '--audit-level=low'], [NPM, 'ci', 'x']):
            self.rejected(command)

    def test_scripts_cannot_be_turned_back_on_or_the_configuration_changed_by_a_flag(self):
        for extra in (['--ignore-scripts=false'], ['--foreground-scripts'], ['--script-shell=/bin/sh'], ['--userconfig=/x'],
                      ['--globalconfig=/x'], ['--registry=https://example.invalid/'], ['--prefix=/'], ['--cache=/x'], ['--ignore-scripts'],
                      ['--workspaces=false'], ['--package-lock-only'], ['--legacy-peer-deps'], ['--force'], ['--unsafe-perm']):
            self.rejected([*NPM_INSTALL, *extra])
        for command in ([NPM, 'install', '--package-lock-only', '--workspaces=false', '--no-audit', '--no-fund', '--before=2026-11-25'],
                        [NPM, 'ci', '--workspaces=false', '--no-audit', '--no-fund'],
                        [NPM, 'ci', '--workspaces=false', '--ignore-scripts', '--no-audit'],
                        [NPM, 'ci', '--ignore-scripts', '--no-audit', '--no-fund'],
                        [NPM, 'install', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund', '--before=2026-11-25'],
                        [*NPM_CI, '--before=2026-11-25T00:00:00Z'], [*NPM_CI, '--min-release-age-exclude=left-pad'],
                        [*NPM_CI, '--engine-strict=false']):
            self.rejected(command)

    def test_the_cooldown_date_and_the_exclusions_are_exact(self):
        without_before = [w for w in NPM_INSTALL if not w.startswith('--before=')]
        for command in (without_before, [*without_before, '--before=yesterday'], [*without_before, '--before=2026-11-25T00:00:00'],
                        [*without_before, '--before=2026-11-25', '--before=2026-11-26'],
                        [*NPM_INSTALL, '--min-release-age-exclude=../x'], [*NPM_INSTALL, '--min-release-age-exclude=A'],
                        [*NPM_INSTALL, '--min-release-age-exclude=a', '--min-release-age-exclude=a'],
                        [*NPM_INSTALL, '--min-release-age-exclude=a b'], [*NPM_INSTALL, '--min-release-age-exclude=']):
            self.rejected(command)

    def test_a_flag_given_twice_is_refused(self):
        for word in ('--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund', '--package-lock-only'):
            self.rejected([*NPM_INSTALL, word])
        self.rejected([*NPM_INSTALL, '--engine-strict=false', '--engine-strict=false'])

    def test_a_caller_cannot_set_npm_config_in_the_environment(self):
        root = self.scratch_root()
        work = os.path.join(root, 'w')
        os.mkdir(work, 0o700)
        mounts = [self.node(), box.Mount(work, '/work', 'rw,Z')]
        self.build('resolve', mounts, NPM_INSTALL)
        for name, value in (('npm_config_ignore_scripts', 'false'), ('npm_config_ignore_scripts', 'true'), ('npm_config_registry', 'http://x/'),
                            ('NODE_OPTIONS', '--require=/x')):
            with self.subTest(name=name, value=value):
                refused(self, box.build_run_args, box.RunSpec('resolve', IMAGE, tuple(NPM_INSTALL), tuple(mounts), env=((name, value),)),
                        **self.ctx)

    def test_the_form_is_judged_on_the_way_through_the_builder_too(self):
        root = self.scratch_root()
        work = os.path.join(root, 'w')
        os.mkdir(work, 0o700)
        mounts = [self.node(), box.Mount(work, '/work', 'rw,Z')]
        for command in ([NODE, '/work/w/evil.js'], [NPM, 'exec', '--', 'some-bin'], [NPM, 'run', 'postinstall'],
                        [NPM, 'install', '--package-lock-only', '--workspaces=false', '--no-audit', '--no-fund', '--before=2026-11-25']):
            with self.subTest(command=command):
                refused(self, self.build, 'resolve', mounts, command)


class PnpmEntryPoint(StepCase):
    """R1-P2-3, S6's request and R2-P2-1: `refresh-install` runs exactly the one pnpm command line of Appendix C.2, and its entry point is
    exactly the package's own `/opt/pnpm/bin/pnpm.mjs`: not `pnpx`/`pnx` (`pnpm dlx`), not `dist/`, not any other shape."""

    def install(self, entry='/opt/pnpm/bin/pnpm.mjs', **changes):
        words = list(PNPM_INSTALL)
        words[1] = entry
        return [changes.get(w, w) for w in words] if changes else words

    def test_the_real_entry_point_is_accepted(self):
        box.check_command('refresh-install', tuple(self.install('/opt/pnpm/bin/pnpm.mjs')))
        self.assertEqual(box.PNPM_ENTRY, '/opt/pnpm/bin/pnpm.mjs')

    def test_no_other_entry_point_is_accepted(self):
        for entry in ('/opt/pnpm/bin/pnpx.mjs', '/opt/pnpm/bin/pnpx.cjs', '/opt/pnpm/bin/pnx.mjs', '/opt/pnpm/bin/pn.mjs',
                      '/opt/pnpm/dist/pnpm.mjs', '/opt/pnpm/dist/worker.js', '/opt/pnpm/node_modules/x', '/opt/pnpm/bin/pnpm.cjs',
                      '/opt/pnpm/pnpm.cjs', '/opt/pnpm/pnpm.mjs', '/opt/pnpm/bin/pnpm-11.5.3.cjs', '/opt/pnpm/a_b/c.d',
                      '/opt/pnpm/bin/pnpm.mjs.', '/opt/pnpm/bin/pnpm.mjs\n', '/opt/pnpm/BIN/PNPM.MJS', '/opt/pnpm/bin/pnpm.mjs/x',
                      '/opt/pnpm/../x', '/opt/pnpm/bin/../x.mjs', '/opt/pnpm/a/b/c.mjs', '/opt/pnpm/.hidden', '/opt/pnpm/bin/.hidden',
                      '/opt/pnpm/bin/', '/opt/pnpm/', '/opt/pnpm', '/opt/pnpm//x', '/opt/pnpm/bin//pnpm.mjs', '/opt/pnpm/-x', '/opt/pnpm/bin/-x',
                      '/opt/pnpm/a b', '/opt/pnpm/x\n', '/opt/x/pnpm.cjs', '/opt/node/bin/npm', 'pnpm.cjs', '/work/svelte.dev/x.mjs', '/opt/pnpmx/y',
                      '/opt/pnpm/..', '/opt/pnpm/bin/..', '/opt/pnpm/./bin/pnpm.mjs', '/opt//pnpm/bin/pnpm.mjs', '/opt/pnpm/bin/pnpm.mjs '):
            with self.subTest(entry=entry):
                refused(self, box.check_command, 'refresh-install', tuple(self.install(entry)))

    def test_the_rest_of_the_line_is_exact(self):
        good = self.install('/opt/pnpm/bin/pnpm.mjs')
        for command in ([NODE, *good[1:3]], [*good, 'extra'], [*good, '--filter', 'x'], [*good[:2], 'dlx', 'x'], [*good[:2], 'exec', 'x'],
                        [*good[:2], 'run', 'x'], [*good[:2], 'add', 'x'], [*good[:2], 'install'],
                        [w for w in good if w != '--ignore-scripts'], [w for w in good if w != '--ignore-pnpmfile'],
                        [w for w in good if w != '--frozen-lockfile'], [w for w in good if w != '--pm-on-fail=ignore'],
                        [w for w in good if not w.startswith('--store-dir')],
                        ['--dir=/work/x' if w == '--dir' else w for w in good], ['/elsewhere' if w == '/work/svelte.dev' else w for w in good],
                        ['--store-dir=/tmp/x' if w.startswith('--store-dir') else w for w in good],
                        ['/opt/node/bin/npm' if w == NODE else w for w in good], ['/usr/bin/node' if w == NODE else w for w in good],
                        [*good[:2], *reversed(good[2:])], ['--ignore-scripts=false' if w == '--ignore-scripts' else w for w in good]):
            with self.subTest(command=command):
                refused(self, box.check_command, 'refresh-install', tuple(command))

    def test_the_builder_takes_the_entry_with_the_step_mounts(self):
        root = self.scratch_root()
        pnpm, svelte_dev = os.path.join(root, 'pnpm'), os.path.join(root, 'svelte.dev')
        for directory in (pnpm, svelte_dev):
            os.mkdir(directory, 0o700)
        mounts = [self.node(), box.Mount(pnpm, '/opt/pnpm', 'ro,Z'), box.Mount(svelte_dev, box.WORK_SVELTE_DEV, 'rw,Z')]
        args = self.build('refresh-install', mounts, self.install('/opt/pnpm/bin/pnpm.mjs'))
        self.assertIn('/opt/pnpm/bin/pnpm.mjs', args)
        self.assertIn(box.NETWORK_PASTA, args)
        refused(self, self.build, 'refresh-install', mounts, self.install('/opt/pnpm/bin/../../x'))
        refused(self, self.build, 'refresh-install', mounts, self.install('/opt/pnpm/bin/pnpx.mjs'))
        refused(self, self.build, 'refresh-install', mounts, self.install('/opt/pnpm/pnpm.cjs'))


VALID_BUILD = ['build', '--pull=never', '--no-cache', '--no-hosts', '--http-proxy=false', '--network=none',
               '--label', 'oc-dashboard-image=userspace', '--tag', 'localhost/oc-dashboard-userspace:build-aaaaaaaaaaaa',
               '--file', '/tmp/oc-box-scratch-x/Containerfile', '--iidfile', '/tmp/oc-box-scratch-x/iid',
               '--build-arg', 'SNAPSHOT=20260101T000000Z', '--build-arg', 'PACKAGE_SET_SHA256=' + 'ab' * 32,
               '/tmp/oc-box-scratch-x/context']


class BuildAllowlist(BoundedTestCase):
    """R1-P3-1: the host runner's `build` takes exactly the flags images.build_argv writes; a blocklist missed `--net=host` (Podman's alias),
    `--build-context`, `--output` and `-o`."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.host = box.HostRunner()

    def with_flags(self, *flags):
        return [VALID_BUILD[0], *flags, *VALID_BUILD[1:]]

    def test_the_shape_images_py_writes_is_accepted(self):
        box.check_build_args(VALID_BUILD)
        box.check_build_args([w.replace('--network=none', '--network=pasta:--map-guest-addr,none') for w in VALID_BUILD])

    def test_the_network_aliases_and_the_other_ways_to_reach_the_host_are_refused(self):
        for flags in (['--net=host'], ['--net', 'host'], ['--network=host'], ['--network', 'host'], ['--net=none'], ['--network=pasta'],
                      ['--network=slirp4netns'], ['--network=container:x'], ['--network=bridge'], ['--dns=1.1.1.1'], ['--add-host=a:1.2.3.4'],
                      ['--build-context', 'k=/home/user/.ssh'], ['--build-context=k=/x'], ['--output', 'type=local,dest=/home/user/.local/bin'],
                      ['-o', '/home/user/x'], ['--output=type=tar'], ['--secret=id=x,src=/x'], ['--ssh=default'], ['-v', '/:/h'],
                      ['--volume=/:/h'], ['--mount=type=bind,src=/,dst=/h'], ['--cap-add=all'], ['--device=/dev/fuse'], ['--security-opt', 'seccomp=unconfined'],
                      ['--userns=host'], ['--ipc=host'], ['--pid=host'], ['--isolation=chroot'], ['--ulimit=nofile=1'], ['--cache-from', 'x'],
                      ['--cache-to', 'x'], ['--ignorefile', '/etc/passwd'], ['--cgroup-parent=/x'], ['--platform=linux/arm64'], ['--squash'],
                      ['--pull=always'], ['--pull', 'always'], ['--target=x'], ['--env=A=1'], ['--annotation=a=b'], ['--arch=arm64'],
                      ['-t', 'localhost/oc-dashboard-userspace:local'], ['--format=docker'], ['--layers'], ['--runtime-flag=x']):
            with self.subTest(flags=flags):
                refused(self, box.check_build_args, self.with_flags(*flags))
                self.assertEqual(self.s.calls(), [])

    def test_every_flag_is_given_once_and_has_its_one_form(self):
        for mutated in ([w for w in VALID_BUILD if w != '--pull=never'], [w for w in VALID_BUILD if w != '--network=none'],
                        VALID_BUILD[:8] + VALID_BUILD[10:], VALID_BUILD[:10] + VALID_BUILD[12:],             # no --tag, no --file
                        [*VALID_BUILD[:1], '--no-cache', *VALID_BUILD[1:]], [*VALID_BUILD[:1], '--pull=never', *VALID_BUILD[1:]],
                        [*VALID_BUILD[:1], '--network=pasta:--map-guest-addr,none', *VALID_BUILD[1:]],
                        [*VALID_BUILD[:1], '--tag', 'localhost/x:y', *VALID_BUILD[1:]], [*VALID_BUILD[:1], '--file', '/x', *VALID_BUILD[1:]],
                        [*VALID_BUILD[:1], '--iidfile', '/x', *VALID_BUILD[1:]], [*VALID_BUILD[:1], '--label', 'oc-dashboard-image=browsers', *VALID_BUILD[1:]],
                        [*VALID_BUILD[:1], '--build-arg', 'SNAPSHOT=1', *VALID_BUILD[1:]]):
            with self.subTest(mutated=mutated[:3]):
                refused(self, box.check_build_args, mutated)

    def test_labels_tags_paths_and_build_arguments_have_closed_forms(self):
        def replaced(old, new):
            return [new if w == old else w for w in VALID_BUILD]
        for mutated in (replaced('oc-dashboard-image=userspace', 'x=y'), replaced('oc-dashboard-image=userspace', 'oc-dashboard-image=other'),
                        replaced('localhost/oc-dashboard-userspace:build-aaaaaaaaaaaa', 'UPPER:case'),
                        replaced('localhost/oc-dashboard-userspace:build-aaaaaaaaaaaa', ' x'),
                        replaced('/tmp/oc-box-scratch-x/Containerfile', 'Containerfile'), replaced('/tmp/oc-box-scratch-x/Containerfile', '-'),
                        replaced('/tmp/oc-box-scratch-x/Containerfile', '/tmp/a b'), replaced('/tmp/oc-box-scratch-x/iid', 'iid'),
                        replaced('SNAPSHOT=20260101T000000Z', 'HOME=/x'), replaced('SNAPSHOT=20260101T000000Z', 'SNAPSHOT=a b'),
                        replaced('SNAPSHOT=20260101T000000Z', 'SNAPSHOT='), replaced('SNAPSHOT=20260101T000000Z', 'SNAPSHOT=' + 'a' * 129),
                        replaced('SNAPSHOT=20260101T000000Z', 'PATH=/x'), replaced('/tmp/oc-box-scratch-x/context', 'context'),
                        replaced('/tmp/oc-box-scratch-x/context', '-v'), replaced('/tmp/oc-box-scratch-x/context', '/tmp/x y'),
                        [*VALID_BUILD[:-1], '--no-cache', VALID_BUILD[-1]], VALID_BUILD[:-1], ['build']):
            with self.subTest(mutated=mutated[-3:]):
                refused(self, box.check_build_args, mutated)

    def test_a_build_argument_name_is_given_once(self):
        refused(self, box.check_build_args, [*VALID_BUILD[:-1], '--build-arg', 'SNAPSHOT=20260102T000000Z', VALID_BUILD[-1]])

    def test_the_host_runner_refuses_before_any_process_starts(self):
        for flags in (['--net=host'], ['--build-context', 'k=/home/user/.ssh'], ['--output', 'type=local,dest=/x'], ['-o', '/x']):
            with self.subTest(flags=flags):
                refused(self, self.host.podman, self.with_flags(*flags), timeout=5)
        self.assertEqual(self.s.calls(), [])

    def test_the_build_runs_with_the_build_configuration_and_nothing_else_does(self):
        """S1's blocker: apt needs capabilities the run configuration drops. The build gets containers-build.conf; every other call, run."""
        directory = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(box.remove_scratch_tree, directory)
        build = [w.replace('/tmp/oc-box-scratch-x', directory) for w in VALID_BUILD]
        with box.observe_spawns() as spawned:
            self.assertEqual(self.host.podman(build, timeout=10).status, 0)
            for argv in (['image', 'inspect', '--format', '{{.Id}}', IMAGE], ['inspect', IMAGE], ['images']):
                self.host.podman(argv, timeout=10)                # (what the fake answers does not matter: the argv is what is judged)
        confs = [[w for w in argv if w.startswith('CONTAINERS_CONF_OVERRIDE=')] for argv, _kwargs in spawned]
        self.assertEqual([len(c) for c in confs], [1, 1, 1, 1])
        self.assertIn('containers-build', confs[0][0])
        for conf in confs[1:]:
            self.assertNotIn('containers-build', conf[0])
        refused(self, box.host_command, [box.PODMAN, 'info'], conf='other')

    def test_the_build_override_pins_every_key_of_the_run_override_and_names_only_five_capabilities(self):
        """S1's blocker asked for apt's capabilities in the build, and nothing else loosened: the same pins, `remote = false` and `runtime = "crun"` included."""
        pins = copy.deepcopy(test_box_steps.PinnedConfiguration.PINS)
        pins['containers']['default_capabilities'] = ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SETGID', 'SETUID']
        data = box.BUILD_CONF.read_bytes()
        self.assertEqual(tomllib.loads(data.decode()), pins)
        self.assertEqual(hashlib.sha256(data).hexdigest(), box.BUILD_CONF_SHA256)
        self.assertEqual(tomllib.loads(box.CONTAINERS_CONF.read_text())['containers']['default_capabilities'], [])


class CanaryListenerHost(BoundedTestCase):
    """S1's request: `HostRunner.canary_listener` runs the one pinned listener under `podman unshare` and nothing else."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        with support.restored_lane_modules():
            for name in ('images', 'toolchain'):
                sys.modules.pop(f'tools.dashboard.{name}', None)
            from tools.dashboard import images           # the real module, not the stand-in
        self.code = images.CANARY_LISTENER
        self.host = box.HostRunner()
        self.directory = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(box.remove_scratch_tree, self.directory)
        self.words = [self.directory, '9', 'ab' * 8, 'auto', '1']

    def test_the_pinned_code_runs_through_podman_unshare_with_five_plain_words(self):
        result = self.host.canary_listener(self.code, self.words, timeout=10)
        self.assertEqual(result.status, 0)
        calls = [c['args'] for c in self.s.calls()]
        self.assertEqual(calls, [['unshare', '/usr/bin/python3', '-I', '-B', '-c', self.code, *self.words]])

    def test_other_code_is_refused_before_any_process_starts(self):
        for code in (self.code + '\n', 'print(1)', '', self.code.replace('socket', 'sock3t', 1), b'x', None):
            with self.subTest(code=str(code)[:20]):
                refused(self, self.host.canary_listener, code, self.words, timeout=10)
        self.assertEqual(self.s.calls(), [])

    def test_the_words_are_directory_port_nonce_address_limit(self):
        directory, port, nonce, address, limit = self.words
        for words in (self.words[:4], [*self.words, 'x'], [], [directory, port, nonce, address, 'x'], [directory, 'x', nonce, address, limit],
                      [directory, port, 'zz' * 8, address, limit], [directory, port, 'ab', address, limit],
                      [directory, port, nonce, 'host.example', limit], [directory, port, nonce, '1.2.3', limit],
                      ['relative', port, nonce, address, limit], ['/tmp/a b', port, nonce, address, limit], ['-c', port, nonce, address, limit],
                      [directory, '123456', nonce, address, limit], [directory, port, nonce, address, '123456']):
            with self.subTest(words=words):
                refused(self, self.host.canary_listener, self.code, words, timeout=10)
        self.assertEqual(self.s.calls(), [])

    def test_a_directory_the_guard_does_not_know_is_refused_by_the_guard(self):
        """The one judgement of the pinned listener: it writes only into a scratch directory this process made or an image build's own canary directory."""
        for directory in ('/etc', '/tmp', '/home', '/var/tmp/x', '/tmp/oc-box-scratch-not-made-here'):
            with self.subTest(directory=directory):
                refused(self, self.host.canary_listener, self.code, [directory, *self.words[1:]], timeout=10)
        self.assertEqual(self.s.calls(), [])


class HardBound(BoundedTestCase):
    """R1-P3-6: when a test reaches its hard bound the process exits at once, but the class's `hard_cleanup` (real containers, scratch storage) runs first."""

    def probe(self, steps, cleanup):
        class Probe(BoundedTestCase):
            def hard_cleanup(self):
                steps.append('cleanup')
                cleanup()

            def runTest(self):
                pass
        return Probe()

    def test_the_cleanup_runs_before_the_process_exits(self):
        steps = []
        with mock.patch.object(os, '_exit', lambda status: steps.append(('exit', status))), contextlib.redirect_stderr(io.StringIO()) as err:
            self.probe(steps, lambda: steps.append('removed')).bail()
        self.assertEqual(steps, ['cleanup', 'removed', ('exit', 97)])
        self.assertIn('HARD LIMIT', err.getvalue())

    def test_a_cleanup_that_fails_still_ends_the_process(self):
        steps = []

        def broken():
            raise RuntimeError('podman is gone')
        with mock.patch.object(os, '_exit', lambda status: steps.append(('exit', status))), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(RuntimeError):
                self.probe(steps, broken).bail()
        self.assertEqual(steps, ['cleanup', ('exit', 97)])

    def test_the_real_podman_classes_override_the_cleanup(self):
        from tools.dashboard.tests import test_box_podman
        for cls in (test_box_podman.RealPodman,):
            self.assertIsNot(cls.hard_cleanup, BoundedTestCase.hard_cleanup)
        self.assertGreater(test_box_podman.RealPodman.HARD_LIMIT, BoundedTestCase.HARD_LIMIT)


class ReadBackBaseline(StepCase):
    """R1-P2-1 and R2-P3-1: the standard file mounts of the final OCI spec are judged by source too, and each destination accepts exactly one
    source (Podman's own name for it in the container's own directory), so a mounts.conf copy (`<RunDir>/etc/hosts`) fails even where the
    destination matches. (The pinned fake Podman cannot plant a source, so this goes to `oci_problems` itself with a hand-built spec.)"""

    DOC = {'StaticDir': '/home/x/.local/share/containers/storage/overlay-containers/c1/userdata',
           'ConmonPidFile': '/run/user/1000/containers/overlay-containers/c1/userdata/conmon.pid'}
    RUNDIR = '/run/user/1000/containers/overlay-containers/c1/userdata'
    # Podman's own source of each standard mount, written out here (not read from box.py)
    OWN = {'/run/.containerenv': 'RUN/.containerenv', '/etc/hostname': 'RUN/hostname', '/etc/hosts': 'RUN/hosts',
           '/etc/resolv.conf': 'RUN/resolv.conf', '/dev/shm': 'STATIC/shm', '/run/secrets': 'RUN/run/secrets'}

    def setUp(self):
        super().setUp()
        real = {destination: name.split('/', 1)[1] for destination, name in self.OWN.items()}      # the fixture patches the table to the fake's names
        if hasattr(box, 'OCI_BIND_SOURCES'):
            patcher = mock.patch.dict(box.OCI_BIND_SOURCES, real, clear=True)
            patcher.start()
            self.addCleanup(patcher.stop)

    def own(self, destination):
        return self.OWN[destination].replace('RUN', self.RUNDIR).replace('STATIC', self.DOC['StaticDir'])

    def problems(self, destination, kind, source):
        spec = box.RunSpec('package', IMAGE, (box.NODE_BIN,), ())
        config = {'mounts': [{'destination': destination, 'type': kind, 'source': source, 'options': ['bind']}]}
        found, secrets = box.oci_problems(config, self.DOC, box.STEPS['package'], spec, [])
        return [p for p in found if p.startswith('OCI mount')], secrets

    def test_a_standard_bind_of_podmans_own_name_in_the_containers_own_directory_is_accepted(self):
        for destination in self.OWN:
            if destination != '/run/secrets':
                with self.subTest(destination=destination):
                    self.assertEqual(self.problems(destination, 'bind', self.own(destination)), ([], []))
        for base in (self.DOC['StaticDir'], self.RUNDIR):           # either of the container's two directories (the supervised run says which)
            self.assertEqual(self.problems('/etc/hostname', 'bind', base + '/hostname'), ([], []))

    def test_a_standard_bind_whose_source_is_not_the_containers_own_directory_is_refused(self):
        for destination in self.OWN:
            for source in ('/home/x/.ssh/id_fake_key', '/home/x/.local/share/containers/storage/overlay-containers/c1/userdata/../../c2/x',
                           '/home/x/.local/share/containers/storage/overlay-containers/c1/userdata-evil/x'):
                with self.subTest(destination=destination, source=source):
                    found, _ = self.problems(destination, 'bind', source)
                    self.assertEqual(found, [f'OCI mount {destination} source'])
            found, _ = self.problems(destination, 'tmpfs', self.own(destination))
            self.assertEqual(found, [f'OCI mount {destination} source'])

    def test_a_mounts_conf_copy_is_refused_at_every_destination_even_in_the_containers_own_directory(self):
        """A subscription copies SRC to `<RunDir>/<DEST>` and binds the copy at DEST: the source is inside the container's own directory, and
        its name is the destination's, not Podman's own."""
        for destination in self.OWN:
            for base in (self.RUNDIR, self.DOC['StaticDir']):
                with self.subTest(destination=destination, base=base):
                    found, secrets = self.problems(destination, 'bind', base + destination)
                    if destination == '/run/secrets':
                        self.assertEqual(found, [])                      # <base>/run/secrets is Podman's own name for it, in either directory
                    else:
                        self.assertEqual(found, [f'OCI mount {destination} source'])
                    self.assertEqual(secrets, [base + destination] if destination == '/run/secrets' else [])

    def test_one_standard_destination_does_not_accept_another_ones_source(self):
        for destination in self.OWN:
            for other in self.OWN:
                if other != destination and self.OWN[other].split('/', 1)[1] != self.OWN[destination].split('/', 1)[1]:
                    with self.subTest(destination=destination, other=other):
                        found, _ = self.problems(destination, 'bind', self.own(other))
                        self.assertEqual(found, [f'OCI mount {destination} source'])

    def test_a_secrets_bind_reports_its_source_for_the_emptiness_check_only_when_it_is_the_exact_source(self):
        found, secrets = self.problems('/run/secrets', 'bind', self.RUNDIR + '/run/secrets')
        self.assertEqual((found, secrets), ([], [self.RUNDIR + '/run/secrets']))
        for source in ('/home/x/.ssh', self.DOC['StaticDir'] + '/secrets', self.RUNDIR + '/run/secrets/x', self.RUNDIR + '/secrets'):
            with self.subTest(source=source):
                found, secrets = self.problems('/run/secrets', 'bind', source)
                self.assertEqual(found, ['OCI mount /run/secrets source'])
                self.assertEqual(secrets, [], 'a source that is not exactly Podman\'s is never listed on the host')


class AnchorsAreBoxPys(StepCase):
    """R1-P3-3: the repository and the persistent directory are box.py's own; a caller may only restate them."""

    def spec(self):
        return box.RunSpec('package', IMAGE, (box.NODE_BIN,), (self.node(), self.app()))

    def test_a_caller_cannot_name_another_repository_or_persistent_directory(self):
        other = self.s.root / 'other'
        other.mkdir(mode=0o700)
        box.build_run_args(self.spec(), **self.ctx)                                           # restating box.py's own is fine
        for key in ('repo_root', 'persistent'):
            with self.subTest(key=key):
                refused(self, box.build_run_args, self.spec(), **{**self.ctx, key: str(other)})
                refused(self, box.Context.make, **{key: str(other)})
        for link in ('repo_root', 'persistent'):
            alias = self.s.root / f'alias-{link}'
            os.symlink(self.ctx[link], alias)
            box.Context.make(**{link: str(alias)})            # (a link to the real directory names the same place; the mount sources are walked with no link)


class NodeRootIdentity(BoundedTestCase):
    """S1's P3-4: right before every start the Node root is the directory that was verified."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()

    def changing(self):
        values = iter(range(1, 100))
        self.s.node_identity = lambda path: (1, next(values))

    def test_run_refuses_when_the_root_changed_after_it_was_verified(self):
        self.changing()
        message = refused(self, box.cmd_run, ['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO())
        self.assertIn('Node root changed', message)
        self.assertEqual(self.s.starts(), [])
        self.assertEqual(self.s.containers(), {})
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_mcp_cli_refuses_when_the_root_changed_after_it_was_verified(self):
        self.changing()
        message = refused(self, start_mcp_cli, self.s, ['list-sections'])
        self.assertIn('Node root changed', message)
        self.assertEqual(self.s.starts(), [])
        self.assertEqual(self.s.containers(), {})

    def test_mcp_refuses_when_the_root_changed_after_it_was_verified(self):
        self.changing()
        client_in, client_out = io.BytesIO(b''), io.BytesIO()
        message = refused(self, box.cmd_mcp, [], client_in=client_in, client_out=client_out)
        self.assertIn('Node root changed', message)
        self.assertEqual(self.s.starts(), [])
        self.assertEqual(self.s.containers(), {})

    def test_a_stable_root_starts(self):
        status = box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO())
        self.assertEqual(status, 0)
        self.assertEqual(len(self.s.starts()), 1)


class RunBoxSignals(BoundedTestCase):
    """R1-P3-2: the API path (generate, refresh) ends on SIGTERM, SIGHUP and SIGINT like the CLI, and removes its box."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()
        self.s.wrapper.write_text(NOEXEC_WRAPPER)
        self.session = box.Session.start(self.s.base)
        self.addCleanup(self.session.finish)

    def spec(self):
        return box.RunSpec('package', IMAGE, (box.NODE_BIN,), (box.Mount(str(self.s.node), '/opt/node', 'ro,z'),
                                                              box.Mount(str(self.s.app), '/app', 'O')))

    def run_box(self, **kwargs):
        return box.run_box(self.spec(), session=self.session, node_root=self.s.node, **{'timeout': 30, **kwargs})

    def test_a_box_without_a_session_is_not_run(self):
        refused(self, box.run_box, self.spec(), timeout=5, session=None, node_root=self.s.node)
        self.assertEqual(self.s.calls(), [])

    def test_sigterm_sighup_and_sigint_end_the_box_and_remove_it(self):
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with self.subTest(signal=number):
                self.s.set_conf({'sleep': 60})
                before = {n: signal.getsignal(n) for n in box.SignalScope.NUMBERS}
                timer = threading.Timer(1.5, os.kill, (os.getpid(), number))
                timer.start()
                try:
                    status, _out, _err = self.run_box()
                finally:
                    timer.cancel()
                self.assertEqual(status, 128 + number)
                self.assertEqual(self.s.containers(), {})
                for row in self.s.starts():
                    self.assertTrue(wait_dead(row['pid']))
                self.assertEqual({n: signal.getsignal(n) for n in box.SignalScope.NUMBERS}, before)

    def test_a_box_that_outlives_its_timeout_is_killed_and_removed(self):
        self.s.set_conf({'sleep': 60})
        status, _out, _err = self.run_box(timeout=1)
        self.assertEqual(status, 124)
        self.assertEqual(self.s.containers(), {})
        for row in self.s.starts():
            self.assertTrue(wait_dead(row['pid']))


if __name__ == '__main__':
    import unittest
    unittest.main()
