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
import re
import sys
import time
import tomllib
import unittest
from unittest import mock

from tools.dashboard import box, images
from tools.dashboard.tests import test_podman_guard as guard_tests
from tools.dashboard.tests.box_support import BoundedTestCase, IMAGE, Scratch, mcp_spec, run_dirs
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_steps import NPM_INSTALL, PNPM_INSTALL, StepCase

DASHBOARD = pathlib.Path(__file__).resolve().parents[1]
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
        self.assertEqual(box.NETWORKED_STEPS, ('resolve', 'refresh-install', 'canary-pasta'))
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
                refused(self, box.run_box, spec, timeout=10, session=self.session, node_root=self.s.node, repo_root=self.s.repo, persistent=self.s.base)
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
        sync = [self.node(), box.Mount(src, box.WORK_SVELTE_DEV, 'O')]
        for name in box.REPO_LINKS:
            d = os.path.join(root, 'link-' + name)
            os.mkdir(d, 0o700)
            sync.append(box.Mount(d, box.REPOS_DIR + '/' + name, 'ro,Z'))
        sync.append(box.Mount(out, box.OUT_DIR, 'rw,Z'))
        canary_app = os.path.join(root, 'app')
        os.mkdir(canary_app, 0o700)
        return {'mcp': mcp_spec(self.s),
                'mcp-cli': box.RunSpec('mcp-cli', IMAGE, (box.NODE_BIN, box.PRELOAD_IMPORT, box.SERVER_JS, 'list-sections'), mcp_spec(self.s).mounts),
                'package': box.RunSpec('package', IMAGE, ('/opt/node/bin/node', '--version'), (self.node(), self.app())),
                'browsers': box.RunSpec('browsers', IMAGE, ('/opt/node/bin/node', '--version'), (self.node(), self.app())),
                'generate': box.RunSpec('generate', IMAGE, ('/opt/node/bin/node', '/opt/gen/launch.mjs'),
                                        (self.node(), box.Mount(work, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z'))),
                'refresh-sync': box.RunSpec('refresh-sync', IMAGE, ('/opt/node/bin/node', box.WORK_SVELTE_DEV + '/apps/svelte.dev/scripts/sync-docs/index.ts'), tuple(sync)),
                'canary-none': box.RunSpec('canary-none', IMAGE, ('/bin/bash', '-c', box.CANARY_SCRIPT), (box.Mount(canary_app, '/app', 'O'),))}

    def test_every_step_of_the_table_is_covered_by_this_test(self):
        self.assertEqual(sorted(self.specs()), sorted(box.STEPS))

    def test_the_argv_of_every_step_has_one_network_word_and_it_is_none(self):
        for name, spec in self.specs().items():
            with self.subTest(step=name):
                args = box.build_run_args(spec, **self.ctx)
                words = [w for w in args if w.startswith('--net')]
                self.assertEqual(words, ['--network=none'])
                self.assertFalse([w for w in args if 'pasta' in w or w in ('--network', '--net')])
                self.assertTrue(box.check_run_args(args, step=name, **self.ctx))

    def test_a_network_word_swapped_into_any_argv_is_refused_by_the_step_grammar(self):
        for name, spec in self.specs().items():
            args = box.build_run_args(spec, **self.ctx)
            at = args.index('--network=none')
            for word in (box.IMAGE_BUILD_NETWORK, '--network=pasta', '--network=pasta:--map-guest-addr,none,--outbound-if4,eth0,--ipv4-only', '--network=host', '--network=bridge',
                         '--network=slirp4netns', '--net=none', '--net=host'):
                with self.subTest(step=name, word=word):
                    message = refused(self, box.check_run_args, [*args[:at], word, *args[at + 1:]], step=name, **self.ctx)
                    self.assertIn('--network=none', message)
            with self.subTest(step=name, form='two words'):
                refused(self, box.check_run_args, [*args[:at], '--network', 'pasta', *args[at + 1:]], step=name, **self.ctx)
            with self.subTest(step=name, form='a second word'):
                refused(self, box.check_run_args, [*args[:at], '--network=pasta', *args[at:]], step=name, **self.ctx)
            with self.subTest(step=name, form='no word'):
                refused(self, box.check_run_args, [w for w in args if w != '--network=none'], step=name, **self.ctx)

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

    def test_the_build_argv_images_py_writes_is_refused_by_the_one_builder_and_by_the_host_runner(self):
        build = images.build_argv('userspace', containerfile=self.top + '/Containerfile', context=self.top + '/context', tag=BUILD_TAG, canary=None, iidfile=self.top + '/iid')
        self.assertIn('--network=' + images.BUILD_NETWORK, build)                    # images.py (S1) still names the pasta build network: it is the guard that refuses it
        before = self.calls()
        with self.assertRaisesRegex(box.PodmanRefused, 'egress relay'):
            box.host_command([box.PODMAN, *build], wrapper=True)
        with self.assertRaisesRegex(box.PodmanRefused, 'egress relay'):
            self.go(build)
        with self.assertRaisesRegex(box.PodmanRefused, 'egress relay'):
            box.HostRunner().podman(build, timeout=10)
        self.assertEqual(self.calls(), before, 'no process was started')

    # ---- no-network round 2 (R-NONET-P2-1) -------------------------------------------------------------------------------------------------------------------------

    def test_no_door_is_left_not_even_for_the_tests_the_control_networks_are_gone(self):
        for name in ('negative_control_networks', '_control_networks', 'CONTROL_NETWORKS', '_stack_is_tests_only'):
            self.assertFalse(hasattr(box, name), name)
        for network in ('pasta', 'pasta:--map-guest-addr,none,--map-gw', 'host'):
            self.assertRefused(['run', '--rm', '--pull=never', '--cap-drop=all', f'--network={network}', IMAGE, 'x'], 'egress relay')
            self.assertRefused(['build', '--pull=never', f'--network={network}', '--tag', BUILD_TAG, '--file', self.cf, self.top], 'egress relay')

    def test_a_run_a_create_or_a_build_that_names_no_network_is_refused_and_so_is_one_that_names_two(self):
        """The engine's default is what a call that names no network gets (pasta, before containers.conf pinned `netns = "none"`): the guard requires exactly one `--network=none`."""
        run = ['run', '--rm', '--pull=never', '--cap-drop=all']
        create = ['create', '--rm', '--pull=never', '--cap-drop=all', '--name', box.probe_name('nonet')]
        for head in (run, create):
            self.assertRefused([*head, IMAGE, '/bin/true'], 'egress relay')
            self.assertRefused([*head, '--network=none', '--network=none', IMAGE, '/bin/true'], 'egress relay')
            self.assertRefused([*head, '--network=none', '--network', 'none', IMAGE, '/bin/true'], 'egress relay')
            self.assertRefused([*head, '--network', 'pasta', IMAGE, '/bin/true'], 'egress relay')
            self.assertAllowed([*head, '--network=none', IMAGE, '/bin/true'])
            self.assertAllowed([*head, '--network', 'none', IMAGE, '/bin/true'])
        build = ['build', '--pull=never', '--tag', BUILD_TAG, '--file', self.cf, self.top]
        self.assertRefused(build, 'egress relay')
        self.assertRefused(['build', '--pull=never', '--network=none', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top], 'egress relay')
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top])

    def test_the_committed_configurations_default_to_no_network_and_their_pins_follow_the_files(self):
        for name, pin in (('containers.conf', box.CONF_SHA256), ('containers-build.conf', box.BUILD_CONF_SHA256)):
            data = (DASHBOARD / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), pin, name)
            self.assertEqual(tomllib.loads(data.decode())['containers']['netns'], 'none', name)

    def test_a_build_reads_its_containerfile_from_a_file_never_from_stdin(self):
        base = ['build', '--pull=never', '--network=none', '--tag', BUILD_TAG]
        for words in (['--file', '-'], ['-f', '-'], [], ['--file', self.cf, '--file', self.cf], ['--file', self.cf, '-f', self.cf]):
            self.assertRefused([*base, *words, self.top], 'Containerfile')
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
        self.assertIn('U+FEFF', box.containerfile_problem(b'\xef\xbb\xbfFROM scratch\n'))
        self.assertIn('names', box.containerfile_problem(b'FROM scratch\nRUN echo "--SECURITY"\n'))
        self.assertIn('parser directive', box.containerfile_problem(b'# syntax=x\nFROM scratch\n'))
        self.assertIn('not UTF-8', box.containerfile_problem(b'FROM scratch\nRUN \xff\n'))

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
            self.assertIsNone(box.containerfile_problem(f'FROM scratch\n{line}\n'.encode()), line)

    def test_a_from_that_is_not_scratch_a_stage_or_pinned_is_refused(self):
        for line in ('FROM ubuntu', 'FROM ubuntu:latest', 'FROM docker.io/library/ubuntu', 'FROM docker.io/library/ubuntu:24.04', 'FROM ${BASE}', 'FROM $BASE', 'FROM quay.io/x/y@sha256:abc',
                     'FROM x@sha256:' + 'a' * 63, 'FROM --platform=linux/arm64 scratch', 'FROM --platform=$BUILDPLATFORM ' + self.PIN, 'FROM', 'FROM scratchy'):
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'{line}\n'.encode()), line)
        for text in (f'FROM {self.PIN}\n', f'FROM {self.PIN} AS base\nFROM base\n', 'FROM scratch AS src\nFROM src AS two\nFROM two\n', 'FROM ' + 'a' * 64 + '\n', 'FROM sha256:' + 'b' * 64 + '\n',
                     'FROM SCRATCH\n', 'from scratch as src\nfrom src\n'):
            with self.subTest(text):
                self.assertIsNone(box.containerfile_problem(text.encode()), text)
        self.assertTrue(box.containerfile_problem(b'FROM later\nFROM scratch AS later\n'), 'a stage named only after its use is not an earlier stage')

    def test_a_copy_from_must_name_an_earlier_stage_and_a_run_mount_must_not_fetch(self):
        base = 'FROM scratch AS src\nCOPY a /a\nFROM scratch\n'
        for line in ('COPY --from=docker.io/library/ubuntu /etc /x', 'COPY --from=ubuntu:latest /a /a', 'COPY --from=$STAGE /a /a', 'COPY --from=later /a /a', 'COPY --from /a /a',
                     'COPY --chown=0:0 --from=quay.io/x/y@sha256:' + 'a' * 64 + ' /a /a',
                     'RUN --mount=type=secret,id=x true', 'RUN --mount=type=ssh true', 'RUN --mount=type=bind,from=docker.io/library/ubuntu,target=/c true',
                     'RUN --mount=type=bind,from=ubuntu:latest,target=/c true', 'RUN --mount=type=bind,source=https://example.com/x,target=/c true', 'RUN --mount=type=bind,from=$STAGE,target=/c true',
                     'RUN --mount=type=weird,target=/c true', 'RUN --device=/dev/fuse true', 'RUN --mount=type=tmpfs,target=/t --device=/dev/fuse true', 'RUN --unknown=1 true'):
            with self.subTest(line):
                self.assertTrue(box.containerfile_problem(f'{base}{line}\n'.encode()), line)
        for line in ('COPY --from=src /a /a', 'COPY --from=0 /a /a', 'COPY --from=SRC /a /a', 'COPY --chown=0:0 --from=src /a /a', 'COPY a /a',
                     'RUN --mount=type=bind,from=src,source=/,target=/ctx,ro true', 'RUN --mount=type=cache,target=/c true', 'RUN --mount=type=tmpfs,target=/t true', 'RUN --mount=target=/c,ro true',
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
        for label, text in {'plain': 'FROM scratch\nRUN true\n', 'mount': 'FROM scratch AS src\nFROM scratch\nRUN --mount=type=bind,from=src,source=/a,target=/b,ro true\n',
                            'a comment': 'FROM scratch\n# RUN true\nRUN true\n', 'copy': 'FROM scratch AS src\nFROM scratch\nCOPY --from=src /a /b\n',
                            'a label': 'FROM scratch\nLABEL a="b"\n', 'crlf': 'FROM scratch\r\nRUN true\r\n', 'a pinned from': f'FROM {self.PIN}\nRUN true\n'}.items():
            with self.subTest(label):
                self.assertAllowed(self.containerfile_build(text, 'ok-' + label.replace(' ', '-')))

    def test_a_link_or_a_too_large_containerfile_is_refused(self):
        os.symlink(self.cf, self.top + '/link')
        self.assertRefused(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.top + '/link', self.top])
        pathlib.Path(self.top + '/big').write_text('FROM x\n' + '# padding\n' * (box.CONTAINERFILE_LIMIT // 10 + 1))
        self.assertRefused(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.top + '/big', self.top], 'Containerfile')



class TheCommandsThatRefuse(BoundedTestCase):
    """`box.py image build KIND` and `box.py refresh-docs ...` refuse before they look at anything; every command that needs no network still works."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def test_image_build_refuses_for_both_kinds_before_images_py_is_called(self):
        calls = []
        self.s.images.build = lambda kind, **kw: calls.append(kind) or {'id': 'x'}
        for kind in ('userspace', 'browsers'):
            with self.subTest(kind=kind):
                status, out, err = run_main(['image', 'build', kind])
                self.assertEqual(status, 1)
                self.assertEqual(out, '')
                self.assertEqual(err.count('\n'), 1)
                self.assertIn(box.NETWORKED_REFUSAL, err)
                self.assertIn(f'image build {kind}', err)
        self.assertEqual(calls, [])
        self.assertEqual(self.s.calls(), [])

    def test_image_build_refuses_even_where_nothing_else_is_ready(self):
        with mock.patch.object(box, 'find_app_repo', side_effect=AssertionError('looked around first')), \
                mock.patch.object(box, 'find_app', side_effect=AssertionError('looked around first')):
            status, _, err = run_main(['image', 'build', 'browsers'])
        self.assertEqual(status, 1)
        self.assertIn(RELAY, err)

    def test_refresh_docs_refuses_whatever_it_is_given_and_never_reaches_svelte_docs(self):
        for argv in ([], ['--help'], ['--app-lock', '/x', '--sv-version', '1.7.1'], ['anything', 'else']):
            with self.subTest(argv=argv):
                with mock.patch.object(box, 'import_lane', side_effect=AssertionError('svelte_docs was reached')):
                    status, out, err = run_main(['refresh-docs', *argv])
                self.assertEqual(status, 1)
                self.assertEqual(out, '')
                self.assertIn(box.NETWORKED_REFUSAL, err)
                self.assertIn('refresh-docs', err)
        self.assertEqual(self.s.calls(), [])

    def test_run_canary_starts_no_listener_and_no_host_process_besides_its_one_box(self):
        """Codex's finding on the canary listener (stopped before the cleanup it was meant to cover): no listener path survives in `run_canary`. It asks Podman for one `canary-none` box and its removal, and
        starts no `podman unshare` program (the only way the pinned listener runs)."""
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
                     ['image', 'build', 'network'], ['refresh-docs', '--network=pasta'], ['run', 'resolve', '--', '/opt/node/bin/npm', 'install'],
                     ['run', 'refresh-install', '--', '/opt/node/bin/node'], ['run', 'canary-pasta', '--', '/bin/bash']):
            with self.subTest(argv=argv):
                status, _, err = run_main(argv)
                self.assertNotEqual(status, 0)
                self.assertEqual(self.s.runs(), [])

    def test_no_environment_variable_re_enables_a_networked_step(self):
        names = ('OC_BOX_NETWORK', 'OC_ALLOW_NETWORK', 'OC_PASTA', 'OC_EGRESS', 'OC_EGRESS_RELAY', 'OC_NETWORKED', 'OC_BUILD_NETWORK', 'OC_SANDBOX_EGRESS', 'OC_PRD_L1')
        with mock.patch.dict(os.environ, {name: '1' for name in names}):
            for argv in (['image', 'build', 'userspace'], ['image', 'build', 'browsers'], ['refresh-docs']):
                status, _, err = run_main(argv)
                self.assertEqual(status, 1, argv)
                self.assertIn(RELAY, err)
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
            '--network=none', 'canary-pasta', '--network=pasta:--map-guest-addr,none', '--network', '--net',
            r'--net(work)?(=|\Z)', ' --network=', ' build --network=', '--pull=never', '--tag', '--file',
        },
        'images.py': {'pasta:--map-guest-addr,none', '--network='},
        'gate.py': {'--network'},
    }
    PIECES = (re.compile(r'^no networked step runs until the egress relay lands \(docs/prds/prd_l1\.md\)'), re.compile(r'every box runs with --network=none for now$'),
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
