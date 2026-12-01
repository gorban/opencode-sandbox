"""box.py fix round 1: mount sources are an allowlist per step, the closed step table, the pinned Podman configuration
and the read-back of what Podman built, the docs-lock version check, signals and kills, the output cap and the API
surfaces. Each test names the review finding it closes."""

import contextlib
import dataclasses
import io
import json
import os
import pathlib
import signal
import socket
import sys
import threading
import time
import tomllib
import types
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests import box_support as support
from tools.dashboard.tests.box_support import BoundedTestCase
from tools.dashboard.tests.box_support import IMAGE, Scratch, mcp_spec
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_run4fix import FakeListener

ROOT = pathlib.Path(__file__).resolve().parents[3]
SID = '1' * 32
NPM_INSTALL = ['/opt/node/bin/npm', 'install', '--package-lock-only', '--workspaces=false', '--ignore-scripts', '--no-audit',
               '--no-fund', '--before=2026-11-25T00:00:00Z']
PNPM_INSTALL = ['/opt/node/bin/node', '/opt/pnpm/bin/pnpm.mjs', '--dir', '/work/svelte.dev', 'install', '--frozen-lockfile',
                '--ignore-scripts', '--ignore-pnpmfile', '--pm-on-fail=ignore', '--store-dir=/work/svelte.dev/.pnpm-store']


class StepCase(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        self.session = box.Session.start(self.s.base, session_id=SID)
        self.ctx = dict(repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)

    def scratch_root(self):
        """A fresh private directory below the current session's scratch root (a valid mount source)."""
        import tempfile
        return tempfile.mkdtemp(dir=box.new_scratch(self.session))

    def build(self, step, mounts, command, **kwargs):
        spec = box.RunSpec(step, IMAGE, tuple(command), tuple(mounts), **kwargs)
        return box.build_run_args(spec, **{**self.ctx, **kwargs.pop('ctx', {})})

    def node(self):
        return box.Mount(str(self.s.node), '/opt/node', 'ro,z')

    def app(self):
        return box.Mount(str(self.s.app), '/app', 'O')


class MountSources(StepCase):
    """P1-1, P2-1, P2-5, P3-8: a mount source is exactly what its slot grants, resolved by a no-follow walk."""

    def refuse_source(self, step, dst, opts, src, command=('/opt/node/bin/node',)):
        mounts = [self.node()] + ([self.app()] if step in ('package', 'browsers') else [])
        mounts = [m for m in mounts if m.dst != dst] + [box.Mount(src, dst, opts)]
        refused(self, self.build, step, mounts, command)

    def test_the_baseline_steps_build(self):
        self.build('package', [self.node(), self.app()], ['/opt/node/bin/node', '--version'])
        work = os.path.join(self.scratch_root(), 'work')
        os.mkdir(work, 0o700)
        self.build('resolve', [self.node(), box.Mount(work, '/work', 'rw,Z')], NPM_INSTALL)

    def test_parents_children_and_siblings_of_the_granted_paths_are_refused(self):
        s = self.s
        git_dir = s.root / 'gitdir' / 'worktrees' / 'x'
        git_dir.mkdir(parents=True)
        (s.repo / '.git').rename(s.root / 'moved-git')           # a worktree-style checkout: the git dir lives elsewhere
        (s.repo / '.git').write_text(f'gitdir: {git_dir}\n')
        for src in (s.root, s.repo, s.repo / 'apps', s.repo / 'tools', s.repo / 'apps' / 'dashboard' / 'src',
                    s.root / 'gitdir', git_dir, s.home, s.home / '.local', s.home / '.local' / 'share', s.base.parent,
                    s.base, s.base / 'sessions', s.base / 'run', s.base / 'installs', s.base / 'installs' / 'node',
                    s.node / 'bin', s.node.parent, s.base / 'run' / ('2' * 32), s.node / '..' / '26.13.1'):
            with self.subTest(src=str(src)):
                src.mkdir(parents=True, exist_ok=True) if not str(src).endswith('..') else None
                for dst, opts in (('/work', 'rw,Z'), ('/work', 'ro,Z'), ('/opt/gen', 'ro,Z')):
                    refused(self, self.build, 'generate',
                            [self.node(), box.Mount(str(src), dst, opts),
                             box.Mount(self.fresh_gen(), '/opt/gen', 'ro,Z') if dst != '/opt/gen' else
                             box.Mount(self.fresh_work(), '/work', 'rw,Z')],
                            ['/opt/node/bin/node', '/opt/gen/launch.mjs'])

    def fresh_work(self):
        path = os.path.join(self.scratch_root(), 'w')
        os.mkdir(path, 0o700)
        return path

    def fresh_gen(self):
        path = os.path.join(self.scratch_root(), 'g')
        os.mkdir(path, 0o700)
        return path

    def test_home_secrets_other_checkouts_and_system_directories_are_refused_for_every_slot(self):
        s = self.s
        sandbox = s.home / 'opencode-sandbox' / 'repo'
        sandbox.mkdir(parents=True)
        socket_dir = s.root / 'agent'
        socket_dir.mkdir()
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(socket_dir / 'agent.1'))
        sock.close()
        names = ['.claude', '.local/bin', 'code/opencode-sandbox', '.local/share/oc-sandbox', '.cache', '.ssh', '.config',
                 '.gnupg']
        for name in names:
            (s.home / name).mkdir(parents=True, exist_ok=True)
        (s.home / '.bashrc').write_text('x')
        (s.home / '.npmrc').write_text('registry auth')
        sources = [s.home / n for n in names] + [s.home / '.bashrc', s.home / '.npmrc', sandbox, socket_dir,
                                                 pathlib.Path('/tmp'), pathlib.Path('/var/tmp'), pathlib.Path('/home'),
                                                 pathlib.Path('/'), pathlib.Path('/proc'), pathlib.Path('/etc'),
                                                 pathlib.Path('/run/user'), pathlib.Path(f'/run/user/{os.getuid()}')]
        for src in sources:
            with self.subTest(src=str(src)):
                for dst, opts in (('/work', 'rw,Z'), ('/opt/gen', 'ro,Z')):
                    other = ('/opt/gen', 'ro,Z', self.fresh_gen()) if dst == '/work' else ('/work', 'rw,Z', self.fresh_work())
                    refused(self, self.build, 'generate',
                            [self.node(), box.Mount(str(src), dst, opts), box.Mount(other[2], other[0], other[1])],
                            ['/opt/node/bin/node', '/opt/gen/launch.mjs'])
                refused(self, self.build, 'package', [self.node(), box.Mount(str(src), '/app', 'O')],
                        ['/opt/node/bin/node'])
                refused(self, self.build, 'package', [box.Mount(str(src), '/opt/node', 'ro,z'), self.app()],
                        ['/opt/node/bin/node'])

    def test_the_app_slot_takes_only_the_app_directory(self):
        other = self.s.root / 'other-checkout' / 'apps' / 'dashboard'
        other.mkdir(parents=True)
        for src in (other, self.s.repo, self.s.home / '.claude', self.s.app / 'src'):
            src.mkdir(parents=True, exist_ok=True)
            refused(self, self.build, 'package', [self.node(), box.Mount(str(src), '/app', 'O')], ['/opt/node/bin/node'])

    def test_the_node_slot_takes_only_the_node_root_and_never_a_private_label_on_the_persistent_one(self):
        other = self.s.root / 'scratch-node'
        (other / 'bin').mkdir(parents=True)
        for src, opts in ((other, 'ro,z'), (other, 'ro,Z'), (self.s.node / 'bin', 'ro,z'), (self.s.node.parent, 'ro,z'),
                          (self.s.node, 'ro,Z'), (self.s.node, 'z'), (self.s.node, 'ro'), (self.s.node, 'rw,z')):
            with self.subTest(src=str(src), opts=opts):
                refused(self, self.build, 'package', [box.Mount(str(src), '/opt/node', opts), self.app()],
                        ['/opt/node/bin/node'])

    def test_a_per_run_node_root_is_private_labelled_and_lies_below_the_sessions_scratch_root(self):
        """R1-P3-3: a per-run Node root only below the current session's scratch root (never anywhere that matches a pattern)."""
        run_node = pathlib.Path(self.scratch_root()) / 'installs' / 'node' / '26.13.1'
        (run_node / 'bin').mkdir(parents=True)
        spec_ctx = {'node_root': run_node}
        args = box.build_run_args(
            box.RunSpec('package', IMAGE, ('/opt/node/bin/node',), (box.Mount(str(run_node), '/opt/node', 'ro,Z'), self.app())),
            **{**self.ctx, **spec_ctx})
        self.assertIn(f'{run_node}:/opt/node:ro,Z', args)
        for opts in ('ro,z', 'rw,Z', 'z'):
            refused(self, box.build_run_args,
                    box.RunSpec('package', IMAGE, ('/opt/node/bin/node',), (box.Mount(str(run_node), '/opt/node', opts), self.app())),
                    **{**self.ctx, **spec_ctx})
        for where in (self.s.root / 'runner2' / 'node', self.s.root / 'runner' / 'installs' / 'node' / '26.13.1',
                      self.s.repo / 'installs' / 'node' / '26.13.1', self.s.home / 'opencode-sandbox' / 'x' / 'installs' / 'node' / '1.2.3',
                      self.s.base / 'scratch' / ('2' * 32) / 'installs' / 'node' / '26.13.1'):
            where.mkdir(parents=True)
            refused(self, box.build_run_args,
                    box.RunSpec('package', IMAGE, ('/opt/node/bin/node',), (box.Mount(str(where), '/opt/node', 'ro,Z'), self.app())),
                    **{**self.ctx, 'node_root': where})

    def test_the_session_slots_take_only_the_current_sessions_directories(self):
        other = self.s.base / 'run' / ('2' * 32)
        other.mkdir()
        spec = mcp_spec(self.s, '2' * 32)
        refused(self, box.build_run_args, spec, **self.ctx)                       # label of another session
        mounts = list(mcp_spec(self.s).mounts)
        mounts[0] = box.Mount(str(other), '/opt/svelte-docs', 'ro,Z')               # another session's run directory
        refused(self, box.build_run_args, dataclasses.replace(mcp_spec(self.s), mounts=tuple(mounts)), **self.ctx)
        mounts[0] = box.Mount(str(self.s.base / 'run' / SID / 'input'), '/opt/svelte-docs', 'ro,Z')
        (self.s.base / 'run' / SID / 'input').mkdir()
        refused(self, box.build_run_args, dataclasses.replace(mcp_spec(self.s), mounts=tuple(mounts)), **self.ctx)
        refused(self, box.build_run_args, mcp_spec(self.s), **{**self.ctx, 'session': None})   # no session, no run dir

    def test_scratch_slots_take_only_directories_below_the_current_sessions_scratch_root(self):
        top = box.new_scratch(self.session)
        root = self.scratch_root()
        good = os.path.join(root, 'w')
        os.mkdir(good, 0o700)
        gen = os.path.join(root, 'g')
        os.mkdir(gen, 0o700)
        command = ['/opt/node/bin/node', '/opt/gen/launch.mjs']
        self.build('generate', [self.node(), box.Mount(top, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        self.build('generate', [self.node(), box.Mount(good, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        other = box.Session.start(self.s.base)                  # another session's scratch root, even a private one
        theirs = box.new_scratch(other)
        made_by_hand = self.s.base / 'scratch' / ('a' * 32)
        made_by_hand.mkdir(mode=0o700)
        for bad in (str(self.s.base / 'scratch'), theirs, str(made_by_hand), str(self.s.base / 'scratch' / 'notahexname'),
                    str(self.s.root / 'elsewhere'), str(pathlib.Path(top).parent)):
            pathlib.Path(bad).mkdir(parents=True, exist_ok=True)
            refused(self, self.build, 'generate', [self.node(), box.Mount(bad, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        os.chmod(top, 0o750)                                    # a scratch root that is not private is refused
        refused(self, self.build, 'generate', [self.node(), box.Mount(good, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        os.chmod(top, 0o700)
        other.finish()

    def test_links_anywhere_in_a_source_path_are_refused_also_when_swapped_in_before_the_check(self):
        root = self.scratch_root()
        real = os.path.join(root, 'real')
        os.mkdir(real, 0o700)
        gen = os.path.join(root, 'g')
        os.mkdir(gen, 0o700)
        command = ['/opt/node/bin/node', '/opt/gen/launch.mjs']
        link = os.path.join(root, 'link')
        os.symlink(real, link)
        victim = self.s.home / '.ssh'
        victim.mkdir()
        evil = os.path.join(root, 'evil')
        os.symlink(str(victim), evil)
        for src in (link, evil, link + '/', os.path.join(link, '.'), os.path.join(root, 'real', '..', 'real')):
            refused(self, self.build, 'generate', [self.node(), box.Mount(src, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        # the repository itself reached through a link
        alias = self.s.root / 'repo-alias'
        alias.symlink_to(self.s.repo)
        refused(self, box.build_run_args, box.RunSpec('package', IMAGE, ('/opt/node/bin/node',),
                                                      (self.node(), box.Mount(str(alias / 'apps' / 'dashboard'), '/app', 'O'))), **self.ctx)

    def test_a_source_that_is_not_a_plain_path_or_not_ours_is_refused(self):
        root = self.scratch_root()
        gen = os.path.join(root, 'g')
        os.mkdir(gen, 0o700)
        command = ['/opt/node/bin/node', '/opt/gen/launch.mjs']
        for name in ('a,b', 'a:b', 'a\nb'):
            path = os.path.join(root, name)
            os.mkdir(path, 0o700)
            refused(self, self.build, 'generate', [self.node(), box.Mount(path, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        regular = os.path.join(root, 'file')
        open(regular, 'w').close()
        refused(self, self.build, 'generate', [self.node(), box.Mount(regular, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        refused(self, self.build, 'generate', [self.node(), box.Mount('relative/dir', '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')], command)
        real_uid = os.getuid()
        with mock.patch.object(box.os, 'getuid', lambda: real_uid + 1):
            refused(self, box.check_source, box.STEPS['generate'].slots[1], 'rw,Z', gen, box.Context.make(**{k: self.ctx[k] for k in ('repo_root', 'persistent', 'node_root')}))

    def test_options_are_the_slots_own_strings(self):
        root = self.scratch_root()
        work = os.path.join(root, 'w')
        os.mkdir(work, 0o700)
        gen = os.path.join(root, 'g')
        os.mkdir(gen, 0o700)
        command = ['/opt/node/bin/node', '/opt/gen/launch.mjs']
        for opts in ('rw,Z,suid,dev,exec', 'rw,U', 'z', 'Z', 'rw', 'rw,z', 'ro,Z', 'rw,Z,U', 'O', '', 'rw,Z,'):
            refused(self, self.build, 'generate', [self.node(), box.Mount(work, '/work', opts), box.Mount(gen, '/opt/gen', 'ro,Z')], command)

    def test_there_is_no_caller_supplied_destination_or_extra_destination_table(self):
        with self.assertRaises(TypeError):
            box.build_run_args(mcp_spec(self.s), extra_dst={'/work': ('rw,U',)}, **self.ctx)
        with self.assertRaises(TypeError):
            box.check_run_args([], step='mcp', extra_dst={}, **self.ctx)
        root = self.scratch_root()
        os.mkdir(os.path.join(root, 'w'), 0o700)
        refused(self, self.build, 'package', [self.node(), self.app(), box.Mount(os.path.join(root, 'w'), '/work', 'rw,Z')],
                ['/opt/node/bin/node'])
        refused(self, self.build, 'package', [self.node(), self.app(), self.app()], ['/opt/node/bin/node'])


class StepTable(StepCase):
    """P2-2: each step fixes image kind, network, mounts and argv shape."""

    def test_every_step_in_the_table_and_its_network(self):
        self.assertEqual({n: s.network for n, s in box.STEPS.items()},
                         {'mcp': 'none', 'mcp-cli': 'none', 'package': 'none', 'browsers': 'none', 'resolve': 'pasta',
                          'generate': 'none', 'refresh-install': 'pasta', 'refresh-sync': 'none', 'canary-none': 'none',
                          'canary-pasta': 'pasta'})
        self.assertEqual(box.STEPS['browsers'].image_kind, 'browsers')
        self.assertEqual({n for n, s in box.STEPS.items() if s.shm}, {'browsers'})
        self.assertEqual([n for n, s in box.STEPS.items() if s.network == 'pasta' and any(sl.source in ('app', 'session', 'session-input') for sl in s.slots)], [])

    def test_a_networked_step_can_never_mount_the_app(self):
        root = self.scratch_root()
        work = os.path.join(root, 'w')
        os.mkdir(work, 0o700)
        for step in ('resolve', 'refresh-install', 'canary-pasta'):
            args = self.build_step(step, work)
            self.assertIn(box.NETWORK_PASTA, args)
            refused(self, box.build_run_args, box.RunSpec(step, IMAGE, ('/opt/node/bin/npm',), (self.node(), self.app())),
                    **self.ctx)
            for opts in ('O', 'ro,Z', 'rw,Z'):
                refused(self, box.build_run_args, box.RunSpec(step, IMAGE, ('/opt/node/bin/npm',),
                                                              (self.node(), box.Mount(str(self.s.app), '/work', opts))), **self.ctx)

    def build_step(self, step, work):
        if step == 'resolve':
            return self.build(step, [self.node(), box.Mount(work, '/work', 'rw,Z')], NPM_INSTALL)
        if step == 'refresh-install':
            pnpm = os.path.join(os.path.dirname(work), 'pnpm')
            os.mkdir(pnpm, 0o700)
            return self.build(step, [self.node(), box.Mount(pnpm, '/opt/pnpm', 'ro,Z'),
                                     box.Mount(work, box.WORK_SVELTE_DEV, 'rw,Z')],
                              PNPM_INSTALL)
        return self.build(step, [], ['/bin/bash', '-c', box.CANARY_SCRIPT.replace('__PORT__', '9').replace('__CONTROL__', box.CANARY_CONTROL_ADDRESS)])

    def test_the_run_spec_has_no_network_or_flag_fields(self):
        for field in ('network', 'interactive', 'timeout', 'workdir', 'shm_size'):
            with self.assertRaises(TypeError):
                box.RunSpec(step='package', image=IMAGE, command=('/opt/node/bin/node',), **{field: 1})

    def test_the_step_decides_the_flags(self):
        mcp = box.build_run_args(mcp_spec(self.s), **self.ctx)
        self.assertIn('-i', mcp)
        self.assertNotIn('--timeout', mcp)
        package = self.build('package', [self.node(), self.app()], ['/opt/node/bin/node'])
        for flag in ('-i', '-w', '--shm-size=2g'):
            self.assertNotIn(flag, package)
        self.assertEqual(package[package.index('--timeout') + 1], '3600')
        browsers = self.build('browsers', [self.node(), self.app()], ['/opt/node/bin/npm', 'run', 'test'])
        self.assertIn('--shm-size=2g', browsers)
        self.assertEqual([a for a in browsers if a.startswith('--shm')], ['--shm-size=2g'])
        refused(self, box.check_run_args, [*package[:2], '--shm-size=2g', *package[2:]], step='package', **self.ctx)

    def test_each_steps_command_shape(self):
        node, app = self.node(), self.app()
        for step in ('package', 'browsers'):
            self.build(step, [node, app], ['/opt/node/bin/node', 'x.js'])
            self.build(step, [node, app], ['/opt/node/bin/npm', 'run', 'lint'])
            for command in (['/bin/sh', '-c', 'id'], ['/opt/node/bin/npx', 'x'], ['node'], ['/opt/node/bin/../x']):
                refused(self, self.build, step, [node, app], command)
        refused(self, self.build, 'mcp-cli', [], ['/opt/node/bin/node'])
        cli = [box.NODE_BIN, box.PRELOAD_IMPORT, box.SERVER_JS]
        for tail in (['__mcp'], ['nosuch'], [], ['list-sections', 'x'], ['get-documentation', 'a'], ['get-documentation', '--', '-v'],
                     ['get-documentation', '--', 'a,,b'], ['svelte-autofixer', '--', '/opt/mcp-cli-input/x.svelte'],
                     ['svelte-autofixer', '--', '/etc/passwd'], ['svelte-autofixer', '--async', '--async', '--', '/opt/mcp-cli-input/Component.svelte'],
                     ['svelte-autofixer', '--svelte-version', '6', '--', '/opt/mcp-cli-input/Component.svelte']):
            with self.subTest(tail=tail):
                with self.assertRaises(box.BoxError):
                    box.check_command('mcp-cli', tuple(cli + tail))
        for tail in (['list-sections'], ['get-documentation', '--', 'svelte/$state,kit/load'],
                     ['svelte-autofixer', '--async', '--svelte-version', '5.59.2', '--', '/opt/mcp-cli-input/Component.svelte.ts']):
            box.check_command('mcp-cli', tuple(cli + tail))

    def test_unknown_steps_and_a_step_without_its_required_slots(self):
        refused(self, box.build_run_args, box.RunSpec('nosuch', IMAGE, ('/x',)), **self.ctx)
        refused(self, self.build, 'package', [self.node()], ['/opt/node/bin/node'])
        refused(self, self.build, 'package', [self.app()], ['/opt/node/bin/node'])
        refused(self, self.build, 'resolve', [self.node()], ['/opt/node/bin/npm'])

    def generate_args(self, **kwargs):
        root = self.scratch_root()
        work, gen = os.path.join(root, 'w'), os.path.join(root, 'g')
        os.mkdir(work, 0o700)
        os.mkdir(gen, 0o700)
        spec = box.RunSpec('generate', IMAGE, ('/opt/node/bin/node', '/opt/gen/launch.mjs', 'x'),
                           (self.node(), box.Mount(work, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z')), **kwargs)
        return box.build_run_args(spec, **self.ctx)

    def test_the_generate_step_has_the_r11_environment_and_a_timeout(self):
        """r11 step 2: env only PATH (the one directory holding the Node link), HOME=/nonexistent and LANG, a box timeout."""
        args = self.generate_args()
        env = [args[i + 1] for i, a in enumerate(args) if a == '--env']
        self.assertEqual(sorted(env), ['HOME=/nonexistent', 'LANG=C.UTF-8', 'PATH=/opt/gen/bin'])
        self.assertEqual(args[args.index('--timeout') + 1], '60')
        self.assertIn('--network=none', args)
        self.assertNotIn('-i', args)
        self.assertEqual(box.STEPS['generate'].timeout, box.GENERATE_TIMEOUT)

    def test_the_generate_environment_is_exact_and_other_steps_keep_theirs(self):
        args = self.generate_args()
        for bad in ('HOME=/tmp/home', 'PATH=/opt/node/bin:/usr/bin:/bin', 'PATH=/opt/gen/bin:/usr/bin', 'LANG=C'):
            name = bad.split('=')[0]
            changed = [bad if a.startswith(name + '=') else a for a in args]
            refused(self, box.check_run_args, changed, step='generate', **self.ctx)
        refused(self, box.check_run_args, args + [], step='package', **self.ctx)
        refused(self, box.check_run_args, [a for a in args if a not in ('--timeout', '60')], step='generate', **self.ctx)
        with self.assertRaises(box.BoxError):
            self.generate_args(env=(('PATH', '/x'),))
        for step in box.STEPS:
            if step not in ('generate', 'resolve'):
                self.assertEqual(box.STEPS[step].env, box.FIXED_ENV)
        self.assertEqual(dict(box.STEPS['resolve'].env), {
            'HOME': '/tmp/home', 'PATH': '/opt/node/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8',
            'npm_config_userconfig': '/work/npmrc-user', 'npm_config_globalconfig': '/work/npmrc-global',
            'npm_config_update_notifier': 'false', 'npm_config_cache': '/tmp/npm-cache'})

    def test_the_read_back_expects_the_steps_own_environment(self):
        spec = box.with_session(box.RunSpec('generate', IMAGE, ('/opt/node/bin/node', '/opt/gen/launch.mjs')), SID)
        document = {'Name': spec.name, 'Path': '/opt/node/bin/node', 'Args': ['/opt/gen/launch.mjs'],
                    'Config': {'Labels': {box.LABEL_KEY: SID},
                               'Env': ['HOME=/nonexistent', 'PATH=/opt/gen/bin', 'LANG=C.UTF-8', 'OC_DASHBOARD_CANARY=1']}}
        problems = box.inspect_problems(document, box.STEPS['generate'], spec, [])
        self.assertFalse([p for p in problems if p.startswith('environment')], problems)
        document['Config']['Env'][0] = 'HOME=/tmp/home'
        self.assertIn('environment HOME', box.inspect_problems(document, box.STEPS['generate'], spec, []))

    def test_the_docs_refresh_steps_take_their_scratch_destinations(self):
        root = self.scratch_root()
        pnpm = os.path.join(root, 'pnpm')
        svelte_dev = os.path.join(root, 'src', 'svelte.dev')
        out = os.path.join(root, 'out')
        os.makedirs(svelte_dev, 0o700)
        for d in (pnpm, out):
            os.mkdir(d, 0o700)
        mounts = [self.node(), box.Mount(svelte_dev, box.WORK_SVELTE_DEV, 'O')]
        for name in box.REPO_LINKS:
            d = os.path.join(root, 'src', name)
            os.mkdir(d, 0o700)
            mounts.append(box.Mount(d, box.REPOS_DIR + '/' + name, 'ro,Z'))
        mounts.append(box.Mount(out, box.OUT_DIR, 'rw,Z'))
        args = self.build('refresh-sync', mounts, ['/opt/node/bin/node', box.WORK_SVELTE_DEV + '/apps/svelte.dev/scripts/sync-docs/index.ts'])
        self.assertIn('--network=none', args)
        refused(self, self.build, 'refresh-sync', mounts, ['/opt/node/bin/node', '/etc/x'])
        args = self.build('refresh-install', [self.node(), box.Mount(pnpm, '/opt/pnpm', 'ro,Z'), box.Mount(svelte_dev, box.WORK_SVELTE_DEV, 'rw,Z')],
                          PNPM_INSTALL)
        self.assertIn(box.NETWORK_PASTA, args)
        refused(self, self.build, 'refresh-install', [self.node(), box.Mount(pnpm, '/opt/pnpm', 'ro,Z'), box.Mount(svelte_dev, box.WORK_SVELTE_DEV, 'O')],
                PNPM_INSTALL)


class ScratchRoots(StepCase):
    """R1-P3-4: a scratch root is the session's: it lives and dies with the session lock, never by age."""

    def test_new_scratch_is_the_sessions_private_root(self):
        root = box.new_scratch(self.session)
        self.assertEqual(root, str(self.s.base / 'scratch' / SID))
        self.assertEqual(os.stat(root).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(self.s.base / 'scratch').st_mode & 0o777, 0o700)
        self.assertEqual(box.new_scratch(self.session), root)         # asking twice gives the same root

    def test_remove_scratch_removes_the_sessions_root_only(self):
        root = box.new_scratch(self.session)
        pathlib.Path(root, 'x').write_text('x')
        other = box.Session.start(self.s.base)
        theirs = box.new_scratch(other)
        box.remove_scratch(self.session)
        self.assertFalse(os.path.exists(root))
        self.assertTrue(os.path.exists(theirs))
        other.finish()

    def test_finish_removes_the_scratch_root_with_the_run_directory(self):
        other = box.Session.start(self.s.base)
        theirs = box.new_scratch(other)
        pathlib.Path(theirs, 'file').write_text('x')
        self.assertTrue(other.finish())
        self.assertFalse(os.path.exists(theirs))

    def test_a_scratch_root_is_never_swept_by_age_while_its_session_lives(self):
        root = box.new_scratch(self.session)
        os.utime(root, (time.time() - 30 * 86400, time.time() - 30 * 86400))
        pathlib.Path(root, 'work').mkdir()
        box.reap(self.s.base, now=time.time() + 30 * 86400)
        self.assertTrue(os.path.exists(root))

    def test_the_reaper_removes_the_scratch_root_of_a_dead_session_and_of_no_session(self):
        dead = box.Session.start(self.s.base)
        dead_root = box.new_scratch(dead)
        os.close(dead.lock_fd)                                         # the owner died: lock released, files stay
        orphan = self.s.base / 'scratch' / ('b' * 32)                   # a root whose session left no lock at all
        orphan.mkdir(mode=0o700)
        live_root = box.new_scratch(self.session)
        box.reap(self.s.base)
        self.assertFalse(os.path.exists(dead_root))
        self.assertFalse(orphan.exists())
        self.assertTrue(os.path.exists(live_root))


class PinnedConfiguration(StepCase):
    """P2-3 and P3-11: the committed override pins every security-relevant key; Podman is read back before start."""

    PINS = {
        'containers': {'annotations': [], 'base_hosts_file': '', 'cgroup_conf': [], 'cgroupns': 'private', 'cgroups': 'enabled',
                       'default_capabilities': [], 'default_sysctls': [], 'default_ulimits': [], 'devices': [],
                       'dns_options': [], 'dns_searches': [], 'dns_servers': [], 'env': ['OC_DASHBOARD_CANARY=1'],
                       'env_host': False, 'http_proxy': False, 'init': False, 'ipcns': 'private', 'keyring': True,
                       'label': True, 'label_users': False, 'mounts': [], 'netns': 'private', 'no_hosts': True,
                       'pidns': 'private', 'privileged': False, 'read_only': True, 'seccomp_profile': '',
                       'userns': 'host', 'utsns': 'private', 'volumes': []},
        'network': {'pasta_options': []},
        'engine': {'active_service': '', 'conmon_path': ['/usr/bin/conmon'], 'hooks_dir': [], 'remote': False,
                   'runtime': 'crun', 'runtime_flags': [], 'runtimes': {'crun': ['/usr/bin/crun']}},
    }

    def test_every_security_relevant_key_is_pinned(self):
        document = tomllib.loads(box.CONTAINERS_CONF.read_text())
        self.assertEqual(document, self.PINS)

    def test_the_file_is_hash_checked_and_a_private_verified_copy_is_handed_to_podman(self):
        self.assertEqual(hashlib_sha(box.CONTAINERS_CONF.read_bytes()), box.CONF_SHA256)
        path = box.conf_path()
        self.assertEqual(pathlib.Path(path).read_bytes(), box.CONTAINERS_CONF.read_bytes())
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        pathlib.Path(path).write_bytes(b'[containers]\nvolumes=["/:/host"]\n')                    # a swapped copy is rewritten
        self.assertEqual(pathlib.Path(box.conf_path()).read_bytes(), box.CONTAINERS_CONF.read_bytes())

    def test_an_edited_working_tree_file_is_refused(self):
        edited = self.s.root / 'edited.conf'
        edited.write_bytes(box.CONTAINERS_CONF.read_bytes().replace(b'label = true', b'label = false'))
        with mock.patch.object(box, 'CONTAINERS_CONF', edited):
            refused(self, box.conf_path)
            refused(self, box.host_command, [box.PODMAN, 'ps'])

    def only_the_fixture_session(self):
        return sorted(os.listdir(self.s.base / 'sessions')) == [f'{SID}.lock']

    GOOD_ENV = ['HOME=/tmp/home', 'PATH=/opt/node/bin:/usr/bin:/bin', 'LANG=C.UTF-8', 'OC_DASHBOARD_CANARY=1']

    def test_a_correct_box_passes_the_read_back_and_a_wrong_one_is_refused_and_removed(self):
        base = mcp_spec(self.s)
        box.create_box(base, **self.ctx)
        self.assertEqual(len(self.s.containers()), 1)
        self.assertEqual([c['args'][0] for c in self.s.calls() if c['args'][0] in ('info', 'create', 'init', 'inspect')],
                         ['info', 'create', 'init', 'inspect'])
        box.remove_named(base.name, deadline=time.monotonic() + 10)
        cases = {
            'containers.conf override is not in effect': {'Config.Env': self.GOOD_ENV[:3]},
            'environment PWD is not on the list': {'Config.Env': self.GOOD_ENV + ['PWD=/home/x']},
            'environment NODE_OPTIONS is not on the list': {'Config.Env': self.GOOD_ENV + ['NODE_OPTIONS=--x']},
            'environment BROWSER is not on the list': {'Config.Env': self.GOOD_ENV + ['BROWSER=x']},
            'environment npm_config_registry is not on the list': {'Config.Env': self.GOOD_ENV + ['npm_config_registry=http://x']},
            'environment GIT_DIR is not on the list': {'Config.Env': self.GOOD_ENV + ['GIT_DIR=/x']},
            'environment HOME twice': {'Config.Env': self.GOOD_ENV + ['HOME=/tmp/home']},
            'environment HOME': {'Config.Env': ['HOME=/app'] + self.GOOD_ENV[1:]},
            'the OCI runtime is not crun': {'OCIRuntime': 'krun'},
            'mounts differ': {'Mounts': [{'Source': '/leak', 'Destination': '/leak', 'Mode': '', 'RW': False}]},
            'binds differ': {'HostConfig.Binds': ['/leak:/leak:ro']},
            'tmpfs mounts other': {'HostConfig.Tmpfs': {'/tmp': 'x', '/data': 'y'}},
            'devices': {'HostConfig.Devices': [{'PathOnHost': '/dev/null'}]},
            'added capabilities': {'HostConfig.CapAdd': ['CAP_SYS_ADMIN']},
            'privileged': {'HostConfig.Privileged': True},
            'a writable root': {'HostConfig.ReadonlyRootfs': False},
            'security options': {'HostConfig.SecurityOpt': ['no-new-privileges', 'label=disable']},
            'the IPC namespace': {'HostConfig.IpcMode': 'host'},
            'the PID namespace': {'HostConfig.PidMode': 'host'},
            'the UTS namespace': {'HostConfig.UTSMode': 'host'},
            'the cgroup namespace': {'HostConfig.CgroupMode': 'host'},
            'the user namespace': {'HostConfig.UsernsMode': 'host'},
            'DNS or host entries': {'HostConfig.ExtraHosts': ['x:1.1.1.1']},
            'network mode': {'HostConfig.NetworkMode': 'host'},
            'memory or pids': {'HostConfig.PidsLimit': 99999},
            'removed after it ends': {'HostConfig.AutoRemove': False},
            'shm size': {'HostConfig.ShmSize': 10 * 1024 ** 3},
            'annotations': {'Config.Annotations': {'x': 'y'}},
            'SELinux separation is off': {'ProcessLabel': ''},
            'command': {'Path': '/bin/sh'},
            'stdin': {'Config.OpenStdin': False},
            'label': {'Config.Labels': {}},
            'the OCI config path is not in the container': {'OCIConfigPath': '/etc/passwd'},
        }
        for needle, patch in cases.items():
            with self.subTest(needle=needle):
                self.s.set_conf({'inspect_patch': patch})
                message = refused(self, box.create_box, mcp_spec(self.s), **self.ctx)
                self.assertIn(needle, message)
                self.assertEqual(self.s.containers(), {}, 'the refused box was removed')

    def test_the_final_oci_spec_is_read_back_and_a_difference_refuses_and_removes_the_box(self):
        """R1-P2-1: what `podman inspect` cannot see (a mounts.conf, anything added at init) is in config.json."""
        planted = {'destination': '/run/.x', 'type': 'bind', 'source': '/home/x/.ssh', 'options': ['bind', 'rprivate']}
        cases = {
            'OCI mount /root/.ssh is not on the list': {'oci_extra_mounts': [{**planted, 'destination': '/root/.ssh'}]},
            'OCI mount /run/secrets source': {'oci_extra_mounts': [{**planted, 'destination': '/run/secrets'}]},
            '/run/secrets is not empty': {'plant_secrets': ['id_fake_key']},
            'OCI mount /app is not the argv': {'oci_patch': {'mounts': 'overlay-lower'}},
            'OCI process args': {'oci_patch': {'process.args': ['/bin/sh']}},
            'OCI environment EVIL is not on the list': {'oci_patch': {'process.env': ['EVIL=1'] + GOOD_ENV_FOR_OCI}},
            'OCI environment HOME': {'oci_patch': {'process.env': ['HOME=/app'] + GOOD_ENV_FOR_OCI[1:]}},
            'OCI process user': {'oci_patch': {'process.user': {'uid': 1000, 'gid': 0}}},
            'OCI capabilities are not all dropped': {'oci_patch': {'process.capabilities': {'bounding': ['CAP_SYS_ADMIN']}}},
            'OCI no-new-privileges': {'oci_patch': {'process.noNewPrivileges': False}},
            'OCI SELinux process label': {'oci_patch': {'process.selinuxLabel': ''}},
            'OCI SELinux mount label': {'oci_patch': {'linux.mountLabel': ''}},
            'OCI namespaces': {'oci_patch': {'linux.namespaces': [{'type': 'pid'}, {'type': 'network'}, {'type': 'mount'}]}},
            'OCI namespace joined by path': {'oci_patch': {'linux.namespaces': [
                {'type': 'pid'}, {'type': 'network', 'path': '/proc/1/ns/net'}, {'type': 'ipc'}, {'type': 'uts'},
                {'type': 'mount'}, {'type': 'cgroup'}]}},
            'OCI seccomp profile': {'oci_patch': {'linux.seccomp': {'defaultAction': 'SCMP_ACT_ALLOW'}}},
            'OCI devices, sysctls or id mappings': {'oci_patch': {'linux.sysctl': {'net.ipv4.ip_forward': '1'}}},
            'OCI root file system': {'oci_patch': {'root': {'path': '/fake/merged', 'readonly': False}}},
            'OCI hooks': {'oci_patch': {'hooks': {'prestart': [{'path': '/usr/bin/x'}]}}},
            'OCI annotations: run.oci.handler': {'oci_patch': {'annotations': {'run.oci.handler': 'krun'}}},
            'OCI memory or pids limit': {'oci_patch': {'linux.resources': {'memory': {'limit': 1}, 'pids': {'limit': 1}}}},
            'OCI device rules': {'oci_patch': {'linux.resources': {'memory': {'limit': 4 * 1024 ** 3}, 'pids': {'limit': 1024},
                                                                    'devices': [{'allow': True}]}}},
        }
        for needle, conf in cases.items():
            with self.subTest(needle=needle):
                conf = dict(conf)
                if conf.get('oci_patch', {}).get('mounts') == 'overlay-lower':
                    conf['oci_patch'] = {'mounts': []}
                    needle = 'OCI mount /opt/svelte-docs is missing'
                self.s.set_conf(conf)
                message = refused(self, box.create_box, mcp_spec(self.s), **self.ctx)
                self.assertIn(needle, message)
                self.assertEqual(self.s.containers(), {})
                self.assertEqual(self.s.starts(), [])

    def test_an_empty_run_secrets_mount_is_the_only_one_allowed_and_a_filled_one_is_the_mounts_conf_attack(self):
        self.s.set_conf({'plant_secrets': []})
        box.create_box(mcp_spec(self.s), **self.ctx)
        box.remove_named(mcp_spec(self.s).name, deadline=time.monotonic() + 10)
        self.s.set_conf({'plant_secrets': ['id_fake_key']})
        refused(self, box.create_box, mcp_spec(self.s), **self.ctx)

    def test_the_engine_must_be_local_rootless_with_the_pinned_crun_and_conmon(self):
        for output in ('false false /usr/bin/crun /usr/bin/conmon', 'true true /usr/bin/crun /usr/bin/conmon',
                       'true false /usr/bin/krun /usr/bin/conmon', 'true false /usr/bin/crun /tmp/conmon',
                       'true false /usr/bin/crun', '', 'true false /tmp/crun /usr/bin/conmon'):
            with self.subTest(output=output):
                self.s.set_conf({'info_output': output})
                message = refused(self, box.create_box, mcp_spec(self.s), **self.ctx)
                self.assertIn('local rootless engine', message)
                self.assertEqual([c for c in self.s.calls() if c['args'][0] == 'create'], [])
        self.s.set_conf({'info_status': 125})
        refused(self, box.create_box, mcp_spec(self.s), **self.ctx)

    def test_a_failed_create_init_or_inspect_stops_the_launch_and_removes_the_name(self):
        spec = mcp_spec(self.s)
        self.s.set_conf({'create_fail': 125})
        self.assertIn('could not create', refused(self, box.create_box, spec, **self.ctx))
        self.s.set_conf({'init_fail': 125})
        self.assertIn('could not initialise', refused(self, box.create_box, spec, **self.ctx))
        self.s.set_conf({'inspect_fail': 1})
        refused(self, box.create_box, spec, **self.ctx)
        self.assertEqual(self.s.containers(), {})
        self.assertEqual(self.s.starts(), [])

    def test_a_box_needs_a_session_with_its_label_and_name(self):
        spec = mcp_spec(self.s)
        refused(self, box.create_box, spec, **{**self.ctx, 'session': None})
        refused(self, box.create_box, spec, **{**self.ctx, 'session': 'nothex'})
        refused(self, box.create_box, dataclasses.replace(spec, name='oc-dashboard-' + '2' * 32), **self.ctx)
        refused(self, box.create_box, dataclasses.replace(spec, label='oc-dashboard-mcp=' + '2' * 32), **self.ctx)
        box.create_box(dataclasses.replace(spec, name='', label=''), **self.ctx)           # derived from the session

    def test_mcp_mcp_cli_and_run_refuse_before_start_when_the_override_is_not_in_effect(self):
        self.s.ready(repo=False)
        self.s.set_conf({'inspect_patch': {'Config.Env': self.GOOD_ENV[:3]}})
        for run in (lambda: box.cmd_mcp([], client_in=io.BytesIO(), client_out=io.BytesIO()),
                    lambda: box.cmd_mcp_cli(['list-sections'], stdout=io.BytesIO(), stderr=io.BytesIO()),
                    lambda: box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO())):
            refused(self, run)
            self.assertEqual(self.s.starts(), [])
            self.assertEqual(self.s.containers(), {})
            self.assertTrue(self.only_the_fixture_session())

    def test_canary_problems_detect_a_disabled_label_an_extra_mount_and_the_rest(self):
        good = {'status': '0', 'env_canary': '1', 'proxy': '0', 'shm_entries': '0', 'home': '/tmp/home', 'node_options': 'unset',
                'label': 'system_u:system_r:container_t:s0:c1,c2', 'mounts': ' / /proc /app /tmp', 'nics': 'lo ',
                'write_node_modules': 'ok', 'write_package_json': 'ok'}
        probes = {key: 'timeout' for key in ('probe_guest_addr', 'probe_control_addr', 'probe_guest_addr_listener', 'probe_control_addr_listener',
                                              'probe_gateway', 'probe_gateway_listener')}
        results = {'none': dict(good), 'pasta': {**good, 'nics': 'eth0 lo ', **probes}, 'app_untouched': {'entries': ''},
                   'listener': {'hits': 0, 'lost': '', 'port': '31337', 'record': [], 'named': ''}}
        self.assertEqual(box.canary_problems(results), [])
        for name, change, needle in (
                ('none', {'label': ''}, 'SELinux'), ('none', {'label': 'system_u:system_r:spc_t:s0'}, 'SELinux'),
                ('none', {'mounts': ' / /proc /leak'}, 'unexpected mount points'),
                ('none', {'env_canary': 'unset'}, 'override'), ('none', {'proxy': '1'}, 'proxy'),
                ('none', {'nics': 'lo eth0'}, 'network interface'), ('none', {'status': '1'}, 'failed'),
                ('none', {'shm_entries': '3'}, '/dev/shm'), ('pasta', {'probe_guest_addr': 'connected'}, 'connected'),
                ('pasta', {'probe_guest_addr_listener': 'connected'}, 'connected'), ('pasta', {'probe_guest_addr': 'refused'}, 'its control')):
            with self.subTest(change=change):
                broken = {k: dict(v) for k, v in results.items()}
                broken[name].update(change)
                self.assertTrue([p for p in box.canary_problems(broken) if needle in p], box.canary_problems(broken))
        results['app_untouched'] = {'entries': 'package.json'}
        self.assertTrue(box.canary_problems(results))

    def test_the_canary_command_uses_the_verified_image_and_no_app_in_the_networked_box(self):
        self.s.ready(repo=False)
        self.s.image_error = 'run the build'
        refused(self, box.cmd_canary, [])
        self.assertEqual(self.s.calls(), [])
        refused(self, box.cmd_canary, ['IMAGE'], code=2)
        step = box.STEPS['canary-pasta']
        self.assertEqual(step.slots, ())
        self.assertEqual([s.source for s in box.STEPS['canary-none'].slots], ['scratch'])

    def test_run_canary_runs_the_two_steps_and_removes_its_scratch(self):
        self.s.ready(repo=False)
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\n'})
        with mock.patch.object(box, 'open_canary_listener', lambda parent: FakeListener(self)):
            results = box.run_canary(IMAGE)
        self.assertEqual(set(results), {'none', 'pasta', 'listener', 'asked', 'app_untouched'})
        self.assertEqual(results['asked'], {'pasta': True})
        creates = self.s.runs()
        self.assertEqual([r['parsed']['network'] for r in creates], [['--network=none'], [box.NETWORK_PASTA]])
        self.assertEqual(sorted(creates[0]['mounts']), ['/app'])
        self.assertEqual(creates[1]['mounts'], {})
        self.assertEqual(os.listdir(self.s.base / 'scratch'), [])
        self.assertEqual(self.s.containers(), {})
        self.assertTrue(self.only_the_fixture_session())


GOOD_ENV_FOR_OCI = ['HOME=/tmp/home', 'PATH=/opt/node/bin:/usr/bin:/bin', 'LANG=C.UTF-8', 'OC_DASHBOARD_CANARY=1']


def hashlib_sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


class DocsLockVersion(BoundedTestCase):
    """P2-4: the installed @sveltejs/mcp equals the docs lock's (and the app lock's) before anything starts."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def snapshot(self, version):
        manifest = b'{"files": []}'
        lock = {'manifest_sha256': 'a' * 64, 'resolved': {'@sveltejs/mcp': version, 'svelte': '5.59.2'}}
        return {'svelte-docs.lock': json.dumps(lock).encode(), 'manifest.json': manifest, 'sections.json': b'{}',
                'pages/docs/svelte/state.txt': b'x\n'}

    def both(self):
        return (lambda: box.cmd_mcp_cli(['list-sections'], stdout=io.BytesIO(), stderr=io.BytesIO()),
                lambda: box.cmd_mcp([], client_in=io.BytesIO(), client_out=io.BytesIO()))

    def test_a_docs_lock_that_names_another_version_stops_both_commands_before_podman(self):
        self.s.ready(snapshot=self.snapshot('0.1.30'))
        for run in self.both():
            message = refused(self, run)
            self.assertIn('docs lock', message)
            self.assertEqual(self.s.runs(), [])
            self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
            self.assertEqual(os.listdir(self.s.base / 'run'), [])

    def test_a_matching_docs_lock_starts(self):
        self.s.ready(snapshot=self.snapshot('0.1.31'))
        self.s.set_conf({})
        status = box.cmd_mcp_cli(['list-sections'], stdout=io.BytesIO(), stderr=io.BytesIO())
        self.assertEqual(status, 0)
        self.assertEqual(len(self.s.runs()), 1)

    def test_before_the_docs_pr_there_is_no_docs_lock_and_the_app_lock_decides(self):
        self.s.ready()
        self.s.set_conf({})
        self.assertEqual(box.cmd_mcp_cli(['list-sections'], stdout=io.BytesIO(), stderr=io.BytesIO()), 0)
        self.s.make_install(version='0.1.31', lock_version='0.1.32')
        refused(self, box.cmd_mcp_cli, ['list-sections'], stdout=io.BytesIO(), stderr=io.BytesIO())

    def test_unit_cases(self):
        run = self.s.base / 'run' / SID
        run.mkdir(parents=True)
        box.check_docs_version(run, '0.1.31')                                    # no docs lock: nothing to compare
        for text in ('{"resolved": {"@sveltejs/mcp": "0.1.31"}}',):
            (run / 'svelte-docs.lock').write_text(text)
            box.check_docs_version(run, '0.1.31')
            refused(self, box.check_docs_version, run, '0.1.32')
        for text in ('{}', '{"resolved": 1}', '{"resolved": {}}', '[]', 'not json', '{"resolved": {"@sveltejs/mcp": ["0.1.31"]}}'):
            (run / 'svelte-docs.lock').write_text(text)
            refused(self, box.check_docs_version, run, '0.1.31')


if __name__ == '__main__':
    unittest.main()
