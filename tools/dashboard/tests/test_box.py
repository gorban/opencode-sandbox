"""box.py: argv tests with Podman stubbed, the closed grammar, the sandbox refusal and the pre-Podman checks."""

import dataclasses
import hashlib
import io
import json
import os
import pathlib
import re
import socket
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests import box_support as support
from tools.dashboard.tests.box_support import BoundedTestCase, ScratchDir
from tools.dashboard.tests.box_support import IMAGE, Scratch, mcp_spec

ROOT = pathlib.Path(__file__).resolve().parents[3]
BOX_PY = ROOT / 'tools' / 'dashboard' / 'box.py'


def box_gate():
    from tools.dashboard import gate
    return gate


def refused(test, function, *args, code=1, **kwargs):
    with test.assertRaises(box.BoxError) as caught:
        function(*args, **kwargs)
    test.assertEqual(caught.exception.code, code, str(caught.exception))
    return str(caught.exception)


class Constants(BoundedTestCase):
    """The hash constants tie to the files, so an edit without the constant fails here (an accident guard)."""

    def test_preload_sha256_matches_the_file(self):
        data = (ROOT / 'tools' / 'dashboard' / 'svelte-docs-preload.mjs').read_bytes()
        self.assertEqual(box.PRELOAD_SHA256, hashlib.sha256(data).hexdigest())

    def test_treehash_sha256_matches_the_file(self):
        self.assertEqual(box.TREEHASH_SHA256, hashlib.sha256(box.TREEHASH_SOURCE.read_bytes()).hexdigest())

    def test_fixed_paths_and_search_path(self):
        self.assertEqual(box.HOST_DISPATCH, '/usr/bin/distrobox-host-exec')
        self.assertEqual(box.HOST_PATH, '/usr/bin:/bin')
        self.assertEqual((box.PODMAN, box.GIT, box.HOST_PYTHON), ('/usr/bin/podman', '/usr/bin/git', '/usr/bin/python3'))

    def test_the_containers_conf_carries_the_canary_key(self):
        text = box.CONTAINERS_CONF.read_text()
        self.assertIn('OC_DASHBOARD_CANARY=1', text)

    def test_caps_of_the_one_shot_mode(self):
        self.assertEqual((box.CLI_STDOUT_CAP, box.CLI_STDERR_CAP, box.CLI_INPUT_CAP, box.CLI_TIMEOUT),
                         (4 * 1024 * 1024, 64 * 1024, 256 * 1024, 60))


class SandboxRefusal(BoundedTestCase):
    def setUp(self):
        self.tmp = ScratchDir()                  # a scratch directory the guard accepts (the copy of box.py below is registered by its text)
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(os.path.realpath(self.tmp.name))

    def clone(self, parent):
        repo = parent / 'clone'
        (repo / 'apps' / 'dashboard').mkdir(parents=True)
        return repo

    def test_a_copy_under_the_account_sandbox_is_refused_even_when_home_points_elsewhere(self):
        account = self.root / 'account'
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        repo = self.clone(account / 'opencode-sandbox')
        pw = types.SimpleNamespace(pw_dir=str(account))
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.dict(os.environ, {'HOME': str(elsewhere)}):
            refused(self, box.find_app, repo, repo / 'apps' / 'dashboard')

    def test_a_copy_under_homes_opencode_sandbox_is_refused_too(self):
        account = self.root / 'account'
        account.mkdir()
        home = self.root / 'home'
        repo = self.clone(home / 'opencode-sandbox')
        pw = types.SimpleNamespace(pw_dir=str(account))
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.dict(os.environ, {'HOME': str(home)}):
            refused(self, box.find_app, repo, repo / 'apps' / 'dashboard')

    def test_a_symlink_into_the_sandbox_is_refused(self):
        account = self.root / 'account'
        inner = self.clone(account / 'opencode-sandbox')
        link = self.root / 'link'
        link.symlink_to(inner)
        pw = types.SimpleNamespace(pw_dir=str(account))
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw):
            refused(self, box.find_app, link, link / 'apps' / 'dashboard')

    def test_the_working_directory_must_be_apps_dashboard(self):
        account = self.root / 'account'
        account.mkdir()
        repo = self.clone(self.root / 'ok')
        pw = types.SimpleNamespace(pw_dir=str(account))
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.dict(os.environ, {'HOME': str(account)}):
            self.assertEqual(box.find_app(repo, repo / 'apps' / 'dashboard')[1], repo / 'apps' / 'dashboard')
            (repo / 'apps' / 'dashboard' / 'src').mkdir()
            for cwd in (repo, repo / 'apps', repo / 'apps' / 'dashboard' / 'src', self.root):
                refused(self, box.find_app, repo, cwd)

    def test_a_linked_apps_dashboard_is_refused(self):
        account = self.root / 'account'
        account.mkdir()
        target = self.root / 'elsewhere'
        target.mkdir()
        repo = self.root / 'repo'
        (repo / 'apps').mkdir(parents=True)
        (repo / 'apps' / 'dashboard').symlink_to(target)
        pw = types.SimpleNamespace(pw_dir=str(account))
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.dict(os.environ, {'HOME': str(account)}):
            refused(self, box.find_app, repo, target)
            refused(self, box.find_app, repo, repo / 'apps' / 'dashboard')
        linked = self.root / 'repo2'
        (linked).mkdir()
        (linked / 'apps').symlink_to(self.clone(self.root / 'real') / 'apps')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.dict(os.environ, {'HOME': str(account)}):
            refused(self, box.find_app, linked, linked / 'apps' / 'dashboard')

    def test_the_sandbox_checkout_is_refused_for_a_copy_of_the_script(self):
        """A copy of box.py under $HOME/opencode-sandbox stops before the launcher looks at anything else (box.refuse_in_sandbox, the
        first thing find_app does with the script's own path; the copy itself is never run: no interpreter runs a file the lane does not own)."""
        home = self.root / 'h'
        target = home / 'opencode-sandbox' / 'repo' / 'tools' / 'dashboard'
        target.mkdir(parents=True)
        (target / 'box.py').write_bytes(BOX_PY.read_bytes())
        pw = types.SimpleNamespace(pw_dir=str(home))
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.dict(os.environ, {'HOME': str(home)}):
            with self.assertRaisesRegex(box.BoxError, 'sandbox directory'):
                box.refuse_in_sandbox((target / 'box.py').resolve())


class HostArgv(BoundedTestCase):
    def test_the_wrapper_form(self):
        with Scratch() as s:
            command = box.host_command([box.PODMAN, 'ps'])
            self.assertEqual(command.argv[:3], (str(s.wrapper), '/usr/bin/env', '-i'))
            self.assertEqual(command.argv[-2:], (str(s.podman), 'ps'))
            self.assertEqual(command.env['PATH'], '/usr/bin:/bin')
            self.assertIn('PATH=/usr/bin:/bin', command.argv)
            self.assertEqual(sum(1 for w in command.argv if w.startswith('CONTAINERS_CONF_OVERRIDE=')), 1)
            override = [w for w in command.argv if w.startswith('CONTAINERS_CONF_OVERRIDE=')][0].split('=', 1)[1]
            self.assertEqual(pathlib.Path(override).parent, s.base)              # the verified private copy
            self.assertEqual(pathlib.Path(override).read_bytes(), box.CONTAINERS_CONF.read_bytes())

    def test_the_program_constants_are_absolute_usr_bin_paths(self):
        for name, value in (('PODMAN', box.PODMAN), ('GIT', box.GIT), ('HOST_PYTHON', box.HOST_PYTHON), ('ENV_BIN', box.ENV_BIN),
                            ('HOST_DISPATCH', box.HOST_DISPATCH)):
            self.assertTrue(value.startswith('/usr/bin/'), name)

    def test_the_real_constants_in_the_argv(self):
        """With nothing patched: argv[0] is the wrapper by path, its own PATH is fixed, no bare command name."""
        pw = types.SimpleNamespace(pw_dir='/home/someone')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.object(box, 'use_wrapper', lambda e=None: True):
            command = box.host_command(['/usr/bin/podman', 'ps'])
        self.assertEqual(command.argv[0], '/usr/bin/distrobox-host-exec')
        self.assertEqual(command.env['PATH'], '/usr/bin:/bin')
        box.check_host_argv(command.argv)
        bare = [w for w in command.argv[:command.argv.index('/usr/bin/podman')] if '/' not in w and '=' not in w and w != '-i']
        self.assertEqual(bare, [])

    def test_without_a_distrobox_the_same_line_runs_without_the_wrapper(self):
        pw = types.SimpleNamespace(pw_dir='/home/someone')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw):
            command = box.host_command(['/usr/bin/podman', 'ps'], wrapper=False)
        self.assertEqual(command.argv[:2], ('/usr/bin/env', '-i'))
        self.assertNotIn(box.HOST_DISPATCH, command.argv)
        box.check_host_argv(command.argv)

    def test_use_wrapper_follows_container_id(self):
        self.assertTrue(box.use_wrapper({'CONTAINER_ID': 'devbox'}))
        self.assertFalse(box.use_wrapper({}))

    def test_a_reduced_environment_still_finds_the_distrobox(self):
        with mock.patch.dict(os.environ, {'CONTAINER_ID': ''}), mock.patch.object(box.os.path, 'exists', lambda p: p == '/run/.containerenv'):
            self.assertTrue(box.use_wrapper())
        with mock.patch.dict(os.environ, {'CONTAINER_ID': ''}), mock.patch.object(box.os.path, 'exists', lambda p: False):
            self.assertFalse(box.use_wrapper())

    def test_a_bare_command_name_is_refused(self):
        pw = types.SimpleNamespace(pw_dir='/home/someone')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw):
            for program in (['podman', 'ps'], ['./podman'], ['git'], []):
                refused(self, box.host_command, program)
        refused(self, box.check_host_argv, ['/usr/bin/distrobox-host-exec', 'podman', 'ps'])
        refused(self, box.check_host_argv, ['/usr/bin/distrobox-host-exec', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'podman'])
        refused(self, box.check_host_argv, ['/usr/bin/env', '-i', 'PATH=/usr/bin:/bin:/tmp', '/usr/bin/podman'])
        refused(self, box.check_host_argv, ['/usr/bin/env', '-i', '/usr/bin/podman'])

    def test_the_environment_is_an_allowlist_not_inherited(self):
        pw = types.SimpleNamespace(pw_dir='/home/someone')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), \
                mock.patch.dict(os.environ, {'NPM_TOKEN': 'x', 'NODE_OPTIONS': '--x', 'HTTP_PROXY': 'p'}):
            command = box.host_command([box.PODMAN, 'ps'], wrapper=True)
        names = sorted(w.split('=')[0] for w in command.argv if re.fullmatch(r'[A-Z_]+=.*', w))
        self.assertEqual(names, ['CONTAINERS_CONF_OVERRIDE', 'HOME', 'PATH', 'XDG_RUNTIME_DIR'])
        self.assertEqual(sorted(command.env), ['HOME', 'PATH', 'XDG_RUNTIME_DIR'])

    def test_home_comes_from_the_password_database(self):
        pw = types.SimpleNamespace(pw_dir='/home/account')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw), mock.patch.dict(os.environ, {'HOME': '/tmp/evil'}):
            command = box.host_command([box.PODMAN, 'ps'], wrapper=True)
        self.assertIn('HOME=/home/account', command.argv)
        self.assertNotIn('HOME=/tmp/evil', command.argv)

    def test_git_is_by_absolute_path_and_hardened(self):
        command = box.git_command('/some/repo', ['ls-tree', 'HEAD'])
        self.assertEqual(command.argv[0], '/usr/bin/git')
        self.assertEqual(command.argv[1:7], ('-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.pager=cat'))
        for key, value in (('GIT_CONFIG_NOSYSTEM', '1'), ('GIT_CONFIG_GLOBAL', '/dev/null'),
                           ('GIT_NO_REPLACE_OBJECTS', '1'), ('GIT_OPTIONAL_LOCKS', '0')):
            self.assertEqual(command.env[key], value)
        self.assertEqual(command.env['PATH'], '/usr/bin:/bin')
        self.assertNotIn('HOME', command.env)

    def test_no_subprocess_in_box_names_a_bare_command(self):
        """Every Popen/run in box.py takes its argv from host_command, git_command or podman_run_command."""
        text = BOX_PY.read_text()
        for match in re.finditer(r'subprocess\.(run|Popen)\(([^\n]*)', text):
            self.assertRegex(match.group(2), r'(list\(command\.argv\)|list\(cmd\.argv\)|argv=|^words, env=(env|child|_child_env\(env\)))', match.group(0))
        self.assertNotRegex(text, r"\[\s*'(podman|git|python3?)'\s*[,\]]")
        self.assertNotIn("shell=True", text)


class RunArgv(BoundedTestCase):
    """The closed flag grammar of every box (the mount sources have their own tests in test_box_steps.py)."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        self.session = box.Session.start(self.s.base, session_id='1' * 32)
        self.args = box.build_run_args(mcp_spec(self.s), repo_root=self.s.repo, persistent=self.s.base,
                                       node_root=self.s.node, session='1' * 32)

    def check(self, args, step='mcp'):
        return box.check_run_args(args, step=step, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node,
                                  session='1' * 32)

    def rejected(self, args, step='mcp'):
        refused(self, self.check, args, step)

    def test_the_mcp_argv_is_exact(self):
        run = str(self.s.base / 'run' / ('1' * 32))
        self.assertEqual(self.args, [
            'create', '-i', '--rm', '--pull=never', '--cap-drop=all', '--security-opt', 'no-new-privileges', '--read-only',
            '--tmpfs', '/tmp:rw,size=2g', '--pids-limit', '1024', '--memory', '4g', '--http-proxy=false', '--no-hosts',
            '--stop-signal=SIGTERM', '--stop-timeout=10',
            '--network=none', '--name', f'oc-dashboard-{"1" * 32}', '--label', f'oc-dashboard-mcp={"1" * 32}',
            '--env', 'HOME=/tmp/home', '--env', 'PATH=/opt/node/bin:/usr/bin:/bin', '--env', 'LANG=C.UTF-8',
            '-v', f'{run}:/opt/svelte-docs:ro,Z', '-v', f'{self.s.node}:/opt/node:ro,z', '-v', f'{self.s.app}:/app:O',
            IMAGE, '/opt/node/bin/node', '--import=/opt/svelte-docs/preload.mjs',
            '/app/node_modules/@sveltejs/mcp/dist/index.mjs'])

    def test_no_network_and_no_node_options(self):
        self.assertIn('--network=none', self.args)
        self.assertFalse([a for a in self.args if 'NODE_OPTIONS' in a or a.startswith('NODE_')])
        self.assertNotIn(box.IMAGE_BUILD_NETWORK, self.args)

    def test_the_persistent_node_root_is_ro_z_never_Z(self):
        mounts = [self.args[i + 1] for i, a in enumerate(self.args) if a == '-v']
        node = [m for m in mounts if m.split(':')[1] == '/opt/node']
        self.assertEqual(node, [f'{self.s.node}:/opt/node:ro,z'])
        bad = [a if a != node[0] else f'{self.s.node}:/opt/node:ro,Z' for a in self.args]
        self.rejected(bad)

    def test_the_repository_is_only_an_overlay(self):
        for opts in ('ro', 'ro,z', 'ro,Z', 'rw', 'z', 'Z', 'rw,Z', 'O,z'):
            bad = [a if a != f'{self.s.app}:/app:O' else f'{self.s.app}:/app:{opts}' for a in self.args]
            self.rejected(bad)

    def test_the_forbidden_flags_each_fail(self):
        forbidden = ['--ipc=host', '--pid=host', '--network=host', '--userns=host', '--privileged',
                     '--cap-add=all', '--cap-add=SYS_ADMIN', '--device=/dev/fuse', '--publish=80:80', '-p', '--user=0',
                     '--security-opt=label=disable', '--shm-size', '--shm-size=2g', '--shm-size=999999g', '--env-host',
                     '--volumes-from=x', '--entrypoint=/bin/sh', '--uts=host', '--cgroupns=host', '--init', '-t', '--tty',
                     '--interactive', '--detach', '-d', '--network=pasta', '--network=slirp4netns', '--pull=always',
                     '--pull=missing', '--rm=false', '--read-only=false', '--env-file=/etc/passwd',
                     '--mount=type=bind,src=/,dst=/x', '--sysctl=net.ipv4.ip_forward=1', '--dns=1.1.1.1',
                     '--add-host=x:1.1.1.1', '--rm', '--read-only', '-i', '--no-hosts', '--http-proxy=false']
        for flag in forbidden:
            args = list(self.args)
            args.insert(2, flag)
            self.rejected(args)

    def test_a_second_security_opt_fails(self):
        args = list(self.args)
        args[2:2] = ['--security-opt', 'label=disable']
        self.rejected(args)
        args = list(self.args)
        args[args.index('--security-opt') + 1] = 'seccomp=unconfined'
        self.rejected(args)

    def test_each_required_flag_is_required(self):
        for flag in ('--rm', '--pull=never', '--cap-drop=all', '--read-only', '--http-proxy=false', '--no-hosts',
                     '--stop-signal=SIGTERM', '--stop-timeout=10', '--network=none', '-i'):
            self.rejected([a for a in self.args if a != flag])
        for flag in ('--security-opt', '--tmpfs', '--pids-limit', '--memory'):
            args = list(self.args)
            i = args.index(flag)
            del args[i:i + 2]
            self.rejected(args)

    def test_limits_are_the_fixed_values(self):
        for flag, bad in (('--pids-limit', '99999'), ('--memory', '64g'), ('--tmpfs', '/tmp:rw,size=64g')):
            args = list(self.args)
            args[args.index(flag) + 1] = bad
            self.rejected(args)

    def test_images_are_by_id_never_by_tag_or_digest_free_name(self):
        for image in ('localhost/oc-dashboard:latest', 'ubuntu', 'docker.io/library/ubuntu@sha256:' + 'a' * 64,
                      'ab' * 16, ('ab' * 32).upper(), 'sha256:' + 'ab' * 32, ''):
            args = list(self.args)
            args[args.index(IMAGE)] = image
            self.rejected(args)

    def test_the_command_is_the_steps_exact_shape(self):
        for command in (['node'], [], ['/opt/node/bin/node'], ['/opt/node/bin/node', '--import=/x', box.SERVER_JS],
                        ['/bin/sh', '-c', 'id'], list(self.args[self.args.index(IMAGE) + 1:]) + ['--extra']):
            args = self.args[:self.args.index(IMAGE) + 1] + command
            self.rejected(args)

    def test_env_values_are_a_closed_list(self):
        for bad in ('NODE_OPTIONS=--require=/x', 'NODE_PATH=/x', 'LD_PRELOAD=/x', 'http_proxy=http://x', 'USER=x',
                    'HOME=/app', 'PATH=/app/node_modules/.bin:/usr/bin', 'LANG=C', 'npm_config_cache=/x'):
            args = list(self.args)
            args[args.index(IMAGE):args.index(IMAGE)] = ['--env', bad]
            self.rejected(args)

    def test_home_path_and_lang_are_given_exactly_once(self):
        args = list(self.args)
        i = args.index('HOME=/tmp/home')
        del args[i - 1:i + 1]
        self.rejected(args)
        self.rejected(self.args[:self.args.index(IMAGE)] + ['--env', 'HOME=/tmp/home'] + self.args[self.args.index(IMAGE):])
        spec = box.RunSpec('mcp', IMAGE, mcp_spec(self.s).command, mcp_spec(self.s).mounts, mcp_spec(self.s).label,
                           mcp_spec(self.s).name, env=(('HOME', '/app'), ('PATH', '/app/node_modules/.bin:/usr/bin')))
        refused(self, box.build_run_args, spec, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node,
                session='1' * 32)

    def test_a_label_and_a_name_must_have_the_session_form_and_agree(self):
        args = list(self.args)
        args[args.index('--label') + 1] = 'oc-dashboard-mcp=../x'
        self.rejected(args)
        args = list(self.args)
        args[args.index('--label') + 1] = 'other=' + '1' * 32
        self.rejected(args)
        args = list(self.args)
        args[args.index('--name') + 1] = 'oc-dashboard-' + '2' * 32
        self.rejected(args)
        args = list(self.args)
        args[args.index('--name') + 1] = 'mybox'
        self.rejected(args)
        del args[args.index('--label'):args.index('--label') + 2]
        args[args.index('--name') + 1] = 'oc-dashboard-' + '1' * 32
        self.rejected(args)

    def test_another_sessions_id_in_the_label_is_refused(self):
        spec = mcp_spec(self.s, '2' * 32)
        refused(self, box.build_run_args, spec, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node,
                session='1' * 32)

    def test_the_builder_returns_only_checked_arguments(self):
        spec = mcp_spec(self.s)
        bad = dataclasses.replace(spec, image='latest')
        refused(self, box.build_run_args, bad, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node,
                session='1' * 32)
        bad = dataclasses.replace(spec, mounts=spec.mounts + (box.Mount(str(self.s.home), '/work', 'rw,Z'),))
        refused(self, box.build_run_args, bad, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node,
                session='1' * 32)
        refused(self, box.build_run_args, dataclasses.replace(spec, step='nosuch'), repo_root=self.s.repo)

    def test_there_is_no_builder_of_podman_run(self):
        """R1-P2-4: a box is created, read back and then started; nothing builds a command that runs one unchecked."""
        self.assertFalse(hasattr(box, 'podman_run_command'))
        self.assertEqual(self.args[0], 'create')
        self.rejected(['run', *self.args[1:]])
        self.assertTrue(all(w != 'run' for w in self.args[:1]))

    def test_the_create_form_passes_the_same_grammar(self):
        self.check(self.args)
        self.rejected(['start', *self.args[1:]])
        self.rejected(['init', *self.args[1:]])

    def test_a_create_is_not_the_run_of_another_step(self):
        refused(self, box.check_run_args, self.args, step='package', repo_root=self.s.repo, persistent=self.s.base,
                node_root=self.s.node, session='1' * 32)

    def test_the_docker_variant_has_no_podman_only_flags(self):
        scratch = box.new_scratch(self.session)
        work, gen = os.path.join(scratch, 'work'), os.path.join(scratch, 'gen')
        os.mkdir(work, 0o700)
        os.mkdir(gen, 0o700)
        spec = box.RunSpec('generate', IMAGE, ('/opt/node/bin/node', '/opt/gen/launch.mjs'),
                           (box.Mount(work, '/work', 'rw,Z'), box.Mount(gen, '/opt/gen', 'ro,Z'), box.Mount(str(self.s.node), '/opt/node', 'ro,z')))
        args = box.build_run_args(spec, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node,
                                  session='1' * 32, engine='docker')
        for podman_only in ('--http-proxy=false', '--no-hosts', box.STOP_SIGNAL_FLAG, box.STOP_TIMEOUT_FLAG, box.IMAGE_BUILD_NETWORK):
            self.assertNotIn(podman_only, args)
        self.assertIn('--pull=never', args)
        self.assertIn('--network=none', args)
        self.assertNotIn('--network=bridge', args)
        refused(self, box.check_run_args, [*args[:2], '--privileged', *args[2:]], step='generate', repo_root=self.s.repo,
                persistent=self.s.base, node_root=self.s.node, session='1' * 32, engine='docker')
        refused(self, box.check_run_args, args, step='generate', repo_root=self.s.repo, persistent=self.s.base,
                node_root=self.s.node, session='1' * 32, engine='podman')
        refused(self, box.build_run_args, mcp_spec(self.s), repo_root=self.s.repo, persistent=self.s.base,
                node_root=self.s.node, session='1' * 32, engine='docker')


class ServedCopy(BoundedTestCase):
    def snapshot(self):
        manifest = b'{"files": []}'
        return {'svelte-docs.lock': b'{"manifest_sha256": "' + hashlib.sha256(manifest).hexdigest().encode() + b'"}',
                'manifest.json': manifest, 'sections.json': b'{}',
                'pages/docs/svelte/state.txt': b'page text\n', 'pages/docs/kit/@sveltejs-kit.txt': b'kit\n',
                'LICENSES/sveltejs-svelte.txt': b'MIT\n'}

    def test_before_the_docs_pr_the_copy_holds_the_preload_alone(self):
        with Scratch() as s:
            s.make_repo()
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            copy = box.build_served_copy(s.repo, run)
            self.assertFalse(copy.has_snapshot)
            self.assertEqual([p.name for p in run.iterdir()], ['preload.mjs'])
            self.assertEqual((run / 'preload.mjs').read_bytes(), support.PRELOAD_TEXT)
            box.check_served_copy(run, copy)
            self.assertEqual(s.svelte_docs.calls, [])

    def test_the_snapshot_is_laid_out_as_the_box_sees_it(self):
        with Scratch() as s:
            s.make_repo(snapshot=self.snapshot())
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            copy = box.build_served_copy(s.repo, run)
            self.assertTrue(copy.has_snapshot)
            found = sorted(p.relative_to(run).as_posix() for p in run.rglob('*') if p.is_file())
            self.assertEqual(found, ['preload.mjs', 'snapshot/manifest.json', 'snapshot/pages/docs/kit/@sveltejs-kit.txt',
                                     'snapshot/pages/docs/svelte/state.txt', 'snapshot/sections.json', 'svelte-docs.lock'])
            self.assertEqual(stat.S_IMODE(os.stat(run / 'preload.mjs').st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(os.stat(run / 'snapshot').st_mode), 0o700)
            box.check_served_copy(run, copy)
            self.assertEqual(len(s.svelte_docs.calls), 1)
            repo_root, kwargs = s.svelte_docs.calls[0]
            self.assertEqual(repo_root, str(s.repo))
            self.assertEqual((kwargs['rev'], kwargs['today']), (copy.commit, None))

    def test_only_committed_files_are_served(self):
        with Scratch() as s:
            s.make_repo(snapshot=self.snapshot())
            (s.repo / 'apps' / 'dashboard' / 'svelte-docs' / 'pages' / 'docs' / 'svelte' / 'state.txt').write_bytes(b'edited')
            (s.repo / 'apps' / 'dashboard' / 'svelte-docs' / 'pages' / 'docs' / 'svelte' / 'extra.txt').write_bytes(b'new')
            (s.repo / 'tools' / 'dashboard' / 'svelte-docs-preload.mjs').write_bytes(b'edited preload')
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            box.build_served_copy(s.repo, run)
            self.assertEqual((run / 'snapshot/pages/docs/svelte/state.txt').read_bytes(), b'page text\n')
            self.assertFalse((run / 'snapshot/pages/docs/svelte/extra.txt').exists())
            self.assertEqual((run / 'preload.mjs').read_bytes(), support.PRELOAD_TEXT)

    def test_a_symlink_in_head_is_refused(self):
        with Scratch() as s:
            s.make_repo()
            docs = s.repo / 'apps' / 'dashboard' / 'svelte-docs' / 'pages' / 'docs' / 'svelte'
            docs.mkdir(parents=True)
            (docs / 'link.txt').symlink_to('/etc/passwd')
            s.git('add', '-A')
            s.git('commit', '-q', '-m', 'link')
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            refused(self, box.build_served_copy, s.repo, run)

    def test_a_name_outside_the_pattern_or_an_unknown_file_is_refused(self):
        for name in ('pages/docs/svelte/.hidden.txt', 'pages/docs/svelte/a b.txt', 'pages/docs/../x.txt',
                     'other.json', '.dotfile', 'pages/x.txt', 'pages/docs/svelte/a(1).txt', 'sections.json.bak'):
            with self.subTest(name=name), Scratch() as s:
                files = self.snapshot()
                files[name] = b'x'
                try:
                    s.make_repo(snapshot=files)
                except box.CalledProcessError:
                    continue
                run = s.base / 'run' / ('2' * 32)
                run.mkdir(mode=0o700)
                refused(self, box.build_served_copy, s.repo, run)

    def test_the_preload_must_be_committed(self):
        with Scratch() as s:
            s.make_repo()
            s.git('rm', '-q', 'tools/dashboard/svelte-docs-preload.mjs')
            s.git('commit', '-q', '-m', 'rm')
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            refused(self, box.build_served_copy, s.repo, run)

    def test_a_flipped_preload_byte_stops_before_podman(self):
        with Scratch() as s:
            s.make_repo(preload=support.PRELOAD_TEXT.replace(b'fixture', b'fixturf'))
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            copy = box.build_served_copy(s.repo, run)
            message = refused(self, box.check_served_copy, run, copy)
            self.assertIn('preload', message)

    def test_a_snapshot_the_one_check_rejects_is_refused(self):
        with Scratch() as s:
            s.make_repo(snapshot=self.snapshot())
            s.docs_problems = ['manifest hash mismatch']
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            copy = box.build_served_copy(s.repo, run)
            refused(self, box.check_served_copy, run, copy)

    def test_the_check_judges_the_copy_not_the_committed_blobs(self):
        """A file of the copy changed on disk after it was written is what the one check sees."""
        with Scratch() as s:
            s.make_repo(snapshot=self.snapshot())
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            copy = box.build_served_copy(s.repo, run)
            page = run / 'snapshot' / 'pages' / 'docs' / 'svelte' / 'state.txt'
            page.write_bytes(b'tampered after the copy\n')
            box.check_served_copy(run, copy)
            tree = s.svelte_docs.calls[0][1]['tree']
            path = 'apps/dashboard/svelte-docs/pages/docs/svelte/state.txt'
            self.assertEqual(tree.read_path(path), b'tampered after the copy\n')
            self.assertEqual(tree.blob_id(path), box_gate().git_blob_id(b'tampered after the copy\n'))
            licence = 'apps/dashboard/svelte-docs/LICENSES/sveltejs-svelte.txt'
            self.assertEqual(tree.read_path(licence), b'MIT\n')
            self.assertIsNotNone(tree.get('tools/dashboard/svelte-docs-preload.mjs'))
            tree.close()

    def test_oversize_or_too_many_files_are_refused(self):
        with Scratch() as s:
            files = self.snapshot()
            files['pages/docs/svelte/big.txt'] = b'x' * (box.MAX_COPY_BYTES + 1)
            s.make_repo(snapshot=files)
            run = s.base / 'run' / ('2' * 32)
            run.mkdir(mode=0o700)
            with mock.patch.object(box, 'MAX_BLOB_BYTES', box.MAX_COPY_BYTES + 10):
                refused(self, box.build_served_copy, s.repo, run)


class InstallChecks(BoundedTestCase):
    def test_a_matching_install_passes(self):
        with Scratch() as s:
            s.make_repo()
            s.make_install()
            box.check_app_install(s.app)
            s.write_tree_manifest()
            box.check_install_tree(s.app, s.base)

    def test_svelte_mcp_must_resolve_to_the_installed_server(self):
        with Scratch() as s:
            s.make_repo()
            s.make_install()
            link = s.app / 'node_modules' / '.bin' / 'svelte-mcp'
            link.unlink()
            other = s.app / 'node_modules' / 'other.mjs'
            other.write_text('x')
            link.symlink_to('../other.mjs')
            refused(self, box.check_app_install, s.app)

    def test_a_symlinked_scope_directory_is_refused(self):
        with Scratch() as s:
            s.make_repo()
            s.make_install()
            real = s.app / 'node_modules' / '@sveltejs'
            moved = s.app / 'node_modules' / 'moved'
            real.rename(moved)
            real.symlink_to('moved')
            refused(self, box.check_app_install, s.app)

    def test_the_installed_version_must_equal_the_app_lock(self):
        with Scratch() as s:
            s.make_repo()
            s.make_install(version='0.1.31', lock_version='0.1.32')
            refused(self, box.check_app_install, s.app)

    def test_missing_pieces_are_refused(self):
        with Scratch() as s:
            s.make_repo()
            refused(self, box.check_app_install, s.app)
            s.make_install()
            (s.app / 'package-lock.json').write_text('{"packages": {}}')
            refused(self, box.check_app_install, s.app)
            (s.app / 'package-lock.json').write_text('{"packages": {"a": 1}, "packages": {}}')
            refused(self, box.check_app_install, s.app)

    def test_the_install_tree_is_checked_against_its_manifest(self):
        with Scratch() as s:
            s.make_repo()
            s.make_install()
            s.write_tree_manifest()
            target = s.app / 'node_modules' / '@sveltejs' / 'mcp' / 'dist' / 'index.mjs'
            original = target.read_bytes()
            target.write_bytes(original[:-1] + b'!')
            refused(self, box.check_install_tree, s.app, s.base)
            target.write_bytes(original)
            box.check_install_tree(s.app, s.base)
            (s.app / 'node_modules' / 'extra.js').write_text('x')
            refused(self, box.check_install_tree, s.app, s.base)
            (s.app / 'node_modules' / 'extra.js').unlink()
            target.unlink()
            refused(self, box.check_install_tree, s.app, s.base)

    def test_the_install_tree_manifest_must_exist(self):
        with Scratch() as s:
            s.make_repo()
            s.make_install()
            refused(self, box.check_install_tree, s.app, s.base)


class VerifyTree(BoundedTestCase):
    def tree(self):
        tmp = tempfile.TemporaryDirectory(prefix='oc-box-tree-')
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(os.path.realpath(tmp.name)) / 'root'
        (root / 'bin').mkdir(parents=True)
        (root / 'lib').mkdir()
        (root / 'bin' / 'node').write_bytes(b'node binary')
        (root / 'lib' / 'cli.js').write_bytes(b'cli')
        (root / 'bin' / 'npm').symlink_to('../lib/cli.js')
        return root, support.tree_entries(root)

    def test_pristine_passes_including_the_relative_symlink(self):
        root, entries = self.tree()
        self.assertEqual(box.verify_tree(root, entries), 5)

    def test_one_byte_an_extra_file_a_missing_file_each_fail(self):
        root, entries = self.tree()
        (root / 'bin' / 'node').write_bytes(b'node binarz')
        refused(self, box.verify_tree, root, entries)
        (root / 'bin' / 'node').write_bytes(b'node binary')
        (root / 'lib' / 'extra.js').write_bytes(b'x')
        refused(self, box.verify_tree, root, entries)
        (root / 'lib' / 'extra.js').unlink()
        (root / 'lib' / 'cli.js').unlink()
        refused(self, box.verify_tree, root, entries)

    def test_special_files_fail(self):
        support.use_long_temporary_directory(self)                       # a long TMPDIR: an absolute AF_UNIX bind would fail on its length
        root, entries = self.tree()
        os.mkfifo(root / 'lib' / 'fifo')
        refused(self, box.verify_tree, root, entries)
        (root / 'lib' / 'fifo').unlink()
        sock = socket.socket(socket.AF_UNIX)
        support.bind_unix(sock, root / 'lib' / 'sock')
        sock.close()
        refused(self, box.verify_tree, root, entries)
        (root / 'lib' / 'sock').unlink()
        box.verify_tree(root, entries)

    def test_a_symlink_whose_target_leaves_the_root_fails(self):
        root, entries = self.tree()
        (root / 'bin' / 'npm').unlink()
        (root / 'bin' / 'npm').symlink_to('../../outside')
        entries = support.tree_entries(root)
        refused(self, box.verify_tree, root, entries)
        (root / 'bin' / 'npm').unlink()
        (root / 'bin' / 'npm').symlink_to('/etc/passwd')
        refused(self, box.verify_tree, root, support.tree_entries(root))

    def test_a_changed_link_target_and_a_link_replacing_a_file_fail(self):
        root, entries = self.tree()
        (root / 'bin' / 'npm').unlink()
        (root / 'bin' / 'npm').symlink_to('../bin/node')
        refused(self, box.verify_tree, root, entries)
        (root / 'bin' / 'npm').unlink()
        (root / 'bin' / 'npm').symlink_to('../lib/cli.js')
        (root / 'bin' / 'node').unlink()
        (root / 'bin' / 'node').symlink_to('../lib/cli.js')
        refused(self, box.verify_tree, root, entries)

    def test_a_hard_link_anomaly_fails(self):
        root, entries = self.tree()
        os.link(root / 'lib' / 'cli.js', root / 'bin' / 'second')
        refused(self, box.verify_tree, root, support.tree_entries(root))

    def chain_tree(self, second_target):
        tmp = tempfile.TemporaryDirectory(prefix='oc-box-chain-')
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(os.path.realpath(tmp.name)) / 'root'
        (root / 'd1' / 'd2').mkdir(parents=True)
        (root / 'a').mkdir()
        (root / 'd1' / 'd2' / 's').symlink_to('../../a')               # a link that stays inside
        (root / 'd1' / 'd2' / 't').symlink_to(second_target)
        return root, support.tree_entries(root)

    def test_a_link_chain_that_leaves_the_tree_through_a_link_is_refused(self):
        """Each link looks inside on its own (`t` is lexically `SECRET`), but the kernel resolves `s/..` through `s`."""
        root, entries = self.chain_tree('s/../../../SECRET')
        refused(self, box.verify_tree, root, entries)

    def test_link_chains_that_stay_inside_pass(self):
        for target in ('s', 's/x', '../d2/s', 's/../s', './s', 'missing', 'missing/deeper'):
            root, entries = self.chain_tree(target)
            box.verify_tree(root, entries)

    def test_a_link_target_leaves_the_tree_in_every_spelling(self):
        for target in ('../../../x', '../../..', '/etc/passwd', 's/../../..', 's/../../../..', 'a/../../../../x', '..'):
            root, entries = self.chain_tree(target)
            if target == '..':
                continue                                       # `d1/d2/t -> ..` is d1, still inside
            refused(self, box.verify_tree, root, entries)

    def test_link_loops_and_long_chains_are_refused(self):
        root, entries = self.chain_tree('u')
        (root / 'd1' / 'd2' / 'u').symlink_to('t')                 # t -> u -> t
        refused(self, box.verify_tree, root, support.tree_entries(root))
        root, entries = self.chain_tree('l0')
        for i in range(60):
            (root / 'd1' / 'd2' / f'l{i}').symlink_to(f'l{i + 1}')
        refused(self, box.verify_tree, root, support.tree_entries(root))

    def test_a_malformed_manifest_fails(self):
        root, entries = self.tree()
        refused(self, box.verify_tree, root, entries + [entries[0]])
        refused(self, box.verify_tree, root, [{'type': 'file'}])

    def test_the_root_may_not_be_a_symlink(self):
        root, entries = self.tree()
        link = root.parent / 'rootlink'
        link.symlink_to(root)
        refused(self, box.verify_tree, link, entries)


if __name__ == '__main__':
    unittest.main()
