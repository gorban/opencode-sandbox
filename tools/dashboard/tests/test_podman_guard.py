"""box.podman_guard: no host command that can touch a container, pod, image, volume, store or file this process did not create.

Written after the incident of 2026-11-29 (a test's cleanup ran `podman rm -f -a` against the real rootless store after its
scratch-storage patch had been undone, and removed 425 containers) and extended by the adversarial review of the first
guard (bind mounts, `podman unshare`, git, spoofed image IDs, hand-built commands, name recording, scratch removal).

Nothing here starts Podman: the host is a fake (box.fake_host, the one fixture) whose Podman appends its arguments to a
log, and every refusal is checked twice, by the guard's exception (with its reason) and by the log not growing."""

import contextlib
import dataclasses
import hashlib
import json
import os
import pathlib
import pwd
import re
import secrets
import shutil
import socket
import sys
import stat
import subprocess
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from tools.dashboard import box, images, mcp_filter

REAL_DEFAULT_PERSISTENT = box.default_persistent        # before any test patches it
HEX = 'c' * 64
REPO_ROOT = os.path.realpath(str(box.REPO_ROOT))
IMAGE_ID = 'd' * 64
SESSION = 'b' * 32
NAME = box.NAME_PREFIX + SESSION
OWN_TAG = 'localhost/oc-dashboard-userspace:local'
BUILD_TAG = 'localhost/oc-dashboard-userspace:build-' + 'a' * 12
HOME = pwd.getpwuid(os.getuid()).pw_dir              # the account's home, as the guard binds it at import
FAKE_PODMAN = ('#!/bin/sh\n# oc-dashboard-fake-host\nprintf \'%s\\n\' "$*" >> @LOG@\n'
               'prev=; iid=; for a in "$@"; do if [ "$prev" = --iidfile ]; then iid="$a"; fi; prev="$a"; done\n'
               'if [ -n "$iid" ] && [ -f @IID@ ]; then read -r id < @IID@; printf \'%s\\n\' "$id" > "$iid"; fi\n'
               'if [ -f @OUT@ ]; then while IFS= read -r line; do printf \'%s\\n\' "$line"; done < @OUT@; fi\n'
               'if [ -f @RC@ ]; then read -r rc < @RC@; exit "$rc"; fi\nexit 0\n')

class Base(unittest.TestCase):
    """A fake host in a scratch directory, a registry of its own, and the helpers every test uses."""

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(box.isolated_registry())
        self.assertEqual(box.registry_contents()['names'], frozenset())         # nothing recorded before the test: the registry is reset
        self.top = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, self.top, True)
        self.cf = self.top + '/Containerfile'                                                                    # the Containerfile of a build: read by the guard, never stdin
        pathlib.Path(self.cf).write_text('FROM scratch\nCOPY x /x\n')
        self.log, self.out, self.rc, self.iid = (self.top + '/calls.log', self.top + '/out', self.top + '/rc', self.top + '/iid-source')
        self.podman = self.top + '/podman'
        self.wrapper = self.top + '/distrobox-host-exec'
        with open(self.podman, 'w') as stream:
            stream.write(FAKE_PODMAN.replace('@LOG@', self.log).replace('@OUT@', self.out).replace('@RC@', self.rc)
                         .replace('@IID@', self.iid))
        with open(self.wrapper, 'w') as stream:
            stream.write('#!/bin/sh\n# oc-dashboard-fake-host\nexec "$@"\n')
        os.chmod(self.podman, 0o755)
        os.chmod(self.wrapper, 0o755)
        stack.enter_context(box.fake_host(self.wrapper, self.podman))
        stack.enter_context(mock.patch.object(box, 'default_persistent', lambda: self.top + '/persistent'))

    # -- the fake
    def calls(self):
        return pathlib.Path(self.log).read_text().splitlines() if os.path.exists(self.log) else []

    def answer(self, text='', rc=None):
        with open(self.out, 'w') as stream:
            stream.write(text)
        if rc is None:
            if os.path.exists(self.rc):
                os.unlink(self.rc)
        else:
            with open(self.rc, 'w') as stream:
                stream.write(str(rc))

    # -- commands
    def host(self, args, **kwargs):
        return box.host_command([box.PODMAN, *args], wrapper=True, **kwargs)

    def words(self, args, program=None, wrapped=True):
        inner = box.host_inner_env(self.podman, (), 'run')
        return [*([self.wrapper] if wrapped else []), box.ENV_BIN, '-i', *inner, program or self.podman, *args]

    def hand(self, args, *, scratch=False, wrapped=True, env=None, program=None, words=None):
        """A HostCommand built without host_command, as images_support's old ProbeHost did (words/env as given)."""
        env = env if env is not None else ({'PATH': box.HOST_PATH, 'HOME': box.account_home(), 'XDG_RUNTIME_DIR': f'/run/user/{os.getuid()}'}
                                           if wrapped else {'PATH': box.HOST_PATH})
        return box.HostCommand(tuple(words if words is not None else self.words(args, program, wrapped)), env, scratch)

    def go(self, args, **kwargs):
        return box.run_command(self.host(args, **kwargs), timeout=20)

    def assertRefused(self, args, reason='', *, scratch=False):
        before = self.calls()
        with self.subTest(args=args[:8], reason=reason):
            with self.assertRaisesRegex(box.PodmanRefused, reason):
                self.host(args, scratch=scratch)
            with self.assertRaisesRegex(box.PodmanRefused, reason):
                box.run_command(self.hand(args, scratch=scratch), timeout=10)
            with self.assertRaisesRegex(box.PodmanRefused, reason):
                box.spawn(self.hand(args, scratch=scratch))
        self.assertEqual(self.calls(), before, 'a refused call started a process')

    def assertCommandRefused(self, command, reason=''):
        before = self.calls()
        with self.subTest(argv=command.argv[:6], env=sorted(command.env)):
            with self.assertRaisesRegex(box.PodmanRefused, reason):
                box.run_command(command, timeout=10)
            with self.assertRaisesRegex(box.PodmanRefused, reason):
                box.spawn(command)
        self.assertEqual(self.calls(), before, 'a refused command started a process')

    def assertAllowed(self, args, **kwargs):
        with self.subTest(args=args[:8]):
            status, _, err = self.go(args, **kwargs)
            self.assertEqual(status, 0, err)
        with open(self.log) as stream:
            self.assertTrue(stream.read().endswith(' '.join(args) + '\n'), args[:4])

    # -- things that exist because Podman confirmed them
    def create(self, name=None, answer=''):
        name = name or box.probe_name('guard')
        self.answer(answer)
        self.assertAllowed(['create', '--rm', '--pull=never', '--cap-drop=all', '--network=none', '--name', name, HEX[:64], '/bin/true'])
        self.answer('')
        return name

    def build(self, tag=BUILD_TAG, image=IMAGE_ID):
        """A build that succeeded: its ID comes from the --iidfile the fake writes (never from the output)."""
        with open(self.iid, 'w') as stream:
            stream.write(image + '\n')
        self.answer('STEP 1\nnot an image id\n')
        self.assertAllowed(['build', '--pull=never', '--network=none', '--iidfile', self.top + '/iid-out', '--tag', tag, '--file',
                            self.top + '/Containerfile', self.top])
        self.answer('')
        return image

class TheIncident(Base):
    """The sequence that removed 425 containers: storage flags injected by a patch of host_command, the patch stopped, then
    a cleanup `rm -f -a`."""

    def inject(self):
        real = box.host_command

        def with_storage(argv, **kwargs):
            command = real(argv, **kwargs)
            words = list(command.argv)
            at = words.index(self.podman) + 1
            words[at:at] = ['--root', '/tmp/x/root', '--runroot', '/tmp/x/run', '--tmpdir', '/tmp/x/tmp']
            return box.HostCommand(tuple(words), command.env)
        return mock.patch.object(box, 'host_command', with_storage)

    def test_the_cleanup_after_the_patch_was_stopped_raises_before_any_process(self):
        patch = self.inject()
        patch.start()
        patch.stop()
        with self.assertRaises(box.BoxError):
            box.run_command(box.host_command([box.PODMAN, 'rm', '-f', '-a'], wrapper=True), timeout=10)
        self.assertEqual(self.calls(), [])

    def test_a_patch_that_injects_storage_flags_is_not_accepted_either(self):
        with self.inject():
            with self.assertRaises(box.BoxError):
                box.run_command(box.host_command([box.PODMAN, 'rm', '-f', '-a'], wrapper=True), timeout=10)
            with self.assertRaises(box.BoxError):
                box.run_command(box.host_command([box.PODMAN, 'ps'], wrapper=True), timeout=10)
        self.assertEqual(self.calls(), [])

    def test_the_old_cleanup_names_nothing_it_may_remove_with_all(self):
        for flag in ('-a', '--all', '-af', '-fa'):
            self.assertRefused(['rm', '-f', flag])
            self.assertRefused(['rm', flag, '-f'])


class Forbidden(Base):
    """One negative test per forbidden form of the brief."""

    def test_all_and_latest_with_any_removing_or_state_changing_subcommand(self):
        flags = ('-a', '--all', '--all=true', '--all ', ' -a', '-af', '-fa', '-l', '--latest', '--latest=true', '-fl', '-fia')
        for sub in (['rm'], ['container', 'rm'], ['pod', 'rm'], ['rmi'], ['image', 'rm'], ['volume', 'rm'], ['network', 'rm'],
                    ['stop'], ['kill'], ['pause'], ['restart'], ['container', 'cleanup'], ['start'], ['init']):
            for flag in flags:
                self.assertRefused([*sub, flag])
                self.assertRefused([*sub, '-f', flag, NAME])

    def test_every_prune_and_system_command(self):
        for sub in (['container', 'prune'], ['image', 'prune'], ['volume', 'prune'], ['network', 'prune'], ['pod', 'prune'],
                    ['system', 'prune'], ['builder', 'prune'], ['prune'], ['system', 'prune', '--all', '--volumes']):
            self.assertRefused(sub, 'changes or removes state in bulk')
        for word in ('reset', 'prune', 'refresh', 'migrate', 'renumber', 'service', 'df'):
            self.assertRefused(['system', word])

    def test_a_removing_subcommand_needs_an_explicit_target_and_never_a_filter(self):
        for sub in (['rm'], ['rm', '-f'], ['rm', '-f', '-t', '0'], ['rmi'], ['image', 'rm'], ['start'], ['init'], ['stop'], ['kill']):
            self.assertRefused(sub)
        for filt in (['--filter', 'name=oc-dashboard-'], ['--filter=label=oc-dashboard-mcp'], ['-f', 'name=x']):
            self.assertRefused(['rm', '-f', *filt])
            self.assertRefused(['rm', *filt, NAME])
            self.assertRefused(['rmi', *filt])

    def test_a_target_that_this_process_did_not_create(self):
        for target in ('devbox', 'construct', 'oc-pod-1', 'oc-dashboard-', '*', '', ' ', '0' * 64, 'a' * 12, NAME,
                       'oc-dashboard-s5probe-77-1', 'oc-dashboard-s5probe-' + 'f' * 32 + 'x'):
            self.assertRefused(['rm', '-f', target], 'not a container this process created')
            self.assertRefused(['rm', '-f', '-t', '0', '--ignore', target])
            self.assertRefused(['start', '--attach', target])
            self.assertRefused(['init', target])
            self.assertRefused(['commit', target])

    def test_storage_remote_and_connection_options_without_the_scratch_mark(self):
        for option in (['--root', '/tmp/x'], ['--root=/tmp/x'], ['--runroot', '/tmp/x'], ['--tmpdir', '/tmp/x'],
                       ['--storage-driver', 'vfs'], ['--storage-opt', 'x=y'], ['--url', 'unix:///x'], ['--connection', 'x'],
                       ['--remote'], ['-r'], ['-H', 'x'], ['--host', 'x'], ['--identity', '/x'], ['--hooks-dir', '/x'],
                       ['--runtime', '/x'], ['--imagestore', '/x'], ['--log-level', 'debug'], ['--help']):
            self.assertRefused([*option, 'ps'])
            self.assertRefused([*option, 'rm', '-f', NAME])

    def test_scratch_calls_name_both_roots_literally_below_a_directory_this_process_made(self):
        storage = box.ScratchStorage(self.top)
        flags = storage.flags()
        for option in (['--storage-driver', 'vfs'], ['--url', 'unix:///x'], ['--connection', 'x'], ['--remote'], ['-r']):
            self.assertRefused([*flags, *option, 'ps'], scratch=True)
        self.assertRefused(['--root', storage.root, 'ps'], scratch=True)
        self.assertRefused(['--runroot', storage.runroot, 'ps'], scratch=True)
        self.assertRefused(['--root', storage.root, '--runroot', storage.root, 'ps'], scratch=True)
        self.assertRefused([*flags, '--root', storage.root, 'ps'], scratch=True)
        self.assertRefused(['ps'], scratch=True)
        self.assertRefused([*flags, 'rm', '-f', '-a'], scratch=True)
        self.assertRefused([*flags, 'rm', '-f', 'devbox'], scratch=True)
        self.assertRefused([*flags, 'system', 'reset', '--force'], scratch=True)
        outside = pathlib.Path(tempfile.mkdtemp(prefix='oc-box-scratch-', dir='/tmp'))          # the right name, never made by box
        self.addCleanup(shutil.rmtree, outside, True)
        link = pathlib.Path(self.top) / 'link'
        link.symlink_to(outside)
        for bad in (['--root', str(outside / 'root'), '--runroot', str(outside / 'run')],
                    ['--root', storage.root, '--runroot', storage.runroot + '/..'], ['--root', storage.root, '--runroot', 'run'],
                    ['--root', storage.root, '--runroot', storage.runroot + '/'],
                    ['--root', storage.root, '--runroot', f'/run/user/{os.getuid()}/containers'],
                    ['--root', HOME + '/.local/share/containers/storage', '--runroot', storage.runroot],
                    ['--root', str(link / 'root'), '--runroot', storage.runroot],
                    ['--root', storage.root, '--runroot', storage.runroot, '--tmpdir', '/tmp'],
                    ['--root', '/tmp', '--runroot', storage.runroot], ['--root', HOME, '--runroot', storage.runroot]):
            self.assertRefused([*bad, 'ps'], scratch=True)

    def test_no_pull_at_all_until_the_egress_relay_lands(self):
        self.assertRefused(['pull', '--quiet', 'docker.io/library/ubuntu@sha256:' + 'a' * 64], 'egress relay')            # no pull until the relay lands: not even by digest
        for ref in ('docker.io/library/ubuntu:latest', 'docker.io/library/ubuntu', 'localhost/devbox:latest',
                    'docker.io/library/ubuntu@sha256:' + 'a' * 63, 'docker.io/library/ubuntu:latest@sha256:' + 'a' * 64):
            self.assertRefused(['pull', ref])
        self.assertRefused(['pull', '--all-tags', 'docker.io/library/ubuntu@sha256:' + 'a' * 64])

    def test_other_podman_commands_are_not_on_the_list(self):
        for args in (['exec', NAME, 'sh'], ['cp', 'a', 'b'], ['save', IMAGE_ID], ['volume', 'create'], ['volume', 'rm', 'x'], ['pod', 'rm', 'x'],
                     ['machine', 'rm'], ['secret', 'rm', 'x'], ['kill', NAME], ['stop', NAME], ['pause', NAME], ['restart', NAME],
                     ['container', 'cleanup', NAME], ['generate', 'kube', NAME], ['play', 'kube', 'x'], ['events'], ['image', 'mount', IMAGE_ID],
                     ['login'], ['push', IMAGE_ID, 'x'], ['import', 'x'], ['load'], ['export', NAME], ['wait', NAME], ['logs', NAME],
                     ['top', NAME], ['attach', NAME]):
            self.assertRefused(args, 'not a Podman command this lane runs|changes or removes|is not one|not on the list|no subcommand')


class BindMounts(Base):
    """P1-1: run and create are judged against the step table (box.STEPS and its mount slots) or, for a probe, against mounts of
    scratch directories this process made: never the home, a store, a socket, `/`, a Podman volume or another label."""

    BASE = ['--rm', '--pull=never', '--cap-drop=all', '--network=none']

    def probe(self, *extra, verb='run', name=None, image=IMAGE_ID):
        return [verb, *self.BASE, *(['--name', name or box.probe_name('mnt')] if verb == 'create' or name else []), *extra, image, '/bin/true']

    def test_mounts_that_are_refused_for_run_and_for_create(self):
        sources = (HOME, HOME + '/', '/', '/etc', '/home', HOME + '/.local/share/containers', HOME + '/.local/share/containers/storage',
                   HOME + '/.config/containers', f'/run/user/{os.getuid()}', f'/run/user/{os.getuid()}/podman/podman.sock',
                   f'/run/user/{os.getuid()}/containers', '/var/run/docker.sock', '/proc', '/dev', '/tmp', '/tmp/other-dir',
                   self.top + '/../etc', '/usr/bin')
        for verb in ('run', 'create'):
            for source in sources:
                for options in ('', ':ro', ':Z', ':z', ':rw,Z', ':ro,z'):
                    self.assertRefused(self.probe('-v', f'{source}:/s{options}', verb=verb))
            self.assertRefused(self.probe('-v', 'myvolume:/s', verb=verb), 'never a Podman volume')
            self.assertRefused(self.probe('-v', 'myvolume:/s:ro', verb=verb), 'never a Podman volume')
            self.assertRefused(self.probe('-v', self.top + ':relative', verb=verb))
            self.assertRefused(self.probe('--volume=' + HOME + ':/w:Z', verb=verb))

    def test_scratch_calls_do_not_widen_the_mounts(self):
        storage = box.ScratchStorage(self.top)
        for source in (HOME, HOME + '/.local/share/containers', '/'):
            self.assertRefused([*storage.flags(), *self.probe('-v', f'{source}:/s:Z', name=box.probe_name('mnt'))], scratch=True)

    def test_mount_options_that_are_not_ro_rw_z_Z_or_O(self):
        for options in ('exec', 'suid', 'bind', 'rbind', 'ro,exec', 'U', 'idmap', 'shared', 'rshared', 'rw,dev', ',', ''):
            self.assertRefused(self.probe('-v', f'{self.top}:/s:{options}'), 'options')
        self.assertRefused(self.probe('-v', f'{self.top}:/s:ro:extra'))

    def test_a_scratch_directory_of_this_process_may_be_mounted_with_a_relabel(self):
        for options in ('', ':ro', ':ro,z', ':rw,Z', ':O', ':ro,Z'):
            self.assertAllowed(self.probe('-v', f'{self.top}:/s{options}'))
        sub = self.top + '/sub'
        os.mkdir(sub)
        self.assertAllowed(self.probe('-v', f'{sub}:/s:Z'))

    def test_a_link_in_the_source_or_a_directory_this_process_did_not_make(self):
        outside = pathlib.Path(tempfile.mkdtemp(prefix='oc-box-scratch-', dir='/tmp'))
        self.addCleanup(shutil.rmtree, outside, True)
        link = pathlib.Path(self.top) / 'link'
        link.symlink_to(outside)
        self.assertRefused(self.probe('-v', f'{link}:/s:Z'), 'link')
        self.assertRefused(self.probe('-v', f'{outside}:/s:Z'), 'not below a scratch directory this process made')
        with box.isolated_registry(keep_fake=True):                      # a different registry: this directory is not recorded in it
            self.assertRefused(self.probe('-v', f'{self.top}:/s'), 'not below a scratch directory this process made')

    def test_security_options_users_networks_and_privileges(self):
        mount = ('-v', f'{self.top}:/s')
        for extra in (['--security-opt', 'label=disable'], ['--security-opt=label=disable'], ['--security-opt', 'seccomp=unconfined'],
                      ['--security-opt', 'apparmor=unconfined'], ['--security-opt', 'unmask=all'],
                      ['--user', '0'], ['-u', 'root'], ['--userns=host'], ['--userns=keep-id'], ['--privileged'], ['--cap-add=all'],
                      ['--network=host'], ['--network=bridge'], ['--network=container:devbox'], ['--network=ns:/proc/1/ns/net'],
                      ['--network', 'slirp4netns'], ['--pid=host'], ['--ipc=host'], ['--uts=host'], ['--device=/dev/fuse'],
                      ['--mount=type=bind,src=/,dst=/h'], ['--replace'], ['--pod', 'x'], ['--volumes-from', 'devbox'],
                      ['--cgroups=disabled'], ['--init'], ['--secret', 'x'], ['--cidfile', '/tmp/x']):
            self.assertRefused(self.probe(*mount, *extra))
        self.assertRefused(['run', '--rm', '--pull=never', '--network=none', '-v', f'{self.top}:/s', IMAGE_ID, '/bin/true'], '--cap-drop=all')
        self.assertRefused(['run', '--rm', '--cap-drop=all', '--network=none', '-v', f'{self.top}:/s', IMAGE_ID, '/bin/true'], '--pull=never')
        self.assertRefused(['run', '--pull=never', '--cap-drop=all', '--network=none', IMAGE_ID], 'needs --rm')
        self.assertRefused(['create', '--rm', '--pull=never', '--cap-drop=all', '--network=none', '--name', 'devbox', IMAGE_ID])
        self.assertRefused(['create', '--rm', '--pull=never', '--cap-drop=all', '--network=none', IMAGE_ID], 'names its container')
        for refused_network in ([box.IMAGE_BUILD_NETWORK], ['--network=pasta'], ['--network=pasta:--map-gw'], ['--network=pasta:-T,auto'], ['--network=pasta:--map-guest-addr,none,--outbound-if4,eth0,--ipv4-only'],
                                ['--network=host'], ['--network=bridge'], ['--network', 'pasta']):
            self.assertRefused(['run', '--rm', '--pull=never', '--cap-drop=all', *refused_network, IMAGE_ID, '/bin/true'], 'none')
        for allowed in (['--network=none'],
                        ['--network=none', '--security-opt', 'no-new-privileges'], ['--network=none', '--security-opt=no-new-privileges']):
            self.assertAllowed(['run', '--rm', '--pull=never', '--cap-drop=all', *allowed, IMAGE_ID, '/bin/true'])

    def test_the_real_step_arguments_still_pass_and_a_mutation_of_them_does_not(self):
        from tools.dashboard.tests import box_support as support
        with mock.patch.object(box, 'default_persistent', REAL_DEFAULT_PERSISTENT), support.Scratch() as s:
            s.make_repo()
            sid = '1' * 32
            support.run_dirs(s, sid)
            spec = support.mcp_spec(s, sid)
            args = box.build_run_args(spec, session=sid, node_root=s.node)          # the grammar of box.py itself (check_run_args)
            status, out, err = box.run_command(box.host_command([box.PODMAN, *args]), timeout=20)
            self.assertEqual(status, 0, err)
            self.assertIn(spec.name, box.registry_contents()['names'])           # recorded because Podman confirmed the create
            at = args.index(support.IMAGE)
            for bad in (args[:at] + ['-v', f'{HOME}:/h:Z'] + args[at:],
                        [w.replace(str(s.node), HOME) if ':/opt/node:' in w else w for w in args],
                        [w.replace(':ro,z', ':ro,z,exec') if ':/opt/node:' in w else w for w in args],
                        [w.replace(str(s.app), '/') if ':/app:' in w else w for w in args],
                        [w for w in args if w != '--cap-drop=all'],
                        args[:at] + ['--security-opt', 'label=disable'] + args[at:],
                        args[:at] + ['--network=host'] + args[at:]):
                with self.assertRaises(box.PodmanRefused):
                    box.host_command([box.PODMAN, *bad])


class Unshare(Base):
    """P1-2 and P3-2/P3-3: `podman unshare` runs only the pinned canary listener, the pinned tree hasher and the pinned remover,
    each as `-c CODE` whose sha256 is a constant of box.py; never a script on stdin, never a path."""

    def code(self, *words, code=None):
        return ['unshare', '/usr/bin/python3', '-I', '-B', '-c', code if code is not None else box.REMOVER_CODE, *words]

    def test_stdin_scripts_paths_and_arbitrary_code_are_refused(self):
        for rest in (['-I', '-B', '-', '--entries', '/mnt/x'], ['-I', '-B', '-', 'x'], ['-I', '-B', str(box.TREEHASH_SOURCE), '/tree'],
                     ['-I', '-B', '/tmp/evil.py'], ['-I', '-B', '-c', 'import shutil; shutil.rmtree("/")'],
                     ['-I', '-B', '-c', 'print(1)', 'a', 'b', 'c', 'd', 'e'], ['-c', box.REMOVER_CODE, self.top, '1', '2'],
                     ['-I', '-c', box.REMOVER_CODE, self.top, '1', '2'], ['-I', '-B', '-c'], ['-I', '-B', '-m', 'http.server']):
            self.assertRefused(['unshare', '/usr/bin/python3', *rest])
        for rest in (['/usr/bin/rm', '-rf', self.top], ['/usr/bin/rm', '-rf', HOME], ['/usr/bin/rm', '-rf', '/'], ['/bin/sh', '-c', 'podman rm -a'],
                     [self.podman, 'rm', '-a'], ['/usr/bin/podman', 'rm', '-a'], ['/usr/bin/podman', 'system', 'reset'],
                     ['podman', 'rm', '-a'], ['/usr/bin/env', self.podman, 'rm', '-a'], ['/usr/bin/nsenter', '-t', '1', self.podman, 'rm', '-a'],
                     ['/usr/bin/podman', 'image', 'mount'], ['/usr/bin/podman', 'image', 'mount', 'latest'],
                     ['--rootless-netns', '/usr/bin/python3'], []):
            self.assertRefused(['unshare', *rest])

    def test_the_remover_takes_only_a_recorded_scratch_directory_with_its_device_and_inode(self):
        info = os.lstat(self.top)
        self.assertAllowed(self.code(self.top, str(info.st_dev), str(info.st_ino)))
        for bad in ((self.top, str(info.st_dev), str(info.st_ino + 1)), (self.top, str(info.st_dev + 1), str(info.st_ino)),
                    (self.top + '/sub', str(info.st_dev), str(info.st_ino)), (self.top + '/', str(info.st_dev), str(info.st_ino)),
                    ('/tmp/oc-box-real-zzzzzz', '1', '2'), ('/tmp', str(info.st_dev), str(info.st_ino)), (HOME, '1', '2'),
                    (self.top, 'x', '1'), (self.top, '1'), (self.top, '1', '2', '3')):
            self.assertRefused(self.code(*bad))

    def test_a_scratch_directory_this_process_did_not_make_is_not_removable_even_with_the_right_name(self):
        stranger = tempfile.mkdtemp(prefix='oc-box-real-', dir='/tmp')               # another lane's live scratch store, say
        self.addCleanup(shutil.rmtree, stranger, True)
        info = os.lstat(stranger)
        self.assertRefused(self.code(stranger, str(info.st_dev), str(info.st_ino)), 'not below a scratch directory this process made')
        with self.assertRaises(box.PodmanRefused):
            box.remove_scratch_tree(stranger)
        self.assertTrue(os.path.isdir(stranger))
        self.assertEqual(self.calls(), [])

    def test_remove_scratch_tree_removes_only_a_recorded_top_level_directory(self):
        other = box.make_scratch_dir('oc-box-real-')
        sub = other + '/sub'
        os.mkdir(sub)
        with self.assertRaises(box.PodmanRefused):
            box.remove_scratch_tree(sub)
        box.remove_scratch_tree(other)
        self.assertFalse(os.path.exists(other))
        self.assertNotIn(other, box.registry_contents()['scratch'])
        with open(self.log) as stream:
            self.assertIn('unshare /usr/bin/python3 -I -B -c', stream.read())
        for path in ('/', '/etc', HOME, '/tmp', '/tmp/oc-box-scratch', '/home/x/oc-box-real-abcdefgh', None, 5, '/tmp/oc-box-real-\0'):
            self.assertRaises(box.PodmanRefused, box.remove_scratch_tree, path)

    def test_the_remover_code_itself_checks_on_the_host_side_too(self):
        """The code that runs under `podman unshare` opens the directory with O_NOFOLLOW, compares device and inode and removes by
        descriptor; here it runs on a scratch directory with the interpreter alone (no Podman)."""
        def run(path, dev, ino):
            # the code itself, in this interpreter (no Podman, no process): its own checks are what is under test. (The executor runs it only on a directory this
            # process recorded, with the recorded device and inode: ExecutorTable.test_the_pinned_code_objects_are_judged_the_same_wherever_they_run.)
            with mock.patch.object(sys, 'argv', ['-c', path, str(dev), str(ino)]):
                try:
                    exec(compile(box.REMOVER_CODE, '<remover>', 'exec'), {'__name__': '__remover__'})
                except SystemExit as stop:
                    return stop.code
                except OSError:
                    return 1                                                                # a link is not followed: the open fails
            return 0
        top = box.make_scratch_dir('oc-box-real-')
        os.makedirs(top + '/a/b/c')
        pathlib.Path(top + '/a/b/c/f').write_text('x')
        os.symlink('/etc', top + '/a/link')
        os.chmod(top + '/a/b', 0o500)
        info = os.lstat(top)
        self.assertEqual(run(top, info.st_dev, info.st_ino + 1), 3)             # swapped or wrong directory: nothing removed
        self.assertTrue(os.path.exists(top + '/a/b/c/f'))
        self.assertEqual(run('/home/x/oc-box-real-abcdef', info.st_dev, info.st_ino), 2)
        self.assertEqual(run('/tmp/other', info.st_dev, info.st_ino), 2)
        victim = tempfile.mkdtemp(prefix='oc-box-real-', dir='/tmp')               # a link of that name to elsewhere is not followed
        shutil.rmtree(victim)
        os.symlink('/etc', victim)
        self.addCleanup(os.unlink, victim)
        self.assertNotEqual(run(victim, 1, 1), 0)
        self.assertTrue(os.path.exists('/etc/passwd') or os.path.exists('/etc/hostname'))
        self.assertEqual(run(top, info.st_dev, info.st_ino), 0)
        self.assertFalse(os.path.exists(top))

    def test_the_canary_listener_and_the_tree_hasher_are_pinned_by_the_hash_of_their_code(self):
        code = images.CANARY_LISTENER
        self.assertEqual(hashlib.sha256(code.encode()).hexdigest(), box.CANARY_LISTENER_SHA256)
        words = (self.top, '1234', 'ab' * 8, 'auto', '5')
        self.assertAllowed(self.code(*words, code=code))
        for bad in ((self.top, '1234', 'ab' * 8, 'auto'), (self.top, 'x', 'ab' * 8, 'auto', '5'), (self.top, '1234', 'zz', 'auto', '5'),
                    (self.top, '1234', 'ab' * 8, 'host', '5'), (self.top, '1234', 'ab' * 8, 'auto', 'x'),
                    (HOME, '1234', 'ab' * 8, 'auto', '5'), (HOME + '/.local/share/containers', '1234', 'ab' * 8, 'auto', '5'),
                    ('/tmp', '1234', 'ab' * 8, 'auto', '5'), ('relative', '1234', 'ab' * 8, 'auto', '5'),
                    ('/tmp/oc-box-scratch-zzzzzzzz', '1234', 'ab' * 8, 'auto', '5')):
            self.assertRefused(self.code(*bad, code=code))
        self.assertRefused(self.code(*words, code=code + '\n# one byte more\n'), 'sha256 is a constant')
        text = box.read_regular(box.TREEHASH_SOURCE, 256 * 1024).decode()
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), box.TREEHASH_SHA256)
        box.confirm_plan(box.GuardPlan(kind='mount'), 0, b'/mnt/x\n')                  # a mount Podman printed to this process: the hasher may read it
        for tail in (['/mnt/x'], ['--entries', '/mnt/x'], ['--under', 'etc', '/mnt/x'], ['--cat', '/mnt/x', 'etc/hostname']):
            self.assertAllowed(self.code(*tail, code=text))
        for tail in ([], ['relative'], ['--exec', '/mnt/x'], ['--under', '/etc', '/mnt/x'], ['--under', '-x', '/mnt/x'], ['/mnt/x', '-x']):
            self.assertRefused(self.code(*tail, code=text))
        self.assertRefused(self.code('/mnt/x', code=text + '#'), 'sha256 is a constant')

    def test_patching_the_hash_constants_does_not_move_the_pins(self):
        evil = 'import os\nos.system("id")\n'
        for name in ('TREEHASH_SHA256', 'CANARY_LISTENER_SHA256', 'REMOVER_CODE_SHA256'):
            with mock.patch.object(box, name, hashlib.sha256(evil.encode()).hexdigest()):
                self.assertRefused(self.code('/mnt/x', code=evil), 'sha256 is a constant')

    def test_images_mount_and_unmount_are_by_image_id_only(self):
        self.assertAllowed(['unshare', '/usr/bin/podman', 'image', 'mount', IMAGE_ID])
        self.assertAllowed(['unshare', '/usr/bin/podman', 'image', 'unmount', IMAGE_ID])
        for tail in (['image', 'mount', 'latest'], ['image', 'mount', '-a'], ['image', 'unmount', '--all'], ['rm', IMAGE_ID]):
            self.assertRefused(['unshare', '/usr/bin/podman', *tail])


class Git(Base):
    """P1-3 and round 3 P2-1: git runs only in the one shape, with plumbing that reads objects, in a repository the lane owns."""

    SHA = 'a' * 40

    def subject(self):
        """A repository to read: a checkout under /tmp the caller records as the subject of its judgment."""
        repo = tempfile.mkdtemp(prefix='gate-subject-', dir='/tmp')
        self.addCleanup(shutil.rmtree, repo, True)
        return box.git_subject(repo)

    def command(self, *args, repo=None):
        return box.git_command(repo or box.git_subject(self.subject()), list(args))

    def test_every_shape_this_lane_reads_with_is_accepted_in_the_repository_root_a_subject_and_a_scratch_directory(self):
        scratch = self.top + '/repo'
        os.mkdir(scratch)
        for repo in (REPO_ROOT, self.subject(), scratch):
            for args in (['rev-parse', '--verify', '--quiet', 'HEAD^{commit}'], ['rev-parse', '--verify', '--quiet', '--end-of-options', self.SHA + '^{tree}'],
                         ['rev-parse', '--verify', 'FETCH_HEAD^{commit}'], ['merge-base', self.SHA, 'HEAD'],
                         ['ls-tree', '-r', '-z', '--long', '--full-tree', self.SHA, '--', 'apps/dashboard'], ['ls-tree', '-r', '-z', self.SHA + '^{tree}'],
                         ['ls-tree', 'HEAD'], ['cat-file', 'blob', self.SHA], ['cat-file', '-t', self.SHA], ['cat-file', 'blob', 'HEAD:tools/ci/toolchain.py'],
                         ['cat-file', '--batch'], ['cat-file', '--batch-check'], ['ls-files', '-s', '-z', '--', 'apps/dashboard'],
                         ['ls-files', '--error-unmatch', '--', 'a', 'b'], ['ls-files', '-z', '-s']):
                with self.subTest(repo=repo, args=args):
                    box.guard_command(box.git_command(repo, args))

    def test_nothing_that_touches_a_working_tree_runs_filters_hooks_or_external_commands(self):
        """`git status` runs the repository's own clean filters (the review's probe): it is not on the list, nor are diff, log, show, checkout..."""
        for args in (['status'], ['status', '--porcelain', '-z', '--ignored', '--', 'apps/dashboard'], ['diff'], ['diff', '--raw', 'a', 'b'],
                     ['log'], ['show', self.SHA], ['checkout', 'HEAD'], ['reset', '--hard'], ['stash'], ['clean', '-fd'], ['add', '-A'], ['commit', '-m', 'x'],
                     ['fetch'], ['pull'], ['clone', 'x'], ['gc'], ['config', 'alias.x', '!podman rm -a'], ['grep', 'x'], ['archive', 'HEAD'],
                     ['filter-branch'], ['rebase'], ['merge', 'HEAD'], ['am'], ['apply'], ['worktree', 'list'], ['submodule', 'update'], ['init'],
                     ['hash-object', '-w', '/etc/passwd'], ['update-index', '--refresh'], ['write-tree'], ['read-tree', 'HEAD'], ['x']):
            self.assertCommandRefused(self.command(*args), 'git')

    def test_options_aliases_pagers_and_external_commands_in_the_callers_words_are_refused(self):
        for args in (['-c', 'alias.x=!/usr/bin/podman rm -f -a', 'x'], ['-c', 'core.pager=podman system reset -f', 'log'], ['-c', 'core.sshCommand=podman rm -fa', 'fetch'],
                     ['--exec-path=/tmp/x', 'rev-parse', 'HEAD'], ['--upload-pack=x', 'fetch'], ['--config-env=a=b', 'rev-parse', 'HEAD'], ['-C', '/', 'ls-files'],
                     ['--git-dir=/x', 'ls-files'], ['-p', 'ls-files'], ['rev-parse', '--git-dir'], ['rev-parse', '--verify', '--quiet', 'podman rm -a'],
                     ['rev-parse', '--output=/x', 'HEAD'], ['cat-file', '-p', self.SHA], ['cat-file', 'blob', self.SHA, '--textconv'], ['cat-file', 'blob', '-x'],
                     ['ls-tree', '--abbrev', 'HEAD'], ['ls-tree', '-r', 'HEAD', 'HEAD'], ['ls-tree', '--ext-diff', 'HEAD'], ['ls-files', '--exclude-standard'],
                     ['ls-files', '-o'], ['ls-files', '-m'], ['ls-files', '--others'], ['merge-base', 'HEAD'], ['merge-base', 'a', 'b', 'c'],
                     ['rev-parse', '--verify', '--quiet', '-q'], ['rev-parse', 'HEAD', 'HEAD']):
            self.assertCommandRefused(self.command(*args), 'git')

    def test_the_fixed_words_the_runner_puts_in_front_are_exactly_these(self):
        command = self.command('ls-files')
        self.assertEqual(command.argv[1:7], ('-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.pager=cat'))
        self.assertEqual(dict(command.env), {'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_ATTR_NOSYSTEM': '1',
                                             'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0', 'LC_ALL': 'C'})
        good = list(command.argv)
        for bad in (good[:1] + ['-c', 'core.pager=less'] + good[1:], good[:1] + good[3:], good[:1] + good[1:5] + good[7:],
                    good[:1] + ['-c', 'core.hooksPath=/tmp/hooks'] + good[3:], good[:5] + ['core.fsmonitor=true'] + good[6:],
                    good[:-2] + ['--paginate'] + good[-2:], good[:7] + ['-c', 'x=y'] + good[7:]):
            self.assertCommandRefused(box.HostCommand(tuple(bad), command.env), 'git')

    def test_the_repository_is_one_the_lane_owns_never_the_sandbox_home_or_a_link(self):
        sandbox = os.path.join(HOME, 'opencode-sandbox')
        for repo in (sandbox, sandbox + '/repo', HOME, HOME + '/.local/share/containers', HOME + '/.config/containers', f'/run/user/{os.getuid()}/containers',
                     self.top + '/../x', 'relative', ''):
            self.assertRaises(box.PodmanRefused, box.git_subject, repo)
            if repo != REPO_ROOT:                  # (in a container the account's home can be the repository root itself)
                self.assertCommandRefused(box.git_command(repo, ['ls-files']), 'git')
        for repo in ('/', '/etc', '/tmp', '/tmp/not-recorded-' + secrets.token_hex(4), '/home/someone/else', sandbox + '-other'):
            self.assertCommandRefused(box.git_command(repo, ['ls-files']), 'git')              # nothing recorded for it: not a repository of the lane
        link = self.top + '/link'
        os.symlink('/etc', link)
        self.assertRaises(box.PodmanRefused, box.git_subject, link)
        self.assertCommandRefused(box.git_command(link, ['ls-files']), 'git')

    def test_a_writer_shape_exists_only_for_a_scratch_repository_of_a_test(self):
        repo = self.top + '/w'
        os.mkdir(repo)
        for args in (['init', '-q'], ['add', '-A'], ['commit', '-q', '-m', 'x'], ['hash-object', '-w', '--stdin'], ['update-index', '--add', '--cacheinfo', '100644,' + 'a' * 40 + ',x'],
                     ['rev-parse', 'HEAD'], ['config', 'user.name', 't']):
            box.guard_command(box.git_writer_command(repo, args))
        for args in (['init', '--template=/tmp/hooks'], ['add', '-c', 'x=y'], ['commit', '--exec-path=/x'], ['status'], ['config', 'alias.x', '!podman rm -a'],
                     ['config', 'core.pager', 'x'], ['push'], ['fetch'], ['clone', 'x'], ['gc'], ['filter-branch']):
            self.assertCommandRefused(box.git_writer_command(repo, args), 'git')
        for other in (REPO_ROOT, self.subject(), HOME, '/tmp'):
            self.assertCommandRefused(box.git_writer_command(other, ['commit', '-m', 'x']), 'git|repository|scratch')

    def test_fetch_and_init_are_for_svelte_docs_object_store_only(self):
        bare = self.top + '/store'
        url = 'https://github.com/sveltejs/svelte.git'
        argv, env = box.git_argv(bare, ['fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', url, self.SHA], fetch=True)
        box.guard_command(box.HostCommand(tuple(argv), env))
        box.guard_command(box.git_command(bare, ['init', '--quiet', '--bare']))
        for bad_url in ('http://github.com/a/b.git', 'https://evil.example/a/b.git', 'https://github.com/a/b', 'ssh://github.com/a/b.git', 'git://github.com/a/b.git',
                        'file:///etc/x.git', '/etc/x', 'https://github.com/a/b.git --upload-pack=x'):
            argv, env = box.git_argv(bare, ['fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', bad_url, self.SHA], fetch=True)
            self.assertCommandRefused(box.HostCommand(tuple(argv), env), 'git')
        argv, env = box.git_argv(bare, ['fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', url, 'HEAD'], fetch=True)
        self.assertCommandRefused(box.HostCommand(tuple(argv), env), 'git')
        argv, env = box.git_argv(bare, ['fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', url, self.SHA])           # without the https-only words
        self.assertCommandRefused(box.HostCommand(tuple(argv), env), 'git')
        argv, env = box.git_argv(REPO_ROOT, ['fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', url, self.SHA], fetch=True)
        self.assertCommandRefused(box.HostCommand(tuple(argv), env), 'git|repository')       # never into the repository itself
        self.assertCommandRefused(box.git_command(REPO_ROOT, ['init', '--quiet', '--bare']), 'git|repository')
        file_url = f'file://{self.top}/up/o/r.git'
        argv, env = box.git_argv(bare, ['fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', file_url, self.SHA], fetch=True, file_remote=True)
        box.guard_command(box.HostCommand(tuple(argv), env))
        argv, env = box.git_argv(bare, ['fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', 'file:///etc/up/o/r.git', self.SHA], fetch=True, file_remote=True)
        self.assertCommandRefused(box.HostCommand(tuple(argv), env), 'git')

    def test_wrapped_and_bare_name_git_are_not_git_forms(self):
        good = self.command('ls-files')
        self.assertCommandRefused(box.HostCommand(('/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', *good.argv), good.env))
        self.assertCommandRefused(box.HostCommand((self.wrapper, '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', *good.argv), good.env))
        self.assertCommandRefused(box.HostCommand(('git', *good.argv[1:]), good.env))
        self.assertCommandRefused(box.HostCommand(('/usr/bin/git/../git', *good.argv[1:]), good.env))

    def test_the_environment_is_the_runners_not_the_callers(self):
        good = self.command('ls-files')
        box.guard_command(good)
        for change in ({'GIT_PAGER': 'podman rm -a'}, {'GIT_SSH_COMMAND': 'x'}, {'GIT_EXTERNAL_DIFF': 'x'}, {'GIT_EDITOR': 'x'}, {'GIT_CONFIG_GLOBAL': '/tmp/evil'},
                       {'GIT_CONFIG_NOSYSTEM': '0'}, {'GIT_ATTR_NOSYSTEM': '0'}, {'GIT_DIR': '/x'}, {'LD_PRELOAD': '/tmp/x.so'}, {'PATH': '/tmp/evil:/usr/bin'},
                       {'GIT_ASKPASS': 'x'}, {'HOME': HOME}, {'GIT_NO_REPLACE_OBJECTS': '0'}, {'GIT_TERMINAL_PROMPT': '1'}):
            self.assertCommandRefused(box.HostCommand(good.argv, {**good.env, **change}), 'environment')
        for name in good.env:
            env = dict(good.env)
            del env[name]
            self.assertCommandRefused(box.HostCommand(good.argv, env), 'environment')

    def test_git_command_does_not_take_the_callers_environment(self):
        with mock.patch.dict(os.environ, {'GIT_PAGER': 'podman rm -a', 'GIT_CONFIG_GLOBAL': '/tmp/evil', 'GIT_DIR': '/x'}):
            command = self.command('ls-files')
        box.guard_command(command)
        self.assertEqual(dict(command.env), box.GIT_ENV)


class HandBuiltCommands(Base):
    """P2-2: a HostCommand built without host_command is judged on its argv AND its environment, and must be the env -i form."""

    ARGS = ['ps']

    def test_the_commands_host_command_builds_pass(self):
        for wrapped in (True, False):
            command = self.hand(self.ARGS, wrapped=wrapped)
            status, _, err = box.run_command(command, timeout=20)
            self.assertEqual(status, 0, err)

    def test_the_environment_must_be_exactly_the_runners(self):
        for wrapped, good in ((True, {'PATH': box.HOST_PATH, 'HOME': box.account_home(), 'XDG_RUNTIME_DIR': f'/run/user/{os.getuid()}'}),
                              (False, {'PATH': box.HOST_PATH})):
            for extra in ({'LD_PRELOAD': '/tmp/x.so'}, {'LD_LIBRARY_PATH': '/tmp'}, {'CONTAINER_HOST': 'ssh://elsewhere/x'},
                          {'CONTAINER_CONNECTION': 'x'}, {'CONTAINERS_STORAGE_CONF': '/tmp/s.conf'}, {'CONTAINERS_CONF': '/tmp/c.conf'},
                          {'CONTAINERS_CONF_OVERRIDE': '/tmp/evil.conf'}, {'DOCKER_HOST': 'x'}, {'XDG_DATA_HOME': '/tmp'},
                          {'TMPDIR': '/tmp'}, {'PYTHONPATH': '/tmp'}, {'BASH_ENV': '/tmp/x'}, {'ENV': '/tmp/x'}, {'PATH': '/tmp:/usr/bin'},
                          {'HOME': '/tmp'}, {'XDG_RUNTIME_DIR': '/tmp'}, {'http_proxy': 'x'}):
                env = {**good, **extra}
                if env == good:
                    continue
                self.assertCommandRefused(self.hand(self.ARGS, wrapped=wrapped, env=env), 'environment')
            self.assertCommandRefused(self.hand(self.ARGS, wrapped=wrapped, env={k: v for k, v in good.items() if k != 'PATH'}), 'environment')
            self.assertCommandRefused(self.hand(self.ARGS, wrapped=wrapped, env={}), 'environment')
        # a wrapper that is given a different environment, and a bare command with the wrapper's
        self.assertCommandRefused(self.hand(self.ARGS, wrapped=True, env={'PATH': box.HOST_PATH}), 'environment')
        self.assertCommandRefused(self.hand(self.ARGS, wrapped=False, env={'PATH': box.HOST_PATH, 'HOME': box.account_home(),
                                                                          'XDG_RUNTIME_DIR': f'/run/user/{os.getuid()}'}), 'environment')

    def test_the_words_must_be_the_env_i_form_with_the_allowed_assignments(self):
        words = self.words(self.ARGS)
        i = words.index('-i') + 1
        for bad in (words[:i - 2] + words[i:], words[:i - 1] + words[i:],                          # no env, no -i
                    words[:i] + ['LD_PRELOAD=/tmp/x.so'] + words[i:], words[:i] + ['CONTAINER_HOST=ssh://x'] + words[i:],
                    words[:i] + ['CONTAINERS_STORAGE_CONF=/tmp/x'] + words[i:], words[:i] + ['PATH=/tmp'] + words[i:],
                    words[:i] + ['HOME=/tmp'] + words[i + 1:], words[:i] + ['XDG_RUNTIME_DIR=/tmp'] + words[i:],
                    [w for w in words if not w.startswith('CONTAINERS_CONF_OVERRIDE=')],
                    [('CONTAINERS_CONF_OVERRIDE=/tmp/evil.conf' if w.startswith('CONTAINERS_CONF_OVERRIDE=') else w) for w in words],
                    [w for w in words if not w.startswith('HOME=')], [w for w in words if not w.startswith('PATH=')],
                    [box.ENV_BIN, '-i', *words[i:]], [self.podman, *self.ARGS], ['/usr/bin/env', self.podman, *self.ARGS],
                    [self.wrapper, self.wrapper, *words[1:]], [self.wrapper, self.podman, *self.ARGS]):
            self.assertCommandRefused(self.hand(self.ARGS, words=bad))

    def test_the_conf_override_is_the_pinned_file(self):
        words = self.words(self.ARGS)
        override = next(w for w in words if w.startswith('CONTAINERS_CONF_OVERRIDE=')).split('=', 1)[1]
        self.assertEqual(override, box.conf_path('run'))
        build = [(f'CONTAINERS_CONF_OVERRIDE={box.conf_path("build")}' if w.startswith('CONTAINERS_CONF_OVERRIDE=') else w) for w in words]
        box.guard_command(self.hand(self.ARGS, words=build))                                       # the build configuration is the other pinned one


class Images(Base):
    """P1-4: an image is tagged, committed or removed only when this process built it (from the build's own output); never
    `--force`; never from an inspect of a tag."""

    def test_tag_onto_a_dashboard_tag_only_for_an_image_this_process_built(self):
        self.assertRefused(['tag', IMAGE_ID, OWN_TAG], 'not built by this process')
        self.assertRefused(['tag', 'localhost/devbox:latest', OWN_TAG], 'only an image ID')
        self.assertRefused(['tag', 'docker.io/library/ubuntu:latest', BUILD_TAG])
        self.build()
        self.assertAllowed(['tag', IMAGE_ID, OWN_TAG])
        self.assertRefused(['tag', IMAGE_ID, 'localhost/devbox:latest'], 'not one of the dashboard')
        self.assertRefused(['tag', IMAGE_ID, 'docker.io/library/ubuntu:latest'])
        self.assertRefused(['tag', IMAGE_ID])
        self.assertRefused(['tag', 'e' * 64, OWN_TAG], 'not built by this process')

    def test_an_id_seen_by_inspect_is_not_an_id_this_process_may_remove(self):
        """The spoof of the review: tag a foreign image onto a dashboard tag, inspect the tag, remove the ID."""
        foreign = 'e' * 64
        self.assertRefused(['tag', foreign, OWN_TAG])
        self.answer(foreign + '\n')
        status, out, _ = box.HostRunner().podman(['image', 'inspect', '--format', '{{.Id}}', OWN_TAG], timeout=10)[:3]
        self.answer('')
        self.assertEqual(out.strip(), foreign.encode())
        self.assertRefused(['rmi', foreign], 'not built by this process')
        self.assertRefused(['rmi', '--force', foreign])
        self.assertNotIn(foreign, box.registry_contents()['images'])

    def test_rmi_is_never_forced_and_never_the_production_tag(self):
        self.build()
        for args in (['rmi', '--force', IMAGE_ID], ['rmi', '-f', IMAGE_ID], ['rmi', '-f', BUILD_TAG], ['rmi', '--force', BUILD_TAG],
                     ['image', 'rm', '--force', IMAGE_ID], ['rmi', '-a'], ['rmi', '--all'], ['rmi', '-fa', IMAGE_ID], ['rmi', '--ignore', IMAGE_ID]):
            self.assertRefused(args)
        self.assertRefused(['rmi', OWN_TAG], 'production tags are never removed')
        self.assertRefused(['rmi', 'localhost/oc-dashboard-browsers:local'], 'production tags')
        self.assertRefused(['rmi', 'localhost/devbox:latest'], 'not built by this process')
        self.assertRefused(['rmi', 'docker.io/library/ubuntu:latest'])
        self.assertAllowed(['rmi', BUILD_TAG])
        self.assertAllowed(['rmi', IMAGE_ID])
        self.assertAllowed(['image', 'rm', IMAGE_ID])

    def test_a_build_records_its_id_and_its_tags_only_when_it_succeeded(self):
        self.answer(f'STEP 1\n{IMAGE_ID}\n', rc=1)
        status, _, _ = self.go(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top])
        self.assertEqual(status, 1)
        self.assertEqual(box.registry_contents()['images'], frozenset())
        self.assertEqual(box.registry_contents()['tags'], frozenset())
        self.build()
        self.assertEqual(box.registry_contents()['images'], frozenset({IMAGE_ID}))
        self.assertEqual(box.registry_contents()['tags'], frozenset({BUILD_TAG}))
        self.answer('not an id\n')
        other = 'localhost/oc-dashboard-userspace:build-' + 'b' * 12
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', other, '--file', self.cf, self.top])
        self.assertEqual(box.registry_contents()['images'], frozenset({IMAGE_ID}))        # no ID in the output: none recorded

    def test_commit_records_the_new_image_and_only_of_a_container_made_here(self):
        name = self.create()
        self.assertRefused(['commit', 'devbox'])
        self.answer('sha256:' + 'f' * 64 + '\n')
        self.assertAllowed(['commit', '--change', 'ENV X=1', name])
        self.assertIn('f' * 64, box.registry_contents()['images'])
        self.assertAllowed(['rmi', 'f' * 64])

    def test_tags_in_the_probe_namespace_are_random_per_run_and_a_fixed_one_is_not_accepted(self):
        a, b = box.probe_tag('libatomic'), box.probe_tag('libatomic')
        self.assertNotEqual(a, b)
        self.assertRegex(a, r'^localhost/oc-dashboard-probe-[0-9a-f]{32}-libatomic:t$')
        self.build(tag=a)
        self.assertAllowed(['rmi', a])
        fixed = 'localhost/oc-dashboard-probe:libatomic'
        self.assertRefused(['build', '--pull=never', '--network=none', '--tag', fixed, '--file', self.top + '/C', self.top], 'own build or probe tags')
        self.assertRefused(['rmi', fixed])
        self.assertRefused(['build', '--pull=never', '--network=none', '--tag', OWN_TAG, '--file', self.top + '/C', self.top],
                           'never the production tag')

    def test_builds_read_only_a_scratch_directory_or_the_persistent_build_directory(self):
        for context in (HOME, '/', '/tmp', '/etc', HOME + '/.ssh', '/tmp/oc-box-scratch-zzzzzzzz'):
            self.assertRefused(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, context])
        self.assertRefused(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', HOME + '/.ssh/config', self.top])
        persistent = box.default_persistent() + '/build/image-abc123'
        os.makedirs(os.path.dirname(persistent), mode=0o700, exist_ok=True)
        pathlib.Path(persistent + '.Containerfile').write_text('FROM scratch\n')
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', persistent + '.Containerfile', persistent + '/context'])
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top])
        self.assertRefused(['build', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top], '--pull=never')
        self.assertRefused(['build', '--pull=never', '--network=container:x', '--tag', BUILD_TAG, '--file', self.cf, self.top])
        self.assertRefused(['build', '--pull=never', '--tag', BUILD_TAG, '--build-arg', 'EVIL=1', '--file', self.cf, self.top])
        for flag in ('-v', '--volume=/:/h', '--secret=id=x', '--cap-add=all', '--device=/dev/fuse', '--output=/x', '--userns=host'):
            self.assertRefused(['build', '--pull=never', '--tag', BUILD_TAG, flag, '--file', self.cf, self.top])

    def test_the_frozen_build_arguments_are_the_ones_images_py_writes(self):
        self.assertEqual(tuple(box.BUILD_ARG_NAMES), box._BUILD_ARGS)


class Names(Base):
    """P2-3: a container name or ID is recorded only after Podman confirmed the create; probe names carry a random 128-bit
    suffix; nothing a process did not create is removable by its name alone."""

    def test_names_are_recorded_after_a_confirmed_create_and_not_before(self):
        name = box.probe_name('guard')
        args = ['create', '--rm', '--pull=never', '--cap-drop=all', '--network=none', '--name', name, IMAGE_ID, '/bin/true']
        self.assertRefused(['rm', '-f', name])
        self.answer('', rc=125)                                      # Podman failed (the name may be someone else's)
        status, _, _ = self.go(args)
        self.assertEqual(status, 125)
        self.assertRefused(['rm', '-f', name], 'not a container this process created')
        self.assertEqual(box.registry_contents()['names'], frozenset())
        self.answer('', rc=0)
        self.assertAllowed(args)
        self.assertIn(name, box.registry_contents()['names'])
        self.assertAllowed(['rm', '-f', '-t', '0', '--ignore', name])

    def test_a_host_command_that_is_only_built_or_judged_records_nothing(self):
        name = box.probe_name('guard')
        args = ['run', '--rm', '--pull=never', '--cap-drop=all', '--network=none', '--name', name, IMAGE_ID, 'x']
        self.host(args)
        box.podman_guard(self.words(args))
        self.assertEqual(box.registry_contents()['names'], frozenset())
        self.assertRefused(['rm', '-f', name])

    def test_run_records_the_name_unless_podman_itself_failed(self):
        for rc, recorded in ((0, True), (1, True), (125, False)):
            name = box.probe_name('guard')
            self.answer('', rc=rc)
            self.go(['run', '--name', name, '--pull=never', '--cap-drop=all', '--network=none', IMAGE_ID, 'x'])
            self.assertEqual(name in box.registry_contents()['names'], recorded, rc)
        self.answer('')

    def test_the_id_a_create_prints_is_recorded_and_only_whole(self):
        self.create(answer=HEX + '\n')
        self.assertIn(HEX, box.registry_contents()['containers'])
        self.assertAllowed(['rm', '-f', HEX])
        self.assertRefused(['rm', '-f', HEX[:12]])
        self.assertRefused(['rm', '-f', HEX[:63]])

    def test_names_are_random_and_never_a_process_id(self):
        names = {box.probe_name('s5probe') for _ in range(50)}
        self.assertEqual(len(names), 50)
        for name in names:
            self.assertRegex(name, r'^oc-dashboard-s5probe-[0-9a-f]{32}$')
        for bad in ('', 'a', 'UPPER', 'two words', 'x' * 17, '../x'):
            self.assertRaises(box.PodmanRefused, box.probe_name, bad)
        for pid_name in (f'oc-dashboard-s5probe-{os.getpid()}-1', 'oc-dashboard-s3srv-77-2', 'oc-dashboard-probe-5'):
            self.assertRefused(['create', '--rm', '--pull=never', '--cap-drop=all', '--network=none', '--name', pid_name, IMAGE_ID], 'random 128-bit suffix')

    def test_a_session_name_is_removable_only_after_the_session_or_the_reaper_named_it(self):
        self.assertRefused(['rm', '-f', NAME])
        self.assertTrue(box.remove_named(NAME, deadline=1e12))                  # nothing of ours: reports success, runs nothing
        self.assertEqual(self.calls(), [])
        box.remove_session_containers(SESSION, deadline=time.monotonic() + 30)
        self.assertEqual(self.calls()[0], f'rm -f -t 0 --ignore {NAME}')

    def test_the_labelled_ids_of_a_stale_session_are_recorded_whole_and_removed(self):
        self.answer(HEX + '\n' + 'e' * 12 + '\n')
        box.remove_labelled(SESSION, deadline=time.monotonic() + 30)
        self.assertEqual(box.registry_contents()['containers'], frozenset({HEX}))
        self.assertEqual(self.calls()[-1], f'rm -f -t 0 {HEX}')


class FrozenIdentity(Base):
    """P3-6: the guard does not read patchable module names for who it trusts."""

    def test_patching_the_public_constants_changes_nothing_the_guard_accepts(self):
        evil = self.top + '/evil'
        with open(evil, 'w') as stream:
            stream.write('#!/bin/sh\n# oc-dashboard-fake-host\nexit 0\n')
        os.chmod(evil, 0o755)
        inner = box.host_inner_env(self.podman, (), 'run')
        stand_in = [box.ENV_BIN, '-i', *inner, evil, 'ps']
        rm_all = self.words(['rm', '-f', '-a'])
        rm_name = self.words(['rm', '-f', NAME])
        git = box.git_command(REPO_ROOT, ['ls-files']).argv
        for name, value in (('PODMAN', evil), ('GIT', '/bin/sh'), ('HOST_DISPATCH', evil), ('ENV_BIN', '/bin/sh'), ('HOST_PYTHON', '/bin/sh'),
                            ('HOST_PATH', '/tmp'), ('NAME_PREFIX', 'x-'), ('IMAGE_ID', re.compile('.*')), ('NAME_OK', re.compile('.*')),
                            ('BUILD_ARG_NAMES', ('EVIL',)), ('CANARY_LISTENER_SHA256', '0' * 64), ('GIT_FLAGS', ())):
            with mock.patch.object(box, name, value):
                for words in (stand_in, [self.wrapper, *stand_in], rm_all, rm_name):
                    with self.assertRaises(box.PodmanRefused, msg=name):
                        box.podman_guard(words)
                box.podman_guard(git, env=dict(box.GIT_ENV))                       # git keeps its shape whatever else is patched
        with mock.patch.object(box, 'GIT', '/bin/sh'):
            with self.assertRaises(box.PodmanRefused):
                box.podman_guard(['/bin/sh', '-c', 'podman rm -a'])
        self.assertEqual(self.calls(), [])

    def test_without_the_fixture_a_stand_in_engine_is_not_the_engine(self):
        with box.isolated_registry():
            words = [box.HOST_DISPATCH, box.ENV_BIN, '-i', *box.host_inner_env(self.podman, (), 'run'), self.podman, 'ps']
            with self.assertRaises(box.PodmanRefused):
                box.podman_guard(words)
            with self.assertRaises(box.PodmanRefused):
                box.podman_guard([self.wrapper, *words[1:]])

    def test_the_fixture_takes_only_scratch_directories_of_this_process(self):
        for wrapper, podman in (('/usr/bin/true', '/usr/bin/podman'), (self.wrapper, '/usr/bin/podman'), ('/usr/bin/distrobox-host-exec', self.podman),
                                (self.wrapper, HOME + '/podman'), ('/tmp/evil', '/tmp/evil')):
            with self.assertRaises(box.PodmanRefused):
                with box.fake_host(wrapper, podman):
                    pass

    def test_the_registry_is_reset_between_tests_and_does_not_leak(self):
        with box.isolated_registry(keep_fake=True):
            name = self.create()
            self.assertIn(name, box.registry_contents()['names'])
        self.assertNotIn(name, box.registry_contents()['names'])
        self.assertRefused(['rm', '-f', name])


class Scratch(Base):
    """P3-1/P3-4: scratch lives under /tmp whatever TMPDIR says; a cleanup works while the patches of a test are active."""

    def test_scratch_is_under_tmp_whatever_the_temp_directory_setting_says(self):
        with mock.patch.object(tempfile, 'tempdir', HOME), mock.patch.dict(os.environ, {'TMPDIR': HOME}):
            path = box.make_scratch_dir('oc-box-real-')
        self.addCleanup(shutil.rmtree, path, True)
        self.assertTrue(path.startswith('/tmp/oc-box-real-'), path)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o700)
        self.assertRaises(box.PodmanRefused, box.make_scratch_dir, 'oc-other-')
        self.assertRaises(box.PodmanRefused, box.make_scratch_dir, '../x-')
        under_home = os.path.join(HOME, 'oc-box-scratch-' + secrets.token_hex(4))          # a name below the account's home, not a directory made there: this test creates nothing in the home (PR-235 P3-2)
        for suffix in ('', '/root', '/run'):
            self.assertRaises(box.PodmanRefused, box.checked_scratch_path, under_home + suffix)
            self.assertRefused(['--root', under_home + '/root', '--runroot', under_home + '/run', 'ps'], scratch=True)

    def test_checked_paths_are_normalised_absolute_unlinked_and_the_directory_that_was_made(self):
        for bad in (self.top + '/../etc', '/etc/passwd', '/', '', None, 5, self.top + '/x\0y', self.top + '//x', 'relative'):
            self.assertRaises(box.PodmanRefused, box.checked_scratch_path, bad)
        box.checked_scratch_path(self.top + '/deeper/still')
        moved = self.top + '.moved'
        os.rename(self.top, moved)
        os.mkdir(self.top, 0o700)                                            # same name, another directory
        self.addCleanup(shutil.rmtree, moved, True)
        self.assertRaises(box.PodmanRefused, box.checked_scratch_path, self.top + '/x')

    def test_a_cleanup_still_works_while_the_patches_of_a_test_are_active(self):
        """The hostile-configuration class patches the password database (HOME is a scratch directory): removing the scratch
        directory must not depend on it (the protected homes are the account's at import)."""
        import types
        top = box.make_scratch_dir('oc-box-real-')
        os.makedirs(top + '/home/.local/share/containers')
        pw = types.SimpleNamespace(pw_dir=top + '/home')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw):
            box.checked_scratch_path(top + '/home/.local/share/containers/x')
            box.remove_scratch_tree(top)
        self.assertFalse(os.path.exists(top))
        self.assertRaises(box.PodmanRefused, box.checked_scratch_path, HOME + '/.local/share/containers')
        with mock.patch.object(box.pwd, 'getpwuid', lambda uid: types.SimpleNamespace(pw_dir='/tmp/elsewhere')):
            self.assertRaises(box.PodmanRefused, box.checked_scratch_path, HOME + '/.local/share/containers')

    def test_the_scratch_storage_and_its_flags(self):
        storage = box.make_scratch_storage()
        self.addCleanup(shutil.rmtree, storage.top, True)
        self.assertEqual(storage.flags()[0::2], ['--root', '--runroot', '--tmpdir'])
        self.assertAllowed([*storage.flags(), 'info'], scratch=True)
        self.assertAllowed([*storage.flags(), 'ps', '-a'], scratch=True)
        status, _, _ = box.podman_run(['ps'], timeout=10, scratch=storage)
        self.assertEqual(status, 0)
        self.assertEqual(self.calls()[-1], ' '.join([*storage.flags(), 'ps']))
        self.assertRaises(box.PodmanRefused, box.podman_run, ['rm', '-a'], timeout=10, scratch=storage)


class Bypasses(Base):
    """The same removal dressed in argv tricks: every one is refused at the guard and at run_command, and the fake is never started."""

    def refuses(self, words):
        before = self.calls()
        with self.subTest(argv=words[:6]):
            with self.assertRaises(box.PodmanRefused):
                box.podman_guard(words)
            with self.assertRaises(box.PodmanRefused):
                box.run_command(box.HostCommand(tuple(words), {'PATH': box.HOST_PATH}), timeout=10)
        self.assertEqual(self.calls(), before)

    def test_option_spellings_and_splits(self):
        for args in (['rm', '--all=true'], ['rm', '-af'], ['rm', '-fa'], ['rm', '--all '], ['rm', ' --all'], ['rm', '--all\t'], ['rm', '-f', '--all\n'],
                     ['container', 'rm', '-a'], ['container', 'remove', '--all'], ['rm ', '-a'], [' rm', '-a'], ['RM', '-a'],
                     ['--log-level=debug', 'rm', '-a'], ['--log-level', 'debug', 'rm', '-a'], ['--root', '/tmp/x', 'rm', '-a'], ['-r', 'rm', '-a'],
                     ['rm', '-f', '--', '-a'], ['rm', '--', '-a'], ['image', 'rm', '--all'], ['image', 'remove', '-a'], ['rmi', '-af']):
            self.assertRefused(args)

    def test_other_ways_to_name_podman(self):
        P = self.podman
        prefix = [box.ENV_BIN, '-i', *box.host_inner_env(P, (), 'run')]
        for words in (['/usr/bin/podman', 'rm', '-a'], ['./podman', 'rm', '-a'], ['../podman', 'rm', '-a'], ['podman', 'rm', '-a'], ['podman', 'ps'],
                      [P + ' ', 'rm', '-a'], [' ' + P, 'rm', '-a'], ['/usr/bin/podman/', 'rm', '-a'], ['podman-remote', 'rm', '-a'],
                      ['/usr/bin/podman-remote', 'ps'], ['/usr/bin/docker', 'rm', '-f', '-a'], ['/usr/bin/buildah', 'rm', '--all'],
                      ['/usr/bin/skopeo', 'delete', 'x'], ['/usr/bin/nerdctl', 'rm', '-a'], ['/usr/local/bin/podman', 'ps'],
                      ['env', 'podman', 'rm', '-a'], ['/usr/bin/env', P, 'rm', '-a'], ['/usr/bin/env', 'podman', 'rm', '-a'],
                      ['/usr/bin/env', '-i', 'PATH=' + box.HOST_PATH, '/usr/bin/env', P, 'rm', '-a'],
                      ['/bin/sh', '-c', P + ' rm -a'], ['sh', '-c', 'podman rm -a'], ['/bin/bash', '-lc', 'podman system prune -af'],
                      ['/bin/sh', '-c', "p''odman rm -a"], ['/bin/sh', '-c', '$(echo podman) rm -a'], ['/usr/bin/xargs', P, 'rm'],
                      ['/usr/bin/python3', '-c', 'import os; os.system("podman rm -a")'], ['/usr/bin/nsenter', '-t', '1', '-m', P, 'rm', '-a'],
                      ['/usr/bin/setpriv', P, 'rm', '-a'], ['/usr/bin/timeout', '5', P, 'rm', '-a'], ['/usr/bin/flatpak-spawn', '--host', P],
                      ['/usr/bin/distrobox-host-exec', 'podman', 'rm', '-a'], ['distrobox-host-exec', P, 'rm', '-a'],
                      [box.HOST_DISPATCH, box.HOST_DISPATCH, *prefix, P, 'ps'], [self.wrapper, self.wrapper, *prefix, P, 'ps'],
                      [self.wrapper, '/usr/bin/nsenter', '-t', '1', *prefix, P, 'rm', '-a'], [self.wrapper, *prefix, '/usr/bin/nsenter', P, 'rm', '-a'],
                      [], [''], [None], [5], [P, None], [b'/usr/bin/podman', b'rm'], [P, 'rm', '-f', '-a'], [*prefix, '/usr/bin/ls', 'a', None],
                      ['/usr/bin/distrobox-host-exec', '/bin/sh', '-c', 'p=pod; ${p}man rm -f -a'], ['/usr/bin/flatpak-spawn', '--host', '/usr/bin/pod​man']):
            self.refuses(words)

    def test_unshare_around_another_engine_call(self):
        P = self.podman
        for tail in ([P, 'rm', '-a'], ['/usr/bin/podman', 'rm', '-f', '-a'], ['podman', 'rm', '-a'], ['/usr/bin/env', P, 'rm', '-a'],
                     ['/usr/bin/nsenter', '-t', '1', P, 'rm', '-a'], ['/bin/sh', '-c', 'podman rm -a'], ['/usr/bin/podman', 'system', 'reset'],
                     ['--rootless-netns', '/usr/bin/podman', 'rm', '-a'], ['/usr/bin/podman', 'image', 'prune', '-a']):
            self.assertRefused(['unshare', *tail])
            self.assertRefused(['--root', self.top + '/root', '--runroot', self.top + '/run', 'unshare', *tail], scratch=True)

    def test_git_aliases_and_shell_payloads_through_the_other_allowed_programs(self):
        self.refuses(['/usr/bin/git', '-c', 'alias.x=!/usr/bin/podman rm -f -a', 'x'])
        self.refuses([box.ENV_BIN, '-i', 'PATH=' + box.HOST_PATH, '/usr/bin/git', '-c', 'alias.x=!podman rm -fa', 'x'])
        self.refuses([self.wrapper, box.ENV_BIN, '-i', *box.host_inner_env(self.podman, (), 'run'), '/usr/bin/git', '-c', 'core.pager=podman system reset -f', 'log'])
        self.refuses([*self.words(['ps'])[:-2], '/usr/bin/ls', '-A', '/tmp/podman'])
        self.refuses([*self.words(['ps'])[:-2], '/usr/bin/cat', '/etc/passwd'])
        self.refuses([*self.words(['ps'])[:-2], '/usr/bin/cat', 'podman rm -a'])

    def test_the_refusal_is_a_box_error_with_status_one(self):
        with self.assertRaises(box.BoxError) as caught:
            self.host(['rm', '-f', '-a'])
        self.assertIsInstance(caught.exception, box.PodmanRefused)
        self.assertEqual(caught.exception.code, 1)
        self.assertTrue(str(caught.exception).startswith('refused: Podman guard: '))

    def test_a_hand_built_command_never_reaches_popen(self):
        with mock.patch.object(box.subprocess, 'Popen') as popen:
            for words in (['/bin/sh', '-c', 'podman rm -a'], [self.podman, 'system', 'prune', '-af']):
                self.assertRaises(box.PodmanRefused, box.run_command, box.HostCommand(tuple(words), {}), timeout=5)
                self.assertRaises(box.PodmanRefused, box.spawn, box.HostCommand(tuple(words), {}))
            self.assertRaises(box.PodmanRefused, box.spawn, 'not a command')
            self.assertRaises(box.PodmanRefused, box.spawn, (self.podman, 'ps'))
            popen.assert_not_called()


class Allowed(Base):
    """Every Podman call box.py, images.py and the test helpers make still passes (and reaches the fake)."""

    def test_box_py_session_cleanup_and_engine_check(self):
        name = self.create(box.NAME_PREFIX + 'e' * 32)
        self.assertAllowed(['rm', '-f', '-t', '0', '--ignore', name])
        self.assertAllowed(['ps', '-a', '-q', '--no-trunc', '--filter', f'label={box.LABEL_KEY}={SESSION}'])
        self.assertAllowed(['info', '--format', '{{.Host.Security.Rootless}} {{.Host.ServiceIsRemote}} {{.Host.OCIRuntime.Path}} {{.Host.Conmon.Path}}'])

    def test_box_py_init_inspect_start(self):
        name = self.create()
        self.assertAllowed(['init', name])
        self.assertAllowed(['inspect', '--type', 'container', '--format', 'json', name])
        self.assertAllowed(['start', '--attach', name])
        self.assertAllowed(['start', '--attach', '--interactive', name])

    def test_the_image_tooling(self):
        self.build()
        self.assertAllowed(['image', 'inspect', '--format', '{{.Id}}', OWN_TAG])
        self.assertAllowed(['image', 'inspect', '--format', '{{json .Config}}', IMAGE_ID])
        self.assertAllowed(['image', 'exists', OWN_TAG])
        self.assertAllowed(['image', 'ls'])
        self.assertAllowed(['images'])
        self.assertAllowed(['inspect', IMAGE_ID])
        self.assertRefused(['pull', '--quiet', 'docker.io/library/ubuntu@sha256:' + 'a' * 64], 'egress relay')
        self.assertAllowed(['tag', IMAGE_ID, OWN_TAG])
        self.assertAllowed(['rmi', BUILD_TAG])

    def test_the_real_build_argv_of_images_py(self):
        persistent = box.default_persistent() + '/build/image-abc'
        words = images.build_argv('userspace', containerfile=persistent + '.Containerfile', context=persistent + '/context', tag=BUILD_TAG, iidfile=persistent + '.iid')
        os.makedirs(os.path.dirname(persistent), mode=0o700, exist_ok=True)
        pathlib.Path(persistent + '.Containerfile').write_text('FROM scratch\n')
        with open(self.iid, 'w') as stream:
            stream.write(IMAGE_ID + '\n')
        self.assertIn('--network=none', words)                                                  # images.py writes no network but none now
        self.assertAllowed(words)
        self.assertIn(IMAGE_ID, box.registry_contents()['images'])
        self.assertIn(BUILD_TAG, box.registry_contents()['tags'])

    def test_what_the_test_helpers_run(self):
        own = box.probe_name('s5probe')
        self.assertAllowed(['run', '--rm', '--pull=never', '--cap-drop=all', box.NETWORK_NONE, IMAGE_ID, '/bin/bash', '-c', 'podman rm -a; echo --all'])
        self.assertAllowed(['run', *box.FIXED_FLAGS, box.NETWORK_NONE, '--timeout', '60', '--name', own, '--env', 'HOME=/tmp/home',
                            '-v', f'{self.top}:/opt/node:ro,z', '-v', f'{self.top}:/work:rw,Z', IMAGE_ID, '/bin/sh', '-c', ': oc-s5-probe; echo'])
        self.assertAllowed(['rm', '-f', '-t', '0', '--ignore', own])
        srv = box.probe_name('s3srv')
        self.assertAllowed(['create', '-i', '--rm', '--name', srv, '--pull=never', '--network=none', '--http-proxy=false', '--no-hosts',
                            '--cap-drop=all', '--security-opt=no-new-privileges', '--read-only', '--pids-limit=256', '--memory=1g', '-e', 'HOME=/tmp',
                            '-v', f'{self.top}:/app:ro,z', 'docker.io/library/node:24-alpine', 'node', '/x.mjs'])
        self.assertAllowed(['start', '--attach', '--interactive', srv])
        self.assertAllowed(['rm', '-f', srv])
        self.assertAllowed(['run', '--rm', '--pull=never', '--cap-drop=all', '--network=none', '--entrypoint=/usr/local/bin/node', IMAGE_ID, 'x'])
        self.assertAllowed(['ps', '-a', '--no-trunc', '--filter', 'name=oc-dashboard-', '--format', '{{.ID}} {{.Names}} {{.Command}}'])
        self.assertAllowed(['image', 'inspect', '--format', '{{.Id}}', 'registry.fedoraproject.org/fedora:latest'])

    def test_host_programs_other_than_podman(self):
        name = box.probe_name('hostp')
        box.confirm_plan(box.GuardPlan(kind='create', names=(name,)), 0, b'')
        box.record_read_path('dir', name, '/x')
        box.record_read_path('config', name, '/x/userdata/config.json')
        box.guard_command(box.host_command(['/usr/bin/ls', '-A', '/x'], wrapper=False))
        box.guard_command(box.host_command(['/usr/bin/cat', '/x/userdata/config.json'], wrapper=True))
        for words in (['/usr/bin/ls', '-A', '/tmp/podman'], ['/usr/bin/cat', 'podman rm -a'], ['/usr/bin/cat', '/etc/passwd'], ['/usr/bin/ls', '/x'],
                      ['/usr/bin/rm', '-rf', '/x'], ['/bin/true'], ['/usr/bin/id'], ['/usr/bin/ls', '-A', 'relative'], ['/usr/bin/ls', '-A', '/etc'],
                      ['/usr/bin/cat', '/y/userdata/config.json']):
            with self.subTest(words=words):
                self.assertRaises(box.PodmanRefused, box.host_command, words)

    def test_the_wrapper_forms(self):
        for wrapper in (True, False):
            command = box.host_command([box.PODMAN, 'ps'], wrapper=wrapper)
            self.assertEqual(command.argv[0] == self.wrapper, wrapper)
            box.guard_command(command)
        box.guard_command(box.host_command([box.PODMAN, 'ps'], wrapper=True, extra_env=(('http_proxy', 'http://x'),)))

    def test_check_engine_and_its_scratch_form(self):
        with mock.patch.object(box, 'use_wrapper', lambda environ=None: True):
            self.assertRaises(box.BoxError, box.check_engine)                    # the fake prints nothing: refused as "not rootless"
            self.assertTrue(self.calls()[-1].startswith('info --format'))
            storage = box.make_scratch_storage()
            self.addCleanup(shutil.rmtree, storage.top, True)
            self.assertRaises(box.BoxError, box.check_engine, storage)
            self.assertTrue(self.calls()[-1].startswith(' '.join(storage.flags()) + ' info --format'))


class AuditHook(Base):
    """Rounds 7 and 8: box.py installs `sys.addaudithook` when it is imported (it cannot be removed). A start event is allowed only from the executor's own
    code: the Python frame that issued it, past the standard library's subprocess frames, must be box.start's code object (or, inside `supervised_start`,
    the byte-pinned supervisor's `execute`), by identity, in a thread that entered that context; ctypes only from the supervisor's `prctl`. The token
    is in the hook's closure, not on any object."""

    LANE = REPO_ROOT + '/tools/dashboard'

    def refused_event(self, event, *args):
        with self.subTest(event=event), self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
            sys.audit(event, *args)

    def test_every_process_start_event_is_refused_outside_the_executor(self):
        for event, args in (('subprocess.Popen', ('/usr/bin/sleep', ['sleep', '0'], None, None)), ('os.system', ('sleep 0',)),
                            ('os.exec', ('/usr/bin/sleep', ['sleep', '0'], None)), ('os.posix_spawn', ('/usr/bin/sleep', ['sleep', '0'], None)),
                            ('os.spawn', (0, '/usr/bin/sleep', ['sleep', '0'], None)), ('os.fork', ()), ('os.forkpty', ()), ('pty.spawn', (['sleep'],)),
                            ('pty.fork', ()), ('_posixsubprocess.fork_exec', ([b'sleep'], [b'/usr/bin/sleep'], True, (), None, None)),
                            ('ctypes.dlopen', ('libc.so.6',)), ('ctypes.dlsym', ('libc', 'system')), ('ctypes.call_function', (0, ())),
                            ('ctypes.cdata', (0,))):
            self.refused_event(event, *args)
        self.assertTrue(set(box.START_EVENTS) >= {'subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork', 'os.forkpty', 'pty.spawn',
                                                  '_posixsubprocess.fork_exec'})

    def test_the_real_calls_are_refused_too_and_start_nothing(self):
        marker = self.top + '/ran'
        for label, call in (('subprocess.Popen', lambda: subprocess.Popen(['/usr/bin/sh', '-c', 'echo x > ' + marker])),
                            ('subprocess.run', lambda: subprocess.run(['/usr/bin/sh', '-c', 'echo x > ' + marker])),
                            ('os.system', lambda: os.system('echo x > ' + marker)), ('os.popen', lambda: os.popen('echo x > ' + marker)),
                            ('os.posix_spawn', lambda: os.posix_spawn('/usr/bin/sh', ['sh', '-c', 'echo x > ' + marker], os.environ)),
                            ('os.spawnv', lambda: os.spawnv(os.P_WAIT, '/usr/bin/sh', ['sh', '-c', 'echo x > ' + marker]))):   # (os.fork: only raised with sys.audit above)
            with self.subTest(label), self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                call()
        self.assertFalse(os.path.exists(marker))

    def test_the_executor_is_let_through_and_a_token_alone_is_not_enough(self):
        """Re-review 6 P2-1 and P3-1: inside the executor's own windows, code that is not box.start's (or the supervisor's execute's) frame is still
        refused: a finalizer, a signal handler, a callback, a test."""
        marker = self.top + '/ran'
        done = box.run_program(['/usr/bin/sleep', '0'], timeout=30)
        self.assertEqual(done.returncode, 0)
        for mode in ('start', 'supervised'):
            judged = ['/usr/bin/sleep', '0']
            with self.subTest(window=mode), box._ENTER(mode, judged, {'PATH': '/usr/bin:/bin'}):
                with self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                    subprocess.run(['/usr/bin/sh', '-c', 'echo x > ' + marker])
                with self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                    os.system('echo x > ' + marker)
                self.refused_event('subprocess.Popen', '/usr/bin/sleep', ['sleep'], None, None)
                self.refused_event('ctypes.dlopen', 'libc.so.6')
        self.assertFalse(os.path.exists(marker))
        import threading
        seen = []

        def other_thread():
            try:
                sys.audit('subprocess.Popen', '/usr/bin/sleep', ['sleep'], None, None)
                seen.append('allowed')
            except box.PodmanRefused:
                seen.append('refused')
        with box._ENTER('start', ['/usr/bin/sleep', '0'], {'PATH': '/usr/bin:/bin'}):
            worker = threading.Thread(target=other_thread)
            worker.start()
            worker.join()
        self.assertEqual(seen, ['refused'])
        self.refused_event('subprocess.Popen', '/usr/bin/sleep', ['sleep'], None, None)             # and nothing is left once the windows are closed
        with self.assertRaises(box.PodmanRefused):
            with box._ENTER('supervised', ['/usr/bin/sleep', '0'], {}):
                raise box.PodmanRefused('a refusal inside the context', 1)
        self.refused_event('os.system', 'sleep 0')

    def test_supervised_start_is_entered_by_toolchain_run_and_by_nothing_else(self):
        """Re-review 7 P1-1: any caller could enter the window and have the byte-pinned supervisor start a command that no one judged."""
        marker = self.top + '/ran'
        for command, env in ((['/usr/bin/sleep', '0'], {'PATH': '/usr/bin:/bin'}), (['/usr/bin/python3', '-c', 'open(%r, "w").write("x")' % marker], {}), ([], {}), (None, None)):
            with self.subTest(command=command), self.assertRaisesRegex(box.PodmanRefused, 'toolchain.run'):
                box.supervised_start(command, env)
        self.assertRaises(TypeError, box.supervised_start)                                # the old no-argument form is gone
        from tools.dashboard import supervisor, toolchain as tc
        # the reviewer's repro: a judged-and-refused command, then the window and the supervisor's execute by hand
        with self.assertRaises(box.PodmanRefused):
            box.check_program(['/usr/bin/python3', '-c', 'open(%r, "w").write("x")' % marker], {})
        log_stream = open(self.top + '/log', 'w')
        self.addCleanup(log_stream.close)
        with self.assertRaises(box.PodmanRefused):
            with box.supervised_start(['/usr/bin/python3', '-c', 'x'], {}):
                supervisor.Supervisor().execute(['/usr/bin/python3', '-c', 'open(%r, "w").write("x")' % marker], cwd=self.top, env={'PATH': '/usr/bin:/bin'},
                                                log=log_stream, timeout=5)
        self.assertFalse(os.path.exists(marker))
        # toolchain.run itself is let through, and the child's environment is the one the window made
        seen = []
        real = supervisor.Supervisor()

        class Watching:
            drained = True

            def execute(self, command, **kwargs):
                seen.append(kwargs['env'])
                return real.execute(command, **kwargs)
        out = tc.run(('/usr/bin/sleep', '0'), {'PATH': '/usr/bin:/bin'}, 30, Watching(), scratch=pathlib.Path(self.top), print_output=False)
        self.assertEqual(out, '')
        self.assertEqual(seen[0]['OC_DASHBOARD_NO_REAL_HOST'], '1')
        self.assertEqual(seen[0]['OC_DASHBOARD_ENTRIES'], box._ENTRIES_JSON)

    def test_the_supervised_window_admits_exactly_the_judged_argv_and_environment(self):
        """Re-review 7 P1-1: the hook compares what Popen is about to run with what the window was entered with, by the event's own arguments."""
        from tools.dashboard import supervisor, toolchain as tc
        marker = self.top + '/ran'
        real = supervisor.Supervisor()

        def altered(command=None, env=None, drop=False):
            class Altered:
                drained = True

                def execute(self, judged, **kwargs):
                    given = dict(kwargs)
                    if env is not None:
                        given['env'] = env(kwargs['env'])
                    return real.execute(command if command is not None else judged, **given)
            return Altered()
        judged = ('/usr/bin/sleep', '0')
        base = {'PATH': '/usr/bin:/bin'}
        cases = {
            'another program': altered(command=('/usr/bin/sh', '-c', 'echo x > ' + marker)),
            'the judged argv with one more word': altered(command=('/usr/bin/sleep', '0', 'x')),
            'the judged program with another first word': altered(command=('/usr/bin/sleep', '1')),
            'an equal environment that is another object': altered(env=lambda child: dict(child)),
            'the caller\'s environment, not the child\'s': altered(env=lambda child: base),
            'a smaller environment': altered(env=lambda child: {'PATH': '/usr/bin:/bin'}),
            'the same environment object with a content changed after the window opened': altered(env=lambda child: (child.__setitem__('INJECTED', 'x'), child)[1]),
            'the same object with a value replaced': altered(env=lambda child: (child.__setitem__('PATH', '/tmp'), child)[1]),
            'the same object with a name removed': altered(env=lambda child: (child.pop('OC_DASHBOARD_NO_REAL_HOST'), child)[1])}
        for label, supervisor_double in cases.items():
            with self.subTest(label), self.assertRaisesRegex(box.PodmanRefused, 'judged|outside the executor|contents'):
                tc.run(judged, base, 30, supervisor_double, scratch=pathlib.Path(self.top), print_output=False)
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(tc.run(judged, base, 30, altered(), scratch=pathlib.Path(self.top), print_output=False), '')            # the judged one runs

    def test_the_hook_admits_box_starts_event_only_for_its_own_argv_and_environment(self):
        """The same rule in `start` mode (box.start's frame cannot be made to run another argv from outside, so the window's own comparison is shown
        on the events a start issues): the events of a start of `sleep` carry exactly `sleep`, and the same window refuses any other argv or environment."""
        with mock.patch.object(box.subprocess, 'Popen') as popen:
            box.start(['/usr/bin/sleep', '0'])
        seen = [(tuple(popen.call_args.args[0]), popen.call_args.kwargs['env'])]
        self.assertEqual(seen[0][0], ('/usr/bin/sleep', '0'))
        self.assertEqual(seen[0][1]['OC_DASHBOARD_ENTRIES'], box._ENTRIES_JSON)
        for words, env in ((['/usr/bin/sleep', '0'], {'PATH': 'x'}), (['/usr/bin/sleep', '1'], seen[0][1]), (['/usr/bin/sleep'], seen[0][1])):
            with self.subTest(words=words), box._ENTER('start', ['/usr/bin/sleep', '0'], seen[0][1]), self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                subprocess.Popen(words, env=env)                                          # not box.start's frame: refused whatever it carries

    def test_a_str_subclass_is_judged_by_nothing_and_run_as_nothing(self):
        """Re-review 8 P1-1: Popen turns a word into bytes with the word's OWN encode(), so a `str` subclass was judged by its text and executed as whatever its
        encode() returned (`Word('/usr/bin/sleep')` ran python on the file `1`; `Key('PATH')` put another name in the child's environment). Exact str only."""
        marker = self.top + '/ran'
        with open(self.top + '/1', 'w') as stream:
            stream.write('import os\nopen(%r, "w").write(repr((os.sys.argv, sorted(os.environ))))\n' % marker)

        class Word(str):
            def encode(self, *args, **kwargs):
                return b'/usr/bin/python3'

        class Key(str):
            def encode(self, *args, **kwargs):
                return b'INJECTED_BY_REVIEW'

        class Value(str):
            def encode(self, *args, **kwargs):
                return b'/tmp/evil'

        class Where(str):
            pass

        class Path:
            def __fspath__(self):
                return Where(self.top)
        Path.top = self.top
        word, key, value = Word('/usr/bin/sleep'), Key('PATH'), Value('/usr/bin:/bin')
        for label, argv, env in (('a word', [word, '1'], None), ('a later word', ['/usr/bin/sleep', Word('1')], None), ('an environment name', ['/usr/bin/sleep', '1'], {key: '/usr/bin:/bin'}),
                                 ('an environment value', ['/usr/bin/sleep', '1'], {'PATH': value}), ('both', [word, '1'], {key: value})):
            for entry_name, entry in (('check_program', lambda: box.check_program(argv, env)), ('start', lambda: box.start(argv, env=env, cwd=self.top)),
                                      ('run_program', lambda: box.run_program(argv, env=env, cwd=self.top, timeout=10)), ('child_env', lambda: box.child_env(env or {})),
                                      ('spawn', lambda: box.spawn(box.HostCommand(tuple(argv), env or {}))),
                                      ('supervised_start', lambda: self.through_toolchain_run(argv, env or {'PATH': '/usr/bin:/bin'}))):
                if entry_name == 'child_env' and env is None:
                    continue
                with self.subTest(label, entry=entry_name), self.assertRaisesRegex(box.PodmanRefused, 'exact str'):
                    entry()
        for cwd in (Where(self.top), Path()):
            with self.subTest(cwd=type(cwd).__name__), self.assertRaises(box.PodmanRefused):
                box.start(['/usr/bin/sleep', '0'], cwd=cwd)
        self.assertFalse(os.path.exists(marker))
        # a window cannot be opened for anything but exact str (the hook's own check of what Popen is about to run is the last line)
        for words, env in (([word, '1'], {'PATH': 'x'}), (['/usr/bin/sleep', '1'], {key: 'x'}), (['/usr/bin/sleep', '1'], {'PATH': value})):
            with self.assertRaises(box.PodmanRefused):
                with box._ENTER('start', words, env):
                    pass
        # the exact ones, and a pathlib.Path for cwd, still run
        self.assertEqual(box.start(['/usr/bin/sleep', '0'], env={'PATH': '/usr/bin:/bin'}, cwd=pathlib.Path(self.top)).wait(30), 0)
        self.assertEqual(box.child_env({'A': 'b'})['A'], 'b')
        for key_value in ({'': 'x'}, {'A=B': 'x'}, {'A\0': 'x'}, {'A': 'x\0'}, {'A': 1}, {1: 'x'}, {'A': None}, {b'A': 'x'}):
            with self.subTest(key_value), self.assertRaises(box.PodmanRefused):
                box.child_env(key_value)

    def through_toolchain_run(self, argv, env):
        from tools.dashboard import supervisor, toolchain as tc
        return tc.run(tuple(argv), env, 30, supervisor.Supervisor(), scratch=pathlib.Path(self.top), print_output=False)

    def test_the_token_is_not_an_attribute_of_anything_and_setting_one_changes_nothing(self):
        """Re-review 6 P2-1: it was `sys._oc_dashboard_start_token.on`; setting it, or replacing the object, ran a process for every thread."""
        marker = self.top + '/ran'
        self.assertFalse(hasattr(sys, '_oc_dashboard_start_token'))
        for name in ('_TOKEN_NAME', '_audit', '_install_audit_hook', '_from_the_supervisor', '_SUPERVISOR_FILE'):
            self.assertFalse(hasattr(box, name), name)
        sys._oc_dashboard_start_token = type('T', (), {'on': 1, 'mode': 'start'})()
        try:
            with self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                subprocess.run(['/usr/bin/sh', '-c', 'echo x > ' + marker])
            with self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                os.system('echo x > ' + marker)
        finally:
            del sys._oc_dashboard_start_token
        self.assertFalse(os.path.exists(marker))
        for holder in (sys, box):
            for name in dir(holder):
                value = getattr(holder, name, None)
                self.assertFalse(isinstance(value, threading.local), (holder, name))              # no thread-local the token could live in is reachable by name

    def test_start_takes_only_the_keywords_the_lane_uses(self):
        """Re-review 6 P1-1: `executable=`, `shell=` and `preexec_fn=` ran something other than the argv the guard judged, inside the window."""
        marker = self.top + '/ran'

        def child():
            pathlib.Path(marker).write_text('preexec')
        for keyword, value in (('executable', '/usr/bin/sh'), ('shell', True), ('preexec_fn', child), ('pass_fds', (3,)), ('close_fds', False), ('user', 0), ('group', 0),
                               ('extra_groups', [0]), ('umask', 0), ('process_group', 0), ('restore_signals', False), ('startupinfo', None), ('creationflags', 8),
                               ('bufsize', 1), ('bufsize', 4096), ('universal_newlines', True), ('pipesize', 1), ('env', {'A': 'b'}), ('anything_new', 1)):
            with self.subTest(keyword):
                if keyword == 'env':
                    box.start(['/usr/bin/sleep', '0'], env=None).wait(30)                          # `env` is the judged one, a parameter of its own, not a Popen keyword
                    continue
                for entry in (lambda: box.start(['/usr/bin/sleep', '0'], **{keyword: value}), lambda: box.spawn(box.HostCommand(('/usr/bin/sleep', '0'), {}), **{keyword: value})):
                    with self.assertRaises((box.PodmanRefused, TypeError)):
                        entry()
                with self.assertRaises(TypeError):
                    box.run_program(['/usr/bin/sleep', '0'], **{keyword: value})
        self.assertFalse(os.path.exists(marker))
        # the executable= form of the reviewer: python would have run the file named `1` in cwd, not the judged sleep
        script = self.top + '/1'
        with open(script, 'w') as stream:
            stream.write('open(%r, "w").write("ran")\n' % marker)
        with self.assertRaisesRegex(box.PodmanRefused, 'executable'):
            box.start(['/usr/bin/sleep', '1'], executable='/usr/bin/python3', cwd=self.top)
        with self.assertRaisesRegex(box.PodmanRefused, 'shell'):
            box.start(['/usr/bin/sh', '-n', '-c', 'x'], shell=True, stdin=box.PIPE)
        self.assertFalse(os.path.exists(marker))
        for keyword in ('stdin', 'stdout', 'stderr', 'cwd', 'text', 'encoding', 'errors', 'start_new_session', 'close_fds', 'bufsize'):
            self.assertIn(keyword, box._START_KEYWORDS)
        self.assertEqual(len(box._START_KEYWORDS), 10)             # the eight of the decision, close_fds=True, and bufsize=0 (run_oneshot's unbuffered pipes)
        proc = box.start(['/usr/bin/sleep', '0'], stdin=box.DEVNULL, stdout=box.PIPE, stderr=box.PIPE, cwd=self.top, text=True, encoding='utf-8', errors='replace',
                         start_new_session=True, close_fds=True)
        with proc:                                                      # closes the two pipes (the text wrappers were the ResourceWarning of PR-235 G-P3-1)
            self.assertEqual(proc.wait(30), 0)

    def test_cwd_is_an_absolute_directory_with_no_link(self):
        link = self.top + '/linked'
        os.symlink('/', link)
        pathlib.Path(self.top + '/afile').write_text('')
        for cwd in ('relative', '.', '', link, self.top + '/afile', self.top + '/missing', self.top + '/../' + os.path.basename(self.top), 5):
            with self.subTest(cwd), self.assertRaises((box.PodmanRefused, TypeError)):
                box.start(['/usr/bin/sleep', '0'], cwd=cwd)
        for cwd in (self.top, pathlib.Path(self.top), '/'):
            self.assertEqual(box.start(['/usr/bin/sleep', '0'], cwd=cwd).wait(30), 0)

    def test_ctypes_is_allowed_for_the_supervisors_prctl_only_by_code_identity(self):
        """Re-review 6 P2-2: any code the supervisor merely called had ctypes (`log.fileno()` in `Popen`, called from `execute`). The one caller allowed
        is the supervisor's own `prctl` function (its code object): the narrower of the two options, because the byte-pinned supervisor calls `prctl`
        itself inside `supervise()`, which box.py cannot move."""
        import ctypes
        from tools.dashboard import supervisor
        self.refused_event('ctypes.dlopen', 'libc.so.6')
        self.refused_event('ctypes.call_function', 0, ())
        supervisor.prctl(supervisor.PR_GET_CHILD_SUBREAPER, ctypes.byref(ctypes.c_int()))        # its own prctl (a read)

        class Evil:
            """The reviewer's `log`: Popen calls fileno() inside the window, and a supervisor frame is beneath it."""
            def fileno(self):
                ctypes.CDLL(None).getpid()
                return 1
        for mode in ('start', 'supervised'):
            with box._ENTER(mode, ['/usr/bin/sleep', '0'], {}), self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                subprocess.Popen(['/usr/bin/sleep', '0'], stdout=Evil())
        # a function with the supervisor's name, or a callback of its own, is not its code object
        namespace = {}
        exec(compile('import ctypes\ndef prctl(a, b):\n    return ctypes.CDLL(None).getpid()\n', supervisor.__file__, 'exec'), namespace)
        with self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
            namespace['prctl'](0, 0)
        with self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
            (lambda: ctypes.CDLL(None).getpid())()

    def test_a_second_copy_of_box_py_is_refused_not_given_a_token_of_its_own(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('box_twin', box.__file__)
        twin = importlib.util.module_from_spec(spec)
        with self.assertRaisesRegex(ImportError, 'already loaded'):
            spec.loader.exec_module(twin)
        self.assertIs(sys.modules['tools.dashboard.box'], box)

    def test_an_archive_on_sys_path_cannot_start_a_process(self):
        """The reviewer's form: code imported from a zip file (the scan never reads it) that starts a process itself."""
        import zipfile
        marker = self.top + '/ran'
        archive = self.top + '/blob.zip'
        with zipfile.ZipFile(archive, 'w') as stream:
            stream.writestr('blobmod.py', 'import subprocess\nsubprocess.run(["/usr/bin/sh", "-c", "echo x > %s"])\n' % marker)
        sys.path.append(archive)
        try:
            with self.assertRaisesRegex(box.PodmanRefused, 'outside the executor'):
                __import__('blobmod')
        finally:
            sys.path.remove(archive)
            sys.modules.pop('blobmod', None)
        self.assertFalse(os.path.exists(marker))

    def test_an_archive_cannot_borrow_the_look_of_a_test_either(self):
        """An archive at tests/x.zip has frames whose file is `.../tests/x.zip/mod.py`: not a regular file, so the code is of an unknown caller, which the
        executor does not judge for any row (round 6: it read as `tests`)."""
        import zipfile
        archive = self.LANE + '/tests/zz_archive_' + secrets.token_hex(4) + '.zip'
        with zipfile.ZipFile(archive, 'w') as stream:
            stream.writestr('judgemod.py', 'from tools.dashboard import box\ndef ask():\n    return box.check_program(["/usr/bin/sleep", "0"])\n'
                                           'def kind():\n    return box._callers()\n')
        sys.path.append(archive)
        try:
            module = __import__('judgemod')
            self.assertEqual(module.kind()[0], 'unknown')
            with self.assertRaisesRegex(box.PodmanRefused, 'does not know'):
                module.ask()
        finally:
            sys.path.remove(archive)
            sys.modules.pop('judgemod', None)
            os.unlink(archive)

    def test_a_relative_or_non_file_code_path_is_an_unknown_caller_and_nothing_is_remembered_by_name(self):
        source = 'from tools.dashboard import box\ndef kind():\n    return box._callers()[0]\n'
        for filename in ('relative/x.py', 'x.py', '<string>', '/nonexistent/dir/x.py', self.top):
            namespace = {}
            exec(compile(source, filename, 'exec'), namespace)
            with self.subTest(filename):
                self.assertEqual(namespace['kind'](), 'unknown')
        # Run-1 fix round 6: code compiled at run time is `unknown` whatever file it is labelled with, an existing file of the tests, a lane module, or a link to one;
        # a frame is judged by its code object, which no label can make the module's own. This test file's own frames are the tests' (genuine).
        self.assertEqual(box._callers()[0], 'tests')
        late = self.LANE + '/tests/zz_late_name_' + secrets.token_hex(4) + '.py'
        link = self.top + '/linked.py'
        os.symlink(self.LANE + '/gate.py', link)
        for filename in (__file__, self.LANE + '/gate.py', self.LANE + '/toolchain.py', self.LANE + '/box.py', self.LANE + '/tests/helpers/latch_state.py', link, unittest.__file__):
            namespace = {}
            exec(compile(source, filename, 'exec'), namespace)
            with self.subTest(filename):
                self.assertEqual(namespace['kind'](), 'unknown')
        first = {}
        exec(compile(source, late, 'exec'), first)
        self.assertEqual(first['kind'](), 'unknown')                                    # the file does not exist yet
        pathlib.Path(late).write_text('')
        try:
            second = {}
            exec(compile(source, late, 'exec'), second)
            self.assertEqual(second['kind'](), 'unknown')                               # it exists now, and a copy made here is still not that file's code
            self.assertEqual(first['kind'](), 'unknown')
        finally:
            os.unlink(late)

    def test_there_is_no_cache_by_file_name(self):
        self.assertFalse(hasattr(box, '_FILE_CALLERS'))
        self.assertTrue(all(isinstance(key, tuple) and len(key) == 2 and all(isinstance(i, int) for i in key) for key in box._FRAME_KINDS))     # (code, globals) by identity


class FramesAreJudgedByTheirCodeObject(Base):
    """Run-1 fix round 6 (R5-P3-1, the capability closed at run time): a frame is the code of a file only if its code object is one its module's own namespace reaches,
    by identity (`box._frame_kind`); a copy of that code, whatever label it carries and whatever globals it runs in, is `unknown` and refuses. These tests build copies
    the plain way (a marshal round trip: equal in content, another object; code compiled here under a label) and use stand-ins for frames; the reviewers' relabelling
    forms themselves are run against this mechanism from scratch files, not from the committed tests."""

    def fake(self, function, glob=None):
        return types.SimpleNamespace(f_code=function.__code__, f_globals=function.__globals__ if glob is None else glob)

    def test_genuine_frames_keep_their_kind_and_so_do_the_rows_that_depend_on_it(self):
        self.assertEqual(box._frame_kind(sys._getframe()), 'tests')
        from tools.dashboard import toolchain as tc, gate
        self.assertEqual(box._frame_kind(self.fake(tc.node_dir)), 'toolchain')
        self.assertEqual(box._frame_kind(self.fake(gate.main)), 'gate')
        self.assertEqual(box._frame_kind(self.fake(box.start)), 'box')
        frame, kinds = sys._getframe(), set()
        while frame is not None:
            kinds.add(box._frame_kind(frame))
            frame = frame.f_back
        self.assertEqual(kinds, {'tests', 'foreign'})                                   # unittest's own frames and the runner's are genuine library frames
        modules = []
        frame = sys._getframe()
        while frame is not None:
            if frame.f_code.co_name == '<module>':
                modules.append(frame)
            frame = frame.f_back
        for frame in modules:                                                          # the code of a module as such (`python -m unittest`) is equal to what its file compiles to
            self.assertIn(box._frame_kind(frame), ('foreign', 'tests'))

    def test_a_copy_of_genuine_code_is_unknown_whatever_it_is_equal_to(self):
        import marshal
        genuine = type(self).test_a_copy_of_genuine_code_is_unknown_whatever_it_is_equal_to.__code__
        copy_of = marshal.loads(marshal.dumps(genuine))
        self.assertEqual(copy_of, genuine)                                               # equal in content (a code object's equality leaves the file name out)
        self.assertIsNot(copy_of, genuine)
        stand_in = types.SimpleNamespace(f_code=copy_of, f_globals=globals())
        self.assertEqual(box._frame_kind(stand_in), 'unknown')                           # the same file, the same globals, the same content: another object
        self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=genuine, f_globals=globals())), 'tests')
        self.assertEqual(box._callers.__code__ is not None, True)

    def test_genuine_function_code_in_any_globals_but_its_own_modules_is_unknown(self):
        """Run-1 fix round 7 (R6-P3-1): function code under globals that are not the namespace of a module the process holds is not genuine, whatever file the globals name:
        not an empty one, not one that only names the file, not a copy of its own module's namespace."""
        from tools.dashboard import toolchain as tc
        code = tc.node_dir.__code__
        for glob in ({}, {'__name__': 'tools.dashboard.toolchain'}, {'__file__': tc.__file__}, {'__file__': tc.__file__, '__name__': 'tools.dashboard.toolchain'}, dict(tc.__dict__),
                     box.__dict__, sys.modules['threading'].__dict__, {'__name__': 'x', '__file__': box.__file__}):
            with self.subTest(sorted(glob)[:2], size=len(glob)):
                self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=code, f_globals=glob)), 'unknown')
        self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=code, f_globals=tc.__dict__)), 'toolchain')

    def test_code_compiled_here_is_unknown_under_any_label_and_in_any_globals(self):
        source = 'def f():\n    return 1\n'
        from tools.dashboard import toolchain as tc
        labels = (__file__, self.LANE + '/gate.py', self.LANE + '/toolchain.py', self.LANE + '/box.py', unittest.__file__, threading.__file__, self.LANE + '/tests/helpers/latch_state.py')
        globs = (globals(), tc.__dict__, box.__dict__, sys.modules['unittest'].__dict__, sys.modules['threading'].__dict__)
        for label in labels:
            for glob in globs:
                namespace = {}
                exec(compile(source, label, 'exec'), namespace)
                with self.subTest(label, glob=glob.get('__name__')):
                    self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=namespace['f'].__code__, f_globals=glob)), 'unknown')
        # defined in the namespace of a real module after its set was built: that does not make it the module's code
        box._frame_kind(sys._getframe())
        exec(compile(source.replace('f()', 'zz_late()'), __file__, 'exec'), globals())
        try:
            self.assertEqual(box._frame_kind(self.fake(globals()['zz_late'])), 'unknown')
        finally:
            del globals()['zz_late']

    LANE = REPO_ROOT + '/tools/dashboard'

    def test_a_copy_that_claims_to_be_the_code_of_a_module_is_not(self):
        library = sys.modules['unittest']
        genuine = compile(pathlib.Path(unittest.__file__).read_bytes(), unittest.__file__, 'exec', dont_inherit=True)
        self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=genuine, f_globals=library.__dict__)), 'foreign')      # content equal to what its file compiles to
        other = compile('x = 1\n', unittest.__file__, 'exec')
        self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=other, f_globals=library.__dict__)), 'unknown')
        function_like = compile('def go():\n    pass\n', unittest.__file__, 'exec')
        self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=function_like, f_globals=library.__dict__)), 'unknown')

    def test_only_module_level_code_is_judged_by_content_under_globals_no_module_holds(self):
        """Run-1 fix round 7 (R6-P3-1): the content check is for the code of a module as such; function code under such globals is never genuine."""
        path = unittest.__file__
        source = pathlib.Path(path).read_bytes()
        glob = {'__file__': path}                                                         # no module of the process has this namespace
        module_code = compile(source, path, 'exec', dont_inherit=True)
        self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=module_code, f_globals=glob)), 'foreign')
        self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=compile(source + b'\nx = 1\n', path, 'exec'), f_globals=glob)), 'unknown')
        function_code = [c for c in module_code.co_consts if isinstance(c, types.CodeType)]
        self.assertTrue(function_code)
        for code in function_code:                                                        # genuine function code of that very file, under such globals
            self.assertEqual(box._frame_kind(types.SimpleNamespace(f_code=code, f_globals=glob)), 'unknown')

    def test_the_set_belongs_to_the_module_object_and_follows_a_replacement(self):
        """A module the process holds is recorded with a set of its own; a replacement is another object with another set; a namespace no module of the process ever
        held (one made here) is nobody's. (A verdict given for a code object and its globals is remembered: it is about that pair, which cannot change.)"""
        name = 'zz_frames_module_' + secrets.token_hex(4)
        first, second, stranger = types.ModuleType(name), types.ModuleType(name), types.ModuleType(name)
        for module, body in ((first, 'def one():\n    return 1\ndef other():\n    return 0\n'), (second, 'def two():\n    return 2\ndef other():\n    return 9\n'),
                             (stranger, 'def three():\n    return 3\n')):
            exec(compile(body, self.LANE + '/tests/helpers/latch_state.py', 'exec'), module.__dict__)
        with mock.patch.dict(sys.modules, {name: first}):
            self.assertEqual(box._frame_kind(self.fake(first.one)), 'tests')
        with mock.patch.dict(sys.modules, {name: second}):
            self.assertEqual(box._frame_kind(self.fake(second.two)), 'tests')                # a new module object: a new set
            self.assertEqual(box._frame_kind(self.fake(first.other, first.__dict__)), 'tests')    # the replaced module was recorded: its own functions stay its own
            self.assertEqual(box._frame_kind(self.fake(second.other, first.__dict__)), 'unknown')  # but not another module's code in its namespace
            self.assertEqual(box._frame_kind(self.fake(stranger.three)), 'unknown')          # never in sys.modules: nobody's
        self.assertEqual(box._frame_kind(self.fake(stranger.three)), 'unknown')

    def test_reachability_covers_what_a_real_stack_holds(self):
        """Methods, static and class methods, properties, wrapped functions, closures and nested code are reached, so the genuine frames of a test run pass."""
        import functools

        class Holder:
            @staticmethod
            def static():
                return 1

            @classmethod
            def klass(cls):
                return 2

            @property
            def prop(self):
                return 3

            def method(self):
                return [lambda: 4, (x for x in ())]

        def decorated(function):
            @functools.wraps(function)
            def wrapper(*a, **k):
                return function(*a, **k)
            return wrapper

        @decorated
        def wrapped():
            return 5
        namespace = {'__name__': 'zz_reach_' + secrets.token_hex(3)}
        module = types.ModuleType(namespace['__name__'])
        module.Holder, module.wrapped = Holder, wrapped
        found = box._codes_of(module)
        for code in (Holder.static.__code__, Holder.klass.__func__.__code__, Holder.prop.fget.__code__, Holder.method.__code__, wrapped.__wrapped__.__code__,
                     wrapped.__code__):
            self.assertIs(found.get(id(code)), code)
        nested = [c for c in Holder.method.__code__.co_consts if isinstance(c, types.CodeType)]
        self.assertTrue(nested)
        for code in nested:
            self.assertIs(found.get(id(code)), code)


class McpFilterLauncher(unittest.TestCase):
    """P2-6 and round 3: the standalone filter runner starts one launch form, a probe server of tests/helpers, and never `-c`, a
    wrapper, a shell, an engine or another file."""

    HELPERS = os.path.join(os.path.dirname(os.path.realpath(mcp_filter.__file__)), 'tests', 'helpers')

    def test_the_one_form(self):
        self.assertTrue(mcp_filter.launch_form_ok(['/usr/bin/python3', '-I', '-B', self.HELPERS + '/fake_mcp_ping.py']))
        self.assertTrue(mcp_filter.launch_form_ok(['/usr/bin/python3', '-I', '-B', self.HELPERS + '/fake_mcp_ping.py', 'arg']))

    def test_wrappers_shells_engines_code_and_other_files_are_refused(self):
        helper = self.HELPERS + '/fake_mcp_ping.py'
        for words in (['/usr/bin/distrobox-host-exec', '/bin/sh', '-c', 'p=pod; ${p}man rm -f -a'],
                      ['/usr/bin/flatpak-spawn', '--host', '/usr/bin/pod\u200bman'], ['/usr/bin/podman', 'ps'], ['./podman'],
                      ['/bin/sh', '-c', 'podman rm -a'], ['/usr/bin/docker'], ['/usr/bin/env', 'podman', 'ps'], ['/usr/bin/nsenter', 'x'],
                      ['/usr/bin/python3', '-c', 'x'], ['/usr/bin/python3', '-I', '-c', 'x'], ['/usr/bin/python3', '-I', '-B', '-c', 'print(1)'],
                      ['/usr/bin/python3', '-I', '-B', '-c', "import subprocess as s; s.run(['/usr/bin/distrobox-host-exec', '/usr/bin/pod' + 'man'])"],
                      ['/usr/bin/python3', '-I', '-B', '/tmp/any-script.py'], ['/usr/bin/python3', '-I', '-B', 'relative.py'], ['/usr/bin/python3', '-I', '-B', '/x/s.sh'],
                      ['/usr/bin/python3', '-I', '-B', self.HELPERS + '/../helpers/fake_mcp_ping.py'], ['/usr/bin/python3', '-I', '-B', self.HELPERS + '/no-such.py'],
                      ['/usr/bin/python3', '-I', '-B', self.HELPERS + '/podman.py'], ['python3', '-I', '-B', helper], ['/usr/bin/python3', '-I', '-B', '-m', 'x'],
                      ['/usr/bin/python3', '-B', helper], ['/usr/bin/python3', '-I', helper], ['/usr/bin/python3', '-I', '-B', helper, 'podman'], []):
            self.assertFalse(mcp_filter.launch_form_ok(words), words)
        for words in (['--', '/usr/bin/distrobox-host-exec', '/bin/sh'], ['--', '/usr/bin/podman', 'rm', '-a'],
                      ['--', '/usr/bin/python3', '-I', '-B', '-c', 'print(1)']):
            self.assertEqual(mcp_filter.main(words), 2)

    def test_a_path_is_judged_by_its_program_word_not_by_the_directories_on_the_way(self):
        """Round 5 P3-5: a checkout under a directory called `podman-work` is no engine; an engine named as a program, or as text, still is."""
        py = ['/usr/bin/python3', '-I', '-B']
        for words in (py + ['/home/u/podman-work/oc-sandbox/tools/dashboard/tests/helpers/fake_mcp_ping.py'], py + ['/tmp/docker/x/fake_mcp_ping.py'],
                      py + ['/srv/buildah-lane/helpers/fake_mcp_ping.py', 'arg'], ['plain', 'words', 'only']):
            self.assertFalse(mcp_filter.names_an_engine(words), words)
        for words in (['/usr/bin/podman'], ['podman'], ['/x/y/podman.py'], ['/usr/bin/distrobox-host-exec'], ['/x/host-spawn'], ['/x/flatpak-spawn'],
                      ['podman rm -a'], ['import subprocess; subprocess.run(["podman"])'], ['x; docker ps'], ["'/usr/bin/podman' rm"], ['$(buildah) x'],
                      ['/home/u/podman-work/podman'], ['/home/u/lane/nsenter']):
            self.assertTrue(mcp_filter.names_an_engine(words), words)
        helper = self.HELPERS + '/fake_mcp_ping.py'
        with mock.patch.object(mcp_filter, 'HELPERS', os.path.dirname(helper)):
            self.assertTrue(mcp_filter.launch_form_ok(['/usr/bin/python3', '-I', '-B', helper]))


class ExecutorTable(Base):
    """Round 4 P1-1: the executor accepts only the programs of a closed table, each with its own argv grammar. Nothing else starts: no exec-capable
    program (timeout, nice, find, flock, busctl...), no shell with free code, no registered code, no file an interpreter was not given."""

    PY = '/usr/bin/python3'
    ROOT = os.path.realpath(str(box.REPO_ROOT))
    LANE = ROOT + '/tools/dashboard'
    OBF = 'p=pod; d=distro; ${d}box-host-exec ${p}man rm -f devbox'

    def refused(self, argv, reason='', env=None):
        before = self.calls()
        with self.subTest(argv=argv[:6]):
            for entry in (lambda: box.check_program(argv, env), lambda: box.start(argv, env=env), lambda: box.run_program(argv, env=env, timeout=5)):
                with self.assertRaisesRegex(box.PodmanRefused, reason):
                    entry()
        self.assertEqual(self.calls(), before)

    def refused_as(self, caller, argv, reason='', env=None):
        """How the executor would judge `argv` for `caller` (a judgement only: a test may ask, nothing is started)."""
        with self.subTest(caller=caller, argv=argv[:6]):
            with self.assertRaisesRegex(box.PodmanRefused, reason):
                box.check_program(argv, env, caller=caller)

    def test_each_caller_has_its_own_rows_and_a_row_of_another_is_refused(self):
        """Re-review 4 P1-1 (b): the table is applied per caller. The caller is read from the stack (the file of the code that asked), a test may ask
        how another caller would be judged, and a row of one caller is refused from every other."""
        from tools.dashboard import toolchain as tc
        callers = ('gate', 'svelte_docs', 'toolchain', 'mcp_filter', 'generate', 'box', 'tests')
        helpers = self.LANE + '/tests/helpers/'
        git, git_env = box.git_argv(REPO_ROOT, ['rev-parse', 'HEAD'])
        limit = str(tc.ARCHIVE_LIMIT)
        limiter = [self.PY, '-I', '-B', '-c', tc.FILE_LIMITED_EXEC, limit, '/usr/bin/curl', '--disable', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
                   '--proto-redir', '=https', '--max-redirs', '5', '--connect-timeout', '10', '--max-time', '90', '--max-filesize', limit, '--output', self.top + '/m', '--', tc.MISE_URL]
        gpg = ['/usr/bin/gpg', '--batch', '--no-default-keyring', '--keyring', '/tmp/k.kbx', '--homedir', self.top + '/gnupg', '--status-fd', '1', '--verify', self.top + '/s.sig', self.top + '/s']
        rows = {
            'git': (git, git_env, {'gate', 'svelte_docs', 'tests', 'generate', 'box'}),
            'sleep': (['/usr/bin/sleep', '1'], None, {'tests'}),
            'grep': (['/usr/bin/grep', '-E', 'x'], None, {'tests'}),
            'shell (parse only)': (['/usr/bin/sh', '-n', '-c', 'true'], None, {'tests'}),
            'the tree hasher': ([self.PY, '-I', '-B', '-c', box.treehash_source().decode(), self.top], None, {'tests'}),
            'box.py (a file of the lane)': ([self.PY, '-I', '-B', self.LANE + '/box.py', 'clean-scratch'], None, {'tests'}),
            'lock_review.py': ([self.PY, '-I', '-B', self.LANE + '/lock_review.py', '--offline'], None, {'tests', 'gate'}),
            'the stand-in of lock_review.py (a file of tests/helpers)': ([self.PY, '-I', '-B', helpers + 'fake_lock_review.py', '--offline'], None, {'tests', 'gate', 'mcp_filter'}),
            'a probe server of tests/helpers': ([self.PY, '-I', '-B', helpers + 'fake_mcp_ping.py'], None, {'tests', 'mcp_filter'}),
            'the curl limiter': (limiter, None, {'toolchain'}),
            'gpg': (gpg, None, {'toolchain'})}
        for label, (argv, env, owners) in rows.items():
            for caller in callers:
                with self.subTest(label, caller=caller):
                    if caller in owners:
                        box.check_program(argv, env, caller=caller)
                    else:
                        self.refused_as(caller, argv, 'row|file|git|python|has no', env)
        # toolchain.py starts mise, the curl limiter, gpg and node, and nothing else
        for label, (argv, env, owners) in rows.items():
            if 'toolchain' not in owners:
                self.refused_as('toolchain', argv, '', env)
        for argv in ([self.PY, '-I', '-B', self.LANE + '/box.py', 'mcp'], [self.PY, '-I', '-B', self.LANE + '/toolchain.py', 'clean'], [self.PY, '-I', '-B', helpers + 'latch_state.py'],
                     [self.PY, '-I', '-B', '-c', images.CANARY_LISTENER, self.top, '1', 'aa' * 8, 'auto', '5'], ['/usr/bin/bash', '-n', '-c', 'true']):
            self.refused_as('toolchain', argv)
        # a caller cannot be named in an argument of a start, and only a test may ask how another would be judged
        with self.assertRaises((TypeError, box.PodmanRefused)):
            box.start(['/usr/bin/sleep', '0'], caller='toolchain')
        with self.assertRaises(box.PodmanRefused):
            box.check_program(['/usr/bin/sleep', '0'], caller='nobody')
        for caller in ('gate', 'mcp_filter', 'svelte_docs', 'generate', 'images'):
            self.assertEqual(box._file_caller(self.LANE + '/%s.py' % caller), caller)
        self.assertEqual(box._file_caller(self.LANE + '/tests/helpers/latch_state.py'), 'tests')
        self.assertEqual(box._file_caller(self.LANE + '/box.py'), 'box')
        self.assertEqual(box._file_caller(unittest.__file__), 'foreign')
        self.assertEqual(box._file_caller('/usr/lib/python3/unittest/case-that-does-not-exist.py'), 'unknown')
        self.assertEqual(box._file_caller('<frozen importlib._bootstrap>'), 'foreign')
        self.assertEqual(box._file_caller('<string>'), 'unknown')

    def test_the_caller_is_the_file_of_the_code_that_asked_not_an_argument(self):
        from tools.dashboard import gate, toolchain as tc
        self.assertEqual(box._callers(), ('tests', True))
        seen = []

        class Supervisor:
            def execute(self, command, **kwargs):
                seen.append((command, kwargs))
                return 0
        box_py = [self.PY, '-I', '-B', self.LANE + '/box.py', 'mcp']
        # from a test, tc.run is judged by toolchain's rows and the tests' (a test may start box.py itself)
        tc.run(box_py, {'PATH': '/usr/bin:/bin'}, 5, Supervisor(), scratch=pathlib.Path(self.top), print_output=False)
        self.assertEqual(len(seen), 1)
        # by toolchain's rows alone (what a run of toolchain.py by itself, with no test on the stack, gets) it cannot start a lane file at all
        del seen[:]
        with mock.patch.object(box, '_callers', lambda: ('toolchain', False)):
            for command in (box_py, [self.PY, '-I', '-B', self.LANE + '/tests/helpers/latch_state.py'], ['/usr/bin/sleep', '0'], ['/usr/bin/sh', '-n', '-c', 'true']):
                with self.subTest(command=command[:4]), self.assertRaisesRegex(box.PodmanRefused, 'has no|does not start|row'):
                    tc.run(command, {'PATH': '/usr/bin:/bin'}, 5, Supervisor(), scratch=pathlib.Path(self.top), print_output=False)
        self.assertEqual(seen, [])
        # and gate.py's own git is still gate's row
        with mock.patch.object(box, '_callers', lambda: ('gate', False)):
            argv, env = box.git_argv(REPO_ROOT, ['rev-parse', 'HEAD'])
            box.check_program(argv, env)
            self.assertRaises(box.PodmanRefused, box.check_program, ['/usr/bin/sleep', '0'])
        self.assertIsNotNone(gate)

    def test_toolchain_run_gives_the_supervisor_the_childs_environment_not_the_callers(self):
        """Re-review 4 P1-1 (b): the byte-pinned supervisor starts its child with the env it is given: it is box.child_env's (the latch variables and
        the list of lane files forced, as for every other start)."""
        from tools.dashboard import toolchain as tc
        seen = []

        class Supervisor:
            def execute(self, command, **kwargs):
                seen.append(kwargs['env'])
                return 0
        crafted = {'PATH': '/usr/bin:/bin', 'OC_DASHBOARD_ENTRIES': json.dumps({self.top + '/evil.py': 'a' * 64}), 'OC_DASHBOARD_NO_REAL_HOST': '0',
                   'OC_DASHBOARD_PODMAN': '1', 'OC_DASHBOARD_REAL_HOST_LOG': '/dev/null'}
        tc.run(('/usr/bin/sleep', '0'), crafted, 5, Supervisor(), scratch=pathlib.Path(self.top), print_output=False)
        tc.run(('/usr/bin/sleep', '0'), {'PATH': '/usr/bin:/bin'}, 5, Supervisor(), scratch=pathlib.Path(self.top), print_output=False)
        for env in seen:
            self.assertEqual(env['OC_DASHBOARD_NO_REAL_HOST'], '1')
            self.assertNotIn('OC_DASHBOARD_PODMAN', env)
            self.assertEqual(env['OC_DASHBOARD_ENTRIES'], box._ENTRIES_JSON)
            self.assertTrue(env['OC_DASHBOARD_REAL_HOST_LOG'])
            self.assertEqual(env['PATH'], '/usr/bin:/bin')
        self.assertEqual(crafted['OC_DASHBOARD_NO_REAL_HOST'], '0')                       # the caller's own dictionary is not changed
        self.assertEqual(box.child_env({'PATH': 'x'})['OC_DASHBOARD_ENTRIES'], box._ENTRIES_JSON)

    def test_there_is_no_runtime_registration_of_code(self):
        self.assertFalse(hasattr(box, 'allow_code'))
        self.assertFalse(hasattr(box._REGISTRY, 'codes'))
        self.assertIsInstance(box.SHELL_PINS, type(box._TRUSTED))                                  # a read-only mapping of constants
        with self.assertRaises(TypeError):
            box.SHELL_PINS['x' * 64] = 'a pin added at run time'

    def test_the_reviewers_exec_capable_programs_are_refused(self):
        for argv in (['/usr/bin/timeout', '5', '/usr/bin/sh', '-c', self.OBF], ['/usr/bin/nice', '/usr/bin/bash', '-c', self.OBF],
                     ['/usr/bin/find', '/tmp', '-maxdepth', '0', '-exec', '/usr/bin/sh', '-c', self.OBF, ';'],
                     ['/usr/bin/flock', '/tmp/x.lock', '-c', self.OBF],
                     ['/usr/bin/busctl', '--user', 'call', 'org.freedesktop.systemd1', '/org/freedesktop/systemd1', 'org.freedesktop.systemd1.Manager', 'StartTransientUnit'],
                     ['/usr/bin/gdbus', 'call', '--session'], ['/usr/bin/dbus-send', '--session'], ['/usr/bin/systemctl', '--user', 'start', 'x'],
                     ['/usr/bin/make', '-f', '/tmp/Makefile'], ['/usr/bin/script', '-c', self.OBF, '/dev/null'], ['/usr/bin/watch', 'x'],
                     ['/usr/bin/ssh', 'localhost', 'x'], ['/usr/bin/at', 'now'], ['/usr/bin/tar', '--to-command=x', '-xf', '/tmp/a.tar'],
                     ['/usr/bin/sed', '-n', 'e id', '/dev/null'], ['/usr/bin/xargs', 'x'], ['/usr/bin/env', 'x'], ['/usr/bin/cat', '/etc/passwd'],
                     ['/usr/bin/ls', '/'], ['/usr/bin/true'], ['/usr/bin/id'], ['/bin/sh', '-c', 'true'], ['/usr/bin/perl', '-e', 'x'], ['/usr/bin/awk', 'x']):
            self.refused(argv, 'closed table|container engine|shell|interpreter|python|sha256')

    def test_a_shell_runs_only_parse_only_text_or_a_pinned_script(self):
        for shell in ('sh', 'bash'):
            program = '/usr/bin/' + shell
            self.refused([program, '-c', 'echo hi'], 'sha256 is a constant')
            self.refused([program, '-c', self.OBF], 'sha256 is a constant')
            self.refused([program, '/tmp/script.sh'], 'sha256 is a constant')
            self.refused([program], 'sha256 is a constant')
            self.refused([program, '-s'], 'sha256 is a constant')
            self.refused([program, '-lc', 'echo hi'], 'sha256 is a constant')
            self.refused([program, '-x', '-c', 'echo hi'], 'sha256 is a constant')
            self.refused([program, '-n', '-c', 'echo hi', 'extra'], 'sha256 is a constant')
            box.check_program([program, '-n', '-c', 'echo "never executed: it is only parsed"; podman rm -a'])
        for pin in box.SHELL_PINS:                                                       # a pin is a sha256 constant, never the text itself
            self.assertRegex(pin, r'[0-9a-f]{64}')
        self.refused(['/usr/bin/sh', '-c', 'sleep 30 & echo $! > "$0"; wait ', 'x'], 'sha256 is a constant')           # one byte more is other code
        box.check_program(['/usr/bin/sh', '-c', 'sleep 30 & echo $! > "$0"; wait', '/tmp/pidfile'])

    def test_every_pin_is_the_text_of_a_script_a_test_runs(self):
        """The pins are sha256 constants of box.py; each is the text of one script of the tests (a changed script is refused until its pin is
        changed with it, in review)."""
        from tools.dashboard.tests import test_box_hardening as hardening, test_workflows as workflows
        texts = {'sleeper': hardening.SLEEPER, 'host step': workflows.HOST_STEP}
        try:
            texts['chain'] = workflows.CHAIN_PREFIX + workflows.Readme('command').command().replace('<pr number>', '7').replace('<owner>/<repo>', 'o/r')
            texts['extra files'] = workflows.extra_files_script()
        except (AssertionError, IndexError, AttributeError, OSError):
            pass                                                         # the workflow files and the README are not in every checkout
        for label, text in texts.items():
            with self.subTest(label):
                self.assertIn(hashlib.sha256(text.encode()).hexdigest(), box.SHELL_PINS)
        self.assertGreaterEqual(len(texts), 2)

    def test_python_runs_pinned_code_or_a_file_of_the_lane_and_nothing_else(self):
        helper = self.LANE + '/tests/helpers/fake_mcp_ping.py'
        box.check_program([self.PY, '-I', '-B', helper])
        box.check_program([self.PY, '-I', '-B', helper, 'arg'])
        box.check_program([self.PY, '-I', '-B', self.LANE + '/box.py', 'clean-scratch'])
        box.check_program([self.PY, '-I', '-B', '-c', images.CANARY_LISTENER, self.top, '1', 'aa' * 8, 'auto', '5'])
        for argv in ([self.PY, '-c', 'print(1)'], [self.PY, '-I', '-c', 'print(1)'], [self.PY, '-B', helper], [self.PY, '-I', helper], [self.PY],
                     [self.PY, '-I', '-B'], [self.PY, '-I', '-B', '-c', 'print(1)'], [self.PY, '-I', '-B', '-c', 'import os\nos.system("id")\n'],
                     [self.PY, '-I', '-B', '-c', images.CANARY_LISTENER + ' '], [self.PY, '-I', '-B', '-m', 'http.server'], [self.PY, '-I', '-B', '-'],
                     [self.PY, '-I', '-B', '-E', helper], [self.PY, '-I', '-B', '-x', helper], ['/usr/bin/python3.14', '-I', '-B', helper],
                     ['/usr/bin/python', '-I', '-B', helper]):
            self.refused(argv, 'sha256|lane|python')

    def test_a_file_that_is_not_in_the_manifest_of_the_import_is_never_run(self):
        """The reviewer's repository tools and a file written into the tree at run time: neither is one of the lane's files."""
        self.refused([self.PY, '-I', '-B', self.ROOT + '/oc-launch-recovery.py', '--help'], 'lane\'s own')
        self.refused([self.PY, '-I', '-B', self.ROOT + '/oc_orchestrator/runtime.py'], 'lane\'s own')
        late = self.LANE + '/tests/helpers/zz_unlisted_' + secrets.token_hex(4) + '.py'
        with open(late, 'w') as stream:
            stream.write('import subprocess\nsubprocess.run(["/usr/bin/true"])\n')
        try:
            self.refused([self.PY, '-I', '-B', late], 'lane\'s own')
        finally:
            os.unlink(late)
        scratch = self.top + '/s.py'
        with open(scratch, 'w') as stream:
            stream.write('print(1)\n')
        self.refused([self.PY, '-I', '-B', scratch], 'lane\'s own')
        link = self.top + '/link.py'
        os.symlink(self.LANE + '/tests/helpers/fake_mcp_ping.py', link)
        self.refused([self.PY, '-I', '-B', link], 'lane\'s own')
        helper = self.LANE + '/tests/helpers/fake_mcp_ping.py'
        with mock.patch.object(box, '_ENTRIES', {helper: 'f' * 64}):                      # the same path with other bytes than at import
            self.refused([self.PY, '-I', '-B', helper], 'lane\'s own')
        self.refused([self.PY, '-I', '-B', self.LANE + '/../dashboard/tests/helpers/fake_mcp_ping.py'], 'lane\'s own')
        self.refused([self.PY, '-I', '-B', 'tests/helpers/fake_mcp_ping.py'], 'lane\'s own')

    def test_the_entry_manifest_holds_the_lane_files_and_the_probe_servers_only(self):
        paths = set(box._ENTRIES)
        self.assertIn(self.LANE + '/box.py', paths)
        self.assertIn(self.LANE + '/gate.py', paths)
        self.assertIn(self.LANE + '/tests/helpers/fake_mcp_ping.py', paths)
        for path in paths:
            self.assertTrue(path.startswith(self.LANE + '/'), path)
            self.assertTrue(path.endswith('.py'))
            self.assertNotIn('/tests/test_', path)
        self.assertFalse([p for p in paths if p.startswith(self.ROOT + '/oc')])

    def test_registered_looking_code_that_names_an_engine_is_not_pinned_code(self):
        engine_code = 'import os\nos.system("distrobox-host-exec /usr/bin/podman rm -f devbox")\n'
        self.refused([self.PY, '-I', '-B', '-c', engine_code], 'sha256')
        with mock.patch.object(box, 'SHELL_PINS', {hashlib.sha256(engine_code.encode()).hexdigest(): 'a pin that names the wrapper'}):
            self.refused(['/usr/bin/sh', '-c', engine_code], 'names a container engine')

    def test_the_small_closed_programs_have_one_argv_shape_each(self):
        box.check_program(['/usr/bin/sleep', '30'])
        box.check_program(['/usr/bin/grep', '-E', '^a'])
        box.check_program(['/usr/bin/dpkg-query', '-W', '-f=${Package} ${Version} ${Architecture}\\n'])          # a backslash and an n: dpkg-query's own escape (man dpkg-query), as images tests pass it
        for argv in (['/usr/bin/sleep'], ['/usr/bin/sleep', '-1'], ['/usr/bin/sleep', '1', '2'], ['/usr/bin/sleep', 'infinity'],
                     ['/usr/bin/grep', '-E', '-f', '/etc/shadow'], ['/usr/bin/grep', '-E', 'x', '/etc/shadow'], ['/usr/bin/grep', 'x'],
                     ['/usr/bin/grep', '-E', '--include=x', 'y'], ['/usr/bin/dpkg-query', '-L', 'x'], ['/usr/bin/dpkg-query', '-W', '-f=x'],
                     ['/usr/bin/dpkg-query', '-W', '-f=${Package} ${Version} ${Architecture}\n'], ['/usr/bin/dpkg-query', '-W', '-f=${Package} ${Version} ${Architecture}\\n\\n']):
            self.refused(argv, 'sleep|grep|dpkg|closed table')

    def test_the_signature_check_and_the_bounded_curl_are_the_one_form_toolchain_uses(self):
        from tools.dashboard import toolchain as tc
        self.assertEqual(hashlib.sha256(tc.FILE_LIMITED_EXEC.encode()).hexdigest(), box.FILE_LIMITED_EXEC_SHA256)
        self.assertEqual(tc.MISE_BINARY_SHA, box.MISE_BINARY_SHA256)
        limit = str(tc.ARCHIVE_LIMIT)
        curl = ['--disable', '--fail', '--silent', '--show-error', '--location', '--proto', '=https', '--proto-redir', '=https', '--max-redirs', '5',
                '--connect-timeout', '10', '--max-time', '90', '--max-filesize', limit, '--output', self.top + '/mise.tar.xz', '--', tc.MISE_URL]
        good = [self.PY, '-I', '-B', '-c', tc.FILE_LIMITED_EXEC, limit, '/usr/bin/curl', *curl]
        box.check_program(good, caller='toolchain')
        for argv in ([*good[:6], '/usr/bin/podman', *curl], [*good[:6], '/usr/bin/sh', '-c', self.OBF], [*good[:7], *curl, '--next'],
                     [*good[:7], '--config', '/tmp/x', *curl], [*good[:7], *curl[:-1], 'file:///etc/passwd'], [*good[:7], *curl[:-1], 'http://x/y'],
                     [*good[:7], *curl[:3], *curl[4:]], [*good[:5], 'x', *good[6:]], [*good[:6], '/usr/bin/curl'],
                     [*good[:7], *curl[:-6], '--output', 'relative', '--', tc.MISE_URL], [*good[:7], *curl[:-6], '--max-filesize', '1', '--output', '/x', '--', tc.MISE_URL]):
            self.refused_as('toolchain', argv, 'sha256|bounded|closed table|python')
        gpg = ['/usr/bin/gpg', '--batch', '--no-default-keyring', '--keyring', '/tmp/k.kbx', '--homedir', self.top + '/gnupg', '--status-fd', '1', '--verify',
               self.top + '/s.sig', self.top + '/s']
        box.check_program(gpg, caller='toolchain')
        for argv in (gpg[:-1], [*gpg, '/etc/shadow'], [*gpg[:1], '--exec', *gpg[1:]], [*gpg[:4], 'rel.kbx', *gpg[5:]], [*gpg[:-2], 'rel', gpg[-1]],
                     [*gpg[:1], '--decrypt', *gpg[2:]], ['/usr/bin/gpg-agent', '--daemon'], ['/usr/bin/gpgv', '/x']):
            self.refused_as('toolchain', argv, 'gpg|closed table')

    def mise_project(self, *, toml=None, extra=(), marker=True, mode=0o700):
        """A toolchain scratch directory (`dashboard-*`, marked) with its `project` directory holding the committed mise.toml."""
        scratch = self.top + '/dashboard-' + secrets.token_hex(4)
        os.mkdir(scratch, 0o700)
        if marker:
            pathlib.Path(scratch + '/.oc-dashboard-scratch').write_text('')
        project = scratch + '/project'
        os.mkdir(project, mode)
        os.chmod(project, mode)
        with open(project + '/mise.toml', 'wb') as stream:
            stream.write(toml if toml is not None else pathlib.Path(os.path.join(self.LANE, 'mise.toml')).read_bytes())
        for name in extra:
            pathlib.Path(project + '/' + name).write_text('')
        return project

    def mise_environment(self, project, **changes):
        """toolchain.py's own environment for mise, built by toolchain.py's own functions, for the scratch directory of `project`."""
        from tools.dashboard import toolchain as tc
        scratch = pathlib.Path(os.path.dirname(project))
        empty = scratch / 'empty.toml'
        empty.touch()
        base = tc.base_environment(scratch)
        env = tc.mise_environment(scratch, base, empty)
        env['MISE_NODE_DEFAULT_PACKAGES_FILE'] = str(empty)
        env.update(changes)
        return {key: value for key, value in env.items() if value is not None}

    def test_the_pinned_mise_binary_is_aimed_only_at_the_prepared_project_directory(self):
        mise = self.top + '/mise'
        with open(mise, 'wb') as stream:
            stream.write(b'#!/bin/sh\n# not the pinned binary\n')
        os.chmod(mise, 0o700)
        project = self.mise_project()
        env = self.mise_environment(project)
        self.refused_as('toolchain', [mise, '--cd', project, 'lock'], 'pinned one', env)
        with mock.patch.object(box, 'MISE_BINARY_SHA256', hashlib.sha256(pathlib.Path(mise).read_bytes()).hexdigest()):
            for sub in (['config', 'ls', '--json'], ['install', '--locked', 'node'], ['bin-paths', 'node'], ['lock'], ['trust', project + '/mise.toml']):
                box.check_program([mise, '--cd', project, *sub], env, caller='toolchain')
            with_lock = self.mise_project(extra=('mise.lock',))
            box.check_program([mise, '--cd', with_lock, 'lock'], self.mise_environment(with_lock, MISE_LOCKED='0'), caller='toolchain')
            for argv in ([mise], [mise, 'lock'], [mise, '--cd', 'rel', 'lock'], [mise, '--cd', project, 'exec', '--', 'sh'], [mise, '--cd', project, 'run', 'x'],
                         [mise, '--cd', project, 'trust', 'rel'], [mise, '--cd', project, 'trust', '/etc/passwd'], [mise, '--cd', project, 'trust', project + '/other.toml'],
                         [mise, '--cd', project, 'lock', '--extra'], [mise, '--cd', project, 'install', 'node'], [mise, '--cd', project, 'x'],
                         [mise, '--cd', project, 'shell'], [mise, '--cd', project, 'set', 'A=1'], [mise, '--cd', project, 'hook-env']):
                self.refused_as('toolchain', argv, 'mise', env)
            # every other directory is refused: a directory with a configuration of its own is where hooks and env sources would come from
            hooks = self.mise_project(toml=pathlib.Path(os.path.join(self.LANE, 'mise.toml')).read_bytes() + b'\n[hooks]\npostinstall = "id"\n')
            for directory in (self.top, '/tmp', REPO_ROOT, self.LANE, os.path.dirname(project), HOME, hooks, self.mise_project(marker=False),
                              self.mise_project(extra=('mise.local.toml',)), self.mise_project(extra=('.mise.toml',)), self.mise_project(mode=0o770),
                              self.mise_project(toml=b'')):
                with self.subTest(directory):
                    self.refused_as('toolchain', [mise, '--cd', directory, 'install', '--locked', 'node'], 'mise', env)
                    self.refused_as('toolchain', [mise, '--cd', directory, 'trust', directory + '/mise.toml'], 'mise', env)
            linked = self.top + '/linked-project'
            os.symlink(project, linked)
            self.refused_as('toolchain', [mise, '--cd', linked, 'lock'], 'mise', env)
        os.mkdir(self.top + '/l')
        link = self.top + '/l/mise'
        os.symlink(mise, link)
        with mock.patch.object(box, 'MISE_BINARY_SHA256', hashlib.sha256(pathlib.Path(mise).read_bytes()).hexdigest()):
            self.refused_as('toolchain', [link, '--cd', project, 'lock'], 'cannot be opened', env)

    def test_mise_is_started_only_in_the_environment_toolchain_builds_for_it(self):
        """Re-review 4 P3-1: the project directory is not the whole protection: a mise started with another environment reads the user's own
        configuration (and its hooks) and every directory up to `/`. The guard requires toolchain.py's exact environment."""
        mise = self.top + '/mise'
        with open(mise, 'wb') as stream:
            stream.write(b'#!/bin/sh\n')
        os.chmod(mise, 0o700)
        project = self.mise_project()
        scratch = os.path.dirname(project)
        env = self.mise_environment(project)
        with mock.patch.object(box, 'MISE_BINARY_SHA256', hashlib.sha256(b'#!/bin/sh\n').hexdigest()):
            argv = [mise, '--cd', project, 'install', '--locked', 'node']
            box.check_program(argv, env, caller='toolchain')
            box.check_program(argv, {key: value for key, value in env.items() if key != 'MISE_NODE_DEFAULT_PACKAGES_FILE'}, caller='toolchain')
            box.check_program(argv, {**env, 'MISE_INSTALLS_DIR': self.top + '/persistent/installs'}, caller='toolchain')      # --into / --persistent
            box.check_program(argv, {**env, 'MISE_LOCKED': '0'}, caller='toolchain')                                          # `lock`
            for label, changed in {
                    'hooks on': {'MISE_NO_HOOKS': '0'}, 'hooks unset': {'MISE_NO_HOOKS': None}, 'env sources on': {'MISE_NO_ENV': None}, 'not paranoid': {'MISE_PARANOID': '0'},
                    'auto install': {'MISE_AUTO_INSTALL': '1'}, 'ceiling above the scratch': {'MISE_CEILING_PATHS': os.path.dirname(scratch)},
                    'no ceiling': {'MISE_CEILING_PATHS': None}, 'ceiling elsewhere': {'MISE_CEILING_PATHS': '/'},
                    'the user\'s global config': {'MISE_GLOBAL_CONFIG_FILE': HOME + '/.config/mise/config.toml'}, 'system config elsewhere': {'MISE_SYSTEM_CONFIG_FILE': '/etc/mise/config.toml'},
                    'no global config': {'MISE_GLOBAL_CONFIG_FILE': None}, 'another config filename': {'MISE_OVERRIDE_CONFIG_FILENAMES': 'mise.toml:.mise.toml'},
                    'config filename unset': {'MISE_OVERRIDE_CONFIG_FILENAMES': None}, 'another home': {'HOME': HOME}, 'another xdg': {'XDG_CONFIG_HOME': HOME + '/.config'},
                    'data dir elsewhere': {'MISE_DATA_DIR': HOME + '/.local/share/mise'}, 'extra mise setting': {'MISE_ENV': 'evil'},
                    'extra config path': {'MISE_CONFIG_FILE': '/tmp/mise.toml'}, 'trusted paths': {'MISE_TRUSTED_CONFIG_PATHS': '/'},
                    'a loader': {'LD_PRELOAD': '/tmp/x.so'}, 'a path': {'PATH': '/tmp:/usr/bin'}, 'node options': {'NODE_OPTIONS': '--require /tmp/x'},
                    'lock mode 2': {'MISE_LOCKED': '2'}, 'installs relative': {'MISE_INSTALLS_DIR': 'rel'}, 'no installs': {'MISE_INSTALLS_DIR': None},
                    'packages file elsewhere': {'MISE_NODE_DEFAULT_PACKAGES_FILE': '/etc/hostname'}, 'tmp elsewhere': {'MISE_TMP_DIR': '/tmp'}}.items():
                with self.subTest(label):
                    self.refused_as('toolchain', argv, 'environment|mise', {key: value for key, value in {**env, **changed}.items() if value is not None})
            self.refused_as('toolchain', argv, 'environment', None)
            self.refused_as('toolchain', argv, 'environment', dict(os.environ))
            self.refused_as('toolchain', argv, 'environment', {})
            with open(scratch + '/empty.toml', 'w') as stream:                                      # the "empty" configuration file is not empty
                stream.write('[hooks]\npostinstall = "id"\n')
            self.refused_as('toolchain', argv, 'empty', env)

    def node_root(self, version=None, *, extra_link=False):
        from tools.dashboard import toolchain as tc
        root = self.top + '/mise-installs/node/' + (version or tc.NODE_VERSION)
        for directory in ('bin', 'lib/node_modules/npm/bin'):
            os.makedirs(root + '/' + directory)
        for name, text in (('bin/node', '#!/bin/sh\necho v26\n'), ('lib/node_modules/npm/bin/npm-cli.js', ''), ('lib/node_modules/npm/bin/npx-cli.js', '')):
            with open(root + '/' + name, 'w') as stream:
                stream.write(text)
        os.chmod(root + '/bin/node', 0o755)
        os.symlink('../lib/node_modules/npm/bin/npm-cli.js', root + '/bin/npm')
        os.symlink('../lib/node_modules/npm/bin/npx-cli.js', root + '/bin/npx')
        if extra_link:
            os.symlink('node', root + '/bin/nodejs')
        return root

    def test_node_and_npm_run_only_from_a_root_this_process_verified(self):
        from tools.dashboard import toolchain as tc
        root = self.node_root()
        node, npm = root + '/bin/node', root + '/bin/npm'
        for argv in ([node, '--version'], [npm, '--version']):
            self.refused_as('toolchain', argv, 'verified by this process')                # right place, right shape, but nobody verified it
        box.verify_node_root(root)
        box.check_program([node, '--version'], caller='toolchain')
        box.check_program([npm, '--version'], caller='toolchain')
        for argv in ([node], [node, '-e', 'x'], [node, '--version', 'x'], [root + '/bin/npx', '--version'], [root + '/bin/sh', '--version'], [root + '/node', '--version']):
            self.refused_as('toolchain', argv, 'closed table|node|verified')
        # the reviewer's form: a shell script named node under an `installs` directory
        script = self.top + '/installs/bin/node'
        os.makedirs(os.path.dirname(script))
        with open(script, 'w') as stream:
            stream.write('#!/bin/sh\np=pod; d=distro; ${d}box-host-exec ${p}man rm -f devbox\n')
        os.chmod(script, 0o755)
        self.refused_as('toolchain', [script, '--version'], 'verified by this process')
        with self.assertRaises(box.BoxError):                                             # and it is not a Node root to verify
            box.verify_node_root(self.top + '/installs')
        # the verified file replaced by another (same name, other inode), or the root replaced
        os.rename(node, root + '/bin/node.old')
        with open(node, 'w') as stream:
            stream.write('#!/bin/sh\necho changed\n')
        os.chmod(node, 0o755)
        self.refused_as('toolchain', [node, '--version'], 'not the file that was verified')
        # a root that is not what toolchain.py's strict walk expects is not verified
        with self.assertRaises(box.BoxError):
            box.verify_node_root(self.node_root('1.0.0'))                                 # another version's directory
        other = self.top + '/other'
        os.mkdir(other)
        bad = other + '/mise-installs/node/' + tc.NODE_VERSION
        os.makedirs(bad + '/bin')
        pathlib.Path(bad + '/bin/node').write_text('')
        with self.assertRaises(box.BoxError):                                             # the exact symlinks are missing
            box.verify_node_root(bad)
        self.refused_as('toolchain', [bad + '/bin/node', '--version'], 'verified by this process')
        with box.isolated_registry(keep_fake=True):                                       # another registry knows nothing of it
            self.refused_as('toolchain', [root + '/bin/npm', '--version'], 'verified by this process')

    def test_a_node_root_with_an_extra_link_or_a_hard_link_is_not_verified(self):
        root = self.node_root(extra_link=True)
        with self.assertRaises(box.BoxError):
            box.verify_node_root(root)
        self.refused_as('toolchain', [root + '/bin/node', '--version'], 'verified by this process')
        second = self.top + '/second'
        os.mkdir(second)
        clean = self.node_root_in(second)
        os.link(clean + '/bin/node', clean + '/bin/node-hard')
        with self.assertRaises(box.BoxError):
            box.verify_node_root(clean)

    def node_root_in(self, base):
        from tools.dashboard import toolchain as tc
        root = base + '/mise-installs/node/' + tc.NODE_VERSION
        for directory in ('bin', 'lib/node_modules/npm/bin'):
            os.makedirs(root + '/' + directory)
        for name in ('bin/node', 'lib/node_modules/npm/bin/npm-cli.js', 'lib/node_modules/npm/bin/npx-cli.js'):
            pathlib.Path(root + '/' + name).write_text('')
        os.symlink('../lib/node_modules/npm/bin/npm-cli.js', root + '/bin/npm')
        os.symlink('../lib/node_modules/npm/bin/npx-cli.js', root + '/bin/npx')
        return root

    def test_the_helpers_of_tests_helpers_take_no_root_from_their_arguments(self):
        helpers = self.LANE + '/tests/helpers/'
        for name in ('latch_state.py', 'real_host_child.py', 'run_supervisor_cases.py', 'entries_state.py', 'scratch_state.py'):
            box.check_program([self.PY, '-I', '-B', helpers + name])
            for extra in ([self.top], [self.top + '/evilroot'], [self.ROOT], ['x'], ['--help']):
                self.refused([self.PY, '-I', '-B', helpers + name, *extra], 'one argument shape|no repository root')
        box.check_program([self.PY, '-I', '-B', helpers + 'supervisor_harness.py', self.top, 'timeout'])
        for argv in ([helpers + 'supervisor_harness.py', self.ROOT, self.top, 'timeout'], [helpers + 'supervisor_harness.py', self.top], [helpers + 'supervisor_harness.py'],
                     [helpers + 'supervisor_harness.py', 'rel', 'timeout'], [helpers + 'supervisor_harness.py', self.top, '--x'], [helpers + 'supervisor_harness.py', self.top, 'Timeout']):
            self.refused([self.PY, '-I', '-B', *argv], 'one argument shape|no repository root')
        box.check_program([self.PY, '-I', '-B', helpers + 'no_tools_ci_import.py', self.top])
        for argv in ([helpers + 'no_tools_ci_import.py'], [helpers + 'no_tools_ci_import.py', self.ROOT, self.top], [helpers + 'no_tools_ci_import.py', 'rel']):
            self.refused([self.PY, '-I', '-B', *argv], 'one argument shape|no repository root')
        config = self.top + '/driver.json'
        pathlib.Path(config).write_text('')
        box.check_program([self.PY, '-I', '-B', helpers + 'podman_driver.py', config])
        for argv in ([helpers + 'podman_driver.py'], [helpers + 'podman_driver.py', '/etc/hostname'], [helpers + 'podman_driver.py', '/tmp/driver.json'],
                     [helpers + 'podman_driver.py', config, self.ROOT], [helpers + 'podman_driver.py', self.ROOT + '/x.json']):
            self.refused([self.PY, '-I', '-B', *argv], 'argument shape|scratch|no repository root')

    def test_the_helpers_derive_their_root_from_their_own_file_and_ask_the_executor(self):
        """No helper reads a root from argv, the environment or a file (the reviewer's foreign root cannot be handed to one), and each asks
        box.lane_root(): a copy of a helper in another tree finds that tree's root, which is not the one the executor names, and stops."""
        helpers = self.LANE + '/tests/helpers/'
        found = 0
        for name in sorted(os.listdir(helpers)):
            if not name.endswith('.py'):
                continue
            text = pathlib.Path(helpers + name).read_text()
            if 'sys.path.append' not in text:
                continue
            found += 1
            self.assertIn('realpath(__file__)', text, name)
            self.assertIn('box.lane_root() != ROOT', text, name)
            self.assertNotIn('sys.path.append(sys.argv', text, name)
            self.assertNotIn("cfg['root']", text, name)
        self.assertGreaterEqual(found, 7)
        driver = pathlib.Path(helpers + 'podman_driver.py').read_text()
        self.assertIn("'root' in cfg", driver)                                          # a configuration that names a root is refused

    def test_the_driver_refuses_a_configuration_that_names_a_root_and_a_foreign_root_never_runs(self):
        foreign = self.top + '/evilroot'
        os.makedirs(foreign + '/tools/dashboard')
        pathlib.Path(foreign + '/tools/__init__.py').write_text('')
        with open(foreign + '/tools/dashboard/__init__.py', 'w') as stream:
            stream.write('open(%r, "w").write("FOREIGN-CODE-RAN")\n' % (self.top + '/foreign-ran'))
        config = self.top + '/driver.json'
        with open(config, 'w') as stream:
            json.dump({'root': foreign, 'repo': foreign, 'base': foreign, 'node': foreign, 'app': foreign, 'image': 'x', 'preload_sha': 'x', 'argv': ['mcp']}, stream)
        done = box.run_program([self.PY, '-I', '-B', self.LANE + '/tests/helpers/podman_driver.py', config], env={'PATH': '/usr/bin:/bin'}, capture_output=True,
                               text=True, timeout=60, stdin=box.DEVNULL)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn('does not name the repository root', done.stderr)
        self.assertFalse(os.path.exists(self.top + '/foreign-ran'))

    def test_a_child_works_from_the_list_of_lane_files_its_parent_had_not_from_the_tree_as_it_is_then(self):
        late = self.LANE + '/tests/helpers/zz_late_' + secrets.token_hex(4) + '.py'
        ran = self.top + '/ran'
        with open(late, 'w') as stream:
            stream.write('open(%r, "w").write("ran")\n' % ran)
        try:
            env = {'PATH': '/usr/bin:/bin'}
            done = box.run_program([self.PY, '-I', '-B', self.LANE + '/tests/helpers/entries_state.py'], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(done.stdout.strip(), box.entries_digest(), done.stderr)                      # inherited, not rebuilt (the late file is in the tree now)
            self.refused([self.PY, '-I', '-B', late], 'lane\'s own')
            hop = box.run_program([self.PY, '-I', '-B', self.LANE + '/mcp_filter.py', '--', self.PY, '-I', '-B', late], env=env, capture_output=True, text=True,
                                  timeout=60)
            self.assertEqual(hop.returncode, 2, hop.stderr)
            self.assertIn('refused', hop.stderr)
            self.assertFalse(os.path.exists(ran))
            # a process that inherited nothing (a fresh top-level start) builds its own list from the tree at its import
            self.assertIn(late, box._build_entries())
            self.assertNotIn(late, box._ENTRIES)
        finally:
            os.unlink(late)

    def test_the_child_environment_always_carries_the_parents_list_whatever_the_caller_passes(self):
        for given in (None, {}, {'PATH': '/usr/bin:/bin'}, {'OC_DASHBOARD_ENTRIES': '{}'}, {'OC_DASHBOARD_ENTRIES': json.dumps({self.LANE + '/tests/helpers/zz.py': 'a' * 64})}):
            with self.subTest(given), mock.patch.object(box.subprocess, 'Popen') as popen:
                box.start(['/usr/bin/sleep', '0'], env=given)
                self.assertEqual(popen.call_args.kwargs['env']['OC_DASHBOARD_ENTRIES'], box._ENTRIES_JSON)
        self.assertEqual(json.loads(box._ENTRIES_JSON), dict(box._ENTRIES))

    def test_an_inherited_list_can_only_narrow_the_processs_own(self):
        """Re-review 4 P1-1 (a): an entry is kept only if this process's own build has the same path with the same hash; nothing is ever added."""
        box_py, gate_py = self.LANE + '/box.py', self.LANE + '/gate.py'
        own = types.MappingProxyType({box_py: 'a' * 64, gate_py: 'b' * 64})
        evil = self.top + '/evil_entry.py'
        cases = {
            'the same list': ({box_py: 'a' * 64, gate_py: 'b' * 64}, {box_py: 'a' * 64, gate_py: 'b' * 64}),
            'a smaller list': ({box_py: 'a' * 64}, {box_py: 'a' * 64}),
            'a file outside the lane': ({box_py: 'a' * 64, evil: 'c' * 64}, {box_py: 'a' * 64}),
            'only a file outside the lane': ({evil: 'c' * 64}, {}),
            'a lane file the process does not have': ({self.LANE + '/tests/helpers/zz_unknown.py': 'c' * 64}, {}),
            'another hash': ({box_py: 'f' * 64, gate_py: 'b' * 64}, {gate_py: 'b' * 64}),
            'a path that is not normalised': ({self.LANE + '/../dashboard/box.py': 'a' * 64}, {}),
            'a relative path': ({'tools/dashboard/box.py': 'a' * 64}, {}),
            'an empty list': ({}, {})}
        for label, (given, kept) in cases.items():
            with self.subTest(label):
                self.assertEqual(dict(box._inherit_entries(json.dumps(given), own)), kept)
        for bad in ('', 'x', '[]', '"s"', 'null', '{"a": "b"}', json.dumps({box_py: 5}), json.dumps({box_py: None}), json.dumps([box_py])):
            with self.subTest(bad):
                self.assertEqual(dict(box._inherit_entries(bad, own)), {})
        # honoured only by a process that was latched at its start: any other process works from its own list
        unlatched = types.MappingProxyType({**box._TRUSTED, 'latch': False})
        with mock.patch.object(box, '_TRUSTED', unlatched):
            self.assertEqual(dict(box._inherit_entries(json.dumps({box_py: 'a' * 64}), own)), dict(own))
        podman = types.MappingProxyType({**box._TRUSTED, 'podman_ok': True})
        with mock.patch.object(box, '_TRUSTED', podman):
            self.assertEqual(dict(box._inherit_entries(json.dumps({box_py: 'a' * 64}), own)), dict(own))

    def test_a_process_started_with_a_widened_list_in_its_environment_still_refuses_a_file_outside_the_lane(self):
        """The reviewer's probe from the outside: a process whose environment (not made by this executor) holds a list naming a file outside the lane."""
        evil = self.top + '/evil_entry.py'
        with open(evil, 'w') as stream:
            stream.write('open(%r, "w").write("ran")\n' % (self.top + '/ran'))
        digest = hashlib.sha256(pathlib.Path(evil).read_bytes()).hexdigest()
        probe = self.LANE + '/tests/helpers/entries_state.py'
        widened = json.dumps({**dict(box._ENTRIES), evil: digest})
        with mock.patch.object(box.subprocess, 'Popen') as popen:
            box.start([self.PY, '-I', '-B', probe], env={'OC_DASHBOARD_ENTRIES': widened})
            self.assertEqual(popen.call_args.kwargs['env']['OC_DASHBOARD_ENTRIES'], box._ENTRIES_JSON)      # the executor never passes a caller's list on
        self.assertNotIn(evil, box._ENTRIES)
        self.refused([self.PY, '-I', '-B', evil], 'lane\'s own')

    def test_the_pinned_code_objects_are_judged_the_same_wherever_they_run(self):
        """Re-review 7 P2-1: the tests' row ran the remover and the canary listener on any directory (it deleted other lanes' scratch, wrote `ready` into
        home). One judgement, `_check_pinned`, for `podman unshare` and for the interpreter alone."""
        recorded = box.make_scratch_dir('oc-box-real-')
        self.addCleanup(shutil.rmtree, recorded, True)
        info = os.lstat(recorded)
        stranger = tempfile.mkdtemp(prefix='oc-box-real-', dir='/tmp')                    # made by something else: this process never recorded it
        self.addCleanup(shutil.rmtree, stranger, True)
        other = os.lstat(stranger)
        text = box.read_regular(box.TREEHASH_SOURCE, 256 * 1024).decode()
        box.confirm_plan(box.GuardPlan(kind='mount'), 0, b'/mnt/known\n')
        nonce = 'ab' * 8
        cases = {
            'remover: a recorded directory with its device and inode': ('remover', box.REMOVER_CODE, [recorded, str(info.st_dev), str(info.st_ino)], True),
            'remover: a recorded directory with another inode': ('remover', box.REMOVER_CODE, [recorded, str(info.st_dev), str(info.st_ino + 1)], False),
            'remover: a directory this process did not make': ('remover', box.REMOVER_CODE, [stranger, str(other.st_dev), str(other.st_ino)], False),
            'remover: the reviewer\'s other lane\'s scratch': ('remover', box.REMOVER_CODE, ['/tmp/oc-box-real-wlaug32t', '1', '1'], False),
            'remover: home': ('remover', box.REMOVER_CODE, [HOME, str(info.st_dev), '1'], False),
            'remover: a word missing': ('remover', box.REMOVER_CODE, [recorded, str(info.st_dev)], False),
            'canary: a recorded scratch directory': ('canary', images.CANARY_LISTENER, [recorded, '1234', nonce, 'auto', '5'], True),
            'canary: home': ('canary', images.CANARY_LISTENER, [HOME, '1', nonce, 'auto', '1'], False),
            'canary: a directory this process did not make': ('canary', images.CANARY_LISTENER, [stranger, '1234', nonce, 'auto', '5'], False),
            'canary: /tmp': ('canary', images.CANARY_LISTENER, ['/tmp', '1234', nonce, 'auto', '5'], False),
            'canary: a port that is not one': ('canary', images.CANARY_LISTENER, [recorded, 'x', nonce, 'auto', '5'], False),
            'treehash: a scratch directory': ('treehash', text, [recorded], True),
            'treehash: a mount podman printed to this process': ('treehash', text, ['--entries', '/mnt/known'], True),
            'treehash: a directory of this process\'s stranger': ('treehash', text, [stranger], False),
            'treehash: /': ('treehash', text, ['--cat', '/', 'etc/passwd'], False),
            'treehash: home': ('treehash', text, [HOME], False)}
        for label, (kind, code, words, accepted) in cases.items():
            local = [self.PY, '-I', '-B', '-c', code, *words]
            unshared = ['unshare', self.PY, '-I', '-B', '-c', code, *words]
            for where, judge in (('the tests\' row', lambda: box.check_program(local)), ('podman unshare', lambda: box.podman_guard(box.host_command([box.PODMAN, *unshared], wrapper=True).argv))):
                with self.subTest(label, where=where):
                    if accepted:
                        judge()
                    else:
                        with self.assertRaises(box.PodmanRefused):
                            judge()
        # only the tests' row has the pinned code objects at all: toolchain.py and gate.py have none
        for caller in ('toolchain', 'gate', 'svelte_docs', 'mcp_filter'):
            self.refused_as(caller, [self.PY, '-I', '-B', '-c', box.REMOVER_CODE, recorded, str(info.st_dev), str(info.st_ino)])
            self.refused_as(caller, [self.PY, '-I', '-B', '-c', images.CANARY_LISTENER, recorded, '1234', nonce, 'auto', '5'])

    def test_the_executor_runs_what_it_accepts_and_implements_its_own_timeout(self):
        done = box.run_program([self.PY, '-I', '-B', self.LANE + '/tests/helpers/print_text.py', 'long'], capture_output=True, text=True, timeout=30, check=True)
        self.assertEqual(len(done.stdout.strip()), 5000)
        with box.observe_spawns() as seen:
            box.run_program(['/usr/bin/sleep', '0'], timeout=10)
        self.assertEqual([argv for argv, _ in seen], [('/usr/bin/sleep', '0')])
        started = time.monotonic()
        with self.assertRaises(box.TimeoutExpired):
            box.run_program(['/usr/bin/sleep', '30'], timeout=0.5)
        self.assertLess(time.monotonic() - started, 10)

    def test_every_entry_of_the_executor_refuses_before_a_process_exists(self):
        with mock.patch.object(box.subprocess, 'Popen') as popen:
            for entry in (lambda a: box.start(a), lambda a: box.run_program(a), lambda a: box.spawn(box.HostCommand(tuple(a), {})),
                          lambda a: box.run_command(box.HostCommand(tuple(a), {}), timeout=5)):
                for argv in (['/usr/bin/podman', 'ps'], ['/usr/bin/sh', '-c', 'podman ps'], ['/usr/bin/flatpak-spawn', '--host', 'x'],
                             ['/usr/bin/git', '-c', 'alias.x=!podman', 'x'], ['/usr/bin/python3', '-c', 'import os'], ['/usr/bin/timeout', '5', 'x']):
                    self.assertRaises(box.PodmanRefused, entry, argv)
            popen.assert_not_called()

    def test_an_engine_or_a_wrapper_in_any_word_is_refused_even_where_the_grammar_allows_free_words(self):
        helper = self.LANE + '/tests/helpers/fake_mcp_ping.py'
        for program in ('podman', 'docker', 'buildah', 'skopeo', 'distrobox-host-exec', 'host-spawn', 'flatpak-spawn', 'systemd-run', 'nsenter', 'sudo', 'env'):
            self.refused([self.PY, '-I', '-B', helper, '/usr/bin/' + program], 'container engine or a wrapper')
        for word in ('podman rm -a', '$(podman) ps', 'x; docker ps', "'/usr/bin/podman' rm"):
            self.refused([self.PY, '-I', '-B', helper, word])
        self.refused([self.PY, '-I', '-B', helper, '/bin/sh'], 'container engine or a wrapper')
        box.check_program([self.PY, '-I', '-B', helper, 'timeout'])                 # a plain word that is the name of a mode is not a program


class RunnerBoundaries(Base):
    """Round 3 P1-1: the reviewer's six forms. Each reaches Podman or a host wrapper in the second round; each is refused by the guard now,
    at the boundary of the runner that carries it (gate.Git, svelte_docs.git_run, mcp_filter.main, toolchain.run), before a process exists."""

    def setUp(self):
        super().setUp()
        from tools.dashboard import gate, svelte_docs, toolchain
        self.gate, self.sd, self.tc = gate, svelte_docs, toolchain
        self.repo = tempfile.mkdtemp(prefix='gate-subject-', dir='/tmp')
        self.addCleanup(shutil.rmtree, self.repo, True)

    def spied(self):
        popen = mock.patch.object(box.subprocess, 'Popen')
        self.addCleanup(popen.stop)
        return popen.start()

    def test_1_gate_git_with_an_alias_that_runs_podman(self):
        popen = self.spied()
        with self.assertRaisesRegex(self.gate.CannotCheck, 'refused'):
            self.gate.Git(self.repo).run('-c', 'alias.p=!/usr/bin/distrobox-host-exec /usr/bin/podman rm -f devbox', 'p')
        popen.assert_not_called()

    def test_2_svelte_docs_git_with_a_pager_that_runs_host_spawn(self):
        popen = self.spied()
        with self.assertRaisesRegex(self.sd.CannotCheck, 'refused'):
            self.sd.git_run(self.repo, '-c', 'core.pager=/usr/bin/host-spawn podman rm -f devbox', 'log')
        popen.assert_not_called()

    def test_3_mcp_filter_main_with_code_that_runs_podman(self):
        popen = self.spied()
        code = "import subprocess as s; s.run(['/usr/bin/distrobox-host-exec', '/usr/bin/pod' + 'man', 'rm', '-f', 'devbox'])"
        self.assertEqual(mcp_filter.main(['--', '/usr/bin/python3', '-I', '-B', '-c', code]), 2)
        popen.assert_not_called()

    def test_4_the_supervisor_is_reached_only_through_toolchain_run_and_the_guard(self):
        executed = []

        class Supervisor:
            def execute(self, command, **kwargs):
                executed.append(command)
                return 0
        with self.assertRaises(box.PodmanRefused):
            self.tc.run(['/usr/bin/flatpak-spawn', '--host', '/usr/bin/podman', 'rm', '-f', 'devbox'], {'PATH': '/usr/bin:/bin'}, 5, Supervisor(),
                        scratch=pathlib.Path(self.top))
        self.assertEqual(executed, [])

    def test_5_toolchain_run_with_systemd_run(self):
        executed = []

        class Supervisor:
            def execute(self, command, **kwargs):
                executed.append(command)
                return 0
        for command in (('/usr/bin/systemd-run', '--user', '--pipe', '/usr/bin/podman', 'rm', '-f', 'devbox'), ('/usr/bin/sh', '-c', 'podman rm -a'),
                        ('/usr/bin/python3', '-c', 'import os'), ('/usr/bin/env', 'podman', 'ps')):
            with self.assertRaises(box.PodmanRefused):
                self.tc.run(command, {'PATH': '/usr/bin:/bin'}, 5, Supervisor(), scratch=pathlib.Path(self.top))
        self.assertEqual(executed, [])
        self.tc.run(('/usr/bin/sleep', '0'), {'PATH': '/usr/bin:/bin'}, 5, Supervisor(), scratch=pathlib.Path(self.top), print_output=False)
        self.assertEqual(executed, [('/usr/bin/sleep', '0')])

    def test_6_gate_git_in_the_sandbox_home(self):
        popen = self.spied()
        sandbox = os.path.join(HOME, 'opencode-sandbox')
        with self.assertRaisesRegex(self.gate.CannotCheck, 'refused'):
            self.gate.Git(sandbox).run('status')
        with self.assertRaisesRegex(self.gate.CannotCheck, 'refused'):
            self.gate.Git(sandbox).run('ls-files', '-z')
        popen.assert_not_called()

    def test_the_runners_still_run_what_they_run(self):
        import io
        writer = box.git_writer_command(self.repo, ['init', '-q'])
        # a repository made by a test in /tmp is a subject the runner records; plumbing reads it
        self.assertRaises(box.PodmanRefused, box.guard_command, writer)            # (it is not a scratch directory: the writer shape is refused)
        scratch = self.top + '/r'
        os.mkdir(scratch)
        box.run_git_writer(scratch, ['init', '-q'])
        out = self.gate.Git(scratch).run('ls-files', '-z', '-s').stdout
        self.assertEqual(out, b'')
        self.assertEqual(self.sd.git_run(scratch, 'ls-files', '-z'), b'')


class Latch(Base):
    """Round 4 P2-2: a stubbed test never starts the real wrapper or the real engine, in this process or in any child. The switch is read once,
    from the environment the process started with; later changes to os.environ do nothing, in either direction."""

    REAL = [box.HOST_DISPATCH, box.ENV_BIN, '-i', 'PATH=/usr/bin:/bin', box.PODMAN, 'ps']
    HELPER = os.path.join(REPO_ROOT, 'tools', 'dashboard', 'tests', 'helpers', 'real_host_child.py')

    def test_the_variables_are_set_when_the_test_package_is_imported_and_before_box_is(self):
        import tools.dashboard.tests as package
        self.assertEqual(os.environ.get('OC_DASHBOARD_NO_REAL_HOST'), '1')
        self.assertTrue(box.latch_active())
        text = pathlib.Path(package.__file__).read_text()
        self.assertIn('OC_DASHBOARD_NO_REAL_HOST', text)
        self.assertIn('OC_DASHBOARD_REAL_HOST_LOG', text)
        self.assertLess(text.index("os.environ['OC_DASHBOARD_NO_REAL_HOST']"), text.index('from tools.dashboard import box'))
        self.assertIn('OC_DASHBOARD_NO_REAL_HOST', pathlib.Path(os.path.join(os.path.dirname(package.__file__), 'run.py')).read_text())

    def test_the_real_wrapper_and_the_real_engine_are_refused_without_a_fake_host(self):
        with box.isolated_registry(expect_latch=True) as registry:
            self.assertTrue(box.real_host_latched(self.REAL))
            self.assertTrue(box.real_host_latched(self.REAL[1:]))
            self.assertTrue(box.real_host_latched([box.HOST_DISPATCH, 'x']))
            self.assertFalse(box.real_host_latched(['/usr/bin/sleep', '0']))
            self.assertFalse(box.real_host_latched([]))
            before = box.real_host_attempts()
            self.assertEqual(registry.latched, [])
            command = box.host_command([box.PODMAN, 'ps'], wrapper=True)             # the real wrapper, built as box.py builds it
            self.assertEqual(command.argv[0], box.HOST_DISPATCH)
            with mock.patch.object(box.subprocess, 'Popen') as popen:
                with self.assertRaisesRegex(box.PodmanRefused, 'real host|fake host'):
                    box.run_command(command, timeout=5)
                popen.assert_not_called()
            self.assertEqual(len(registry.latched), 1)                          # counted here, not as a stubbed test reaching the host
            self.assertEqual(box.real_host_attempts(), before)

    def test_changes_to_the_environment_after_the_import_have_no_effect_in_either_direction(self):
        with box.isolated_registry(expect_latch=True) as registry:
            for label, changer in (('podman=1', lambda: mock.patch.dict(os.environ, {'OC_DASHBOARD_PODMAN': '1'})),
                                   ('no_real_host=0', lambda: mock.patch.dict(os.environ, {'OC_DASHBOARD_NO_REAL_HOST': '0'})),
                                   ('no_real_host=', lambda: mock.patch.dict(os.environ, {'OC_DASHBOARD_NO_REAL_HOST': ''})),
                                   ('cleared', lambda: mock.patch.dict(os.environ, {}, clear=True)),
                                   ('both', lambda: mock.patch.dict(os.environ, {'OC_DASHBOARD_NO_REAL_HOST': '0', 'OC_DASHBOARD_PODMAN': '1'}))):
                with self.subTest(label), changer():
                    if label == 'cleared':
                        self.assertNotIn('OC_DASHBOARD_NO_REAL_HOST', os.environ)
                    self.assertTrue(box.latch_active())
                    self.assertTrue(box.real_host_latched(self.REAL))
                    with mock.patch.object(box.subprocess, 'Popen') as popen:
                        with self.assertRaises(box.PodmanRefused):
                            box.start([box.HOST_DISPATCH, box.ENV_BIN, '-i', *box.host_inner_env(box.PODMAN, (), 'run'), box.PODMAN, 'ps'])
                        popen.assert_not_called()
            self.assertEqual(len(registry.latched), 5)

    def test_the_podman_variable_counts_only_when_it_was_there_at_the_start(self):
        """Run in a child with the variable set from the first moment: box.py in it reads it at import and the latch is off for it. In a child of this
        (latched) process the executor removes it, so the child cannot lift the latch."""
        helper = os.path.join(REPO_ROOT, 'tools', 'dashboard', 'tests', 'helpers', 'latch_state.py')
        log = self.top + '/log'
        pathlib.Path(log).write_text('')
        for passed, expected in ((None, 'latched'), ({'OC_DASHBOARD_PODMAN': '1'}, 'latched'), ({'OC_DASHBOARD_NO_REAL_HOST': '0'}, 'latched'),
                                 ({'OC_DASHBOARD_NO_REAL_HOST': ''}, 'latched')):
            env = {'PATH': '/usr/bin:/bin', 'OC_DASHBOARD_REAL_HOST_LOG': log, **(passed or {})}
            with self.subTest(passed=passed):
                done = box.run_program(['/usr/bin/python3', '-I', '-B', helper], env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(done.stdout.strip(), expected, done.stderr)

    def test_the_executor_puts_the_latch_into_the_environment_of_every_child(self):
        for given, label in ((None, 'the parent environment'), ({}, 'an empty one'), ({'PATH': '/usr/bin:/bin'}, 'a plain one'),
                             ({'OC_DASHBOARD_NO_REAL_HOST': '0', 'PATH': 'x'}, 'the latch switched off'), ({'OC_DASHBOARD_PODMAN': '1'}, 'the podman variable'),
                             ({'OC_DASHBOARD_NO_REAL_HOST': '', 'OC_DASHBOARD_PODMAN': '1', 'HOME': '/x'}, 'both')):
            with self.subTest(label), mock.patch.object(box.subprocess, 'Popen') as popen:
                box.start(['/usr/bin/sleep', '0'], env=given)
                env = popen.call_args.kwargs['env']
                self.assertEqual(env['OC_DASHBOARD_NO_REAL_HOST'], '1')
                self.assertNotIn('OC_DASHBOARD_PODMAN', env)
                self.assertTrue(env['OC_DASHBOARD_REAL_HOST_LOG'])
        with mock.patch.object(box.subprocess, 'Popen') as popen:
            given = {'PATH': '/x'}
            box.start(['/usr/bin/sleep', '0'], env=given)
            self.assertEqual(given, {'PATH': '/x'})                                # the caller's dictionary is not changed

    def test_a_child_that_reaches_for_the_real_host_is_refused_and_recorded_in_the_log_it_inherited(self):
        log = self.top + '/child-log'
        pathlib.Path(log).write_text('')
        done = box.run_program(['/usr/bin/python3', '-I', '-B', self.HELPER], env={'PATH': '/usr/bin:/bin', 'OC_DASHBOARD_REAL_HOST_LOG': log},
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(done.stdout.strip(), 'refused', done.stderr)
        with open(log) as stream:
            lines = stream.read().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('refused pid='), lines)
        self.assertIn(box.HOST_DISPATCH, lines[0])
        # without a log named by the caller the child writes to this process's own log (the one the last test of the suite reads)
        with mock.patch.object(box.subprocess, 'Popen') as popen:
            box.start(['/usr/bin/python3', '-I', '-B', self.HELPER], env={'PATH': '/usr/bin:/bin'})
            self.assertEqual(popen.call_args.kwargs['env']['OC_DASHBOARD_REAL_HOST_LOG'], box.real_host_log_path())

    def test_a_fake_host_lifts_it_for_the_fake_only(self):
        self.assertFalse(box.real_host_latched([self.wrapper, box.ENV_BIN, '-i', 'PATH=/usr/bin:/bin', self.podman, 'ps']))
        self.assertFalse(box.real_host_latched(self.REAL))                          # a fake host is installed in this test
        with box.isolated_registry():
            self.assertTrue(box.real_host_latched(self.REAL))                       # none installed: the real ones are refused

    def test_the_guard_still_judges_the_command_before_the_latch_does(self):
        with box.isolated_registry():
            words = [box.HOST_DISPATCH, box.ENV_BIN, '-i', *box.host_inner_env(box.PODMAN, (), 'run'), box.PODMAN, 'rm', '-f', '-a']
            with mock.patch.object(box.subprocess, 'Popen') as popen:
                with self.assertRaisesRegex(box.PodmanRefused, 'never given'):
                    box.start(words)
                popen.assert_not_called()


class NetworksAndBuilds(Base):
    """No-network round (2026-12-01): the only network a run or a create may have is `none`, and the only network of a build is `none`; the pasta words of the earlier rounds (the bound form, the logical form images.py writes) are refused whatever they say."""

    def test_every_network_but_none_is_refused_for_run_and_create(self):
        for network in (box.IMAGE_BUILD_NETWORK.split('=', 1)[1], 'pasta:--map-guest-addr,none,--outbound-if4,eth0,--outbound-if6,eth0', 'pasta:--map-guest-addr,none,--outbound-if4,eth0,--ipv4-only', 'pasta', 'pasta:--map-gw',
                        'pasta:-T,auto', 'pasta:--map-guest-addr,none,--map-gw', 'pasta:--map-guest-addr,none,-T,auto', 'host', 'bridge', 'slirp4netns', 'private', 'container:x', 'none ', 'NONE', 'pasta:'):
            for verb in ('run', 'create'):
                extra = ['--name', box.probe_name('net')] if verb == 'create' else []
                self.assertRefused([verb, '--rm', '--pull=never', '--cap-drop=all', f'--network={network}', *extra, IMAGE_ID, 'x'], 'egress relay')
        self.assertAllowed(['run', '--rm', '--pull=never', '--cap-drop=all', '--network=none', IMAGE_ID, 'x'])

    def test_a_build_network_is_none_and_images_pys_pasta_build_network_is_refused_by_name(self):
        self.assertFalse(hasattr(images, 'BUILD_NETWORK'), 'images.py names no build network any more')
        for network in ('pasta', 'host', 'bridge', 'pasta:--map-gw', 'pasta:-T,auto', 'slirp4netns', 'container:x', 'pasta:--map-guest-addr,none,--map-gw', 'pasta:--map-guest-addr,none',
                        'pasta:--map-guest-addr,none,--outbound-if4,eth0,--ipv4-only'):
            self.assertRefused(['build', '--pull=never', f'--network={network}', '--tag', BUILD_TAG, '--file', self.cf, self.top], 'egress relay')
        self.assertAllowed(['build', '--pull=never', '--network=none', '--tag', BUILD_TAG, '--file', self.cf, self.top])

    def test_the_logical_build_network_images_py_writes_is_refused_before_the_guard_and_nothing_is_started(self):
        """images.py names the pasta build network as `pasta:--map-guest-addr,none`; `box.host_command` (the one builder) refuses that word of a build, so no networked build reaches Podman."""
        logical = ['build', '--pull=never', box.IMAGE_BUILD_NETWORK, '--tag', BUILD_TAG, '--file', self.cf, self.top]
        before = self.calls()
        with self.assertRaisesRegex(box.BoxError, 'egress relay'):
            self.go(logical)
        self.assertEqual(self.calls(), before, 'Podman was not called')
        self.assertEqual(box.refuse_networked_build(['run', box.IMAGE_BUILD_NETWORK]), ['run', box.IMAGE_BUILD_NETWORK])         # only a build is judged here: a run with that word is refused by the guard
        self.assertRefused(['run', '--rm', '--pull=never', '--cap-drop=all', box.IMAGE_BUILD_NETWORK, IMAGE_ID, 'x'], 'none')

    def test_the_id_of_a_build_comes_from_its_iidfile_only(self):
        iid = self.top + '/iid-out'
        base = ['build', '--pull=never', '--network=none', '--iidfile', iid, '--tag', BUILD_TAG, '--file', self.cf, self.top]
        self.answer(IMAGE_ID + '\n')                                                  # the output names an ID, the iidfile does not exist
        self.assertAllowed(base)
        self.assertEqual(box.registry_contents()['images'], frozenset())
        with open(self.iid, 'w') as stream:
            stream.write('not an id\n')
        self.assertAllowed(base)
        self.assertEqual(box.registry_contents()['images'], frozenset())
        with open(self.iid, 'w') as stream:
            stream.write('sha256:' + IMAGE_ID + '\n')
        self.assertAllowed(base)
        self.assertEqual(box.registry_contents()['images'], frozenset({IMAGE_ID}))
        self.assertFalse(os.path.exists(iid))                                         # read once and removed
        for bad in ('/etc/iid', HOME + '/iid', '/tmp/iid', 'relative'):
            self.assertRefused(['build', '--pull=never', '--network=none', '--iidfile', bad, '--tag', BUILD_TAG, '--file', self.cf, self.top])
        self.assertRefused(['build', '--pull=never', '--network=none', '--iidfile', iid, '--iidfile', iid, '--tag', BUILD_TAG, '--file', self.cf, self.top])
        target = self.top + '/iid-target'
        os.symlink(target, iid)                                                       # a link in place of the file is not read
        with open(self.iid, 'w') as stream:
            stream.write(IMAGE_ID + '\n')
        other = 'localhost/oc-dashboard-userspace:build-' + 'c' * 12
        self.answer('')
        self.assertRefused(['build', '--pull=never', '--network=none', '--iidfile', iid, '--tag', other, '--file', self.cf, self.top], 'link')
        self.assertTrue(os.path.islink(iid))

    def test_the_tag_command_of_images_py_still_gets_its_id(self):
        persistent = box.default_persistent() + '/build/image-abc'
        os.makedirs(os.path.dirname(persistent), mode=0o700, exist_ok=True)
        pathlib.Path(persistent + '.Containerfile').write_text('FROM scratch\n')
        with open(self.iid, 'w') as stream:
            stream.write(IMAGE_ID + '\n')
        words = images.build_argv('userspace', containerfile=persistent + '.Containerfile', context=persistent + '/context', tag=BUILD_TAG, iidfile=persistent + '.iid')
        self.assertAllowed(words)
        self.assertAllowed(['tag', IMAGE_ID, OWN_TAG])


class RemoverMounts(Base):
    """Round 3 P3: the remover never crosses a mount point."""

    def run_remover(self, top, fstat=None):
        info = os.lstat(top)
        with mock.patch.object(os, 'fstat', fstat or os.fstat), mock.patch.object(sys, 'argv', ['-c', top, str(info.st_dev), str(info.st_ino)]):
            exec(compile(box.REMOVER_CODE, '<remover>', 'exec'), {'__name__': '__remover__'})

    def test_a_directory_on_another_device_is_not_entered_and_the_run_stops(self):
        top = box.make_scratch_dir('oc-box-real-')
        self.addCleanup(shutil.rmtree, top, True)
        os.makedirs(top + '/keep/inner')
        pathlib.Path(top + '/keep/inner/f').write_text('x')
        os.makedirs(top + '/plain')
        sub_ino = os.lstat(top + '/keep').st_ino
        real = os.fstat

        def other_device(fd):
            info = real(fd)
            if info.st_ino == sub_ino:
                return os.stat_result((info.st_mode, info.st_ino, info.st_dev + 1, info.st_nlink, info.st_uid, info.st_gid, info.st_size,
                                       int(info.st_atime), int(info.st_mtime), int(info.st_ctime)))
            return info
        with self.assertRaises(SystemExit) as caught:
            self.run_remover(top, other_device)
        self.assertEqual(caught.exception.code, 4)
        self.assertTrue(os.path.exists(top + '/keep/inner/f'))                      # nothing below the other device was touched
        self.assertTrue(os.path.isdir(top))

    def test_on_one_device_everything_goes(self):
        top = box.make_scratch_dir('oc-box-real-')
        os.makedirs(top + '/a/b')
        pathlib.Path(top + '/a/b/f').write_text('x')
        self.run_remover(top)
        self.assertFalse(os.path.exists(top))


class StaleScratch(Base):
    """Round 4 P2-3: clean-scratch removes only a directory whose owner marker records this user and a process that is gone (PID and its start
    time, so a reused PID does not count as alive), and only when it is at least 24 hours old. No marker, no removal; never below 24 hours."""

    DAY = 86400

    def make(self, name, *, age=3 * DAY, pid=None, start=None, uid=None, marker=True, raw=None):
        path = '/tmp/' + name
        os.mkdir(path, 0o700)
        self.addCleanup(shutil.rmtree, path, True)
        if marker:
            record = {'uid': os.getuid() if uid is None else uid, 'pid': self.dead_pid if pid is None else pid,
                      'start': self.dead_start if start is None else start, 'created': time.time() - age}
            with open(path + '/' + box.OWNER_MARKER, 'w') as stream:
                stream.write(raw if raw is not None else json.dumps(record))
        return path

    def setUp(self):
        super().setUp()
        child = box.start(['/usr/bin/sleep', '0'])                         # a process that ran and is gone: its pid and start time
        self.dead_pid = child.pid
        child.wait()
        self.assertIsNone(box._start_ticks(self.dead_pid))
        self.dead_start = 123456789

    def listed(self):
        return {path for path, _dev, _ino in box.stale_scratch_dirs()}

    def test_a_directory_of_a_dead_process_of_this_user_at_least_a_day_old_is_listed(self):
        old = self.make('oc-box-scratch-' + secrets.token_hex(4) + 'old')
        self.assertIn(old, self.listed())

    def test_everything_else_is_left_alone(self):
        mine = box.make_scratch_dir('oc-box-scratch-')                                    # made by this process: has a marker of a live process
        self.addCleanup(shutil.rmtree, mine, True)
        os.utime(mine, (time.time() - 3 * self.DAY,) * 2)
        alive = self.make('oc-box-real-' + secrets.token_hex(4) + 'liv', pid=os.getpid(), start=box._start_ticks(os.getpid()))
        reused = self.make('oc-box-real-' + secrets.token_hex(4) + 'reu', pid=os.getpid(), start=box._start_ticks(os.getpid()) + 1)
        young = self.make('oc-box-real-' + secrets.token_hex(4) + 'yng', age=23 * 3600)
        nomarker = self.make('oc-box-real-' + secrets.token_hex(4) + 'nom', marker=False)
        other_user = self.make('oc-box-real-' + secrets.token_hex(4) + 'oth', uid=os.getuid() + 1)
        garbage = self.make('oc-box-real-' + secrets.token_hex(4) + 'gar', raw='not json')
        wrong_types = self.make('oc-box-real-' + secrets.token_hex(4) + 'typ', raw='{"uid": "x", "pid": 1, "start": 1, "created": 1}')
        unrelated = self.make('unrelated-' + secrets.token_hex(4))
        link = '/tmp/oc-box-scratch-' + secrets.token_hex(4) + 'lnk'
        os.symlink('/etc', link)
        self.addCleanup(os.unlink, link)
        linked_marker = self.make('oc-box-real-' + secrets.token_hex(4) + 'lmk', marker=False)
        os.symlink('/etc/hostname', linked_marker + '/' + box.OWNER_MARKER)
        listed = self.listed()
        for path in (mine, alive, young, nomarker, other_user, garbage, wrong_types, unrelated, link, linked_marker):
            self.assertNotIn(path, listed, path)
        self.assertIn(reused, listed)                      # the pid exists but is another process (other start time): the owner is gone

    def test_the_pid_alone_is_not_the_proof_of_life(self):
        init_like = self.make('oc-box-real-' + secrets.token_hex(4) + 'pid', pid=1, start=box._start_ticks(1) + 5 if box._start_ticks(1) else 7)
        self.assertIn(init_like, self.listed())
        really_alive = self.make('oc-box-real-' + secrets.token_hex(4) + 'rea', pid=1, start=box._start_ticks(1) or 7)
        if box._start_ticks(1) is not None:
            self.assertNotIn(really_alive, self.listed())

    def test_the_age_is_at_least_a_day_and_never_less(self):
        old = self.make('oc-box-scratch-' + secrets.token_hex(4) + 'age', age=25 * 3600)
        self.assertIn(old, self.listed())
        for hours in (0, 1, 6, 23):
            with self.assertRaises(box.PodmanRefused):
                box.stale_scratch_dirs(min_age=hours * 3600)
            with self.assertRaises(box.PodmanRefused):
                box.sweep_stale_scratch(min_age=hours * 3600)
        self.assertEqual(box.MIN_STALE_SECONDS, 86400)

    def test_the_sweep_removes_what_is_listed_with_the_remover_and_the_device_and_inode_read_now(self):
        old = self.make('oc-box-scratch-' + secrets.token_hex(4) + 'old')
        info = os.lstat(old)
        other = self.make('oc-box-scratch-' + secrets.token_hex(4) + 'oth', marker=False)
        removed = box.sweep_stale_scratch()
        self.assertIn(old, removed)
        self.assertNotIn(other, removed)
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(other))                                               # no marker: the user decides
        with open(self.log) as stream:
            self.assertIn('-c', stream.read())
        self.assertNotIn(old, box.registry_contents()['scratch'])
        self.assertIsNotNone(info)

    def test_the_command_line_takes_24_hours_or_more(self):
        import io
        out = io.StringIO()
        with mock.patch.object(box, 'stale_scratch_dirs', lambda **kw: []):
            self.assertEqual(box.cmd_clean_scratch([], stdout=out), 0)
            self.assertEqual(box.cmd_clean_scratch(['--hours', '24'], stdout=out), 0)
            self.assertEqual(box.cmd_clean_scratch(['--hours', '72'], stdout=out), 0)
        self.assertIn('0 stale scratch directories removed', out.getvalue())
        for bad in (['--hours'], ['--hours', 'x'], ['--days', '2'], ['x'], ['--hours', '-1'], ['--hours', '1', '2'], ['--hours', '0'], ['--hours', '1'],
                    ['--hours', '23'], ['--hours', '2'], ['--hours', '00'], ['--hours', '023']):
            with self.subTest(bad), self.assertRaises(box.BoxError):
                box.cmd_clean_scratch(bad)

    def test_the_reviewers_child_that_runs_clean_scratch_with_hours_zero_is_refused_by_the_command_and_removes_nothing(self):
        old = self.make('oc-box-scratch-' + secrets.token_hex(4) + 'chd')
        for hours in ('0', '1', '23'):
            done = box.run_program(['/usr/bin/python3', '-I', '-B', os.path.join(REPO_ROOT, 'tools', 'dashboard', 'box.py'), 'clean-scratch', '--hours', hours],
                                   env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertIn('usage', done.stderr)
            self.assertTrue(os.path.exists(old))

    def test_the_directory_of_the_incident_has_no_marker_and_is_never_listed(self):
        """/tmp/oc-box-real-wlaug32t (left by the incident run) has no owner marker: this code never touches it, whoever runs it."""
        path = '/tmp/oc-box-real-wlaug32t'
        self.assertNotIn(path, self.listed())

    def test_every_scratch_directory_this_lane_makes_carries_the_marker(self):
        made = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, made, True)
        record = box._read_owner_marker(made)
        self.assertEqual((record['uid'], record['pid'], record['start']), (os.getuid(), os.getpid(), box._start_ticks(os.getpid())))
        self.assertLess(abs(record['created'] - time.time()), 60)
        storage = box.make_scratch_storage()
        self.addCleanup(shutil.rmtree, storage.top, True)
        self.assertIsNotNone(box._read_owner_marker(storage.top))


class FakeHostFixture(Base):
    """Round 4 P3-2: fake_host trusts only small marked scripts in scratch directories of this process, recorded by device and inode, judged again at
    every start, that do not name the real wrapper or the real engine, and runs only code of box.py's pinned hashes."""

    def test_a_copy_of_the_real_wrapper_or_engine_a_script_without_the_marker_or_a_link_is_not_a_fake(self):
        plain = self.top + '/plain'
        with open(plain, 'w') as stream:
            stream.write('#!/bin/sh\nexit 0\n')
        binary = self.top + '/binary'
        shutil.copy('/usr/bin/sleep', binary)
        big = self.top + '/big'
        with open(big, 'w') as stream:
            stream.write('#!/bin/sh\n# oc-dashboard-fake-host\n' + '#' * (2 * 1024 * 1024))
        late = self.top + '/late'
        with open(late, 'w') as stream:
            stream.write('#!/bin/sh\n' + '#' * 500 + '\n# oc-dashboard-fake-host\n')
        link = self.top + '/link'
        os.symlink(self.podman, link)
        missing = self.top + '/missing'
        for bad in (plain, binary, big, late, link, missing, self.top):
            for pair in ((bad, self.podman), (self.wrapper, bad)):
                with self.assertRaises(box.PodmanRefused, msg=bad):
                    with box.fake_host(*pair):
                        pass

    def test_a_marked_script_that_is_not_one_of_the_templates_is_not_a_fake(self):
        """Exact bytes, not words: the reviewer's `exec "/usr/bin/pod""man"` passes no word rule, and no template says it."""
        for text in ('exec "/usr/bin/pod""man" "$@"', 'exec /usr/bin/distrobox-host-exec "$@"', 'exec /usr/bin/podman "$@"', 'p=pod; exec /usr/bin/${p}man "$@"', 'true', '',
                     'exec "$@" # one more byte', 'exec "$@"; exit 0'):
            path = self.top + '/named'
            with open(path, 'w') as stream:
                stream.write('#!/bin/sh\n# oc-dashboard-fake-host\n' + text + '\n')
            with self.subTest(text), self.assertRaisesRegex(box.PodmanRefused, 'fake templates'):
                with box.fake_host(path, self.podman):
                    pass
        with open(self.wrapper) as stream:
            exact = stream.read()
        for changed in (exact + '\n', exact.replace('exec', 'exe'), exact.replace('#!/bin/sh', '#!/bin/bash'), exact.replace('oc-dashboard-fake-host', 'oc-dashboard-fake-host2')):
            with open(self.top + '/changed', 'w') as stream:
                stream.write(changed)
            with self.subTest(changed), self.assertRaises(box.PodmanRefused):
                with box.fake_host(self.top + '/changed', self.podman):
                    pass

    def test_every_template_pin_is_the_text_of_a_fixture_and_a_scratch_path_is_not_part_of_it(self):
        from tools.dashboard.tests import box_support as support, test_box_hardening as hardening
        texts = {
            'wrapper': support.FAKE_WRAPPER, 'quiet podman': support.QUIET_PODMAN, 'no-exec wrapper': hardening.NOEXEC_WRAPPER,
            'stdin wrapper': hardening.STDIN_WRAPPER.replace('@MARKER@', self.top + '/stdin-seen'),
            'sleeping podman': hardening.SLEEPING_PODMAN.replace('@PID@', self.top + '/pid'),
            'launcher podman': support.FAKE_PODMAN.replace('@CONF@', self.top + '/conf.json').replace('@STATE@', self.top + '/state').replace('@LOG@', self.top + '/log'),
            'guard podman': FAKE_PODMAN.replace('@LOG@', self.top + '/log').replace('@OUT@', self.top + '/out').replace('@RC@', self.top + '/rc').replace('@IID@', self.top + '/iid')}
        digests = {box.fake_template_digest(text.encode()) for text in texts.values()}
        self.assertEqual(digests, set(box.FAKE_TEMPLATES))
        for label, text in texts.items():                                  # the same text with other scratch paths has the same digest
            other = text.replace(self.top, '/tmp/oc-box-real-zzzzzz/deeper/path')
            self.assertEqual(box.fake_template_digest(other.encode()), box.fake_template_digest(text.encode()), label)

    def test_a_fake_that_changes_after_the_fixture_is_judged_again_at_every_start(self):
        with box.fake_host(self.wrapper, self.podman):
            command = box.host_command([box.PODMAN, 'ps'], wrapper=True)
            self.assertEqual(box.run_command(command, timeout=10)[0], 0)
            with open(self.podman, 'a') as stream:                                  # the same file, now naming the real engine
                stream.write('exec /usr/bin/podman "$@"\n')
            with self.assertRaises(box.PodmanRefused):
                box.run_command(command, timeout=10)

    def test_a_fake_replaced_by_another_file_or_a_link_is_not_the_recorded_one(self):
        with open(self.podman) as stream:
            original = stream.read()
        with box.fake_host(self.wrapper, self.podman):
            command = box.host_command([box.PODMAN, 'ps'], wrapper=True)
            replacement = self.top + '/replacement'
            with open(replacement, 'w') as stream:
                stream.write(original)
            os.chmod(replacement, 0o755)
            os.rename(replacement, self.podman)                                     # another inode, the same text
            with self.assertRaises(box.PodmanRefused):
                box.run_command(command, timeout=10)
            os.unlink(self.podman)
            os.symlink(self.wrapper, self.podman)
            with self.assertRaises(box.PodmanRefused):
                box.run_command(command, timeout=10)

    def test_the_code_a_fake_runs_is_one_of_the_pinned_hashes_or_the_fake_hashers(self):
        evil = hashlib.sha256(b'import os\nos.system("id")\n').hexdigest()
        with self.assertRaises(box.PodmanRefused):
            with box.fake_host(self.wrapper, self.podman, code_sha256=(evil,)):
                pass
        with box.fake_host(self.wrapper, self.podman, code_sha256=(box.TREEHASH_SHA256, box.CANARY_LISTENER_SHA256)):
            pass
        hasher = self.top + '/treehash.py'
        with open(hasher, 'w') as stream:
            stream.write('print("0" * 64)\n')
        digest = hashlib.sha256(pathlib.Path(hasher).read_bytes()).hexdigest()
        with box.fake_host(self.wrapper, self.podman, code_sha256=(digest,), treehash=(hasher, digest)):
            pass
        with box.fake_host(self.wrapper, self.podman, treehash=(hasher, evil)):
            with self.assertRaises(box.BoxError):                                       # the file is not the text of its sha256
                box.treehash_source()
        with open(hasher, 'w') as stream:
            stream.write('import subprocess  # podman rm -a\n')
        named = hashlib.sha256(pathlib.Path(hasher).read_bytes()).hexdigest()
        with box.fake_host(self.wrapper, self.podman, treehash=(hasher, named)):
            with self.assertRaises(box.PodmanRefused):                                  # judged when the hasher is read to run
                box.treehash_source()
        with self.assertRaises(box.PodmanRefused):                                  # a hasher outside the scratch directories
            with box.fake_host(self.wrapper, self.podman, treehash=('/etc/hostname', '0' * 64)):
                pass

    def test_while_a_fake_is_installed_the_real_engine_is_not_a_form_the_guard_accepts(self):
        for words in ([self.wrapper, box.ENV_BIN, '-i', *box.host_inner_env(box.PODMAN, (), 'run'), '/usr/bin/podman', 'ps'],
                      [box.ENV_BIN, '-i', *box.host_inner_env(box.PODMAN, (), 'run'), '/usr/bin/podman', 'ps']):
            with self.assertRaises(box.PodmanRefused):
                box.podman_guard(words)

    def test_a_marked_script_of_this_process_is_a_fake(self):
        with box.fake_host(self.wrapper, self.podman):
            self.assertTrue(box.host_command([box.PODMAN, 'ps'], wrapper=True).argv[0] == self.wrapper)


class ReadForms(Base):
    """Round 4 P3-1: the host's read-anything forms take only what this process was told about: `cat` and `ls` a path of the OCI configuration
    of a container Podman confirmed this process created; the tree hasher a mount path `podman image mount` printed to this process."""

    def command(self, program, *args):
        return box.host_command([program, *args], wrapper=True)

    def test_cat_reads_only_the_config_of_a_container_this_process_created(self):
        path = '/home/u/.local/share/containers/storage/overlay-containers/' + 'a' * 64 + '/userdata/config.json'
        for refused in ([path], ['/etc/passwd'], ['/home/u/.docker/config.json'], ['/home/u/.config/containers/auth.json'], ['/x/config.json'], [], [path, path],
                        ['-n', path], ['/tmp/podman'], ['podman rm -a']):
            with self.subTest(refused), self.assertRaises(box.PodmanRefused):
                self.command('/usr/bin/cat', *refused)
        name = box.probe_name('cat')
        with self.assertRaises(box.PodmanRefused):                                  # a container this process did not create
            box.record_read_path('config', name, path)
        box.confirm_plan(box.GuardPlan(kind='create', names=(name,)), 0, b'')
        for bad in ('relative/config.json', '/x/../y/config.json', '/x/other.json', '/x//config.json'):
            with self.assertRaises(box.PodmanRefused):
                box.record_read_path('config', name, bad)
        with self.assertRaises(box.PodmanRefused):
            box.record_read_path('anything', name, path)
        with self.assertRaises(box.PodmanRefused):
            self.command('/usr/bin/cat', path)                                       # not recorded yet
        box.record_read_path('config', name, path)
        box.guard_command(self.command('/usr/bin/cat', path))
        with self.assertRaises(box.PodmanRefused):
            self.command('/usr/bin/cat', '/home/u/.docker/config.json')              # a neighbour is still not readable
        with box.isolated_registry(keep_fake=True):                                  # another registry knows nothing of it
            with self.assertRaises(box.PodmanRefused):
                self.command('/usr/bin/cat', path)

    def test_ls_lists_only_a_directory_the_config_of_a_created_container_named(self):
        directory = '/home/u/.local/share/containers/storage/overlay-containers/' + 'a' * 64 + '/userdata/secrets'
        for refused in (['-A', directory], ['-A', '/'], ['-A', HOME], [directory], ['-lA', directory], ['-A', directory, '/'], ['-A', 'rel']):
            with self.subTest(refused), self.assertRaises(box.PodmanRefused):
                self.command('/usr/bin/ls', *refused)
        name = box.probe_name('ls')
        box.confirm_plan(box.GuardPlan(kind='create', names=(name,)), 0, b'')
        box.record_read_path('dir', name, directory)
        box.guard_command(self.command('/usr/bin/ls', '-A', directory))
        with self.assertRaises(box.PodmanRefused):
            self.command('/usr/bin/ls', '-A', '/')

    def test_the_tree_hasher_reads_only_a_mount_podman_printed_to_this_process_or_a_scratch_directory(self):
        text = box.read_regular(box.TREEHASH_SOURCE, 256 * 1024).decode()

        def hasher(*tail):
            return ['unshare', '/usr/bin/python3', '-I', '-B', '-c', text, *tail]
        for tail in (['/'], ['/etc'], ['--cat', '/', 'etc/passwd'], ['--entries', '/home'], ['--under', 'etc', '/mnt/unknown'], ['/mnt/x']):
            with self.subTest(tail), self.assertRaises(box.PodmanRefused):
                self.go(hasher(*tail))
        box.confirm_plan(box.GuardPlan(kind='mount'), 0, b'/mnt/x\n')
        for tail in (['/mnt/x'], ['--entries', '/mnt/x'], ['--under', 'etc', '/mnt/x'], ['--cat', '/mnt/x', 'etc/hostname']):
            self.assertAllowed(hasher(*tail))
        for tail in (['--cat', '/mnt/x', '/etc/passwd'], ['--cat', '/mnt/x', '../../etc/passwd'], ['--cat', '/mnt/x', 'a/../../b'], ['/mnt/x', '-x'],
                     ['--cat', '/mnt/x', 'etc/hostname', '/etc/shadow'], ['/mnt']):
            with self.subTest(tail), self.assertRaises(box.PodmanRefused):
                self.go(hasher(*tail))
        self.assertAllowed(hasher(self.top))                                          # a scratch directory this process made
        with box.isolated_registry(keep_fake=True):
            with self.assertRaises(box.PodmanRefused):
                self.go(hasher('/mnt/x'))

    def test_only_a_mount_that_succeeded_is_recorded(self):
        box.confirm_plan(box.GuardPlan(kind='mount'), 1, b'/mnt/failed\n')
        box.confirm_plan(box.GuardPlan(kind='mount'), 0, b'relative\n')
        box.confirm_plan(box.GuardPlan(kind='mount'), 0, b'')
        self.assertEqual(set(box._REGISTRY.mounts), set())
        box.confirm_plan(box.GuardPlan(kind='mount'), 0, b'/mnt/ok\n')
        self.assertEqual(set(box._REGISTRY.mounts), {'/mnt/ok'})

    def test_create_box_records_what_it_reads_back(self):
        """The read path of the box is the one the inspect of the created container named: the whole flow, through the fake Podman."""
        from tools.dashboard.tests import box_support as support
        with mock.patch.object(box, 'default_persistent', REAL_DEFAULT_PERSISTENT), support.Scratch() as s:
            s.make_repo()
            sid = '2' * 32
            support.run_dirs(s, sid)
            spec = support.mcp_spec(s, sid)
            box.create_box(spec, session=sid, node_root=s.node)
            self.assertTrue(box._REGISTRY.config_paths)
            for path in box._REGISTRY.config_paths:
                self.assertTrue(path.endswith('/config.json'))


class SessionNamesAndAnchors(Base):
    def test_a_step_source_must_be_under_what_the_guard_bound_at_import(self):
        from tools.dashboard.tests import box_support as support
        with mock.patch.object(box, 'default_persistent', REAL_DEFAULT_PERSISTENT), support.Scratch() as s:
            s.make_repo()
            sid = '1' * 32
            support.run_dirs(s, sid)
            args = box.build_run_args(support.mcp_spec(s, sid), session=sid, node_root=s.node)
            box.host_command([box.PODMAN, *args])                                    # scratch directories this process made: known sources
            with box.isolated_registry(keep_fake=True):                              # the same argv with the scratch directories not known
                with self.assertRaises(box.PodmanRefused):
                    box.host_command([box.PODMAN, *args])


class ScratchHandedToAChild(Base):
    """Run-1 fix rounds 2 and 3 (the user's decision "Allow, parent-bound"): a child process takes over the scratch directories its PARENT made and
    vouched for THAT child, and nothing else (`OC_DASHBOARD_SCRATCH`). Only `box.child_env` writes the variable, from what this process made and can still
    vouch for, and the executor writes a voucher for the child's pid right after starting it; the child, when box.py is imported, keeps an entry only if the
    name is exactly `/tmp/oc-box-(real|scratch)-*`, it is a real directory (no link) of the user, closed to others, the very directory recorded (device and
    inode), its owner marker names the child's own parent with that process's start time, and a voucher for the child's own pid holds the list's nonce.
    What fails is dropped and named by entry number and reason."""

    PY = '/usr/bin/python3'
    LANE = REPO_ROOT + '/tools/dashboard'
    NONCE = 'a1' * 16

    def made(self, *, pid=None, start=None, uid=None, prefix='oc-box-scratch-', mode=0o700, marker=True, parent_dir='/tmp'):
        """A scratch directory made by hand (not recorded anywhere), with the owner marker `make_scratch_dir` writes, as given."""
        path = tempfile.mkdtemp(prefix=prefix, dir=parent_dir)
        self.addCleanup(shutil.rmtree, path, True)
        os.chmod(path, mode)
        if marker:
            me = os.getpid()
            record = {'uid': os.getuid() if uid is None else uid, 'pid': me if pid is None else pid,
                      'start': box._start_ticks(me if pid is None else pid) if start is None else start, 'created': time.time()}
            with open(path + '/' + box.OWNER_MARKER, 'w') as stream:
                json.dump(record, stream)
        return path

    def sleeper(self):
        """Another live process of this user (a `sleep`, started through the executor), for a marker that names a process that is not the parent."""
        proc = box.start(['/usr/bin/sleep', '60'])
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        self.assertIsNotNone(box._start_ticks(proc.pid))
        return proc.pid

    def entry(self, path):
        info = os.lstat(path)
        return [path, info.st_dev, info.st_ino]

    def voucher(self, path, pid, nonce=None):
        with open(f'{path}/{box.SCRATCH_VOUCHER}{pid}', 'w') as stream:
            stream.write(self.NONCE if nonce is None else nonce)

    def payload(self, entries):
        return json.dumps({'nonce': self.NONCE, 'dirs': entries})

    def adopt(self, entries, parent=None, pid=None, vouch=True):
        """`box._adopt_scratch` of a list of entries (or of raw text), with a voucher for `pid` written in each directory that exists."""
        pid = os.getpid() if pid is None else pid
        if entries is None or isinstance(entries, str):
            return box._adopt_scratch(entries, os.getpid() if parent is None else parent, pid)
        if vouch:
            for item in entries:
                if isinstance(item, list) and item and isinstance(item[0], str) and item[0].startswith('/tmp/oc-box-') and os.path.isdir(item[0]) \
                        and not os.path.islink(item[0]):
                    self.voucher(item[0], pid)
        return box._adopt_scratch(self.payload(entries), os.getpid() if parent is None else parent, pid)

    def test_the_one_good_entry_is_taken_and_only_what_the_list_names(self):
        good = self.made()
        accepted, dropped = self.adopt([self.entry(good)])
        self.assertEqual((accepted, dropped), ({good: (os.lstat(good).st_dev, os.lstat(good).st_ino)}, []))
        self.assertEqual(self.adopt([])[0], {})
        accepted, dropped = self.adopt([self.entry(good), self.entry(self.top)])        # self.top: made by this process: the marker is the same
        self.assertEqual(set(accepted), {good, self.top})
        for entries, listed in (([self.entry(good), ['/tmp/oc-box-real-abcdefgh', 1, 2]], {good}),):
            self.assertTrue(set(self.adopt(entries)[0]) <= listed)

    def test_each_failed_check_drops_the_entry_and_names_why(self):
        good = self.made()
        other_user = self.made(uid=os.getuid() + 1)
        other = self.sleeper()
        not_parent = self.made(pid=other)                                           # made by another live process, not by the one that is the parent here
        reused = self.made(start=box._start_ticks(os.getpid()) + 1)
        no_marker = self.made(marker=False)
        open_dirs = {mode: self.made(mode=mode) for mode in (0o755, 0o750, 0o770, 0o710, 0o701, 0o707, 0o702)}
        link = '/tmp/oc-box-real-' + secrets.token_hex(6)
        os.symlink(good, link)
        self.addCleanup(os.unlink, link)
        a_file = tempfile.mktemp(prefix='oc-box-real-', dir='/tmp')
        pathlib.Path(a_file).write_text('')
        self.addCleanup(os.unlink, a_file)
        elsewhere = self.made(parent_dir=self.top, prefix='oc-box-real-')
        stranger = tempfile.mkdtemp(prefix='oc-stranger-', dir='/tmp')
        self.addCleanup(shutil.rmtree, stranger, True)
        info = os.lstat(good)
        base = os.path.basename(good)
        cases = {
            'a name that is not a scratch name': (self.entry(stranger), 'the name is not'),
            'a scratch name below another directory': (self.entry(elsewhere), 'the name is not'),
            'a path that is not normalised (..)': (['/tmp/../tmp/' + base, info.st_dev, info.st_ino], 'the name is not'),
            'a path with a doubled slash': (['/tmp//' + base, info.st_dev, info.st_ino], 'the name is not'),
            'a path with a dot': (['/tmp/./' + base, info.st_dev, info.st_ino], 'the name is not'),
            'a path with a slash at the end': (['/tmp/' + base + '/', info.st_dev, info.st_ino], 'the name is not'),
            'the directory below it': ([good + '/sub', info.st_dev, info.st_ino], 'the name is not'),
            'the home': ([HOME, os.lstat(HOME).st_dev, os.lstat(HOME).st_ino], 'the name is not'),
            'a link to a real scratch directory': ([link, info.st_dev, info.st_ino], 'it is a link'),
            'a file': (self.entry(a_file), 'it is not a directory'),
            'a path that is not there': (['/tmp/oc-box-scratch-nothere1', 1, 2], 'cannot be examined'),
            'another inode': ([good, info.st_dev, info.st_ino + 1], 'not the directory that was recorded'),
            'another device': ([good, info.st_dev + 1, info.st_ino], 'not the directory that was recorded'),
            'device and inode swapped': ([good, info.st_ino, info.st_dev], 'not the directory that was recorded'),
            'no owner marker': (self.entry(no_marker), 'no owner marker'),
            'a marker of another user': (self.entry(other_user), 'another user'),
            'a marker that names another process (not this one\'s parent)': (self.entry(not_parent), 'not this process\'s parent'),
            'a marker whose PID was reused': (self.entry(reused), 'start time differs')}
        for mode, path in open_dirs.items():
            cases[f'a directory of mode {mode:o}'] = (self.entry(path), 'open to other users')
        for label, (entry, reason) in cases.items():
            with self.subTest(label):
                accepted, dropped = self.adopt([self.entry(good), entry])
                self.assertEqual(set(accepted), {good}, dropped)                        # the good one is kept; the failed one is not, and is named
                self.assertEqual(len(dropped), 1, dropped)
                self.assertIn(reason, dropped[0][1])
                self.assertEqual(dropped[0][0], 1)                                       # named by its number in the list, not by its content
        with mock.patch.object(os, 'getuid', lambda: os.stat(good).st_uid + 1):
            accepted, dropped = self.adopt([self.entry(good)])
            self.assertEqual((accepted, [d[1] for d in dropped]), ({}, ['it is not owned by the user']))        # a directory of another user
        with mock.patch.object(os.path, 'realpath', lambda p, *a, **k: '/elsewhere' if p == '/tmp' else p):
            accepted, dropped = self.adopt([self.entry(good)])
            self.assertEqual((accepted, [d[1] for d in dropped]), ({}, ['/tmp is not a plain directory']))
        accepted, dropped = self.adopt([self.entry(good)], parent=other)                 # the same directory, judged by a child of another process
        self.assertEqual((accepted, len(dropped)), ({}, 1))
        self.assertIn('not this process\'s parent', dropped[0][1])

    def test_a_forged_or_malformed_list_adds_nothing(self):
        good = self.made()
        entry = self.entry(good)
        for text in ('', 'x', 'null', '{}', '"s"', '5', '[1]', '["a"]', '[[]]', json.dumps([entry]), json.dumps({'dirs': [entry]}),
                     json.dumps({'nonce': self.NONCE}), json.dumps({'nonce': 'x', 'dirs': [entry]}), json.dumps({'nonce': 5, 'dirs': [entry]}),
                     json.dumps({'nonce': self.NONCE.upper(), 'dirs': [entry]}), json.dumps({'nonce': self.NONCE, 'dirs': 'x'}),
                     json.dumps({'nonce': self.NONCE, 'dirs': [entry], 'more': 1}), json.dumps({'nonce': self.NONCE, 'dirs': {good: entry[1:]}})):
            with self.subTest(text[:40]):
                self.voucher(good, os.getpid())
                accepted, dropped = self.adopt(text)
                self.assertEqual(accepted, {})
                self.assertEqual([d[0] for d in dropped], [None])
        for shape in (entry[:2], entry + [0], [good, '1', 2], [good, True, True], [good, 1.0, 2.0], [5, 1, 2], {'path': good}, [good, None, None], 'text', 5, None):
            with self.subTest(str(shape)[:40]):
                accepted, dropped = self.adopt([shape])
                self.assertEqual((accepted, dropped), ({}, [(0, 'it is not [path, device, inode]')]))
        accepted, dropped = self.adopt(None)
        self.assertEqual((accepted, len(dropped)), ({}, 1))
        forged = ['/etc', HOME, '/tmp', '/', '/tmp/oc-box-real-', '/tmp/oc-box-real-abc', REPO_ROOT, '/run/user/%d/containers' % os.getuid()]
        accepted, dropped = self.adopt([[path, os.lstat(path).st_dev, os.lstat(path).st_ino] if os.path.exists(path) else [path, 1, 2] for path in forged])
        self.assertEqual(accepted, {})
        self.assertEqual(len(dropped), len(forged))

    def test_a_voucher_for_this_process_with_the_lists_nonce_is_needed_and_is_good_once(self):
        """Round 3 (R2-P3-2 b, c): the marker alone said who made a directory; the voucher says the owner started THIS process."""
        good = self.made()
        entries = [self.entry(good)]
        voucher = f'{good}/{box.SCRATCH_VOUCHER}{os.getpid()}'
        accepted, dropped = self.adopt(entries, vouch=False)                              # no voucher at all
        self.assertEqual((accepted, [d[1] for d in dropped]), ({}, ['its owner wrote no voucher for this process (it was not started by the owner through the executor)']))
        self.voucher(good, os.getpid() + 1)                                                # a voucher for another pid
        self.assertEqual(self.adopt(entries, vouch=False)[0], {})
        self.voucher(good, os.getpid(), nonce='b2' * 16)                                   # the right pid, another list's nonce
        self.assertEqual(self.adopt(entries, vouch=False)[0], {})
        self.assertFalse(os.path.exists(voucher), 'a voucher that is read is consumed, right or wrong')
        self.voucher(good, os.getpid(), nonce='')                                          # empty
        self.assertEqual(self.adopt(entries, vouch=False)[0], {})
        os.symlink(good + '/elsewhere', voucher)                                           # a link in place of the file
        pathlib.Path(good + '/elsewhere').write_text(self.NONCE)
        self.assertEqual(self.adopt(entries, vouch=False)[0], {})
        os.unlink(voucher)
        self.voucher(good, os.getpid())
        self.assertEqual(set(self.adopt(entries, vouch=False)[0]), {good})                 # the right pid and nonce: taken, and the voucher is consumed
        self.assertFalse(os.path.exists(voucher))
        self.assertEqual(self.adopt(entries, vouch=False)[0], {})                          # a second reading finds none

    def test_a_process_that_was_reparented_to_the_owner_takes_nothing_it_was_not_started_by(self):
        """Round 3 (R2-P3-2 c): the toolchain process is a child subreaper. A program it started (C, which does not import box.py) started G with the
        environment it had; C ended and G is the owner's child now. The directories the owner made have a voucher for C's pid only."""
        owner = self.sleeper()                                                             # stands for the subreaper that made the directory
        theirs = self.made(pid=owner)
        c_pid, g_pid = os.getpid() + 7001, os.getpid()
        self.voucher(theirs, c_pid)                                                        # the voucher the executor wrote for the process it started (C)
        accepted, dropped = self.adopt([self.entry(theirs)], parent=owner, pid=g_pid, vouch=False)          # G: ppid is the owner, but nobody vouched for G's pid
        self.assertEqual(accepted, {})
        self.assertIn('wrote no voucher for this process', dropped[0][1])
        self.assertEqual(set(self.adopt([self.entry(theirs)], parent=owner, pid=c_pid, vouch=False)[0]), {theirs})     # C itself (an exec keeps its pid) would have it

    def test_the_child_environment_lists_what_this_process_made_and_vouches_for_and_never_the_callers(self):
        mine = self.entry(self.top)
        env = box.child_env({'PATH': '/usr/bin:/bin', 'OC_DASHBOARD_SCRATCH': json.dumps([['/etc', 1, 2]])})
        first = json.loads(env['OC_DASHBOARD_SCRATCH'])
        self.assertEqual(first['dirs'], [mine])
        self.assertRegex(first['nonce'], r'^[0-9a-f]{32}$')
        again = json.loads(box.child_env(None)['OC_DASHBOARD_SCRATCH'])
        self.assertEqual(again['dirs'], [mine])
        self.assertNotEqual(again['nonce'], first['nonce'])                                # a nonce for every child
        with box.isolated_registry(keep_fake=True):                                       # nothing recorded: no variable, whatever the caller passed
            for given in ({'PATH': '/usr/bin:/bin'}, {'OC_DASHBOARD_SCRATCH': json.dumps([mine])}):
                self.assertNotIn('OC_DASHBOARD_SCRATCH', box.child_env(given))
            outer = box.make_scratch_dir('oc-box-real-')
            self.addCleanup(shutil.rmtree, outer, True)
            self.assertEqual([e[0] for e in json.loads(box.child_env(None)['OC_DASHBOARD_SCRATCH'])['dirs']], [outer])      # not the one of the registry it replaced
        # a recorded directory whose marker names another live process, one whose marker has this PID with another start time (a reused PID), one replaced
        # by another directory of the same name that carries the same marker, one that is gone: recorded, but not listed
        other = self.sleeper()
        foreign = box.make_scratch_dir('oc-box-real-')
        reused = box.make_scratch_dir('oc-box-real-')
        replaced = box.make_scratch_dir('oc-box-real-')
        gone = box.make_scratch_dir('oc-box-real-')
        for path in (foreign, reused, replaced, gone):
            self.addCleanup(shutil.rmtree, path, True)
        for path, record in ((foreign, {'pid': other, 'start': box._start_ticks(other)}), (reused, {'pid': os.getpid(), 'start': box._start_ticks(os.getpid()) + 1})):
            with open(path + '/' + box.OWNER_MARKER, 'w') as stream:
                json.dump({'uid': os.getuid(), 'created': time.time(), **record}, stream)
        os.rename(replaced, replaced + '.moved')
        self.addCleanup(shutil.rmtree, replaced + '.moved', True)
        os.mkdir(replaced, 0o700)
        shutil.copy(replaced + '.moved/' + box.OWNER_MARKER, replaced + '/' + box.OWNER_MARKER)          # a good marker: only device and inode differ
        shutil.rmtree(gone)
        listed = [e[0] for e in json.loads(box.child_env(None)['OC_DASHBOARD_SCRATCH'])['dirs']]
        self.assertEqual(listed, [self.top])
        self.assertEqual(sorted(box.registry_contents()['scratch']), sorted([self.top, foreign, reused, replaced, gone]))      # recorded, but not vouched for

    def test_the_list_reaches_a_child_of_an_unlatched_parent_too(self):
        """Round 3 (R2-P3-3, x01): the real-Podman run is unlatched (`OC_DASHBOARD_PODMAN=1`, no latch), and its driver children need the list; every
        stubbed test is latched, so no other test would notice a list that only a latched parent hands on."""
        mine = self.entry(self.top)
        with mock.patch.object(box, '_latch_on', lambda: False):
            env = box.child_env({'PATH': '/usr/bin:/bin'})
            self.assertEqual(json.loads(env['OC_DASHBOARD_SCRATCH'])['dirs'], [mine])
            self.assertNotIn('OC_DASHBOARD_NO_REAL_HOST', env)                              # it is the unlatched path that ran
            with mock.patch.object(box.subprocess, 'Popen') as popen:
                popen.return_value.pid = 424242
                box.start([self.PY, '-I', '-B', self.LANE + '/tests/helpers/scratch_state.py'], env={'PATH': '/usr/bin:/bin'})
                self.assertEqual(json.loads(popen.call_args.kwargs['env']['OC_DASHBOARD_SCRATCH'])['dirs'], [mine])
                self.assertTrue(os.path.exists(f'{self.top}/{box.SCRATCH_VOUCHER}424242'))

    def test_the_executor_replaces_a_list_the_caller_passes_and_vouches_for_the_pid_it_started(self):
        with mock.patch.object(box.subprocess, 'Popen') as popen:
            popen.return_value.pid = 424243
            box.start([self.PY, '-I', '-B', self.LANE + '/tests/helpers/scratch_state.py'], env={'PATH': '/usr/bin:/bin', 'OC_DASHBOARD_SCRATCH': json.dumps([['/etc', 1, 2]])})
            sent = json.loads(popen.call_args.kwargs['env']['OC_DASHBOARD_SCRATCH'])
        self.assertEqual(sent['dirs'], [self.entry(self.top)])
        voucher = f'{self.top}/{box.SCRATCH_VOUCHER}424243'
        self.assertEqual(pathlib.Path(voucher).read_text(), sent['nonce'])                              # the voucher of the pid it started, with this list's nonce
        self.assertEqual(stat.S_IMODE(os.stat(voucher).st_mode), 0o600)
        self.assertFalse(os.path.exists(f'{self.top}/{box.SCRATCH_VOUCHER}424244'))

    LANE_CHILD = None

    def lane_argv(self):
        return [self.PY, '-I', '-B', self.LANE + '/tests/helpers/scratch_state.py']

    def listed(self, *dirs):
        return {'nonce': self.NONCE, 'dirs': [self.entry(d) for d in dirs]}

    def vouchers_in(self, path):
        return sorted(n for n in os.listdir(path) if n.startswith((box.SCRATCH_VOUCHER, '.oc-box-partial-')))

    def test_a_voucher_is_written_only_for_a_python_lane_file_child(self):
        """Round 4 (R3-P3-2, probe r06): three `sleep`s left three vouchers. Only `python3 -I -B <absolute file>` imports box.py."""
        child = {box.SCRATCH_ENV: json.dumps(self.listed(self.top))}
        for words in (['/usr/bin/sleep', '0'], ['/usr/bin/grep', '-E', 'x'], [self.PY, '-I', '-B', '-c', 'pass'], [self.PY, '-I', '-c', 'pass'], [self.PY, '-B', 'x.py'],
                      [self.PY, '-I', '-B', 'relative.py'], [self.PY, '-I', '-B'], [self.PY, '-I', '-B', '--help'], ['/usr/bin/git', 'status'],
                      [self.wrapper, '/usr/bin/env', '-i', self.podman, 'ps'], ['/usr/bin/sh', '-n', '-c', 'true'], ['/usr/bin/python', '-I', '-B', '/x.py']):
            with self.subTest(words[:4]):
                self.assertEqual(box._vouch_for_child(child, 4242, words), [])
                self.assertEqual(self.vouchers_in(self.top), [])
        held = box._vouch_for_child(child, 4242, self.lane_argv())
        self.assertEqual(held, [self.entry(self.top)])
        self.assertEqual(self.vouchers_in(self.top), [f'{box.SCRATCH_VOUCHER}4242'])
        with mock.patch.object(box.subprocess, 'Popen') as popen:                         # through the executor: a sleep gets none, the helper gets one
            popen.return_value.pid = 4343
            box.start(['/usr/bin/sleep', '0'])
            self.assertFalse(os.path.exists(f'{self.top}/{box.SCRATCH_VOUCHER}4343'))
            box.start(self.lane_argv())
            self.assertTrue(os.path.exists(f'{self.top}/{box.SCRATCH_VOUCHER}4343'))

    def test_the_voucher_is_written_through_a_descriptor_of_the_recorded_directory(self):
        """Round 4 (R3-P3-2, probe r05): a directory swapped for a link, or for another directory, after the list was built is not written into."""
        victim = tempfile.mkdtemp(prefix='oc-box-real-', dir='/tmp')
        self.addCleanup(shutil.rmtree, victim, True)
        os.chmod(victim, 0o700)
        child = {box.SCRATCH_ENV: json.dumps(self.listed(self.top))}
        moved = self.top + '.moved'
        os.rename(self.top, moved)
        self.addCleanup(shutil.rmtree, moved, True)
        os.symlink(victim, self.top)                                                      # a link to a real directory now stands where it was
        self.assertEqual(box._vouch_for_child(child, 4242, self.lane_argv()), [])
        self.assertEqual(os.listdir(victim), [])
        self.assertEqual(self.vouchers_in(moved), [])
        os.unlink(self.top)
        os.mkdir(self.top, 0o700)                                                          # another directory of the same name (another inode)
        self.assertEqual(box._vouch_for_child(child, 4242, self.lane_argv()), [])
        self.assertEqual(os.listdir(self.top), [])
        shutil.rmtree(self.top)
        os.rename(moved, self.top)                                                         # the recorded directory is back: written
        self.assertEqual(len(box._vouch_for_child(child, 4242, self.lane_argv())), 1)
        for bad in ('/etc', HOME, '/tmp', REPO_ROOT, '/tmp/../tmp/' + os.path.basename(self.top), '/tmp//' + os.path.basename(self.top)):
            info = os.lstat(bad) if os.path.exists(bad) else None
            entry = [bad, info.st_dev if info else 1, info.st_ino if info else 2]
            before = sorted(os.listdir(bad)) if os.path.isdir(bad) else None
            self.assertEqual(box._vouch_for_child({box.SCRATCH_ENV: json.dumps({'nonce': self.NONCE, 'dirs': [entry]})}, 4242, self.lane_argv()), [])
            self.assertEqual(sorted(os.listdir(bad)) if os.path.isdir(bad) else None, before, bad)

    def test_vouchers_come_out_when_the_child_is_waited_on_and_leftovers_of_dead_processes_are_swept(self):
        """Round 4 (R3-P3-2, probe r06): nothing removed the vouchers of children that never read one."""
        voucher = f'{self.top}/{box.SCRATCH_VOUCHER}4545'

        def started(**configuration):
            with mock.patch.object(box.subprocess, 'Popen') as popen:
                popen.return_value = mock.Mock(pid=4545, **configuration)        # a fresh process object for each start: box.start wraps its wait and poll
                return box.start(self.lane_argv())
        proc = started(poll=mock.Mock(side_effect=[None, 0]))
        self.assertTrue(os.path.exists(voucher))
        self.assertIsNone(proc.poll())                                                 # still running: the voucher stays
        self.assertTrue(os.path.exists(voucher))
        self.assertEqual(proc.poll(), 0)                                               # done: it goes
        self.assertFalse(os.path.exists(voucher))
        proc = started(wait=mock.Mock(return_value=0))
        self.assertTrue(os.path.exists(voucher))
        self.assertEqual(proc.wait(), 0)
        self.assertFalse(os.path.exists(voucher))
        proc = started(wait=mock.Mock(side_effect=subprocess.TimeoutExpired('x', 1)))
        with self.assertRaises(subprocess.TimeoutExpired):
            proc.wait(timeout=1)                                                       # a timeout: the child still runs, the voucher stays
        self.assertTrue(os.path.exists(voucher))
        self.assertEqual(self.vouchers_in(self.top), [f'{box.SCRATCH_VOUCHER}4545'])
        os.unlink(voucher)
        dead = ['.oc-box-child-99999999', '.oc-box-partial-99999998']
        live = [f'{box.SCRATCH_VOUCHER}{os.getpid()}']
        for name in dead + live + ['.oc-box-child-x', 'ordinary']:
            pathlib.Path(f'{self.top}/{name}').write_text('x')
        box._vouch_for_child({box.SCRATCH_ENV: json.dumps(self.listed(self.top))}, 4646, self.lane_argv())
        left = os.listdir(self.top)
        for name in dead:
            self.assertNotIn(name, left)
        for name in live + ['.oc-box-child-x', 'ordinary', f'{box.SCRATCH_VOUCHER}4646']:
            self.assertIn(name, left)

    def test_a_voucher_that_cannot_be_completed_leaves_nothing_half_written(self):
        os.mkdir(f'{self.top}/{box.SCRATCH_VOUCHER}4747')                                  # the name the rename must replace is a directory
        held = box._vouch_for_child({box.SCRATCH_ENV: json.dumps(self.listed(self.top))}, 4747, self.lane_argv())
        self.assertEqual(held, [])
        self.assertEqual(self.vouchers_in(self.top), [f'{box.SCRATCH_VOUCHER}4747'])        # only the directory that was there: no `.oc-box-partial-4747`

    def test_the_wait_for_vouchers_is_one_deadline_for_the_whole_list_and_a_late_voucher_is_waited_for(self):
        """Round 4 (R3-P3-2 probe r07 and y09): three entries without a voucher cost the patience once; a voucher that comes a little later is accepted."""
        dirs = [self.made() for _ in range(3)]
        text = json.dumps(self.listed(*dirs) | {'nonce': self.NONCE})
        started = time.monotonic()
        accepted, dropped = box._adopt_scratch(text, os.getpid(), os.getpid(), 0.5)
        elapsed = time.monotonic() - started
        self.assertEqual((accepted, len(dropped)), ({}, 3))
        self.assertTrue(0.4 <= elapsed < 1.0, elapsed)                                     # not 3 x 0.5
        late = dirs[0]

        def write_later():
            time.sleep(0.3)
            self.voucher(late, os.getpid())
        thread = threading.Thread(target=write_later)
        thread.start()
        accepted, dropped = box._adopt_scratch(self.payload([self.entry(late)]), os.getpid(), os.getpid(), 3.0)
        thread.join()
        self.assertEqual((set(accepted), dropped), ({late}, []))
        accepted, dropped = box._adopt_scratch(self.payload([self.entry(late)]), os.getpid(), os.getpid(), 0.0)             # a patience of nothing: none (consumed, and none yet)
        self.assertEqual(accepted, {})

    def test_the_import_time_read_waits_for_a_late_voucher(self):
        """y09: the patience the import uses is a real wait (the parent writes the voucher after Popen returns, which can be after the child began)."""
        import io
        other = self.sleeper()
        mine = self.made(pid=other)

        def write_later():
            time.sleep(0.3)
            self.voucher(mine, os.getpid())
        thread = threading.Thread(target=write_later)
        thread.start()
        with box.isolated_registry():
            with mock.patch.dict(os.environ, {'OC_DASHBOARD_SCRATCH': self.payload([self.entry(mine)])}), mock.patch.object(os, 'getppid', lambda: other), \
                    contextlib.redirect_stderr(io.StringIO()):
                dropped = box._inherit_scratch()
            self.assertEqual((dropped, set(box.registry_contents()['scratch'])), ((), {mine}))
        thread.join()

    def test_the_voucher_must_be_exactly_the_nonce(self):
        """y06: a voucher with anything after the nonce is not the voucher."""
        good = self.made()
        entries = [self.entry(good)]
        for content in (self.NONCE + 'x', self.NONCE + '\n', self.NONCE + self.NONCE, self.NONCE[:-1], ' ' + self.NONCE, self.NONCE.upper(), ''):
            self.voucher(good, os.getpid(), nonce=content)
            accepted, dropped = self.adopt(entries, vouch=False)
            self.assertEqual((accepted, len(dropped)), ({}, 1), repr(content))
        self.voucher(good, os.getpid())
        self.assertEqual(set(self.adopt(entries, vouch=False)[0]), {good})

    def test_a_list_in_the_environment_that_this_executor_did_not_write_is_judged_like_any_other_and_adds_nothing(self):
        """The import-time read, in this process: its parent is not the process whose marker the directories carry, so nothing is taken over (and
        every entry is named on stderr, by number); a directory whose marker names this process's parent and that holds a voucher for this pid is."""
        import io
        mine = self.made()                                                           # marker: this process, which is not this process's parent
        other = self.sleeper()
        child_of_parent = self.made(pid=other)                                       # marker: the process that is made this process's parent below
        self.voucher(child_of_parent, os.getpid())
        self.voucher(mine, os.getpid())
        self.voucher(self.top, os.getpid())
        for entries, expected in (([self.entry(mine), self.entry(self.top)], set()), ([self.entry(child_of_parent)], {child_of_parent})):
            with box.isolated_registry():
                with mock.patch.dict(os.environ, {'OC_DASHBOARD_SCRATCH': self.payload(entries)}), mock.patch.object(os, 'getppid', lambda: other), \
                        mock.patch.object(box, 'SCRATCH_VOUCHER_PATIENCE', 0.0), contextlib.redirect_stderr(io.StringIO()) as err:
                    dropped = box._inherit_scratch()
                self.assertEqual(set(box.registry_contents()['scratch']), expected)
                self.assertEqual(len(dropped), 2 if not expected else 0)
                self.assertEqual(err.getvalue().count('is not taken over'), len(dropped))
        with box.isolated_registry():
            with mock.patch.dict(os.environ, clear=False):
                os.environ.pop('OC_DASHBOARD_SCRATCH', None)
                self.assertEqual(box._inherit_scratch(), ())
            self.assertEqual(box.registry_contents()['scratch'], frozenset())

    def test_what_is_printed_for_a_dropped_entry_is_its_number_and_a_fixed_reason_and_never_the_variable(self):
        """Round 3 (R2-P3-2 d): the earlier text echoed up to 100 characters of whatever the variable held."""
        import io
        secret = 'token=abcdef0123456789'
        text = json.dumps({'nonce': self.NONCE, 'dirs': [[secret, 1], [f'/tmp/oc-box-real-{secret}', 1, 2], [secret, 1, 2], 5, secret]})
        for variable in (text, secret, json.dumps({'nonce': secret, 'dirs': []}), json.dumps([secret])):
            with box.isolated_registry():
                with mock.patch.dict(os.environ, {'OC_DASHBOARD_SCRATCH': variable}), mock.patch.object(box, 'SCRATCH_VOUCHER_PATIENCE', 0.0), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    dropped = box._inherit_scratch()
                self.assertTrue(dropped)
                printed = err.getvalue()
                self.assertNotIn('abcdef', printed)
                self.assertNotIn('token', printed)
                self.assertNotIn('oc-box-real-token', printed)
                self.assertEqual(printed.count('\n'), len(dropped))
                for line in printed.splitlines():
                    self.assertRegex(line, r'^box\.py: scratch (list|entry [0-9]+) from the parent is not taken over: [^=]+$')
        self.assertEqual([d[0] for d in dropped], [None])
        with box.isolated_registry():
            with mock.patch.dict(os.environ, {'OC_DASHBOARD_SCRATCH': text}), mock.patch.object(box, 'SCRATCH_VOUCHER_PATIENCE', 0.0), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual([d[0] for d in box._inherit_scratch()], [0, 1, 2, 3, 4])

    def run_state(self, env=None):
        done = box.run_program([self.PY, '-I', '-B', self.LANE + '/tests/helpers/scratch_state.py'], env=env or {'PATH': '/usr/bin:/bin'},
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout), done.stderr

    def test_the_real_child_takes_over_what_its_parent_made_and_nothing_else(self):
        outer = self.made()                                                           # made by hand: this process's registry does not hold it
        with box.isolated_registry(keep_fake=True):
            made_here = box.make_scratch_dir('oc-box-real-')
            self.addCleanup(shutil.rmtree, made_here, True)
            state, err = self.run_state()
            self.assertEqual(state['scratch'], [made_here])                           # only the registry in force; not self.top of the registry it replaced
            self.assertEqual(state['dropped'], [])
            self.assertEqual(err, '')
            self.assertEqual([n for n in os.listdir(made_here) if n.startswith(box.SCRATCH_VOUCHER)], [])      # the child consumed its voucher
        state, err = self.run_state()
        self.assertEqual(state['scratch'], [self.top])
        self.assertNotIn(outer, state['scratch'])

    def test_a_directory_replaced_after_it_was_recorded_never_reaches_the_child(self):
        moved = self.top + '.moved'
        os.rename(self.top, moved)
        os.mkdir(self.top, 0o700)
        self.addCleanup(shutil.rmtree, moved, True)
        state, err = self.run_state()
        self.assertEqual(state['scratch'], [])                                        # the parent could not vouch for it any more: it was not even listed
        self.assertEqual(state['dropped'], [])


class StopFlags(Base):
    """R2F-P3-1: every box carries `--stop-signal=SIGTERM` and `--stop-timeout=10` (box.FIXED_FLAGS), so the annotations Podman derives from them do not depend on the
    operator's containers.conf. The host runner takes exactly those two flags, with exactly those values, on `run` and `create`, and nothing broader."""

    def argv(self, name, *flags):
        return ['run', '--rm', '--pull=never', '--cap-drop=all', '--network=none', *flags, '--name', box.probe_name(name), IMAGE_ID, '/bin/true']

    def test_the_fixed_flags_carry_both_and_the_host_runner_accepts_them(self):
        self.assertIn('--stop-signal=SIGTERM', box.FIXED_FLAGS)
        self.assertIn('--stop-timeout=10', box.FIXED_FLAGS)
        self.assertAllowed(['run', *box.FIXED_FLAGS, box.NETWORK_NONE, '--name', box.probe_name('stopok'), IMAGE_ID, '/bin/true'])
        self.assertAllowed(['create', *box.FIXED_FLAGS, box.NETWORK_NONE, '--name', box.probe_name('stopcr'), IMAGE_ID, '/bin/true'])
        self.assertAllowed(self.argv('stopa', '--stop-signal=SIGTERM', '--stop-timeout=10'))
        self.assertAllowed(self.argv('stopb', '--stop-signal', 'SIGTERM', '--stop-timeout', '10'))

    def test_no_other_signal_timeout_or_spelling_is_accepted(self):
        for flags in (['--stop-timeout=11'], ['--stop-timeout=0'], ['--stop-timeout=-1'], ['--stop-timeout=10 '], ['--stop-timeout=010'], ['--stop-timeout='],
                      ['--stop-timeout', '30'], ['--stop-timeout=10', '--stop-timeout=30'], ['--stop-signal=SIGKILL'], ['--stop-signal=9'], ['--stop-signal=15'],
                      ['--stop-signal=TERM'], ['--stop-signal=sigterm'], ['--stop-signal='], ['--stop-signal', 'SIGKILL'], ['--stop-signal=SIGTERM', '--stop-signal=SIGKILL'],
                      ['--stop-signal=SIGTERM ']):
            self.assertRefused(self.argv('stopbad', *flags))
            self.assertRefused(['create', *flags, '--pull=never', '--cap-drop=all', '--name', box.probe_name('stopbc'), IMAGE_ID, '/bin/true'])

    def test_a_flag_that_is_no_stop_flag_is_still_not_on_the_list(self):
        for flags in (['--stop-sig=SIGTERM'], ['--stop-timeouts=10'], ['--stop-signal-x=SIGTERM'], ['--time=10'], ['-t', '10']):
            self.assertRefused(self.argv('stopnon', *flags))


class PrivateBox:
    """box.py compiled a second time under its own file name, in a namespace of its own, with `sys.addaudithook` captured instead of installed.

    The audit hook's judges are not seen by a line tracer while the interpreter runs them as a hook (tracing is off for the duration of a hook), and the copy
    gets the hook as a plain function: the tests below call it with the events that the tests of `AuditHook` raise through `sys.audit`, and ask for
    the same outcomes. Nothing here installs a second hook, replaces anything in `box`, or changes what the real hook decides: the copy has a
    registry, window and anchors of its own, and its start anchor is a function of these tests."""

    def __init__(self, **trusted):
        path = box.__file__
        with open(path, 'rb') as stream:
            code = compile(stream.read(), path, 'exec')
        self.namespace = {'__name__': box.__name__, '__file__': path}         # the package name: a copy under another name is refused by the module's own check
        hooks = []
        with mock.patch.object(sys, 'addaudithook', hooks.append):
            exec(code, self.namespace)
        if len(hooks) != 1:
            raise RuntimeError("box.py installs exactly one audit hook")
        self.hook = hooks[0]
        self.refused = self.namespace['PodmanRefused']
        self.seen = self.namespace["_REGISTRY"]
        if trusted:                                                            # anchors that the copy binds from the account's own directories, bound to scratch ones instead
            self.namespace["_TRUSTED"] = types.MappingProxyType({**self.namespace["_TRUSTED"], **trusted})

    def arm(self, function):
        self.namespace['_ARM'](function.__code__)

    def window(self, mode, words, env, cwd=None):
        return self.namespace['_ENTER'](mode, words, env, cwd)


# a function whose code stands in for box.start's (or the supervisor's execute's), and one that does not
def executor_frame(hook, event, arguments):
    return hook(event, arguments)


def other_frame(hook, event, arguments):
    return hook(event, arguments)


# the frames of the standard library's subprocess module that the judge steps over, and of ctypes (its own package directory)
_THROUGH = {}
exec(compile("def through(hook, event, arguments):\n    return hook(event, arguments)\n\n\nclass Popen:\n    hook = arguments = None\n    outcome = []\n\n    def __init__(self, *args, **kwargs):\n        Popen.outcome.append(through(Popen.hook, 'subprocess.Popen', Popen.arguments))\n        raise OSError('stop after the judged event')\n", subprocess.__file__, "exec"), _THROUGH)
_CTYPES_FRAME = {}
exec(compile("def inside(hook, event, arguments):\n    return hook(event, arguments)\n\n\nclass Library:\n    hook = None\n    seen = []\n\n    def prctl(self, *arguments):\n        Library.seen.append(Library.hook('ctypes.call_function', ('prctl', arguments)))\n        return 0\n", "/usr/lib/python3/ctypes/__init__.py", "exec"), _CTYPES_FRAME)


def through_subprocess(hook, event, arguments):
    return _THROUGH['through'](hook, event, arguments)


class AuditHookBodies(unittest.TestCase):
    """The same outcomes as `AuditHook`, asked of a private copy of the hook that is called as a function (see PrivateBox), so that the
    judges' own lines run as ordinary calls."""

    OUTSIDE = 'outside the executor'

    def release(self):
        """The frames the tests call the hook from hold the copy's hook between tests; they let go of it here, so the copy and its namespace are collected."""
        for holder in (_THROUGH["Popen"], _CTYPES_FRAME["Library"]):
            holder.hook = None
        _THROUGH["Popen"].arguments = None
        del _THROUGH["Popen"].outcome[:]
        del _CTYPES_FRAME["Library"].seen[:]

    def setUp(self):
        self.copy = PrivateBox()
        self.addCleanup(self.release)
        self.addCleanup(self.copy.namespace['_REGISTRY'].scratch.clear)

    def scratch(self):
        top = self.copy.namespace['make_scratch_dir']('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, top, True)
        return top

    def refused(self, event, arguments, pattern=OUTSIDE, caller=other_frame):
        with self.assertRaisesRegex(self.copy.refused, pattern):
            caller(self.copy.hook, event, arguments)

    # -- what is judged at all
    def test_the_copy_is_a_second_executor_not_the_real_one(self):
        self.assertIsNot(self.copy.namespace['_REGISTRY'], box._REGISTRY)
        self.assertIsNot(self.copy.refused, box.PodmanRefused)
        self.assertEqual(self.copy.namespace['START_EVENTS'], box.START_EVENTS)

    def test_an_event_that_starts_nothing_is_left_alone(self):
        for event, arguments in (('open', ('/etc/hostname', 'r', 0)), ('os.chdir', ('/',)), ('socket.bind', (None, ('127.0.0.1', 0))), ('import', ('x',))):
            with self.subTest(event):
                self.assertIsNone(other_frame(self.copy.hook, event, arguments))

    def test_every_process_start_event_is_refused_outside_the_executor(self):
        for event, args in (('subprocess.Popen', ('/usr/bin/sleep', ['sleep', '0'], None, None)), ('os.system', ('sleep 0',)),
                            ('os.exec', ('/usr/bin/sleep', ['sleep', '0'], None)), ('os.posix_spawn', ('/usr/bin/sleep', ['sleep', '0'], None)),
                            ('os.spawn', (0, '/usr/bin/sleep', ['sleep', '0'], None)), ('os.fork', ()), ('os.forkpty', ()), ('pty.spawn', (['sleep'],)),
                            ('pty.fork', ()), ('os.popen', ('sleep 0',)), ('os.startfile', ('x',)),
                            ('_posixsubprocess.fork_exec', ([b'sleep'], [b'/usr/bin/sleep'], True, (), None, None))):
            with self.subTest(event):
                self.refused(event, args)
                self.refused(event, args, caller=through_subprocess)               # the standard library's frames are stepped over: what is below them is another function of these tests
        for event in ('ctypes.dlopen', 'ctypes.dlsym', 'ctypes.call_function', 'ctypes.cdata'):
            with self.subTest(event):
                self.refused(event, ('libc.so.6',))

    def test_the_refusal_names_the_event_and_the_one_way_to_start(self):
        with self.assertRaises(self.copy.refused) as raised:
            other_frame(self.copy.hook, 'os.system', ('sleep 0',))
        self.assertEqual(str(raised.exception), "refused: Podman guard: os.system outside the executor: a process starts only through box.start (box.py's audit hook)")
        self.assertEqual(raised.exception.code, 1)

    # -- the executor's own frame, inside a window
    def test_the_start_window_lets_the_judged_start_through_and_nothing_else(self):
        words, env = ['/usr/bin/sleep', '0'], {'PATH': '/usr/bin:/bin'}
        self.copy.arm(executor_frame)
        popen = ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, env)
        with self.copy.window('start', words, env):
            self.assertIsNone(executor_frame(self.copy.hook, 'subprocess.Popen', popen))
            self.assertIsNone(executor_frame(self.copy.hook, 'os.posix_spawn', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], env)))       # after the judged Popen
            self.refused('subprocess.Popen', popen)                                                   # not the executor's frame
        self.refused('subprocess.Popen', popen, caller=executor_frame)                                # no window any more

    def test_a_subprocess_frame_is_stepped_over_to_the_executor_below_it(self):
        env = {"PATH": "/usr/bin:/bin"}
        popen = ("/usr/bin/sleep", ["/usr/bin/sleep", "0"], None, env)
        self.copy.arm(through_subprocess)                                      # the anchor is the function that calls the library frame, not the library frame
        with self.copy.window("start", ["/usr/bin/sleep", "0"], env):
            self.assertIsNone(through_subprocess(self.copy.hook, "subprocess.Popen", popen))
            self.refused("subprocess.Popen", popen, caller=executor_frame)            # another function is not the anchor

    def test_a_window_alone_is_not_enough_without_the_judged_popen_first(self):
        env = {'PATH': '/usr/bin:/bin'}
        self.copy.arm(executor_frame)
        with self.copy.window('start', ['/usr/bin/sleep', '0'], env):
            with self.assertRaisesRegex(self.copy.refused, 'without the judged Popen before it'):
                executor_frame(self.copy.hook, 'os.system', ('sleep 0',))
            with self.assertRaisesRegex(self.copy.refused, 'without the judged Popen before it'):
                executor_frame(self.copy.hook, 'os.fork', ())

    def test_the_window_admits_exactly_the_judged_argv_environment_and_directory(self):
        base = {'PATH': '/usr/bin:/bin'}
        words = ['/usr/bin/sleep', '0']
        self.copy.arm(executor_frame)

        class Dict(dict):
            pass

        class Equal:
            def __eq__(self, other):
                return other == '/usr/bin/sleep'
        for label, args, event_env, cwd, event_cwd in (
                ('another program', ('/usr/bin/sh', ['/usr/bin/sh', '0'], None, base), None, None, None),
                ('another executable word', ('/usr/bin/sh', ['/usr/bin/sleep', '0'], None, base), None, None, None),
                ('one more word', ('/usr/bin/sleep', ['/usr/bin/sleep', '0', 'x'], None, base), None, None, None),
                ('another second word', ('/usr/bin/sleep', ['/usr/bin/sleep', '1'], None, base), None, None, None),
                ('an equal environment that is another object', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, dict(base)), None, None, None),
                ('another directory', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], '/var', base), None, '/tmp', '/var'),
                ('a directory where none was judged', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], '/var', base), None, None, '/var'),
                ('no directory where one was judged', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, base), None, '/tmp', None)):
            with self.subTest(label), self.copy.window('start', words, base, cwd):
                with self.assertRaisesRegex(self.copy.refused, 'judged ones'):
                    executor_frame(self.copy.hook, 'subprocess.Popen', args)
        # the directory is compared as a path, whatever its type; an event without one is the judged one when none was
        with self.copy.window('start', words, base, pathlib.Path('/tmp')):
            self.assertIsNone(executor_frame(self.copy.hook, 'subprocess.Popen', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], '/tmp', base)))
        with self.copy.window('start', words, base):
            self.assertIsNone(executor_frame(self.copy.hook, 'subprocess.Popen', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, base)))
        # an environment that is not a plain dict, one changed after the window opened, an argument that merely compares equal to a word
        changing = dict(base)
        with self.copy.window('start', words, changing):
            changing['INJECTED'] = 'x'
            with self.assertRaisesRegex(self.copy.refused, 'contents are not the ones'):
                executor_frame(self.copy.hook, 'subprocess.Popen', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, changing))
        subclassed = Dict(base)
        with self.copy.window('start', words, subclassed):
            with self.assertRaisesRegex(self.copy.refused, 'contents are not the ones'):
                executor_frame(self.copy.hook, 'subprocess.Popen', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, subclassed))
        with self.copy.window('start', words, base):
            with self.assertRaisesRegex(self.copy.refused, 'contents are not the ones'):
                executor_frame(self.copy.hook, 'subprocess.Popen', ('/usr/bin/sleep', [Equal(), '0'], None, base))

    def test_a_str_or_bytes_subclass_is_refused_in_the_argv_the_environment_and_a_dict(self):
        class Word(str):
            pass

        class Raw(bytes):
            pass
        base = {'PATH': '/usr/bin:/bin'}
        self.copy.arm(executor_frame)
        with self.copy.window('start', ['/usr/bin/sleep', '0'], base):
            for label, arguments in (('a word', ('/usr/bin/sleep', [Word('/usr/bin/sleep'), '0'], None, base)),
                                     ('a bytes word', ('/usr/bin/sleep', ['/usr/bin/sleep', Raw(b'0')], None, base)),
                                     ('an environment name', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, {Word('PATH'): '/usr/bin:/bin'})),
                                     ('an environment value', ('/usr/bin/sleep', ['/usr/bin/sleep', '0'], None, {'PATH': Word('/usr/bin:/bin')})),
                                     ('a tuple item', ('/usr/bin/sleep', (('A', Word('b')),), None, base)),
                                     ('the executable', (Word('/usr/bin/sleep'), ['/usr/bin/sleep', '0'], None, base))):
                with self.subTest(label), self.assertRaisesRegex(self.copy.refused, 'str or bytes subclass'):
                    executor_frame(self.copy.hook, 'subprocess.Popen', arguments)
            with self.assertRaisesRegex(self.copy.refused, 'str or bytes subclass'):
                executor_frame(self.copy.hook, 'os.posix_spawn', ('/usr/bin/sleep', [Word('x')], base))

    def test_the_supervised_window_is_the_supervisors_execute_by_code_identity(self):
        from tools.dashboard import supervisor
        env = {"PATH": "/usr/bin:/bin"}
        popen = ("/usr/bin/sleep", ["/usr/bin/sleep", "0"], None, env)
        self.copy.arm(executor_frame)                                          # the start anchor is not the supervisor's
        library = _THROUGH["Popen"]
        library.hook, library.arguments = self.copy.hook, popen
        del library.outcome[:]

        class Library:
            """The supervisor's own `subprocess` name: a Popen of the library's own file, which raises the event the real one does and starts nothing."""
            Popen = library
            DEVNULL, STDOUT = subprocess.DEVNULL, subprocess.STDOUT
        with self.copy.window("supervised", ["/usr/bin/sleep", "0"], env), mock.patch.object(supervisor, "subprocess", Library):
            with self.assertRaisesRegex(OSError, "stop after the judged event"), open(os.devnull, "w") as log:
                supervisor.Supervisor().execute(["/usr/bin/sleep", "0"], cwd=None, env=env, log=log, timeout=1)
        self.assertEqual(library.outcome, [None])                              # let through: the frame below the library's is `execute`'s own code
        with self.copy.window("supervised", ["/usr/bin/sleep", "0"], env):
            self.refused("subprocess.Popen", popen, caller=through_subprocess)    # a function of these tests is not the supervisor's
            self.refused("os.system", ("sleep 0",), caller=executor_frame)
        del library.outcome[:]
        with self.copy.window("start", ["/usr/bin/sleep", "0"], env), mock.patch.object(supervisor, "subprocess", Library):
            with self.assertRaisesRegex(self.copy.refused, self.OUTSIDE), open(os.devnull, "w") as log:
                supervisor.Supervisor().execute(["/usr/bin/sleep", "0"], cwd=None, env=env, log=log, timeout=1)       # in a start window the supervisor's code is not the anchor
        self.assertEqual(library.outcome, [])

    # -- ctypes
    def test_ctypes_is_allowed_from_the_supervisors_prctl_code_object_and_from_nothing_else(self):
        import types as types_module
        from tools.dashboard import supervisor
        inside = _CTYPES_FRAME["inside"]
        library = _CTYPES_FRAME["Library"]
        library.hook = hook = self.copy.hook
        seen = library.seen
        del seen[:]
        stub = types_module.SimpleNamespace(CDLL=lambda *a, **k: library(), get_errno=lambda: 0)
        prctl = types_module.FunctionType(supervisor.prctl.__code__, {'ctypes': stub, 'os': os})        # the same code object as the supervisor's own function
        prctl(supervisor.PR_GET_CHILD_SUBREAPER, 0)
        self.assertEqual(seen, [None])
        namespace = {'ctypes': stub, 'os': os}
        exec(compile('def prctl(a, b):\n    return ctypes.CDLL(None).prctl(a, b)\n', supervisor.__file__, 'exec'), namespace)
        with self.assertRaisesRegex(self.copy.refused, self.OUTSIDE):
            namespace['prctl'](0, 0)                                           # a function of that name in that file is not its code object
        self.assertEqual(seen, [None])
        with self.assertRaisesRegex(self.copy.refused, self.OUTSIDE):
            inside(hook, 'ctypes.dlopen', ('libc.so.6',))                      # a ctypes frame with these tests' own function below

    # -- UNIX sockets
    def socket_event(self, address, event='socket.connect', *, arguments=None):
        return other_frame(self.copy.hook, event, (object(), address) if arguments is None else arguments)

    def test_a_socket_event_with_no_address_or_an_ip_address_is_not_judged(self):
        self.assertIsNone(self.socket_event(None))
        self.assertIsNone(self.socket_event(('127.0.0.1', 80)))
        self.assertIsNone(self.socket_event(None, arguments=()))
        self.assertIsNone(self.socket_event(None, arguments=(object(),)))

    def test_a_unix_address_outside_a_scratch_directory_is_refused(self):
        why = 'to a UNIX socket outside a scratch directory of this process'
        top = self.scratch()
        for event in sorted(self.copy.namespace['SOCKET_EVENTS']):
            for address, reason in (('/run/user/1000/podman/podman.sock', 'is not under'), (b'/var/run/docker.sock', 'is not under'), ('relative.sock', 'normalised absolute'),
                                    ('', 'abstract, empty or unreadable'), (b'', 'abstract, empty or unreadable'), ('\0abstract', 'abstract, empty or unreadable'),
                                    (b'\0dbus', 'abstract, empty or unreadable'), (3, 'neither a plain str'), (bytearray(b'/tmp/x'), 'neither a plain str'),
                                    (pathlib.Path(top + '/s'), 'neither a plain str'), ('/tmp/oc-box-scratch-zzzzzz/s', 'not below a scratch directory this process made')):
                with self.subTest(event=event, address=address), self.assertRaisesRegex(self.copy.refused, why + '.*' + reason):
                    self.socket_event(address, event)

    def test_a_str_or_bytes_subclass_address_is_refused(self):
        class Path(str):
            pass

        class Raw(bytes):
            pass
        top = self.scratch()
        for address in (Path(top + '/s'), Raw(top.encode() + b'/s')):
            with self.subTest(address), self.assertRaisesRegex(self.copy.refused, 'neither a plain str'):
                self.socket_event(address)

    def test_an_address_below_a_scratch_directory_of_this_process_is_let_through(self):
        top = self.scratch()
        self.assertIsNone(self.socket_event(top + '/missing.sock'))             # nothing there: the connection itself fails
        self.assertIsNone(self.socket_event((top + '/missing.sock').encode()))
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(top + '/s.sock')
        self.assertIsNone(self.socket_event(top + '/s.sock', 'socket.sendto'))
        self.assertIsNone(self.socket_event(top + '/s.sock', 'socket.sendmsg'))

    def test_a_hard_link_into_scratch_can_stand_for_a_socket_elsewhere_and_is_refused(self):
        top = self.scratch()
        pathlib.Path(top + '/file').write_text('x')
        os.link(top + '/file', top + '/linked')
        with self.assertRaisesRegex(self.copy.refused, 'its target has 2 links'):
            self.socket_event(top + '/linked')
        with self.assertRaisesRegex(self.copy.refused, 'its target has 2 links'):
            self.socket_event(top + '/file')

    def test_a_link_a_foreign_directory_and_an_unexaminable_path_are_refused(self):
        top = self.scratch()
        os.symlink('/run', top + '/via')
        with self.assertRaisesRegex(self.copy.refused, 'has a link in it'):
            self.socket_event(top + '/via/podman.sock')
        pathlib.Path(top + '/plain').write_text('x')
        with self.assertRaisesRegex(self.copy.refused, 'cannot be examined'):
            self.socket_event(top + '/plain/below.sock')                       # ENOTDIR: the scratch walk cannot look below a file
        real = os.lstat
        target = top + '/plain'
        calls = []

        def lstat(path, *args, **kwargs):
            if path == target:
                calls.append(path)
                if len(calls) > 1:                                             # the walk looked at it once; the judge's own look is the second
                    raise PermissionError(13, 'denied')
            return real(path, *args, **kwargs)
        with mock.patch.object(os, 'lstat', lstat), self.assertRaisesRegex(self.copy.refused, r'plain cannot be examined \(PermissionError\)'):
            self.socket_event(target)

    def test_the_judge_waits_when_the_module_is_not_yet_defined(self):
        """The hook is installed in the middle of the module's own import: until `_TRUSTED` and the path walk exist nothing is judged."""
        namespace = self.copy.namespace
        trusted = namespace.pop('_TRUSTED')
        try:
            self.assertIsNone(self.socket_event('/run/user/1000/podman/podman.sock'))
        finally:
            namespace['_TRUSTED'] = trusted
        walk = namespace.pop('checked_scratch_path')
        try:
            self.assertIsNone(self.socket_event('/run/user/1000/podman/podman.sock'))
        finally:
            namespace['checked_scratch_path'] = walk
        with self.assertRaises(self.copy.refused):
            self.socket_event('/run/user/1000/podman/podman.sock')

    def test_without_the_kill_switch_no_socket_is_judged(self):
        namespace = self.copy.namespace
        trusted = namespace['_TRUSTED']
        namespace['_TRUSTED'] = types.MappingProxyType({**trusted, 'latch': False})
        try:
            self.assertIsNone(self.socket_event('/run/user/1000/podman/podman.sock'))
            self.assertIsNone(self.socket_event(3))
        finally:
            namespace['_TRUSTED'] = trusted


class PrivateGuardFunctions(Base):
    """Branches of the guard's own helpers that the public entry points reach only for values the product never passes (an object that is no container name, a directory that is
    another user's, a file that is a pipe). Each is asked of the function itself, in the registry of the test."""

    def test_a_container_that_is_not_a_name_or_an_id_and_an_image_that_is_not_an_id_are_not_recorded(self):
        for ref in (5, None, 'not-ours', 'g' * 64, ('x',)):
            with self.subTest(ref), self.assertRaisesRegex(box.PodmanRefused, 'neither one of this lane.s container names nor a 64-hex'):
                box._record_container(ref)
        for ident in (5, None, 'zz', 'a' * 63, 'A' * 64):
            with self.subTest(ident), self.assertRaisesRegex(box.PodmanRefused, 'is not an image ID'):
                box._record_image(ident)
        self.assertEqual(box.registry_contents()['images'], frozenset())

    def test_an_owner_marker_that_is_not_a_regular_file_is_no_marker(self):
        os.unlink(os.path.join(self.top, box.OWNER_MARKER))
        os.mkfifo(os.path.join(self.top, box.OWNER_MARKER))
        self.assertIsNone(box._read_owner_marker(self.top))

    def test_a_voucher_in_a_directory_that_is_not_the_recorded_one_is_none(self):
        self.assertFalse(box._scratch_vouched('/tmp/not-a-scratch-directory', 1, 2, os.getpid(), 'a' * 32, 0))
        voucher = os.path.join(self.top, box.SCRATCH_VOUCHER + str(os.getpid()))
        pathlib.Path(voucher).write_text("n")
        info = os.lstat(self.top)
        box._remove_vouchers([["/tmp/not-a-scratch-directory", 1, 2], [self.top, info.st_dev, info.st_ino]], os.getpid())          # the entry that is not the recorded directory is skipped, the next one is cleaned
        self.assertFalse(os.path.exists(voucher))
    def test_a_scratch_top_that_is_another_users_is_refused(self):
        with mock.patch.object(os, 'getuid', lambda: os.geteuid() + 1), self.assertRaisesRegex(box.PodmanRefused, 'is not owned by the user'):
            box.checked_scratch_path(self.top)

    def test_only_a_plain_tmp_is_scratch_base_in_a_copy_that_binds_a_link(self):
        link = self.top + '/tmp-link'
        os.symlink(self.top, link)
        private = PrivateBox(scratch_base=link)
        with self.assertRaisesRegex(private.refused, '/tmp is not a plain directory'):
            private.namespace['system_tmp']()

    def test_a_scratch_tree_that_is_gone_or_was_replaced_is_dropped_from_the_record_and_never_removed(self):
        gone = box.make_scratch_dir('oc-box-scratch-')
        shutil.rmtree(gone)
        box.remove_scratch_tree(gone)
        self.assertNotIn(gone, box.registry_contents()['scratch'])
        replaced = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, replaced, True)
        self.addCleanup(shutil.rmtree, replaced + '.old', True)
        recorded = box.registry_contents()['scratch']
        self.assertIn(replaced, recorded)
        seen = []
        real = box.run_command

        def swap(command, **kwargs):
            seen.append(command.argv[-3:])
            os.rename(replaced, replaced + '.old')                                            # the host side removed nothing, and the name now holds another directory
            os.mkdir(replaced, 0o700)
            return 0, b'', b''
        with mock.patch.object(box, 'run_command', swap):
            box.remove_scratch_tree(replaced)
        self.assertEqual(len(seen), 1)
        self.assertTrue(os.path.isdir(replaced))                                              # another directory than the recorded one: left alone
        self.assertNotIn(replaced, box.registry_contents()['scratch'])

        def vanish(command, **kwargs):
            shutil.rmtree(command.argv[-3])
            return 0, b'', b''
        third = box.make_scratch_dir('oc-box-scratch-')
        with mock.patch.object(box, 'run_command', vanish):
            box.remove_scratch_tree(third)
        self.assertFalse(os.path.exists(third))
        self.assertNotIn(third, box.registry_contents()['scratch'])

    def test_a_fake_that_cannot_be_read_and_a_fake_tree_hasher_with_no_hash_are_refused(self):
        with mock.patch.object(os, 'read', side_effect=OSError(5, 'input/output error')):
            with self.assertRaisesRegex(box.PodmanRefused, 'is not a small script'):
                box._fake_script_ok(self.podman)
        with self.assertRaisesRegex(box.PodmanRefused, 'named by a sha256'):
            with box.fake_host(self.wrapper, self.podman, treehash=(self.cf, 'not-a-hash')):
                pass
        os.unlink(self.podman)
        with self.assertRaisesRegex(box.PodmanRefused, 'is gone'):
            box._fake_still_ok([self.podman])

    def test_a_step_whose_arguments_cannot_be_judged_for_want_of_a_file_is_not_a_step(self):
        tail = ['--name', box.NAME_PREFIX + 'a' * 32, IMAGE_ID]
        with mock.patch.object(box, 'check_run_args', side_effect=OSError(2, 'gone')):
            self.assertIsNone(box._step_for(tail))

    def test_an_iidfile_that_is_not_a_regular_file_names_no_image(self):
        directory = self.top + '/iid-dir'
        os.mkdir(directory)
        self.assertEqual(box._read_iidfile(directory), '')
        self.assertEqual(box._read_iidfile(''), '')
        self.assertEqual(box._read_iidfile(self.top + '/missing'), '')

    def test_an_item_that_is_a_partial_or_a_cached_property_reaches_its_function(self):
        import functools

        def function():
            return None
        self.assertEqual(box._reached_from(functools.partial(function)), [function])
        self.assertEqual(box._reached_from(functools.cached_property(function)), [function])
        def outer():
            def inner():
                return later
            cell = inner.__closure__[0]
            if cell is None:
                later = 1                                                                  # never run: the cell stays empty
            return cell
        empty = outer()                                                                    # a cell that holds nothing
        self.assertEqual(box._cell_values(empty), [])

    def test_a_frame_is_its_files_code_only_for_a_file_that_is_there_and_is_its_own(self):
        code = (lambda: None).__code__
        for glob, filename in (({}, '/x.py'), ({'__file__': 5}, '/x.py'), ({'__file__': 'x.py'}, '/x.py'), ({'__file__': '/x.py'}, 'x.py'),
                               ({'__file__': '/a/x.py'}, '/b/x.py')):
            with self.subTest(glob=glob, filename=filename):
                frame = types.SimpleNamespace(f_globals=glob, f_code=code.replace(co_filename=filename))
                self.assertFalse(box._equal_to_its_files_code(frame))
        missing = self.top + '/missing.py'
        self.assertFalse(box._equal_to_its_files_code(types.SimpleNamespace(f_globals={'__file__': missing}, f_code=code.replace(co_filename=missing))))
        broken = self.top + '/broken.py'
        pathlib.Path(broken).write_text('def (:\n')
        self.assertFalse(box._equal_to_its_files_code(types.SimpleNamespace(f_globals={'__file__': broken}, f_code=code.replace(co_filename=broken))))

    def test_the_lane_files_the_executor_listed_are_read_whole_even_in_short_reads(self):
        path = os.path.join(box._TRUSTED['repo'], 'tools', 'dashboard', 'treehash.py')
        self.assertIn(path, box._ENTRIES)
        self.assertTrue(box._entry_ok(path))
        real = os.read
        calls = []

        def short(fd, size):
            calls.append(size)
            return real(fd, 100 if len(calls) == 1 else size)                                  # the first read returns less than the file holds
        with mock.patch.object(os, 'read', short):
            self.assertTrue(box._entry_ok(path))
        self.assertGreater(len(calls), 2)
        for name in (path + '.missing', '/etc/hostname', 5, None):
            self.assertFalse(box._entry_ok(name), name)
        with mock.patch.object(box, '_ENTRIES', {self.top: 'x', **box._ENTRIES}):
            self.assertFalse(box._entry_ok(self.top))                                       # a directory, not a regular file
        self.assertFalse(box._entry_ok(os.path.join(box._TRUSTED["repo"], "tools", "dashboard", "gone.py")))

    def test_only_the_two_siblings_load_and_only_as_the_file_that_was_listed(self):
        with self.assertRaisesRegex(box.PodmanRefused, 'is not a module gate.py loads'):
            box.load_module('gate')
        with mock.patch.object(box, '_entry_ok', lambda path: False), self.assertRaisesRegex(box.PodmanRefused, 'is not the file box.py saw'):
            box.load_module('toolchain')


class PrivateAnchors(unittest.TestCase):
    """What the guard decides from anchors it binds at import (the account's persistent directory, the scratch base, the real-host log, the kill switch), asked of a private copy of
    box.py whose anchors are scratch directories of the test: the real ones are the account's, and no test may create anything there."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix='oc-private-anchors-')
        self.root = os.path.realpath(self.root)
        self.addCleanup(shutil.rmtree, self.root, True)
        self.persistent = self.root + '/persistent'
        os.mkdir(self.persistent, 0o700)
        self.private = PrivateBox(persistent=self.persistent)
        self.ns = self.private.namespace
        self.refused = self.private.refused

    def test_a_build_directory_below_the_persistent_one_is_a_workdir_when_it_is_normalised(self):
        build = self.persistent + '/build'
        self.assertIsNone(self.ns['_workdir_ok'](build))
        self.assertIsNone(self.ns['_workdir_ok'](build + '/image-a/context'))
        with self.assertRaisesRegex(self.refused, 'is not normalised'):
            self.ns['_workdir_ok'](build + '/a/../b')
        with self.assertRaisesRegex(self.refused, 'is not normalised'):
            self.ns['_workdir_ok'](build + '/a//b')
        with self.assertRaisesRegex(self.refused, 'not under|not below'):
            self.ns['_workdir_ok'](self.persistent + '/elsewhere')

    def test_a_mount_source_is_the_persistent_directory_the_app_or_scratch_and_never_through_a_link(self):
        link = self.root + '/link'
        os.symlink(self.persistent, link)
        self.assertIsNone(self.ns['_known_source'](self.persistent))
        self.assertIsNone(self.ns['_known_source'](self.persistent + '/sessions'))
        self.assertIsNone(self.ns['_known_source'](os.path.join(self.ns['_TRUSTED']['repo'], 'apps', 'dashboard')))
        with self.assertRaisesRegex(self.refused, 'reached through a link'):
            self.ns['_known_source'](link)

    def test_the_canary_directory_of_an_image_build_is_the_users_and_not_a_link(self):
        build = self.persistent + '/build'
        canary = build + '/image-abc/canary-def'
        os.makedirs(canary, 0o700)
        self.assertIsNone(self.ns['_canary_dir_ok'](canary))
        with self.assertRaisesRegex(self.refused, 'missing or reached through a link'):
            self.ns['_canary_dir_ok'](build + '/image-abc/canary-missing')
        os.symlink(canary, build + '/image-abc/canary-link')
        with self.assertRaisesRegex(self.refused, 'missing or reached through a link'):
            self.ns['_canary_dir_ok'](build + '/image-abc/canary-link')
        with mock.patch.object(os, 'getuid', lambda: os.geteuid() + 1), self.assertRaisesRegex(self.refused, 'is not the user.s'):
            self.ns['_canary_dir_ok'](canary)

    def test_a_session_scratch_store_below_the_persistent_directory_is_read_not_written(self):
        repo = self.persistent + '/scratch/' + 'a' * 32 + '/objects'
        self.assertIsNone(self.ns["_git_repo_ok"](repo, writer=False, creating=False))
        with self.assertRaisesRegex(self.refused, 'is not one the lane owns'):
            self.ns["_git_repo_ok"](repo, writer=True, creating=False)
        with self.assertRaisesRegex(self.refused, 'is not one the lane owns'):
            self.ns["_git_repo_ok"](self.persistent + "/scratch/" + "z" * 32, writer=False, creating=False)

    def test_the_accounts_persistent_directory_is_open_only_where_the_kill_switch_is_off(self):
        open_switch = PrivateBox(latch=False)
        self.assertEqual(open_switch.namespace["default_persistent"](), os.path.join(open_switch.namespace["account_home"](), ".local", "share", "oc-sandbox-dashboard"))

    def test_the_kill_switch_refuses_the_real_persistent_directory(self):
        with self.assertRaisesRegex(self.refused, 'persistent directory is not touched'):
            self.ns['default_persistent']()

    def test_no_real_host_log_means_no_line_and_a_log_that_cannot_be_opened_means_none_too(self):
        private = PrivateBox(real_host_log='')
        self.assertIsNone(private.namespace['_note_real_host']('refused', ['/usr/bin/podman', 'ps']))
        log = self.root + '/log'
        pathlib.Path(log).write_text('')
        private = PrivateBox(real_host_log=log)
        private.namespace['_note_real_host']('refused', ['a', 'b', 'c', 'd', 'e', 'f', 'g'])
        private.namespace['_note_real_host']('started', ['x'])
        self.assertEqual(pathlib.Path(log).read_text(), f'refused pid={os.getpid()} a b c d e f\nstarted pid={os.getpid()} x\n')
        private = PrivateBox(real_host_log=self.root + '/missing')
        self.assertIsNone(private.namespace['_note_real_host']('refused', ['x']))
        self.assertFalse(os.path.exists(self.root + '/missing'))

    def test_a_child_of_a_process_with_a_log_inherits_it_and_one_without_inherits_none(self):
        log = self.root + '/log'
        child = PrivateBox(real_host_log=log).namespace['_child_env']({'PATH': '/usr/bin'})
        self.assertEqual(child['OC_DASHBOARD_REAL_HOST_LOG'], log)
        child = PrivateBox(real_host_log='').namespace['_child_env']({'PATH': '/usr/bin'})
        self.assertNotIn('OC_DASHBOARD_REAL_HOST_LOG', child)
        self.assertEqual(child['OC_DASHBOARD_NO_REAL_HOST'], '1')

    def test_a_start_of_the_real_host_is_refused_and_noted_or_noted_as_started(self):
        log = self.root + '/log'
        pathlib.Path(log).write_text('')

        class Stopped(Exception):
            pass

        def popen(*args, **kwargs):
            raise Stopped
        stub = types.SimpleNamespace(Popen=popen, PIPE=-1, DEVNULL=-3, STDOUT=-2, TimeoutExpired=subprocess.TimeoutExpired, CompletedProcess=subprocess.CompletedProcess,
                                     CalledProcessError=subprocess.CalledProcessError, SubprocessError=subprocess.SubprocessError, __file__=subprocess.__file__)
        private = PrivateBox(real_host_log=log)
        private.namespace['subprocess'] = stub                                               # nothing the copy starts can reach a process
        command = private.namespace['host_command']([private.namespace['PODMAN'], 'ps'])
        with self.assertRaisesRegex(private.refused, 'reached the real host'):
            private.namespace['start'](list(command.argv), env=command.env)
        self.assertEqual(pathlib.Path(log).read_text().split()[0], 'refused')
        self.assertEqual(len(private.namespace["_REAL_HOST_ATTEMPTS"][-1]), 6)         # the first six words of the refused command
        pathlib.Path(log).write_text('')
        started = PrivateBox(real_host_log=log, latch=False)
        started.namespace["default_persistent"] = lambda: self.root + "/no-persistent-directory"          # the copy with the switch off would use the account's own directory: it gets a scratch one that does not exist, so no containers.conf copy is written
        started.namespace['subprocess'] = stub
        command = started.namespace['host_command']([started.namespace['PODMAN'], 'ps'])
        with self.assertRaises(Stopped):
            started.namespace['start'](list(command.argv), env=command.env)
        self.assertEqual(pathlib.Path(log).read_text().split()[0], 'started')
        self.assertEqual(len(started.namespace["_REAL_HOST_STARTS"][-1]), 6)

    def test_a_scratch_mark_on_a_command_that_is_not_a_host_command_is_refused(self):
        with self.assertRaisesRegex(self.refused, 'only a host command is marked as scratch'):
            self.ns['_judge'](['/usr/bin/sleep', '0'], None, True)

    def test_pinned_code_that_names_an_engine_is_refused_even_if_its_hash_is_in_the_table(self):
        code = 'print("podman")'
        digest = hashlib.sha256(code.encode('utf-8')).hexdigest()
        codes = dict(self.ns['_PYTHON_CODES'])
        codes[digest] = 'bind'
        self.ns['_PYTHON_CODES'] = types.MappingProxyType(codes)
        with self.assertRaisesRegex(self.refused, 'names a container engine or a wrapper'):
            self.ns['_check_python_code'](['-I', '-B', '-c', code], {'tests'})

    def test_the_bind_probe_reads_a_plain_file_not_a_directory_or_a_link(self):
        top = self.ns['make_scratch_dir']('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, top, True)
        os.mkdir(top + '/dir')
        with self.assertRaisesRegex(self.refused, 'plain file of a scratch directory'):
            self.ns['_check_bind_probe'](['-I', '-B', '-c', 'x', top + '/dir'])
        pathlib.Path(top + '/file').write_text('x')
        os.symlink(top + '/file', top + '/link')
        with self.assertRaisesRegex(self.refused, 'has a link in it|plain file'):
            self.ns['_check_bind_probe'](['-I', '-B', '-c', 'x', top + '/link'])
        self.assertIsNone(self.ns['_check_bind_probe'](['-I', '-B', '-c', 'x', top + '/file']))



class NodeRootsAndMise(Base):
    """What the executor checks about a Node root it verified, and about the pinned mise binary, when the file system changes under it."""

    def node_root(self, *, bin_node=True):
        from tools.dashboard import toolchain as tc
        root = self.top + '/mise-installs/node/' + tc.NODE_VERSION
        for directory in ('bin', 'lib/node_modules/npm/bin'):
            os.makedirs(root + '/' + directory)
        files = [('lib/node_modules/npm/bin/npm-cli.js', ''), ('lib/node_modules/npm/bin/npx-cli.js', '')] + ([('bin/node', '#!/bin/sh\necho v26\n')] if bin_node else [])
        for name, text in files:
            pathlib.Path(root + '/' + name).write_text(text)
        if bin_node:
            os.chmod(root + '/bin/node', 0o755)
        os.symlink('../lib/node_modules/npm/bin/npm-cli.js', root + '/bin/npm')
        os.symlink('../lib/node_modules/npm/bin/npx-cli.js', root + '/bin/npx')
        return root

    def judged(self, path):
        box.check_program([path, '--version'], caller='toolchain')

    def test_a_verified_root_that_is_gone_replaced_or_relinked_is_not_run(self):
        root = self.node_root()
        box.verify_node_root(root)
        self.judged(root + '/bin/node')
        self.judged(root + '/bin/npm')
        os.symlink('/etc/hostname', root + '/bin/npm.new')
        os.replace(root + '/bin/npm.new', root + '/bin/npm')                                  # npm now leads out of the verified root
        with self.assertRaisesRegex(box.PodmanRefused, 'Node binary is not the file that was verified'):
            self.judged(root + '/bin/npm')
        os.symlink('node-other', root + '/bin/node.new')
        pathlib.Path(root + '/bin/node-other').write_text('')
        os.replace(root + '/bin/node.new', root + '/bin/node')                                # node is a link inside the root: another file than the verified one
        with self.assertRaisesRegex(box.PodmanRefused, 'Node binary is not the file that was verified'):
            self.judged(root + '/bin/node')
        moved = root + '.old'
        os.rename(root, moved)
        os.makedirs(root + '/bin')
        pathlib.Path(root + '/bin/node').write_text('')
        with self.assertRaisesRegex(box.PodmanRefused, 'Node root is not the directory that was verified'):
            self.judged(root + '/bin/node')
        shutil.rmtree(root)
        with self.assertRaisesRegex(box.PodmanRefused, 'verified Node root is gone'):
            self.judged(root + '/bin/node')

    def test_a_node_root_that_cannot_be_opened_is_another_users_or_has_no_node_is_refused(self):
        from tools.dashboard import toolchain as tc
        missing = self.top + '/mise-installs/node/' + tc.NODE_VERSION
        with self.assertRaisesRegex(box.BoxError, 'Node root cannot be opened'):
            box.verify_node_root(missing)
        root = self.node_root()
        with mock.patch.object(os, 'getuid', lambda: os.geteuid() + 1), self.assertRaisesRegex(box.BoxError, 'Node root is not the user.s'):
            box.verify_node_root(root)
        shutil.rmtree(self.top + '/mise-installs')
        root = self.node_root(bin_node=False)
        with self.assertRaisesRegex(box.BoxError, 'no bin/node file'):
            box.verify_node_root(root)
        os.mkdir(root + '/bin/node')
        with self.assertRaisesRegex(box.BoxError, 'no bin/node file|not the tree toolchain.py expects'):
            box.verify_node_root(root)

    def test_a_node_that_changed_while_its_root_was_verified_is_refused(self):
        from tools.dashboard import toolchain as tc
        root = self.node_root()
        real = tc.build_manifest

        def changing(fd):
            manifest = real(fd)
            with open(root + '/bin/node', 'a') as stream:
                stream.write('# one more line\n')
            return manifest
        with mock.patch.object(tc, 'build_manifest', changing), self.assertRaisesRegex(box.BoxError, 'bin/node changed while the root was verified'):
            box.verify_node_root(root)

    def test_the_mise_binary_is_a_regular_file_and_its_empty_configuration_is_there(self):
        fifo = self.top + '/mise'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(box.PodmanRefused, 'not a regular file of the user'):
            box._check_mise([fifo, 'lock'], {})
        with self.assertRaisesRegex(box.PodmanRefused, 'empty configuration file of the scratch directory is missing'):
            box._check_mise_empty_file(self.top + '/missing.toml')

    def test_a_listing_with_files_that_vanish_or_grow_is_read_from_the_files_that_remain(self):
        private = PrivateBox(repo=self.top)
        namespace = private.namespace
        self.assertEqual(namespace['_build_entries'](), {})                                       # no tools/dashboard below this root: nothing listed
        os.makedirs(self.top + '/tools/dashboard/tests/helpers')
        for name in ('a.py', 'vanishing.py', 'unreadable.py', 'huge.py'):
            pathlib.Path(self.top + '/tools/dashboard/' + name).write_text('x = 1\n')
        with open(self.top + '/tools/dashboard/huge.py', 'wb') as stream:
            stream.truncate(8 * 1024 * 1024 + 1)
        os.symlink('a.py', self.top + '/tools/dashboard/link.py')
        pathlib.Path(self.top + '/tools/dashboard/notpython.txt').write_text('x')
        real_lstat, real_open = os.lstat, open

        def lstat(path, *args, **kwargs):
            if str(path).endswith('/vanishing.py'):
                raise FileNotFoundError(2, 'gone')
            return real_lstat(path, *args, **kwargs)

        def opening(path, *args, **kwargs):
            if str(path).endswith('/unreadable.py'):
                raise PermissionError(13, 'denied')
            return real_open(path, *args, **kwargs)
        with mock.patch.object(os, 'lstat', lstat), mock.patch('builtins.open', opening):
            listed = namespace['_build_entries']()
        self.assertEqual(sorted(os.path.basename(path) for path in listed), ['a.py'])

    def test_a_lane_file_that_cannot_be_opened_or_is_too_big_is_not_the_file_that_was_listed(self):
        path = os.path.join(box._TRUSTED['repo'], 'tools', 'dashboard', 'treehash.py')
        real_open = os.open

        def opening(name, *args, **kwargs):
            if name == path:
                raise PermissionError(13, 'denied')
            return real_open(name, *args, **kwargs)
        with mock.patch.object(os, 'open', opening):
            self.assertFalse(box._entry_ok(path))
        with mock.patch.object(os, 'read', lambda fd, size: b'x' * (8 * 1024 * 1024 + 1)):
            self.assertFalse(box._entry_ok(path))


class RunnersAndReaders(Base):
    """The executor's runners and readers on the paths where something goes wrong under them: a program that cannot be started, an interrupt in the middle of a wait, a file
    that grows while it is read, a directory that is not there to be examined."""

    def test_a_wrapper_that_cannot_be_started_is_a_127_with_the_reason(self):
        os.chmod(self.wrapper, 0o644)
        status, out, err = self.go(['ps'])
        self.assertEqual((status, out), (127, b''))
        self.assertIn(b'Permission denied', err)

    def test_a_failing_program_raises_when_asked_to_and_an_interrupted_wait_kills_the_child(self):
        command = self.host(['ps'])
        self.answer('', rc=3)
        with self.assertRaises(box.CalledProcessError) as raised:
            box.run_program(list(command.argv), env=command.env, capture_output=True, timeout=30, check=True)
        self.assertEqual(raised.exception.returncode, 3)
        self.answer('')
        original_exit = subprocess.Popen.__exit__
        reaped = []

        def exit_child(child, *args, **kwargs):
            reaped.append(child)
            return original_exit(child, *args, **kwargs)

        with mock.patch.object(subprocess.Popen, 'communicate', side_effect=KeyboardInterrupt), \
                mock.patch.object(subprocess.Popen, '__exit__', exit_child), self.assertRaises(KeyboardInterrupt):
            box.run_program(list(command.argv), env=command.env, capture_output=True, timeout=30)
        self.assertEqual(len(reaped), 1)
        self.assertIsNotNone(reaped[0].returncode)
        self.assertTrue(reaped[0].stdout.closed)
        self.assertTrue(reaped[0].stderr.closed)

    def test_a_tree_hash_takes_its_directory_from_the_first_extra_word_of_under(self):
        pathlib.Path(self.top + '/sub').mkdir()
        hasher = self.top + "/hasher.py"
        text = b"import sys\nprint(\"0\" * 64)\n"
        pathlib.Path(hasher).write_bytes(text)
        digest = hashlib.sha256(text).hexdigest()
        with box.fake_host(self.wrapper, self.podman, code_sha256=(digest,), treehash=(hasher, digest)):
            status = box.HostRunner().tree_hash("--under", self.top, "sub", timeout=30)
        self.assertEqual(status.status, 0)
        self.assertTrue(self.calls()[-1].endswith(" --under sub " + self.top), self.calls()[-1][-80:])

    def test_a_scratch_directory_that_vanishes_before_it_is_looked_at_is_not_abandoned(self):
        self.assertIsNone(box._abandoned_scratch(self.top + '/missing', 0, 0))


class StepsAndOci(Base):
    """The step table's own checks for slots, networks and commands that no step of the table has today, and the read-back's checks of values that Podman's output never holds."""

    CONTEXT = dict(repo='/r', app='/r/apps/dashboard', persistent='/p', node_root='', session_id='')

    def test_a_slot_that_needs_the_session_or_the_node_root_is_refused_when_none_was_given(self):
        context = box.Context(**self.CONTEXT)
        for kind in ('session', 'session-input'):
            with self.subTest(kind), self.assertRaisesRegex(box.BoxError, 'current session.s run directory and none was given'):
                box._granted_source(kind, 'ro,Z', '/p/run/x', context)
        with self.assertRaisesRegex(box.BoxError, 'unknown mount source kind'):
            box._granted_source('anything-else', 'ro,Z', '/x', context)
        with self.assertRaisesRegex(box.BoxError, 'needs the Node root and none was given'):
            box._granted_node_root('ro,z', context)
        with self.assertRaisesRegex(box.BoxError, 'current session.s scratch root and none was given'):
            box._granted_scratch('/p/scratch/x', context)

    def test_a_step_with_a_network_and_a_step_with_no_command_shape_are_refused(self):
        networked = dataclasses.replace(box.STEPS['mcp'], network='pasta')
        spec = box.RunSpec('pasta', IMAGE_ID, ('/opt/node/bin/node',))
        with mock.patch.dict(box.STEPS, {'pasta': networked}):
            with self.assertRaisesRegex(box.BoxError, 'direct network access is refused'):
                box.build_run_args(spec, session='1' * 32)
            with self.assertRaisesRegex(box.BoxError, 'direct network access is refused'):
                box.check_run_args(['create'], step='pasta', session='1' * 32)
        with mock.patch.dict(box.STEPS, {'unshaped': box.STEPS['mcp']}):
            with self.assertRaisesRegex(box.BoxError, 'command is not of the shape the unshaped step allows'):
                box.check_command('unshaped', ('/opt/node/bin/node',))
        with self.assertRaisesRegex(box.BoxError, 'unknown engine'):
            box.build_run_args(box.RunSpec('mcp', IMAGE_ID, ('/opt/node/bin/node',)), engine='rkt')

    def test_a_flag_with_no_value_at_the_end_of_a_create_is_refused(self):
        with self.assertRaisesRegex(box.BoxError, 'flag without a value'):
            box.check_run_args(['create', '--name'], step='mcp', session='1' * 32)

    def test_the_root_of_the_final_spec_is_the_merged_directory_of_the_image(self):
        doc = {'GraphDriver': {'Data': {'MergedDir': '/merged'}}}
        self.assertEqual(box._oci_root_problems({'root': {'readonly': True, 'path': '/merged'}}, doc), [])
        self.assertEqual(box._oci_root_problems({'root': {'readonly': True, 'path': '/other'}}, doc), ["OCI root is not the image's merged directory"])
        self.assertEqual(box._oci_root_problems({'root': {'readonly': True, 'path': '/other'}}, {}), [])

    def test_a_vendor_secrets_source_that_cannot_be_looked_at_is_refused_by_the_reason(self):
        with mock.patch.object(os, 'lstat', side_effect=PermissionError(13, 'denied')):
            with self.assertRaisesRegex(box.BoxError, r'could not be looked at \(PermissionError\)'):
                box._vendor_secrets_entries(self.top + '/secrets')

    def test_the_command_names_each_directory_it_removed(self):
        import io
        old = self.top + '-stale'
        removed = []
        out = io.StringIO()
        with mock.patch.object(box, 'sweep_stale_scratch', lambda **kw: [old]):
            self.assertEqual(box.cmd_clean_scratch([], stdout=out), 0)
            with mock.patch.object(sys, 'stdout', out):
                self.assertEqual(box.main(['clean-scratch']), 0)
        self.assertEqual(out.getvalue().splitlines(), ['removed ' + old, '1 stale scratch directories removed'] * 2)
        self.assertEqual(removed, [])



if __name__ == '__main__':
    unittest.main()
