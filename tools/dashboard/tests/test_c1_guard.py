"""Refusals of box.podman_guard, box.check_program and the Containerfile judge that no earlier test asks for: an option with no value, a flag that names everything, a target of another
shape, a run or a build with a part missing, a git path with a line break, a program name that is git's. Each is asked of the public entry points with a fake host that records its
calls, and each checks the reason and that no call reached the host."""

import os
import pathlib
import re
import shutil
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests.test_podman_guard import BUILD_TAG, IMAGE_ID, Base


class OptionsAndTargets(Base):

    def test_an_argv_that_is_not_a_sequence_and_one_with_no_program_are_refused(self):
        for argv in (None, 5, object()):
            with self.subTest(argv), self.assertRaisesRegex(box.PodmanRefused, 'not a sequence'):
                box.podman_guard(argv)
        inner = box.host_inner_env(self.podman, (), 'run')
        with self.assertRaisesRegex(box.PodmanRefused, 'no program'):
            box.podman_guard([self.wrapper, box.ENV_BIN, '-i', *inner])
        for command in (['/usr/bin/ls'], (), None, 'ls'):
            with self.subTest(command), self.assertRaisesRegex(box.PodmanRefused, 'only a HostCommand'):
                box.guard_command(command)

    def test_no_subcommand_and_a_storage_option_without_a_value_are_refused(self):
        self.assertRefused([], 'no subcommand')
        storage = box.make_scratch_storage()
        self.addCleanup(shutil.rmtree, storage.top, True)
        self.assertRefused(['--root'], 'needs a value', scratch=True)
        self.assertRefused(['--root', storage.root, '--runroot', storage.runroot], 'no subcommand', scratch=True)

    def test_a_long_option_that_takes_a_value_and_has_none_is_refused(self):
        self.assertRefused(['rm', '--time'], 'needs a value')
        self.assertRefused(['run', '--name'], 'needs a value')

    def test_a_short_option_with_no_value_a_bundled_all_flag_and_an_attached_value(self):
        name = self.create()
        self.assertRefused(['rm', '-t'], 'needs a value')
        self.assertRefused(['rm', '-ft'], 'needs a value')
        for flag in ('-a', '-l', '-fa', '-fl'):
            self.assertRefused(['rm', flag, name], 'is never given')
        self.assertAllowed(['rm', '-t5', name])                         # the value attached to its letter

    def test_an_all_flag_bundled_with_more_is_refused_by_name_not_as_an_option_the_call_does_not_take(self):
        name = self.create()
        for argv, token in ((["rm", "-a1"], "-a1"), (["rm", "-f", "-a1", name], "-a1"), (["rm", "-fa-", name], "-fa-"), (["rm", "-l.x"], "-l.x"), ([ "start", "-l.x"], "-l.x"),
                            (["start", "-a1"], "-a1"), (["rmi", "-a1"], "-a1"), (["init", "-l.x"], "-l.x"), (["container", "rm", "-a1"], "-a1")):
            call = argv[1] if argv[0] == "container" else argv[0]
            self.assertRefused(argv, re.escape(f"`{call}` is never given {ascii(token)} (no --all, --latest or -l: it names its targets)"))

    def test_rm_time_takes_a_number_of_seconds_and_nothing_else(self):
        name = self.create()
        for value in ('abc', '', '-1', '12345', '1.5', '10 '):
            self.assertRefused(['rm', '--time', value, name], 'takes a number of seconds')
        self.assertAllowed(['rm', '--time', '10', name])

    def test_a_reading_command_names_a_container_image_or_id_and_one_of_two_types(self):
        for target in ('!bad', 'a b', '-x', 'a' * 400):
            self.assertRefused(['inspect', target], 'not a name, tag or ID|is not one|takes')
        self.assertRefused(['inspect', '--type', 'volume', 'x'], 'container or image')
        self.assertRefused(['inspect', '--type=network', 'x'], 'container or image')
        self.answer('[]')
        self.assertAllowed(['inspect', '--type', 'image', 'x'])


class RunBuildAndUnshare(Base):

    def run_argv(self, *middle, rest=(IMAGE_ID, '/bin/true')):
        return ['run', '--rm', '--pull=never', '--cap-drop=all', '--network=none', *middle, '--name', box.probe_name('c1run'), *rest]

    def test_a_tmpfs_is_a_path_with_plain_options(self):
        for value in ('tmp', '/tmp x', '/tmp:rw size', '/tmp;x', ''):
            self.assertRefused(self.run_argv('--tmpfs', value), '--tmpfs takes a path')

    def test_a_run_needs_an_image_first_after_its_options(self):
        self.assertRefused(self.run_argv(rest=()), 'needs an image first')
        self.assertRefused(self.run_argv(rest=('!!image', '/bin/true')), 'needs an image first')

    def test_a_rootfs_is_for_scratch_calls_below_a_scratch_directory_only(self):
        self.assertRefused(self.run_argv('--rootfs', rest=(self.top, '/bin/true')), '--rootfs is for scratch calls only')
        storage = box.make_scratch_storage()
        self.addCleanup(shutil.rmtree, storage.top, True)
        args = [*storage.flags(), *self.run_argv('--rootfs', rest=('/usr', '/bin/true'))]
        self.assertRefused(args, 'not under /tmp|not below a scratch', scratch=True)
        outside = [*storage.flags(), *self.run_argv('--rootfs', rest=('/tmp/oc-box-scratch-zzzzzz/rootfs', '/bin/true'))]
        self.assertRefused(outside, 'not below a scratch directory this process made', scratch=True)

    def test_a_build_names_only_the_arguments_images_py_writes_and_one_iidfile(self):
        base = ['build', '--pull=never', '--network=none', '--iidfile', self.top + '/iid-out', '--tag', BUILD_TAG, '--file', self.cf]
        self.assertRefused([*base, '--build-arg', 'EVIL=1', self.top], 'build argument .EVIL. is not one images.py writes')
        self.assertRefused([*base, '--iidfile', self.top + '/second', self.top], "'--iidfile' twice")

    def test_a_containerfile_instruction_that_is_only_onbuild_is_skipped_not_judged(self):
        self.assertIsNone(box.containerfile_problem(b'FROM scratch\nONBUILD\n'))

    def test_mentions_engine_answers_for_the_words_it_is_given(self):
        self.assertTrue(box.mentions_engine(['/usr/bin/podman', 'ps']))
        self.assertTrue(box.mentions_engine(['x', 'buildah']))
        self.assertFalse(box.mentions_engine(['/usr/bin/ls', '-A']))


class ProgramNames(Base):

    def test_a_program_named_git_but_not_the_one_git_is_refused(self):
        for program in ('/opt/git', '/usr/local/bin/git', '/usr/bin/git-upload-pack', '/tmp/git-shell'):
            with self.subTest(program), self.assertRaisesRegex(box.PodmanRefused, 'git runs only as /usr/bin/git'):
                box.check_program([program, 'status'])

    def test_a_git_path_has_no_line_break_nul_or_emptiness(self):
        repo = os.path.realpath(str(box.REPO_ROOT))
        for path in ('a\nb', 'a\0b', ''):
            with self.subTest(path), self.assertRaises(box.PodmanRefused):
                box.run_command(box.git_command(repo, ['ls-tree', '-z', 'HEAD', '--', path]), timeout=10)


class SmallPublicPaths(Base):

    def test_a_home_that_is_unset_names_one_sandbox_root_not_two(self):
        with mock.patch.dict(os.environ, {'HOME': ''}):
            self.assertEqual(len(box.sandbox_roots()), 1)
        with mock.patch.dict(os.environ, {'HOME': '/nonexistent-home'}):
            self.assertEqual(len(box.sandbox_roots()), 2 if box.account_home() != '/nonexistent-home' else 1)

    def test_a_nul_in_a_host_word_is_refused_before_the_guard(self):
        with self.assertRaisesRegex(box.BoxError, 'NUL in host argument'):
            box.host_command([box.PODMAN, 'ps', 'a\0b'])
        with self.assertRaisesRegex(box.BoxError, 'NUL in a Podman argument'):
            box.check_host_podman(['ps', 'a\0b'])

    def test_the_lane_root_is_the_one_the_executor_bound(self):
        self.assertEqual(box.lane_root(), os.path.realpath(str(box.REPO_ROOT)))

    def test_a_containers_conf_copy_that_cannot_be_written_falls_back_to_the_committed_file(self):
        persistent = self.top + '/persistent'
        os.mkdir(persistent, 0o700)
        with mock.patch.object(os, 'rename', side_effect=OSError(30, 'read-only file system')):
            self.assertEqual(box.conf_path('run'), str(box.CONTAINERS_CONF))
        self.assertEqual([name for name in os.listdir(persistent) if not name.endswith(".tmp")], [])          # no copy was put in place; the half-written one the failed rename leaves is the only entry there may be

    def test_the_engine_with_no_fake_host_is_judged_by_the_pinned_hashes_only(self):
        with box.isolated_registry():
            scratch = box.make_scratch_dir('oc-box-scratch-')
            self.addCleanup(shutil.rmtree, scratch, True)
            device, inode = box.registry_contents() and (os.lstat(scratch).st_dev, os.lstat(scratch).st_ino)
            command = box.host_command([box.PODMAN, 'unshare', box.HOST_PYTHON, '-I', '-B', '-c', box.REMOVER_CODE, scratch, str(device), str(inode)], wrapper=True)
            self.assertEqual(command.argv[command.argv.index('-c') + 1], box.REMOVER_CODE)
            with self.assertRaisesRegex(box.PodmanRefused, 'sha256 is a constant of box.py'):
                box.host_command([box.PODMAN, 'unshare', box.HOST_PYTHON, '-I', '-B', '-c', 'print(1)', scratch, '1', '2'], wrapper=True)

    def test_a_file_that_grows_while_it_is_read_is_refused(self):
        path = self.top + '/grows'
        pathlib.Path(path).write_bytes(b'x' * 8)
        with mock.patch.object(os, 'read', lambda fd, size: b'y' * 64):
            with self.assertRaisesRegex(box.BoxError, 'grew past its size bound'):
                box.read_regular(path, 16)
        self.assertEqual(box.read_regular(path, 16), b'x' * 8)
