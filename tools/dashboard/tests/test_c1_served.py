"""The readers of the served copy and of the app on the paths where something is not what it should be: a repository that cannot be read, a tree entry that is another shape, a
manifest that is malformed, a lane module that is missing, a file that grows while it is read, a signal that comes twice."""

import contextlib
import io
import json
import os
import pathlib
import shutil
import signal
import tempfile
import time
import types
import unittest
from unittest import mock

from tools.dashboard import box, gate, svelte_docs, toolchain
from tools.dashboard.tests.box_support import BoundedTestCase


class Exited(BaseException):
    pass


def not_exiting(status):
    raise Exited(status)


class GitReaders(BoundedTestCase):

    def setUp(self):
        self.repo = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, self.repo, True)
        box.run_git_writer(self.repo, ['init', '-q'])

    def test_a_repository_that_cannot_answer_is_a_refusal(self):
        with self.assertRaisesRegex(box.BoxError, 'git could not read the committed files'):
            box.git_run(self.repo, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}'])          # no commit yet: git's own status is 1
        with self.assertRaisesRegex(box.BoxError, 'git could not read the committed files'):
            box.git_head(self.repo)

    def test_a_head_that_is_no_commit_id_is_refused(self):
        with mock.patch.object(box, 'git_run', return_value=b'not-a-commit\n'), self.assertRaisesRegex(box.BoxError, 'cannot resolve HEAD'):
            box.git_head(self.repo)
        with mock.patch.object(box, 'git_run', return_value=(b'a' * 40 + b'\n')):
            self.assertEqual(box.git_head(self.repo), 'a' * 40)

    def test_a_tree_entry_that_is_not_a_plain_committed_file_is_refused(self):
        oid = b'a' * 40
        good = b'100644 blob ' + oid + b'       5\tdocs/a.md\0'
        for label, listing, pattern in (
                ('three fields', b'100644 blob ' + oid + b'\tdocs/a.md\0', 'unreadable git tree entry'),
                ('five fields', b'100644 blob ' + oid + b'  5 x\tdocs/a.md\0', 'unreadable git tree entry'),
                ('a path that is not UTF-8', b'100644 blob ' + oid + b'       5\tdocs/\xff.md\0', 'not UTF-8'),
                ('a link', b'120000 blob ' + oid + b'       5\tdocs/a.md\0', 'only regular committed files'),
                ('a submodule', b'160000 commit ' + oid + b'       -\tdocs\0', 'only regular committed files'),
                ('a size that is no number', b'100644 blob ' + oid + b'       -\tdocs/a.md\0', 'too large to serve')):
            with self.subTest(label), mock.patch.object(box, 'git_run', return_value=listing), self.assertRaisesRegex(box.BoxError, pattern):
                box.git_tree(self.repo, 'c' * 40, 'docs')
        with mock.patch.object(box, 'git_run', return_value=good):
            self.assertEqual(box.git_tree(self.repo, 'c' * 40, 'docs'), [('100644', 'a' * 40, 5, 'docs/a.md')])
            with mock.patch.object(box, 'MAX_BLOB_BYTES', 4), self.assertRaisesRegex(box.BoxError, 'too large to serve'):
                box.git_tree(self.repo, 'c' * 40, 'docs')
            with mock.patch.object(box, 'MAX_COPY_FILES', 0), self.assertRaisesRegex(box.BoxError, 'too many committed files'):
                box.git_tree(self.repo, 'c' * 40, 'docs')
        with mock.patch.object(box, 'git_run', return_value=b'\0'):
            self.assertEqual(box.git_tree(self.repo, 'c' * 40, 'docs'), [])

    def test_a_blob_that_is_not_the_size_the_tree_said_is_refused(self):
        with mock.patch.object(box, 'git_run', return_value=b'abc'):
            self.assertEqual(box.git_blob(self.repo, 'a' * 40, 3), b'abc')
            with self.assertRaisesRegex(box.BoxError, 'changed while it was read'):
                box.git_blob(self.repo, 'a' * 40, 4)

    def test_a_path_that_cannot_be_made_closes_what_it_opened(self):
        root = os.open(self.repo, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root)
        before = len(os.listdir('/proc/self/fd'))
        with self.assertRaises(OSError):
            box.make_path(root, ['fine', 'x' * 300])
        self.assertEqual(len(os.listdir('/proc/self/fd')), before)
        self.assertTrue(os.path.isdir(self.repo + '/fine'))


class TheServedCopyAndTheLaneModules(BoundedTestCase):

    def setUp(self):
        self.run_dir = tempfile.mkdtemp(prefix='oc-c1-run-')
        self.addCleanup(shutil.rmtree, self.run_dir, True)
        shutil.copy(box.PRELOAD_SOURCE and os.path.join(str(box.REPO_ROOT), box.PRELOAD_SOURCE), self.run_dir + '/preload.mjs')

    def test_a_check_that_is_missing_or_cannot_run_is_a_refusal_and_the_tree_is_closed(self):
        copy = types.SimpleNamespace(has_snapshot=True, commit='c' * 40, placed={})
        with mock.patch.object(svelte_docs, 'gate_check', None), self.assertRaisesRegex(box.BoxError, 'svelte-docs check is not available'):
            box.check_served_copy(self.run_dir, copy)
        tree = mock.Mock()
        with mock.patch.object(box, 'copy_tree', return_value=tree), mock.patch.object(svelte_docs, 'gate_check', side_effect=gate.CannotCheck('no')):
            with self.assertRaisesRegex(box.BoxError, 'svelte-docs check could not run'):
                box.check_served_copy(self.run_dir, copy)
        tree.close.assert_called_once_with()

    def test_a_lane_module_that_is_not_there_is_a_refusal(self):
        with self.assertRaisesRegex(box.BoxError, 'the lane module no_such_module_c1 is not available'):
            box.import_lane('no_such_module_c1')
        self.assertIs(box.import_lane('gate'), gate)

    def test_a_node_root_that_cannot_be_identified_is_not_the_one_that_was_verified(self):
        with mock.patch.object(toolchain, 'node_identity', side_effect=toolchain.CheckError('gone')):
            with self.assertRaisesRegex(box.BoxError, 'Node root changed between its verification and the start'):
                box.check_node_identity('/nowhere', ('x',))

    def test_an_install_tree_manifest_that_is_not_the_one_format_is_malformed(self):
        base = pathlib.Path(self.run_dir)
        app = pathlib.Path(self.run_dir) / 'app'
        app.mkdir()
        good_entry = {'path': 'node_modules/a', 'type': 'file', 'size': 0, 'sha256': '0' * 64}
        for label, document in (('another version', {'version': 2, 'root': 'node_modules', 'entries': []}),
                                ('another root', {'version': 1, 'root': 'other', 'entries': []}),
                                ('entries that are no list', {'version': 1, 'root': 'node_modules', 'entries': {}}),
                                ('an entry that is no object', {'version': 1, 'root': 'node_modules', 'entries': [5]}),
                                ('an entry with no path', {'version': 1, 'root': 'node_modules', 'entries': [{'type': 'file'}]}),
                                ('a path outside node_modules', {'version': 1, 'root': 'node_modules', 'entries': [{**good_entry, 'path': 'elsewhere/a'}]}),
                                ('a type that is not one', {'version': 1, 'root': 'node_modules', 'entries': [{**good_entry, 'type': 'fifo'}]})):
            (base / box.TREE_MANIFEST).write_text(json.dumps(document))
            with self.subTest(label), self.assertRaisesRegex(box.BoxError, 'install tree manifest is malformed'):
                box.check_install_tree(app, base)


class TheAppFileAndTheSignals(BoundedTestCase):

    def setUp(self):
        self.app = pathlib.Path(tempfile.mkdtemp(prefix='oc-c1-app-'))
        self.addCleanup(shutil.rmtree, self.app, True)
        (self.app / 'a.svelte').write_text('<p>x</p>')

    def test_an_app_directory_that_cannot_be_opened_is_a_refusal(self):
        with self.assertRaisesRegex(box.BoxError, 'cannot open the app directory'):
            box.read_app_file(self.app / 'missing', 'a.svelte')
        self.assertEqual(box.read_app_file(self.app, 'a.svelte'), (b'<p>x</p>', '.svelte'))

    def test_a_file_that_grows_past_the_cap_while_it_is_read_is_refused(self):
        with mock.patch.object(os, 'read', lambda fd, size: b'x' * (box.CLI_INPUT_CAP + 1)):
            with self.assertRaisesRegex(box.BoxError, 'exceeds 256 KiB'):
                box.read_app_file(self.app, 'a.svelte')

    def test_a_pipe_that_breaks_ends_the_reader_quietly_and_a_closed_one_too(self):
        for error in (OSError(32, 'broken pipe'), ValueError('I/O operation on closed file')):
            class Source:
                def read1(self, size):
                    raise error
            capped = []
            stream = box.CappedStream(Source(), io.BytesIO(), 10, lambda: capped.append(1))
            stream.run()
            self.assertEqual(capped, [])

    def test_a_closing_terminal_sends_sighup_twice_and_the_child_gets_one_sigterm(self):
        scope, clock = box.SignalScope(), [100.0]
        child = box.start(['/usr/bin/sleep', '30'], start_new_session=True)
        scope.take(child)
        with mock.patch.object(os, '_exit', not_exiting), mock.patch.object(time, 'monotonic', lambda: clock[0]):
            for clock[0] in (100.0, 100.001, 100.999):
                scope.handler(signal.SIGHUP, None)                                 # none of them ends the process
        self.assertEqual(child.wait(30), -signal.SIGTERM)                          # and the child was not killed
        scope.settle()
        self.assertEqual(scope.status(), 128 + signal.SIGHUP)

    def test_a_repeat_that_interrupts_the_recording_of_the_first_does_not_wait_for_it(self):
        scope = box.SignalScope()
        sets = []

        def interrupted():
            sets.append(1)
            if len(sets) > 1:
                raise AssertionError('the event is set again while its lock is held')
            scope.handler(signal.SIGHUP, None)
        with mock.patch.object(scope.stop, 'set', interrupted), mock.patch.object(os, '_exit', not_exiting):
            scope.handler(signal.SIGHUP, None)
        self.assertEqual((sets, scope.received), ([1], [signal.SIGHUP] * 2))

    def test_a_second_signal_ends_the_process_and_the_child_with_it(self):
        scope, clock = box.SignalScope(), [100.0]
        with mock.patch.object(os, '_exit', not_exiting), mock.patch.object(time, 'monotonic', lambda: clock[0]):
            scope.handler(signal.SIGTERM, None)                                    # the first: recorded, no child to signal
            self.assertTrue(scope.stop.is_set())
            clock[0] += box.SignalScope.ESCALATE_AFTER                             # what a closing terminal repeats comes sooner
            with self.assertRaises(Exited) as raised:
                scope.handler(signal.SIGHUP, None)                                  # the second: no child, the process ends
            self.assertEqual(raised.exception.args, (128 + signal.SIGHUP,))
            child = box.start(['/usr/bin/sleep', '30'], start_new_session=True)
            scope.take(child)
            with self.assertRaises(Exited):
                scope.handler(signal.SIGINT, None)
            self.assertEqual(child.wait(30), -signal.SIGKILL)                      # the whole group of the child was killed first
        scope.settle()

    def test_a_fresh_name_is_the_prefix_and_128_random_bits(self):
        first, second = box.fresh_name(), box.fresh_name()
        self.assertNotEqual(first, second)
        self.assertRegex(first, r'^' + box.NAME_PREFIX + r'[0-9a-f]{32}$')

    def test_an_oci_config_that_is_no_object_is_a_problem_not_a_crash(self):
        self.assertEqual(box.oci_problems(['not', 'an', 'object'], {}, 'mcp', None, []), (['the OCI config is not an object'], []))
