"""The commands of box.py on the paths where a signal arrives while the box is being created, the toolchain refuses, the filter thread ends, or the canary shows a problem, and
the dispatch of `main` to the commands the other tests call directly."""

import contextlib
import errno
import io
import os
import signal
import sys
import threading
import types
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests.box_support import IMAGE, BoundedTestCase, Scratch


def term_during_create(*args, **kwargs):
    os.kill(os.getpid(), signal.SIGTERM)


class CommandsWithAFakeHost(BoundedTestCase):

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()

    def test_main_hands_mcp_cli_to_its_command_with_the_standard_streams(self):
        self.s.set_conf({'stdout': 'sections text\n'})
        out, err = io.TextIOWrapper(io.BytesIO()), io.TextIOWrapper(io.BytesIO())
        with mock.patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO())), mock.patch.object(sys, 'stdout', out), mock.patch.object(sys, 'stderr', err):
            status = box.main(['mcp-cli', 'list-sections'])
            out.flush()
            self.assertEqual((status, out.buffer.getvalue()), (0, b'sections text\n'))
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_a_signal_during_the_create_ends_each_command_without_starting_the_box(self):
        for label, run in (('mcp-cli', lambda: box.cmd_mcp_cli(['list-sections'], stdout=io.BytesIO(), stderr=io.BytesIO())),
                           ('mcp', lambda: box.cmd_mcp([], client_in=io.BytesIO(), client_out=io.BytesIO())),
                           ('run', lambda: box.cmd_run(['package', '--', '/opt/node/bin/node', '--version'], stdout=io.BytesIO(), stderr=io.BytesIO()))):
            with self.subTest(label), mock.patch.object(box, 'create_box', side_effect=term_during_create):
                self.assertEqual(run(), 128 + signal.SIGTERM)
                self.assertEqual(self.s.runs(), [])
                self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_a_started_box_without_a_descriptor_is_ended_and_leaves_nothing(self):
        """The check passed, but no descriptor is free once the box has started."""
        real, taken = box.SignalScope.take, []

        def take(scope, proc):
            taken.append(proc)
            with mock.patch.object(os, 'pidfd_open', side_effect=OSError(errno.EMFILE, 'none free')):
                real(scope, proc)
        for label, argv in (('mcp-cli', ['mcp-cli', 'list-sections']), ('mcp', ['mcp']), ('canary', ['canary']),
                            ('run', ['run', 'package', '--', '/opt/node/bin/node', '--version'])):
            self.s.set_conf({'hang': True} if label == 'mcp' else {'sleep': 60})
            streams = [io.TextIOWrapper(io.BytesIO()) for _ in range(3)]
            with self.subTest(label), mock.patch.object(box.SignalScope, 'take', take), mock.patch.object(sys, 'stdin', streams[0]), \
                    mock.patch.object(sys, 'stdout', streams[1]), mock.patch.object(sys, 'stderr', streams[2]):
                self.assertEqual(box.main(argv), 1)
                self.assertRegex(streams[2].buffer.getvalue(), b'was sent SIGKILL.*none free')
                self.assertEqual(taken[-1].returncode, -signal.SIGKILL)
                self.assertEqual(self.s.containers(), {})
                self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
                self.assertIsNone(box.SignalScope.current)
        self.assertEqual(len(taken), 4)

    def test_run_refuses_what_the_toolchain_refuses(self):
        with mock.patch.object(self.s.toolchain, "persistent_dir", side_effect=self.s.toolchain.CheckError("no persistent directory")):
            with self.assertRaisesRegex(box.BoxError, 'refused: no persistent directory'):
                box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO())
            with self.assertRaisesRegex(box.BoxError, 'refused: no persistent directory'):
                box.cmd_canary([])

    def test_a_filter_thread_that_exits_still_records_its_outcome_and_the_session_is_cleaned(self):
        hooked, pipes = [], []

        def exiting(client_in, client_out, child_in, child_out, **kwargs):
            pipes.extend((child_in, child_out))                                         # the child's two pipes: the relay owns them, and it is not going to close them
            raise SystemExit(3)
        with mock.patch.object(self.s.mcp_filter, "relay", exiting, create=True), mock.patch.object(threading, "excepthook", hooked.append):
            self.s.set_conf({})
            status = box.cmd_mcp([], client_in=io.BytesIO(), client_out=io.BytesIO())
        self.assertEqual(status, 1)                                                      # the outcome the thread recorded before it went on
        self.assertEqual([h.exc_type for h in hooked], [SystemExit])
        for pipe in pipes:
            pipe.close()
        self.assertEqual(len(pipes), 2)
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_the_canary_says_what_it_found_on_stderr_and_exits_one(self):
        results = {'app_untouched': {'entries': ['x']}}
        err = io.StringIO()
        out = io.StringIO()
        with mock.patch.object(box, 'verified_image', return_value=IMAGE), mock.patch.object(box, 'run_canary', return_value=results), \
                mock.patch.object(sys, 'stdout', out), mock.patch.object(sys, 'stderr', err):
            self.assertEqual(box.cmd_canary([]), 1)
        self.assertIn('"app_untouched"', out.getvalue())
        self.assertIn('box.py: canary: the overlay wrote through to the host app directory', err.getvalue())

    def test_a_box_that_is_read_back_with_something_unreadable_is_refused(self):
        run = lambda: box.cmd_run(['package', '--', '/opt/node/bin/node', '--version'], stdout=io.BytesIO(), stderr=io.BytesIO())
        self.s.set_conf({'inspect_patch': {'Mounts': 5}})
        with self.assertRaisesRegex(box.BoxError, 'unreadable inspect or OCI output'):
            run()
        self.s.set_conf({})
        with mock.patch.object(box, 'OCI_CONFIG_LIMIT', 1), self.assertRaisesRegex(box.BoxError, 'the OCI config could not be read'):
            run()
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_a_box_run_from_a_thread_that_is_not_the_main_one_owns_no_signals_and_just_runs(self):
        session = box.Session.start(self.s.base)
        self.addCleanup(session.finish)
        spec = box.RunSpec('package', IMAGE, ('/opt/node/bin/node', '--version'), mounts=(box.Mount(str(self.s.node), '/opt/node', 'ro,z'), box.Mount(str(self.s.app), '/app', 'O')))
        self.s.set_conf({'stdout': 'v26\n'})
        result = []
        worker = threading.Thread(target=lambda: result.append(box.run_box(spec, timeout=30, session=session, repo_root=self.s.repo, persistent=self.s.base,
                                                                           node_root=self.s.node)))
        worker.start()
        worker.join(60)
        self.assertEqual([r[:2] for r in result], [(0, b'v26\n')])


class ProcessGroups(unittest.TestCase):

    def test_a_group_that_cannot_be_probed_is_taken_to_be_alive(self):
        with mock.patch.object(signal, 'pidfd_send_signal', side_effect=PermissionError(1, 'not permitted')):
            self.assertTrue(box.group_alive(types.SimpleNamespace(group_fd=9)))
        with mock.patch.object(signal, 'pidfd_send_signal', side_effect=ProcessLookupError):
            self.assertFalse(box.group_alive(types.SimpleNamespace(group_fd=9)))
