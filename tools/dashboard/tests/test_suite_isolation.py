"""The two ways one test file broke the others in the full run of 2026-11-30 (3 failures and 19 errors, all in test_toolchain_round2 and
round3, which pass when run alone), and the guards against both.

1. A child process left behind. The suite is one process; supervisor.supervise() refuses to start while that process has any child
   ("CI supervisor already has children"). The test container runs python3 as PID 1, so every orphan is a child of the test process, and
   `git commit`/`merge`/`fetch` start a detached `git maintenance run --auto`, which ends as a zombie nobody reaps. tests/child_guard.py now
   looks at the children after every test and fails a module check named for the module (these tests drive that code with fake children;
   none starts a process).
2. A module popped from sys.modules and never put back. box.py accepts a supervised run only from the `run` of the toolchain module that is
   in sys.modules; a test that popped it and let the import system load a second copy made every other file's toolchain.run refuse."""

import io
import pathlib
import unittest
from unittest import mock

from tools import dashboard
from tools.dashboard import box
from tools.dashboard.tests import child_guard as harness
from tools.dashboard.tests import test_box_hardening


class ChildCheck(unittest.TestCase):
    def setUp(self):
        self.states = {}
        self.reaped = []
        for name, value in (('_direct_children', lambda: set(self.states)), ('_state', self.states.get), ('_reap', self.reaped.append),
                            ('_describe', lambda pid: f'child {pid}'), ('_SETTLE', 0.0)):
            patcher = mock.patch.object(harness, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, value in (('_KNOWN_CHILDREN', set()), ('_LEAKS', {})):          # the suite's own records stay as they are
            patcher = mock.patch.object(harness, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def leaks(self):
        return harness._LEAKS.get('some_module', [])

    def test_a_child_that_is_still_running_is_a_leak_of_the_test_that_left_it_and_is_not_touched(self):
        self.states[41] = 'S'
        with mock.patch.object(harness, '_IS_INIT', True):
            harness._note_new_children('some_module', 'test_a')
        self.assertEqual(self.leaks(), [('test_a', 'child 41')])
        self.assertEqual(self.reaped, [])

    def test_a_finished_unreaped_child_is_a_leak_and_is_reaped_so_the_next_test_is_not_poisoned(self):
        self.states[42] = 'Z'
        with mock.patch.object(harness, '_IS_INIT', False):
            harness._note_new_children('some_module', 'test_b')
        self.assertEqual(self.leaks(), [('test_b', 'child 42')])
        self.assertEqual(self.reaped, [42])

    def test_as_pid_1_a_finished_orphan_is_reaped_and_is_not_a_leak(self):
        self.states[43] = 'Z'
        with mock.patch.object(harness, '_IS_INIT', True):
            harness._note_new_children('some_module', 'test_c')
        self.assertEqual(self.leaks(), [])
        self.assertEqual(self.reaped, [43])

    def test_a_leak_is_recorded_once_and_a_known_child_that_ends_later_is_reaped_without_a_second_record(self):
        self.states[44] = 'S'
        harness._note_new_children('some_module', 'test_d')
        harness._note_new_children('some_module', 'test_e')
        self.states[44] = 'Z'
        harness._note_new_children('some_module', 'test_f')
        self.assertEqual(self.leaks(), [('test_d', 'child 44')])
        self.assertEqual(self.reaped, [44])

    def test_the_module_check_fails_naming_the_module_the_test_and_the_child(self):
        self.states[45] = 'S'
        harness._note_new_children('some_module', 'tools.dashboard.tests.some_module.Case.test_g')
        check = harness._NoChildLeftBehind('some_module')
        result = unittest.TestResult()
        check.run(result)
        self.assertEqual(len(result.failures), 1)
        message = result.failures[0][1]
        for text in ('some_module left 1 child process', 'tools.dashboard.tests.some_module.Case.test_g', 'child 45', 'CI supervisor already has children'):
            self.assertIn(text, message)
        self.assertEqual(check.id(), 'some_module.no_child_process_left_behind')

    def test_the_module_check_passes_when_nothing_was_left_and_forgets_the_leaks_it_reported(self):
        result = unittest.TestResult()
        harness._NoChildLeftBehind('some_module').run(result)
        self.assertTrue(result.wasSuccessful())
        self.states[46] = 'S'
        harness._note_new_children('some_module', 'test_h')
        harness._NoChildLeftBehind('some_module').run(unittest.TestResult())
        self.assertEqual(self.leaks(), [])

    def test_load_tests_puts_a_check_named_for_the_module_after_the_tests_of_every_module(self):
        here = pathlib.Path(__file__).resolve().parent
        suite = unittest.TestLoader().discover(str(here), 'test_zz_no_real_host.py', top_level_dir=str(here.parents[2]))          # as the runner does, through the package's load_tests
        names = []

        def walk(item):
            for each in item:
                if isinstance(each, unittest.TestSuite):
                    walk(each)
                else:
                    names.append(each.id())
        walk(suite)
        self.assertIn('test_zz_no_real_host.no_child_process_left_behind', names)
        self.assertEqual(names.index('test_zz_no_real_host.no_child_process_left_behind'), len(names) - 1)
        self.assertTrue(any(name.startswith('tools.dashboard.tests.test_zz_no_real_host.') for name in names))


class LaneModulesAreRestored(unittest.TestCase):
    def test_a_test_file_that_pops_the_toolchain_leaves_the_one_every_other_file_holds_in_sys_modules_and_on_the_package(self):
        before = box.import_lane('toolchain')
        self.assertIs(dashboard.toolchain, before)
        # RealModules pops the toolchain and loads a second copy; run it as its own test run, then look at what it left
        result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(test_box_hardening.RealModules))
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertIs(box.import_lane('toolchain'), before)
        self.assertIs(dashboard.toolchain, before)


if __name__ == '__main__':
    unittest.main()
