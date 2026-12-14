"""The last test of the stubbed suite: no stubbed test, and no child process of one, started the real distrobox-host-exec or the real
Podman, and none tried and was refused.

box.py's executor records every start (and every refusal by the real-host latch) in process-wide lists and appends it to the file
OC_DASHBOARD_REAL_HOST_LOG, which every child inherits (the latch is put into each child's environment): so a child that tried is seen
here too. This runs after every other test file of the run (the name sorts last)."""

import os
import unittest

from tools.dashboard import box


class NoRealHost(unittest.TestCase):
    @unittest.skipIf(os.environ.get('OC_DASHBOARD_PODMAN') == '1', 'the real-Podman probes run on purpose')
    def test_the_latch_was_set_for_the_whole_run_and_names_a_log(self):
        self.assertTrue(box.latch_active())
        self.assertTrue(box.real_host_log_path())
        self.assertTrue(os.path.isfile(box.real_host_log_path()))

    @unittest.skipIf(os.environ.get('OC_DASHBOARD_PODMAN') == '1', 'the real-Podman probes run on purpose')
    def test_the_whole_suite_made_zero_real_host_executions_and_zero_refused_attempts(self):
        self.assertEqual(box.real_host_starts(), ())
        self.assertEqual(box.real_host_attempts(), ())
        with open(box.real_host_log_path(), 'rb') as stream:                     # the parent's and every child's
            self.assertEqual(stream.read(), b'')


if __name__ == '__main__':
    unittest.main()
