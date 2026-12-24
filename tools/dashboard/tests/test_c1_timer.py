"""The hard-limit watchdog of BoundedTestCase is a Timer thread: when a test ends, it is gone (cancelled and joined), not left to end on its own a moment later."""

import io
import threading
import unittest

from tools.dashboard.tests.box_support import BoundedTestCase


class Quick(BoundedTestCase):
    def test_it_ends_at_once(self):
        self.assertTrue(True)


class TheWatchdog(unittest.TestCase):

    def test_a_test_that_ends_early_leaves_no_timer_alive_when_it_returns(self):
        before = set(threading.enumerate())
        result = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.loadTestsFromTestCase(Quick))
        self.assertTrue(result.wasSuccessful())
        self.assertEqual([t for t in threading.enumerate() if isinstance(t, threading.Timer) and t not in before], [])
