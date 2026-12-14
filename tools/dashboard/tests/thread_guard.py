"""A base for tests that start threads (a relay and its readers and writers): no thread the test started is alive when the test returns.

A thread left behind (a relay's client reader waits `eof_grace` for the server after the client ended) is found by a later test of another
file that needs a single-threaded process (the supervisor and toolchain suites: "CI requires a single-threaded supervisor"), or by a
check of the number of threads, and only on a runner slow enough to run it inside the window. The check is a cleanup registered in setUp,
so it runs after every cleanup the test registered itself (those close the pipes a blocked thread waits on)."""
import threading
import time
import unittest

THREAD_DEADLINE = 10.0          # how long a thread of the test is given to end after the test's own cleanups


class NoThreadLeft(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.threads_before = set(threading.enumerate())
        self.addCleanup(self.assert_no_thread_left)

    def assert_no_thread_left(self):
        deadline = time.monotonic() + THREAD_DEADLINE
        while True:
            alive = [t for t in threading.enumerate() if t not in self.threads_before and t.is_alive()]
            if not alive or time.monotonic() > deadline:
                break
            for thread in alive:
                thread.join(0.05)
        self.assertEqual(alive, [], 'a thread started by this test is still alive')
