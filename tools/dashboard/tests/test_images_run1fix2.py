"""Run-1 fix round 2 (review RF1-P2-1): the canary listener's life is part of what a check with it proves.

With no listener on the host, a canary passes on refusals and timeouts and the host-side log records nothing, so a check that ran while the listener was gone
proved nothing. The listener keeps each attempt's outcome in its own object, and `require_running(seconds)` (asked before each step) and `lost()` (asked after
the last) say whether it was running the whole time. (No build starts the listener now: a build has no network, and the egress relay brings the next one. The
listener is kept for the relay's canary; `images.build` used to ask these two questions around each build and its tests are gone with that use.)
Nothing here starts Podman; the hosts are test_images.FakeHost.
"""

import threading
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import images
from tools.dashboard.images import CheckError, HostResult
from tools.dashboard.tests import test_images
from tools.dashboard.tests.test_images import FakeHost


class Gone(FakeHost):
    """A host whose listener says `ready` and then ends in the way `after_ready` says (after `wait_for` is set, when one is given)."""

    def __init__(self, *args, after_ready, wait_for=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.after_ready, self.wait_for = after_ready, wait_for

    def canary_listener(self, code, words, *, timeout):
        (Path(words[0]) / 'ready').write_text('127.0.0.1')
        if self.wait_for is not None:
            self.wait_for.wait(30)
        return self.after_ready()


def raises():
    raise OSError('the listener died right after it started')


class AListenerThatEndsAfterItSaidReady(test_images.Base):
    def ended(self, after_ready):
        """A listener that said `ready` and then ended; `lost()` after its thread has ended."""
        listener = images.CanaryListener(Gone(self.tmp, after_ready=after_ready), self.tmp / 'gone', address='127.0.0.1')
        with listener:
            listener.thread.join(10)
            self.assertFalse(listener.thread.is_alive())
            return listener, listener.lost()

    def test_a_runner_that_raised_after_ready_is_lost_and_named(self):
        _, message = self.ended(raises)
        self.assertRegex(message, r'canary listener stopped before the build ended .*runner failed.*died right after it started')
        self.assertIn('no listener on the host', message)

    def test_a_listener_that_exited_non_zero_after_ready_is_lost_and_named(self):
        _, message = self.ended(lambda: HostResult(1, b'', b'listener crashed'))
        self.assertRegex(message, r'canary listener stopped before the build ended .*exited with status 1.*listener crashed')

    def test_a_listener_that_exited_by_itself_is_lost(self):
        """Its limit ran out (it exits 0 then, as it does on `stop`): told apart from `stop` because it ended before `stop` was written."""
        _, message = self.ended(lambda: HostResult(0, b'', b''))
        self.assertRegex(message, r'canary listener stopped before the build ended .*its limit of [0-9]+ s ran out')

    def test_a_listener_whose_time_runs_out_between_two_steps_fails_before_the_second(self):
        first_done = threading.Event()
        listener = images.CanaryListener(Gone(self.tmp, after_ready=lambda: HostResult(0, b'', b''), wait_for=first_done), self.tmp / 'between', address='127.0.0.1')
        with listener:
            listener.require_running(10)                                    # the first step starts with a listener
            first_done.set()                                                # ... and the listener ends while it runs
            listener.thread.join(10)
            with self.assertRaisesRegex(CheckError, 'canary listener stopped before the build ended'):
                listener.require_running(10)                                # the second step does not start
            self.assertIn('stopped before', listener.lost())


class TheListenersTime(test_images.Base):
    def test_a_listener_with_too_little_time_left_is_not_good_enough_for_a_step(self):
        host = FakeHost(self.tmp)
        with images.CanaryListener(host, self.tmp / 'short', address='127.0.0.1', limit=100) as listener:
            listener.require_running(50)
            with self.assertRaisesRegex(CheckError, 'would run out of time before this build ends'):
                listener.require_running(images.BUILD_TIMEOUT)
            self.assertIsNone(listener.lost())

    def test_a_healthy_listener_is_never_reported_lost(self):
        host = FakeHost(self.tmp)
        with images.CanaryListener(host, self.tmp / 'healthy', address='127.0.0.1', limit=5000) as listener:
            self.assertIsNone(listener.lost())
            listener.require_running(images.BUILD_TIMEOUT)
            listener.finish()
            self.assertIsNone(listener.lost(), 'told to stop is not stopped by itself')
            self.assertEqual(listener.finish(), [])                              # finishing twice is harmless

    def test_no_helper_of_the_old_build_integration_is_left(self):
        for name in ('listener_limit', 'EXAMINE_ALLOWANCE', 'LISTENER_MARGIN', 'pull_base', 'BUILD_NETWORK'):
            self.assertFalse(hasattr(images, name), name)


class AttemptsAreSeparate(test_images.Base):
    def test_a_slow_thread_of_an_earlier_attempt_cannot_write_into_the_next_attempt(self):
        release, threads = threading.Event(), []

        class Slow(FakeHost):
            starts = 0

            def canary_listener(self, code, words, *, timeout):
                self.starts += 1
                if self.starts == 1:
                    (Path(words[0]) / 'error').write_text('cannot listen on 127.0.0.1:1: Address already in use')
                    threads.append(threading.current_thread())
                    release.wait(10)
                    raise OSError('the first attempt failed, late')
                return super().canary_listener(code, words, timeout=timeout)
        unhandled = []
        with mock.patch.object(images.CanaryListener, 'START_WAIT', 0.3), mock.patch.object(images.CanaryListener, 'JOIN_WAIT', 0.3), \
                mock.patch.object(threading, 'excepthook', unhandled.append):
            with images.CanaryListener(Slow(self.tmp), self.tmp / 'slow', address='127.0.0.1') as listener:
                release.set()
                threads[0].join(5)
                self.assertFalse(threads[0].is_alive())
                self.assertIsNone(listener.failure)
                self.assertIsNone(listener.lost())
        self.assertEqual(unhandled, [])


if __name__ == '__main__':
    unittest.main()
