"""Run-1 fix round 2 (review RF1-P2-1): the canary listener's life is part of what a build proves.

With no listener on the host, the Containerfile's canary passes on refusals and timeouts and the host-side log records nothing, so a build that ran
while the listener was gone checked nothing. Round 1 of the fix caught the exception of the listener's thread to name a failure BEFORE `ready`; a
runner that raised (or returned non-zero) AFTER `ready` then ended the thread silently and the build returned a record. Also the listener ran for a
fixed 1500 s, less than the 3600 s one build may take and far less than the two builds of the browsers image.

The listener now keeps each attempt's outcome in its own object, is asked before every build whether it is running and has the time, is asked once more
after the last build, and gets a limit that covers every build. Nothing here starts Podman; the hosts are test_images.FakeHost.
"""

import threading
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import images
from tools.dashboard.images import CheckError, HostResult, ImageMissing
from tools.dashboard.tests import test_images
from tools.dashboard.tests.test_images import FakeHost, build_image, userspace_files


class Gone(FakeHost):
    """A host whose listener says `ready` and then ends in the way `after_ready` says. The first build waits until the listener's thread has ended,
    so that the order of events is the same on every run (a real listener ends at some point of the builds, never at a fixed one)."""

    def __init__(self, *args, after_ready, wait_for_first_build=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.after_ready = after_ready
        self.wait_for_first_build = wait_for_first_build
        self.listener_thread = None
        self.first_build_done = threading.Event()
        self.builds = 0

    def canary_listener(self, code, words, *, timeout):
        self.listener_thread = threading.current_thread()
        (Path(words[0]) / 'ready').write_text('127.0.0.1')
        if self.wait_for_first_build:
            self.first_build_done.wait(30)
        return self.after_ready()

    def podman(self, args, **kwargs):
        result = super().podman(args, **kwargs)
        if args[0] == 'build':
            self.builds += 1
            self.first_build_done.set()
            if self.listener_thread is not None and self.listener_thread is not threading.current_thread():
                self.listener_thread.join(5)
        return result


def raises():
    raise OSError('the listener died right after it started')


class Builds(test_images.Base):
    """The scratch state of a build with a stand-in host (not test_images.BuildTests: a subclass would run its tests again)."""

    def setUp(self):
        super().setUp()
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.lock = test_images.userspace_lock()


class AListenerThatEndsAfterItSaidReady(Builds):
    def run_build(self, host, **options):
        unhandled = []
        with mock.patch.object(threading, 'excepthook', unhandled.append):
            with self.assertRaises(CheckError) as caught:
                build_image('userspace', host=host, directory=self.directory, lock=self.lock, **options)
        self.assertEqual(unhandled, [])
        self.assertFalse((self.directory / 'images.json').exists())
        with self.assertRaises(ImageMissing):
            images.local_record('userspace', self.directory, self.lock)
        return str(caught.exception)

    def test_a_runner_that_raised_after_ready_fails_the_build_and_names_it(self):
        message = self.run_build(Gone(self.host_dir, specs=[userspace_files()], after_ready=raises))
        self.assertRegex(message, r'canary listener stopped before the build ended .*runner failed.*died right after it started')
        self.assertIn('no listener on the host', message)

    def test_a_listener_that_exited_non_zero_after_ready_fails_the_build_and_names_it(self):
        message = self.run_build(Gone(self.host_dir, specs=[userspace_files()],
                                      after_ready=lambda: HostResult(1, b'', b'listener crashed')))
        self.assertRegex(message, r'canary listener stopped before the build ended .*exited with status 1.*listener crashed')

    def test_a_listener_that_exited_by_itself_fails_the_build(self):
        """Its limit ran out (it exits 0 then, as it does on `stop`): told apart from `stop` because it ended before `stop` was written."""
        message = self.run_build(Gone(self.host_dir, specs=[userspace_files()], after_ready=lambda: HostResult(0, b'', b'')))
        self.assertRegex(message, r'canary listener stopped before the build ended .*its limit of [0-9]+ s ran out')

    def test_a_listener_whose_time_runs_out_between_two_builds_fails_before_the_second(self):
        host = Gone(self.host_dir, specs=[userspace_files(), userspace_files()], after_ready=lambda: HostResult(0, b'', b''),
                    wait_for_first_build=True)
        message = self.run_build(host, builds=2)
        self.assertRegex(message, r'canary listener stopped before the build ended')
        self.assertEqual(host.builds, 1, 'the second build must not start with no listener')
        self.assertEqual(host.images, {}, 'the first build\'s image is removed again')

    def test_a_listener_that_ended_while_the_last_build_ran_fails_that_build_too(self):
        host = Gone(self.host_dir, specs=[userspace_files()], after_ready=lambda: HostResult(0, b'', b''), wait_for_first_build=True)
        message = self.run_build(host)
        self.assertRegex(message, r'canary listener stopped before the build ended')
        self.assertEqual(host.builds, 1)
        self.assertEqual(host.images, {})


class TheListenersLimit(Builds):
    def limit_of(self, host):
        return int(host.listener_runs[0][1][4])

    def test_the_limit_covers_every_build_of_the_run(self):
        for builds in (1, 2):
            with self.subTest(builds=builds):
                host = FakeHost(self.host_dir, specs=[userspace_files() for _ in range(builds)])
                state = self.tmp / f'state{builds}'
                state.mkdir(mode=0o700)
                build_image('userspace', host=host, directory=state, lock=self.lock, builds=builds)
                limit = self.limit_of(host)
                self.assertEqual(limit, images.listener_limit(builds))
                self.assertGreaterEqual(limit, builds * images.BUILD_TIMEOUT + (builds - 1) * images.EXAMINE_ALLOWANCE + images.LISTENER_MARGIN)
                self.assertLess(limit, 100000)                                   # the host's words take at most five digits

    def test_the_browsers_image_gets_two_builds_worth(self):
        self.assertGreater(images.listener_limit(2), 2 * images.BUILD_TIMEOUT)
        self.assertGreater(images.listener_limit(2), images.listener_limit(1) + images.BUILD_TIMEOUT)

    def test_a_run_too_long_for_five_digits_is_refused(self):
        with self.assertRaisesRegex(CheckError, 'do not fit one canary listener'):
            images.listener_limit(30)

    def test_a_listener_with_too_little_time_left_is_not_good_enough_for_a_build(self):
        host = FakeHost(self.tmp)
        with images.CanaryListener(host, self.tmp / 'short', address='127.0.0.1', limit=100) as listener:
            listener.require_running(50)
            with self.assertRaisesRegex(CheckError, 'would run out of time before this build ends'):
                listener.require_running(images.BUILD_TIMEOUT)
            self.assertIsNone(listener.lost())

    def test_a_build_whose_listener_cannot_outlast_it_fails_before_any_build(self):
        host = FakeHost(self.host_dir, specs=[userspace_files()])
        with mock.patch.object(images, 'listener_limit', lambda count: 100):
            with self.assertRaisesRegex(CheckError, 'would run out of time before this build ends'):
                build_image('userspace', host=host, directory=self.directory, lock=self.lock)
        self.assertFalse([call for call in host.calls if call[0] == 'build'])
        self.assertFalse((self.directory / 'images.json').exists())

    def test_a_healthy_listener_is_never_reported_lost(self):
        host = FakeHost(self.tmp)
        with images.CanaryListener(host, self.tmp / 'healthy', address='127.0.0.1', limit=images.listener_limit(1)) as listener:
            self.assertIsNone(listener.lost())
            listener.require_running(images.BUILD_TIMEOUT)
            listener.finish()
            self.assertIsNone(listener.lost(), 'told to stop is not stopped by itself')
            self.assertEqual(listener.finish(), [])                              # finishing twice is harmless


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
