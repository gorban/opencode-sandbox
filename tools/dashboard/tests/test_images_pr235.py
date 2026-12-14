"""PR #235 round (an external review finding on the canary listener): the host canary listener must END cleanly, and it must see what was already waiting.

`CanaryListener.finish()` samples `alive_at_stop` before it stops and joins the listener, and `lost()` used to return None whenever that was True. So a
listener that hung past JOIN_WAIT, that exited non-zero when told to stop (for example `OSError` writing `hits`), or whose runner raised after the sample, still
counted as "not lost", and the canary passed with a record that could not be trusted. After `finish()`, `lost()` now requires the thread no longer alive,
no failure and an answer with status 0; anything else is lost, with the reason.

`CANARY_LISTENER` also left as soon as `stop` existed, without taking the connections already queued on its sockets. It now makes one last non-blocking
pass over every socket (bounded) and records what it finds. Its sha256 is pinned in box.py (`box.CANARY_LISTENER_SHA256`) and changes with its text.

The listener's host is a stand-in (test_images.FakeHost) that ends in the way each test says; nothing starts Podman. (No build starts the listener now: a build
has no network. The listener is kept for the egress relay's canary, and these tests hold what `lost()` must say then.)
"""

import os
import socket
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import box, images
from tools.dashboard.images import CheckError, HostResult, ImageMissing
from tools.dashboard.tests import test_images
from tools.dashboard.tests.test_images import FakeHost, build_image, userspace_files


def wait_for_stop(directory, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not (Path(directory) / 'stop').exists():
        time.sleep(0.02)


class Ending(FakeHost):
    """A host whose listener says `ready`, runs until it is told to stop (or `release` is set) and then ends in the way `ending` says."""

    def __init__(self, *args, ending, **kwargs):
        super().__init__(*args, **kwargs)
        self.ending, self.release = ending, threading.Event()

    def canary_listener(self, code, words, *, timeout):
        (Path(words[0]) / 'ready').write_text('127.0.0.1')
        if self.ending == 'hang':                                 # ignores `stop`: ends only when the test lets it
            self.release.wait(20)
            return HostResult(0, b'', b'')
        wait_for_stop(words[0])
        if self.ending == 'non-zero':
            return HostResult(1, b'', b"OSError: [Errno 28] No space left on device: 'hits'")
        if self.ending == 'raises':
            raise OSError('the runner failed after the stop')
        return HostResult(0, b'', b'')                            # 'clean'


class Builds(test_images.Base):
    def setUp(self):
        super().setUp()
        self.host_dir = self.tmp / 'host'
        self.host_dir.mkdir()
        self.lock = test_images.userspace_lock()
        self.addCleanup(self.release_all)
        self.hosts = []

    def release_all(self):
        for host in self.hosts:
            host.release.set()

    def host(self, ending, **kwargs):
        host = Ending(self.host_dir, ending=ending, specs=[userspace_files()], **kwargs)
        self.hosts.append(host)
        return host

    def lost_after_finish(self, ending):
        """What `lost()` says about a listener that ends in the way `ending` says, once `finish()` has told it to stop."""
        host = self.host(ending)
        with mock.patch.object(images.CanaryListener, 'JOIN_WAIT', 0.5):
            listener = images.CanaryListener(host, self.tmp / f'l-{ending}', address='127.0.0.1')
            with listener:
                listener.finish()
            return listener.lost()


class AListenerThatDoesNotEndCleanlyWhenToldToStop(Builds):
    def test_a_listener_that_hangs_past_join_wait_is_lost(self):
        self.assertRegex(self.lost_after_finish('hang'),
                         r'did not end cleanly when it was told to stop \(it was still running [0-9.]+ s after it was told to stop\)')

    def test_a_listener_that_exits_non_zero_on_stop_is_lost(self):
        self.assertRegex(self.lost_after_finish('non-zero'), r'did not end cleanly when it was told to stop \(it exited with status 1: .*No space left on device')

    def test_a_runner_that_raises_after_the_sample_is_lost(self):
        self.assertRegex(self.lost_after_finish('raises'), r'did not end cleanly when it was told to stop \(its runner failed: .*after the stop')

    def test_a_listener_that_ends_cleanly_on_stop_is_not_lost(self):
        self.assertIsNone(self.lost_after_finish('clean'))

    def test_lost_is_decided_after_finish_from_the_thread_the_failure_and_the_status(self):
        with mock.patch.object(images.CanaryListener, 'JOIN_WAIT', 0.3):
            for ending, expected in (('clean', None), ('non-zero', 'status 1'), ('raises', 'runner failed'), ('hang', 'still running')):
                with self.subTest(ending):
                    host = self.host(ending)
                    listener = images.CanaryListener(host, self.tmp / f'l-{ending}', address='127.0.0.1')
                    with listener:
                        self.assertIsNone(listener.lost(), 'running, not yet told to stop')
                        listener.finish()
                    if expected is None:
                        self.assertIsNone(listener.lost())
                    else:
                        self.assertIn(expected, listener.lost())
                    host.release.set()


class AListenerThatStallsAndEndsCleanlyLater(Builds):
    """PR235-P3-1: `lost()` used to ask the thread whether it was alive when `lost()` was called, not when `finish()`'s join timed out. A listener that
    stalled past JOIN_WAIT, then recorded a hit and exited 0, flipped from lost to None. `finish()` now records the thread's liveness right after the
    join and `lost()` reads only that. A hit the stalled listener records afterwards shows in `hits()` (a file it writes), never in the verdict, which was
    final when `finish()` returned: a listener that was dead at the join has recorded everything it ever will, and one that was not is lost for good."""

    def test_a_listener_that_stalled_past_join_wait_stays_lost_after_it_ends_with_a_hit_and_status_0(self):
        class Stalls(FakeHost):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.release = threading.Event()

            def canary_listener(self, code, words, *, timeout):
                (Path(words[0]) / 'ready').write_text('127.0.0.1')
                self.release.wait(20)                                       # ignores `stop` until the test lets it go
                with open(Path(words[0]) / 'hits', 'a') as stream:           # then records a connection and ends cleanly
                    stream.write('127.0.0.1 <- 192.0.2.1\n')
                return HostResult(0, b'', b'')
        host = Stalls(self.tmp)
        self.addCleanup(host.release.set)
        with mock.patch.object(images.CanaryListener, 'JOIN_WAIT', 0.3):
            listener = images.CanaryListener(host, self.tmp / 'stalls', address='127.0.0.1')
            with listener:
                hits_at_finish = listener.finish()
                first = listener.lost()
                thread = listener.thread
                host.release.set()
                thread.join(10)
                self.assertFalse(thread.is_alive(), 'the listener has ended now, cleanly')
                self.assertEqual(listener.result.status, 0)
                second = listener.lost()
                late_hits = listener.hits()
        self.assertEqual(hits_at_finish, [])
        self.assertIn('still running', first)
        self.assertEqual(second, first, 'the verdict does not change when the listener ends later')
        self.assertEqual(late_hits, ['127.0.0.1 <- 192.0.2.1'], 'the late hit is in the record, and the verdict does not depend on it')


class AConnectionQueuedWhenTheListenerIsToldToStop(Builds):
    def free_port(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            return probe.getsockname()[1]

    def test_it_is_recorded_and_answered(self):
        """`stop` exists before the listener starts and its `ready` is a FIFO: the listener binds, then waits for a reader of `ready`, so the connection
        below is queued on its socket when it first looks at `stop`. The old listener left without it; the new one takes it in its last pass."""
        directory = self.tmp / 'queued'
        directory.mkdir(mode=0o700)
        os.mkfifo(directory / 'ready')
        (directory / 'stop').touch()
        port, nonce = self.free_port(), 'ab' * 16
        words = [str(directory), str(port), nonce, '127.0.0.1', '30']
        answer = []
        host = FakeHost(self.tmp)                                  # runs the pinned listener code locally, as the host runner would on the host
        thread = threading.Thread(target=lambda: answer.append(host.canary_listener(images.CANARY_LISTENER, words, timeout=60)))
        thread.start()
        deadline = time.monotonic() + 20
        client = None
        while client is None and time.monotonic() < deadline:
            try:
                client = socket.create_connection(('127.0.0.1', port), timeout=5)
            except OSError:
                time.sleep(0.05)
        self.assertIsNotNone(client, 'the listener never listened')
        with client:
            (directory / 'ready').read_text()                      # lets the listener go on
            thread.join(30)
            self.assertFalse(thread.is_alive())
            client.settimeout(5)
            received = client.recv(100)
        self.assertEqual(answer[0].status, 0, answer[0].stderr)
        self.assertEqual(received, nonce.encode() + b'\n')
        self.assertEqual((directory / 'hits').read_text(), '127.0.0.1 <- 127.0.0.1\n')

    def test_the_last_pass_is_bounded_and_looks_at_every_socket(self):
        text = images.CANARY_LISTENER
        self.assertIn('for _ in range(1000)', text)
        self.assertIn('server.settimeout(0)', text)
        self.assertLess(text.index("os.path.exists(os.path.join(directory, 'stop'))"), text.index('server.settimeout(0)'))


if __name__ == '__main__':
    unittest.main()
