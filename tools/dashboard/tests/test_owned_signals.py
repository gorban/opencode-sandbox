"""box.owned_signals: every command that runs a box through box.run_box owns SIGTERM, SIGINT and SIGHUP from before its session starts
until its teardown has ended. The shared part is tested here on the canary; generate and the docs refresh each show that they use it.
Everything runs on the fake host: nothing starts real Podman and nothing contacts a registry."""

import contextlib
import io
import json
import os
import pathlib
import signal
import threading
import time
import unittest
from unittest import mock

from tools.dashboard import box, egress, generate as gen, images, svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as docs_support, test_generate
from tools.dashboard.tests.box_support import IMAGE, BoundedTestCase, Scratch
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_hardening import SLEEPING_PID, SLEEPING_PODMAN, sigterm_blocked, wait_dead


class Gone(io.StringIO):
    """A stream of a terminal that closes when the signal arrives: from then on writing fails, and so does closing, which flushes."""
    now = False

    def write(self, text):
        if Gone.now:
            raise OSError(5, 'Input/output error')
        return super().write(text)

    def close(self):
        super().close()
        if Gone.now:
            raise OSError(5, 'Input/output error')


@contextlib.contextmanager
def arriving(number, module, real, call=1):
    """`number` arrives as `real`, a function of `module`, is called for the `call`-th time. A handler of the test's own stands where the process
    would otherwise die: it must see nothing, and it must be back afterwards."""
    name, count, missed = real.__name__, [], []

    def wrapper(*args, **kwargs):
        count.append(name)
        if len(count) == call:
            Gone.now = True
            for _ in range(2 if number == signal.SIGHUP else 1):          # a closing terminal sends SIGHUP twice, at once
                signal.raise_signal(number)
        return real(*args, **kwargs)

    def note(got, _frame):
        missed.append(got)
    before = signal.signal(number, note)
    try:
        with mock.patch.object(module, name, wrapper):
            yield
        if signal.getsignal(number) is not note:
            raise AssertionError('the handler from before the command is not back')
    finally:
        Gone.now = False
        signal.signal(number, before)
    if missed or len(count) < call:
        raise AssertionError(f'signals the command did not own: {missed}; calls of {name}: {len(count)}')


class SignalCase(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()

    def assert_nothing_left(self):
        self.assertEqual(self.s.containers(), {})
        for name in ('sessions', 'run', 'scratch'):
            path = self.s.base / name
            self.assertEqual(sorted(os.listdir(path)) if path.is_dir() else [], [], name)
        self.assertIsNone(box.SignalScope.current)


class Canary(SignalCase):
    """The shared part (owned_signals, run_box) through the command that has nothing else around it."""

    def canary(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(box.sys, 'stdout', out), mock.patch.object(box.sys, 'stderr', err):
            status = box.main(['canary'])
        return status, out.getvalue(), err.getvalue()

    def test_a_signal_ends_the_canary_with_its_status_and_no_second_box(self):
        cases = [(signal.SIGTERM, box.inspect_problems, 1, 0), (signal.SIGHUP, box.inspect_problems, 1, 0),
                 (signal.SIGINT, box.create_box, 1, 0), (signal.SIGTERM, box.remove_named, 1, 1), (signal.SIGTERM, box.remove_named, 2, 1)]
        for number, real, call, started in cases:
            with self.subTest(signal=number, name=real.__name__, call=call):
                self.s.log.write_text('')
                self.s.set_conf({'sleep': 60} if not started else {})
                with arriving(number, box, real, call), mock.patch.object(box, '_run_relay_canary') as relay:
                    status, out, err = self.canary()
                self.assertEqual((status, out), (128 + number, ''))
                self.assertIn('stopped by a signal', err)
                self.assertEqual((len(self.s.runs()), len(self.s.starts())), (1, started))
                # only a signal in the last removal of the first session finds the relay canary still to come: run_box refuses it there
                self.assertEqual(relay.call_count, 1 if call == 2 else 0)
                self.assert_nothing_left()

    def test_an_unconfirmed_removal_is_reported_with_the_status_of_the_signal(self):
        self.s.set_conf({'rm_status': 1})
        with arriving(signal.SIGTERM, box, box.inspect_problems):
            status, _out, err = self.canary()
        self.assertEqual(status, 128 + signal.SIGTERM)
        self.assertIn('teardown was not confirmed', err)

    def canary_spec(self, session):
        app = os.path.join(box.new_scratch(session), 'app')
        os.mkdir(app, 0o700)
        return box.RunSpec('canary-none', IMAGE, ('/bin/bash', '-c', box.CANARY_SCRIPT), mounts=(box.Mount(app, '/app', 'O'),))

    def test_a_caller_that_swallows_the_stop_starts_no_further_box_and_still_ends_with_the_status(self):
        for broad in (box.BoxError, Exception):
            with self.subTest(broad=broad.__name__):
                self.s.log.write_text('')
                swallowed = []
                with arriving(signal.SIGTERM, box, box.inspect_problems), self.assertRaises(box.Stopped) as stopped, box.owned_signals():
                    session = box.Session.start(self.s.base)
                    try:
                        spec = self.canary_spec(session)
                        for _ in range(2):
                            try:
                                box.run_box(spec, timeout=5, session=session)
                            except broad as exc:
                                swallowed.append(type(exc))
                    finally:
                        self.assertTrue(session.finish())
                self.assertEqual(swallowed, [box.Stopped, box.Stopped])
                self.assertEqual(stopped.exception.status, 128 + signal.SIGTERM)
                self.assertEqual((len(self.s.runs()), self.s.starts()), (1, []))
                self.assert_nothing_left()

    def test_a_box_without_an_owner_of_the_signals_is_not_run(self):
        session = box.Session.start(self.s.base)
        self.addCleanup(session.finish)
        spec = self.canary_spec(session)
        self.s.log.write_text('')
        self.assertIn('owns the signals', refused(self, box.run_box, spec, timeout=5, session=session))
        self.assertEqual(self.s.calls(), [])

    def test_a_refusal_without_a_signal_stays_what_it_is(self):
        with self.assertRaisesRegex(box.BoxError, 'refused: x') as caught, box.owned_signals():
            box.refuse('refused: x')
        self.assertNotIsInstance(caught.exception, box.Stopped)
        self.assertEqual(caught.exception.code, 1)


class Generate(SignalCase):
    def setUp(self):
        super().setUp()
        tarballs = test_generate.fake_tarballs()
        self.enterContext(mock.patch.object(gen, 'TARBALLS', tuple(spec for spec, _ in tarballs)))
        self.enterContext(mock.patch.object(gen, 'REPO_ROOT', self.s.repo))
        data = {spec['url']: content for spec, content in tarballs}
        self.context = gen.Context(str(self.s.node), IMAGE, '26.13.1', persistent=str(self.s.base), fetch=lambda url: data[url])
        self.target = self.s.repo / gen.TARGET
        (self.s.repo / 'apps' / 'dashboard').rmdir()
        (self.s.repo / 'apps').rmdir()

    def generate(self, terminal=io.StringIO):
        """`generate.py run` with the real run_box; the tree sv would have written is put into /work once the box is created."""
        out, real = terminal(), box.create_box
        self.s.set_conf({'stdout': test_generate.GOOD_OUTPUT})

        def create(spec, **kwargs):
            args = real(spec, **kwargs)
            test_generate.FakeBox()(spec)
            return args
        with mock.patch.object(box, 'create_box', create):
            return gen.main(['run'], stdout=out, context=self.context), '' if out.closed else out.getvalue()

    def test_a_signal_before_the_writing_leaves_no_app_and_no_box(self):
        for module, real, call, boxes in ((box, box.inspect_problems, 1, 1), (box, box.inspect_problems, 2, 2), (gen, gen.compare_manifests, 1, 2)):
            with self.subTest(name=real.__name__, call=call):
                self.s.log.write_text('')
                with arriving(signal.SIGTERM, module, real, call):
                    status, out = self.generate()
                self.assertEqual(status, 128 + signal.SIGTERM, out)
                self.assertIn('STOPPED stopped by a signal', out)
                self.assertFalse(self.target.exists())
                self.assertEqual(len(self.s.runs()), boxes)
                self.assert_nothing_left()

    def test_the_status_stays_when_the_terminal_is_gone(self):
        with arriving(signal.SIGHUP, box, box.inspect_problems):
            self.assertEqual(self.generate(terminal=Gone), (128 + signal.SIGHUP, ''))
        self.assertFalse(self.target.exists())
        self.assert_nothing_left()

    def test_a_signal_during_the_writing_lets_it_finish_and_the_status_says_so(self):
        with arriving(signal.SIGTERM, gen, gen.copy_generated):
            status, out = self.generate()
        self.assertEqual(status, 128 + signal.SIGTERM, out)
        self.assertIn('OK first run', out)
        self.assertIn('already done', out)
        self.assertTrue((self.target / gen.GENERATOR_MANIFEST).is_file())
        self.assert_nothing_left()


class SyncOnly(sd.BoxRunner):
    """The real runner; the install box, which needs the relay, is replaced by what it leaves."""

    def run(self, kind, scratch, pnpm_bin=None):
        if kind == 'install':
            return docs_support.FakeRunner().run(kind, scratch, pnpm_bin)
        return super().run(kind, scratch, pnpm_bin)


class DocsRefresh(SignalCase):
    def refresh(self, module, real, number=signal.SIGTERM, terminal=io.StringIO):
        clock = docs_support.FixedClock('2026-12-05')
        clock.start()
        self.addCleanup(clock.stop)
        files = self.enterContext(docs_support.Scratch())
        up = docs_support.Upstream(files.path)
        (files.path / 'app.json').write_bytes(docs_support.app_lock_bytes())
        (files.path / 'inputs.json').write_text(json.dumps(up.inputs()))
        self.out_dir = pathlib.Path(files.path / 'out')
        argv = ['refresh', '--inputs', str(files.path / 'inputs.json'), '--app-lock', str(files.path / 'app.json'), '--out', str(self.out_dir),
                '--sv-version', '1.7.1', '--no-live-check', '--remote-base', up.remote_base]
        runner, out, err = SyncOnly(self.s.node, IMAGE, persistent=str(self.s.base)), terminal(), terminal()
        with mock.patch.object(sd, 'Net', up.net), mock.patch.object(sd, 'make_runner', lambda: runner), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), arriving(number, module, real):
            status = sd.main(argv)
        self.assertEqual(status, 128 + number)
        self.assertEqual((out.closed, err.closed), (terminal is Gone, terminal is Gone))
        if terminal is not Gone:
            self.assertIn('stopped by a signal', err.getvalue())
        self.assertFalse(self.out_dir.exists())
        self.assert_nothing_left()

    def test_a_signal_in_the_read_back_of_the_sync_box_writes_no_output(self):
        self.refresh(box, box.inspect_problems)
        self.assertEqual((len(self.s.runs()), self.s.starts()), (1, []))

    def test_the_status_stays_when_the_terminal_is_gone(self):
        self.refresh(box, box.inspect_problems, signal.SIGHUP, Gone)

    def test_a_signal_between_the_fetches_starts_no_box(self):
        self.refresh(sd, sd.fetch_commit)
        self.assertEqual(self.s.runs(), [])

    def test_no_request_goes_out_after_a_signal(self):
        with self.assertRaises(box.Stopped) as stopped, box.owned_signals():
            signal.raise_signal(signal.SIGTERM)
            sd.Net().fetch('https://not-an-allowed-host.invalid/')             # without the stop it is refused for its host, never sent
        self.assertEqual(str(stopped.exception), 'stopped by a signal')
        self.assertEqual(stopped.exception.status, 128 + signal.SIGTERM)

    def hanging_remote(self):
        """(bare, repo, remote_base) of a fetch that never ends: HEAD of the remote is a FIFO without a writer, so the program git starts for the
        other side waits in open(). It holds git's stderr, as the https helper does."""
        files = self.enterContext(docs_support.Scratch())
        remote = files.path / 'remote' / 'o' / 'r.git'
        (remote / 'objects').mkdir(parents=True)
        (remote / 'refs').mkdir()
        os.mkfifo(remote / 'HEAD')
        return files.path / 'store', 'o/r', 'file://' + str(files.path / 'remote')

    def test_a_signal_ends_a_fetch_that_hangs_and_all_that_git_started(self):
        for number in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=number):
                bare, repo, remote_base = self.hanging_remote()
                children, begun = [], time.monotonic()

                def stop(number=number, children=children):
                    children.append(box.SignalScope.current.child)
                    os.kill(os.getpid(), number)
                timer = threading.Timer(1.0, stop)
                self.addCleanup(timer.cancel)
                with self.assertRaises(box.Stopped) as stopped, box.owned_signals():
                    timer.start()
                    sd.fetch_commit(bare, repo, 'a' * 40, remote_base)
                self.assertLess(time.monotonic() - begun, 8)
                self.assertEqual(stopped.exception.status, 128 + number)
                self.assertIn('git fetch failed', str(stopped.exception))
                self.assertFalse(box.group_alive(children[0]))

    def test_the_time_limit_of_a_fetch_holds_although_a_helper_keeps_the_pipe(self):
        bare, repo, remote_base = self.hanging_remote()
        with box.owned_signals():
            sd.git_run(bare.parent, 'init', '--quiet', '--bare')
            begun = time.monotonic()
            with self.assertRaisesRegex(sd.CannotCheck, r'timed out after 1\.0 seconds'):
                sd.git_run(bare.parent, 'fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', sd.remote_url(repo, remote_base),
                           'a' * 40, timeout=1.0, network=True, file_remote=True)
            self.assertLess(time.monotonic() - begun, 8)
            self.assertIsNone(box.SignalScope.current.child)


class ImageBuild(SignalCase):
    """`box.py image build`: the relay and the session go, and the one long call, `podman build`, gets the signal."""

    def build_args(self):
        context = self.s.root / 'context'
        context.mkdir(mode=0o700, exist_ok=True)
        containerfile = self.s.root / 'context.Containerfile'
        containerfile.write_text('FROM scratch\n')
        return ['build', '--pull=never', '--network=none', '--tag', 'localhost/oc-dashboard-userspace:build-' + 'a' * 12,
                '--file', str(containerfile), str(context)]

    def test_a_signal_ends_a_running_build_and_the_cleanup_after_it_still_runs(self):
        for number, blocked, status in ((signal.SIGTERM, False, None), (signal.SIGHUP, False, None), (signal.SIGTERM, True, 124)):
            with self.subTest(signal=number, blocked=blocked):
                started_in = self.s.root / f'build-{number}-{blocked}'
                started_in.mkdir()
                self.s.podman.write_text(SLEEPING_PODMAN)
                timer = threading.Timer(1.0, os.kill, (os.getpid(), number))
                self.addCleanup(timer.cancel)
                begun = time.monotonic()
                with self.assertRaises(box.Stopped) as stopped, box.owned_signals():
                    with sigterm_blocked() if blocked else contextlib.nullcontext():
                        timer.start()
                        result = box.HostRunner().podman(self.build_args(), timeout=60, cwd=started_in)
                    self.assertLess(time.monotonic() - begun, box.SignalScope.FORCE_AFTER + 6)          # the sleep is 30 seconds
                    self.assertNotEqual(result.status, 0)
                    if status is not None:
                        self.assertEqual(result.status, status)
                    self.assertIsNone(box.SignalScope.current.child)
                    self.s.write_podman()
                    self.assertEqual(box.HostRunner().podman(['image', 'exists', 'a' * 64], timeout=20).status, 0)
                self.assertEqual(stopped.exception.status, 128 + number)
                self.assertTrue(wait_dead(int((started_in / SLEEPING_PID).read_text())))

    def examine(self, mount_hook):
        """images.examine of a built image over the real host runner's tree hasher; returns (what Podman was asked, the stop)."""
        asked = []

        def podman(args, **_kwargs):
            asked.append(args[3])
            if args[3] == 'mount':
                mount_hook()
            return box.HostResult(0, b'/mnt/i\n', b'')
        host = mock.Mock(podman=podman, tree_hash=box.HostRunner().tree_hash)
        with self.assertRaises(box.Stopped) as stopped, box.owned_signals():
            images.examine('userspace', host, 'a' * 64, {})
        return asked, stopped.exception

    def test_a_signal_ends_the_listing_of_a_built_image_and_unmounts_it(self):
        self.s.podman.write_text(SLEEPING_PODMAN)
        timer = threading.Timer(1.0, os.kill, (os.getpid(), signal.SIGTERM))
        self.addCleanup(timer.cancel)
        begun = time.monotonic()
        with contextlib.chdir(self.s.root), mock.patch.object(images, 'cat_mounted', return_value=b''), \
                mock.patch.object(images, 'check_build_record', return_value={'package_set_sha256': 'x'}), \
                mock.patch.object(images, 'package_set_hash', return_value='x'), mock.patch.object(images, '_unowned_check'):
            asked, stop = self.examine(timer.start)
        self.assertLess(time.monotonic() - begun, 8)                      # the listing would take 30 seconds
        self.assertEqual((asked, stop.status), (['mount', 'unmount'], 128 + signal.SIGTERM))
        self.assertIn('tree listing failed', str(stop))
        self.assertTrue(wait_dead(int((self.s.root / SLEEPING_PID).read_text())))

    def test_a_signal_during_the_mount_starts_no_reading_and_unmounts(self):
        asked, stop = self.examine(lambda: signal.raise_signal(signal.SIGTERM))
        self.assertEqual((asked, stop.status), (['mount', 'unmount'], 128 + signal.SIGTERM))
        self.assertEqual(self.s.calls(), [])

    def test_the_command_removes_the_relay_and_the_session_and_ends_with_the_status(self):
        seen = []

        class Relay:
            build_network_arg, shim_port = '--network=ns:/run/user/1000/netns/netns-deadbeef', 18080

            def __init__(self, *_args, **_kwargs):
                seen.append('made')

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                seen.append('gone')
                return False

        def build(kind, **_kwargs):
            signal.raise_signal(number)
            box.refuse_when_stopped()
            raise AssertionError('the build went on')
        self.s.images.build = build
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(signal=number), mock.patch.object(egress, 'RelaySession', Relay):
                seen.clear()
                out, err = io.StringIO(), io.StringIO()
                before = signal.signal(number, lambda *_: seen.append('missed'))
                try:
                    with mock.patch.object(box.sys, 'stdout', out), mock.patch.object(box.sys, 'stderr', err):
                        status = box.main(['image', 'build', 'userspace'])
                finally:
                    signal.signal(number, before)
                self.assertEqual((status, out.getvalue(), seen), (128 + number, '', ['made', 'gone']))
                self.assertIn('stopped by a signal', err.getvalue())
                self.assert_nothing_left()

if __name__ == '__main__':
    unittest.main()
