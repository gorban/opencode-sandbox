"""Offline tests of the generator's fixed, fail-closed artifact handoff."""
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import errno
import io
import os
import pathlib
import shutil
import signal
import stat
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from tools.dashboard import box, generate as gen, toolchain
from tools.dashboard.tests.box_support import ScratchDir
from tools.dashboard.tests.test_generate import Env, FakeBox, tree_files


COMMAND = '/usr/bin/python3 -I -B tools/dashboard/generate.py run'
STRICT_COMMAND = COMMAND + ' --cache-only'
NODE = '26.13.1'
SIGINT_SENDER = pathlib.Path(__file__).parent / 'helpers' / 'generator_cache_sigint.py'


def signal_mask():
    return signal.pthread_sigmask(signal.SIG_BLOCK, ())


def cache_descriptors(root):
    """Snapshot only real descriptors that point into this test's cache."""
    found = {}
    for path in pathlib.Path('/proc/self/fd').iterdir():
        try:
            referent = pathlib.Path(os.readlink(path))
        except FileNotFoundError:   # the snapshot directory's own descriptor
            continue
        if referent.is_relative_to(root):
            found[int(path.name)] = referent
    return found


class StrictCache(Env):
    def setUp(self):
        self.real_default_root = box.default_persistent
        self.real_validated_root = toolchain.persistent_dir
        super().setUp()
        self.root = self.tmp / 'persistent'
        self.root.mkdir(mode=0o700)
        self.cache = self.root / 'generator-cache'
        self.cache.mkdir(mode=0o700)
        self.leaves = []
        for spec, data in self.specs:
            leaf = self.cache / spec['file']
            leaf.write_bytes(data)
            leaf.chmod(0o600)
            self.leaves.append(leaf)
        self.default_root = self.enterContext(mock.patch.object(box, 'default_persistent', return_value=str(self.root)))
        self.validated_root = self.enterContext(mock.patch.object(toolchain, 'persistent_dir', return_value=self.root))
        self.enterContext(mock.patch.object(gen, 'REPO_ROOT', self.repo))
        self.enterContext(mock.patch.object(gen.urllib.request, 'build_opener', side_effect=AssertionError('HTTPS attempted')))

    def cli(self, argv, ctx):
        out = io.StringIO()
        return gen.main(['run', *argv], stdout=out, context=ctx), out.getvalue()

    def blocked(self, code, message, argv=('--cache-only',), strict_root_unopened=False):
        """Any attempted acquisition fallback or downstream action trips before touching resources."""
        ctx = self.ctx(FakeBox())
        ctx.fetch = mock.Mock(side_effect=AssertionError('fetch attempted'))
        failure = AssertionError('admission refusal reached generation or publication')
        with ExitStack() as guard:
            for owner, name in ((ctx, 'new_scratch'), (gen, 'safe_members'), (gen, 'run_box'), (gen, 'copy_generated'),
                                (gen, 'verified_tarballs'), (gen, '_cached_tarball')):
                guard.enter_context(mock.patch.object(owner, name, side_effect=failure))
            if strict_root_unopened:
                guard.enter_context(mock.patch.object(gen, '_verified_fixed_cache', side_effect=failure))
            result, output = self.cli(argv, ctx)
        self.assertEqual(result, code, output)
        self.assertIn(message, output)
        ctx.fetch.assert_not_called()

    def seed_records(self, mode):
        app = self.repo / gen.TARGET
        app.mkdir(parents=True, exist_ok=True)
        (app / gen.GENERATOR_MANIFEST).write_text(gen.render_manifest(gen.header_lines(NODE), []))
        record = gen.generator_md(NODE)
        if mode == 'strict':
            record = record.replace(COMMAND, STRICT_COMMAND)
        (app / gen.GENERATOR_MD).write_text(record)
        return app

    def test_cache_misses_and_inadmissible_leaf_types_have_no_fallback(self):
        first, second = self.leaves
        for leaf, other in ((first, second), (second, first)):
            original = leaf.read_bytes()
            with self.subTest(missing=leaf.name):
                leaf.unlink()
                self.blocked(2, leaf.name)
            with self.subTest(link=leaf.name):
                leaf.symlink_to(other)
                self.blocked(2, leaf.name)
                leaf.unlink()
            with self.subTest(fifo=leaf.name):
                os.mkfifo(leaf, 0o600)
                self.blocked(2, 'not a regular file: ' + leaf.name)
                leaf.unlink()
            with self.subTest(directory=leaf.name):
                leaf.mkdir()
                self.blocked(2, 'not a regular file: ' + leaf.name)
                leaf.rmdir()
            leaf.write_bytes(original)
            leaf.chmod(0o600)

    def test_missing_linked_file_or_nonprivate_directory_is_refused_at_each_level(self):
        for directory in (self.root, self.cache):
            moved = directory.with_name(directory.name + '-moved')
            directory.rename(moved)
            with self.subTest(missing=directory.name):
                self.blocked(2, 'cannot admit the fixed generator cache')
            with self.subTest(link=directory.name):
                directory.symlink_to(moved, target_is_directory=True)
                self.blocked(2, 'cannot admit the fixed generator cache')
                directory.unlink()
            with self.subTest(file=directory.name):
                directory.touch()
                self.blocked(2, 'cannot admit the fixed generator cache')
                directory.unlink()
            moved.rename(directory)
            with self.subTest(mode=directory.name):
                directory.chmod(0o750)
                self.blocked(2, 'mode 0700')
                directory.chmod(0o700)

    def simulated_stat(self, path, replacement):
        original = os.fstat
        wanted = path.stat()

        def fstat(fd):
            info = original(fd)
            if os.path.samestat(info, wanted):
                return replacement
            return info

        return mock.patch.object(os, 'fstat', side_effect=fstat)

    def test_directory_descriptor_is_rechecked_for_type_and_owner(self):
        for directory in (self.root, self.cache):
            checks = (
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=os.getuid() + 1),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o700, st_uid=os.getuid()),
            )
            for info in checks:
                with self.subTest(directory=directory.name, stat=info), self.simulated_stat(directory, info):
                    self.blocked(2, 'must be a directory owned by the current user')

    def test_post_open_nonregular_descriptor_is_rejected_before_read(self):
        with self.simulated_stat(self.leaves[0], SimpleNamespace(st_mode=stat.S_IFIFO)), \
                mock.patch.object(os, 'fdopen', side_effect=AssertionError('nonregular descriptor read')):
            self.blocked(2, 'not a regular file')

    def test_root_refusals_normalize_for_direct_and_cli(self):
        ctx = self.ctx(FakeBox())
        for function, error in (
            (self.default_root, box.BoxError('box root refusal')),
            (self.default_root, KeyError('missing passwd entry')),
            (self.validated_root, toolchain.CheckError('toolchain root refusal')),
            (self.validated_root, OSError(errno.EIO, 'root read error')),
        ):
            with self.subTest(error=error):
                function.side_effect = error
                try:
                    self.blocked(2, 'cannot admit the fixed generator cache')
                    repo_path, out = str(self.repo), io.StringIO()
                    with self.assertRaisesRegex(gen.CannotCheck, 'cannot admit the fixed generator cache'):
                        gen.run_generator(repo_path, ctx, out, True)
                finally:
                    function.side_effect = None

    def test_root_types_and_disagreement_are_refused_before_open(self):
        for root in (None, self.root, 'relative', str(self.root) + '\0'):
            with self.subTest(root=root):
                self.default_root.return_value = root
                self.blocked(2, 'invalid account dashboard persistent directory')
        self.default_root.return_value = str(self.root)
        for validated in (None, str(self.root), self.tmp / 'elsewhere'):
            with self.subTest(validated=validated):
                self.validated_root.return_value = validated
                self.blocked(2, 'disagrees with the validated account root')

    def test_equivalent_root_spelling_opens_the_normalized_path(self):
        self.default_root.return_value = str(self.root) + os.sep
        with mock.patch.object(os, 'open', wraps=os.open) as open_path:
            self.assertEqual(gen._verified_fixed_cache(), self.specs)
        root_path, flags = open_path.call_args_list[0].args
        self.assertEqual(root_path, str(self.root))
        self.assertTrue(flags & os.O_NOFOLLOW)

    def test_guard_and_open_preserve_the_validated_walk_through_a_symlink_prefix(self):
        child = self.tmp / 'physical-home' / 'child'
        child.mkdir(parents=True)
        alias = self.tmp / 'alias'
        alias.symlink_to(child)
        account_home = alias / '..'
        validated = account_home / toolchain.PERSISTENT_NAME
        physical = child.parent / toolchain.PERSISTENT_NAME
        lexical = self.tmp / toolchain.PERSISTENT_NAME
        for root in (physical, lexical):
            root.mkdir(mode=0o700, parents=True)
            shutil.copytree(self.cache, root / self.cache.name)
        self.assertEqual(validated.resolve(strict=True), physical)
        self.assertEqual(os.path.normpath(validated), str(lexical))
        self.default_root.return_value = str(validated) + os.sep
        account = SimpleNamespace(pw_dir=str(account_home))
        with mock.patch.object(toolchain.pwd, 'getpwuid', return_value=account), \
                mock.patch.object(toolchain, 'ANCESTOR_FLOOR', self.tmp), \
                mock.patch.object(toolchain, 'persistent_dir', self.real_validated_root), \
                mock.patch.object(box, 'refuse_in_sandbox', wraps=box.refuse_in_sandbox) as guard, \
                mock.patch.object(os, 'open', wraps=os.open) as open_path:
            self.assertEqual(gen._verified_fixed_cache(), self.specs)
        guard.assert_called_once_with(str(validated / self.cache.name))
        self.assertEqual(open_path.call_args_list[0].args[0], str(validated))

    def test_real_root_functions_agree_for_a_scratch_account_home(self):
        directory = ScratchDir()
        self.addCleanup(directory.cleanup)
        home = pathlib.Path(directory.name) / 'account-home'
        fixed = home / '.local' / 'share' / 'oc-sandbox-dashboard'
        fixed.mkdir(parents=True, mode=0o700)
        shutil.copytree(self.cache, fixed / 'generator-cache')
        account = SimpleNamespace(pw_dir=str(home))
        with mock.patch.object(toolchain.pwd, 'getpwuid', return_value=account), \
                mock.patch.dict(os.environ, {'HOME': str(self.tmp), 'XDG_DATA_HOME': str(self.tmp)}), \
                mock.patch.object(toolchain, 'ANCESTOR_FLOOR', pathlib.Path(directory.name)), \
                mock.patch.object(box, 'default_persistent', self.real_default_root), \
                mock.patch.object(toolchain, 'persistent_dir', self.real_validated_root):
            self.assertEqual(gen._verified_fixed_cache(), self.specs)
            fixed.parent.chmod(0o777)
            self.blocked(2, 'Unsafe ancestor directory')

    def test_cli_and_strict_root_apply_sandbox_guard(self):
        with mock.patch.object(box, 'refuse_in_sandbox', side_effect=box.BoxError('sandbox checkout')) as guard:
            self.blocked(2, 'sandbox checkout', strict_root_unopened=True)
        guard.assert_called_once()

        with mock.patch.object(box, 'sandbox_roots', return_value=[str(self.cache)]):
            self.blocked(2, 'inside the sandbox directory')

    def test_wrong_checkout_refuses_before_context_or_cache(self):
        wrong = self.tmp / 'wrong'
        wrong.mkdir()
        with mock.patch.object(gen, 'default_context', side_effect=AssertionError('context initialized')):
            self.blocked(1, 'run the reviewed script from that checkout',
                         argv=('--cache-only', '--repo', str(wrong)), strict_root_unopened=True)

    def test_signal_scope_refuses_unsupported_runtime_and_procfs_failure(self):
        for owner, name, overrides, message in (
            (box.sys, 'platform', {'new': 'unavailable'}, 'requires Linux CPython'),
            (os, 'listdir', {'side_effect': OSError(errno.EIO, 'procfs failure')}, 'cannot verify generator cache thread'),
        ):
            with self.subTest(setting=name), mock.patch.object(owner, name, **overrides), \
                    mock.patch.object(gen, '_read_fixed_cache', side_effect=AssertionError('opened cache')):
                self.blocked(2, message)

    def test_direct_strict_mode_refuses_an_existing_native_worker_before_open(self):
        stop = threading.Event()
        worker = threading.Thread(target=stop.wait)
        worker.start()
        try:
            ctx = self.ctx(FakeBox())
            with mock.patch.object(gen, '_read_fixed_cache', side_effect=AssertionError('opened cache')):
                repo_path, out = str(self.repo), io.StringIO()
                with self.assertRaisesRegex(gen.CannotCheck, 'sole native task'):
                    gen.run_generator(repo_path, ctx, out, True)
        finally:
            stop.set()
            worker.join(timeout=5)
        self.assertFalse(worker.is_alive())

    def test_mask_scope_restores_prior_bits_for_success_and_acquisition_failure(self):
        original_read = gen._read_fixed_cache
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGALRM, signal.SIGUSR1))
        expected = original_mask | {signal.SIGALRM, signal.SIGUSR1}

        def inspect(root):
            self.assertEqual(signal_mask(), expected | {signal.SIGINT})
            return original_read(root)

        try:
            with mock.patch.object(gen, '_read_fixed_cache', side_effect=inspect):
                self.assertEqual(gen._verified_fixed_cache(), self.specs)
                self.assertEqual(signal_mask(), expected)
                self.leaves[1].unlink()
                with self.assertRaisesRegex(gen.CannotCheck, 'cannot read cached tarball'):
                    gen._verified_fixed_cache()
                self.assertEqual(signal_mask(), expected)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)

    def test_preblocked_alarm_stays_pending_and_preserves_preinstalled_handler(self):
        original_read = gen._read_fixed_cache
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGALRM,))
        handler = mock.Mock()
        original_handler = signal.signal(signal.SIGALRM, handler)

        def stage(root):
            signal.raise_signal(signal.SIGALRM)
            return original_read(root)

        try:
            with mock.patch.object(gen, '_read_fixed_cache', side_effect=stage):
                self.assertEqual(gen._verified_fixed_cache(), self.specs)
            self.assertEqual(signal_mask(), original_mask | {signal.SIGALRM})
            self.assertIn(signal.SIGALRM, signal.sigpending())
            self.assertIs(signal.getsignal(signal.SIGALRM), handler)
            handler.assert_not_called()
        finally:
            if signal.SIGALRM in signal.sigpending():
                signal.sigwait({signal.SIGALRM})
            signal.signal(signal.SIGALRM, original_handler)
            signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)

    def test_mask_errors_refuse_strict_mode_and_restore_when_blocking_fails(self):
        real_mask = signal.pthread_sigmask
        before = signal_mask()
        messages = ('snapshot', 'block', 'restore')
        for fail_at, label in enumerate(messages, 1):
            calls = []

            def mask(how, numbers):
                calls.append(how)
                result = real_mask(how, numbers)
                if len(calls) == fail_at:
                    raise OSError(errno.EIO, label)
                return result

            try:
                with self.subTest(operation=label), mock.patch.object(signal, 'pthread_sigmask', side_effect=mask):
                    self.blocked(2, 'cannot manage the generator cache signal mask')
                self.assertEqual(signal_mask(), before)
                self.assertEqual(len(calls), 1 if label == 'snapshot' else 3)
            finally:
                real_mask(signal.SIG_SETMASK, before)

    def test_real_alarm_is_delivered_during_restoration_after_cache_release(self):
        original_read = gen._read_fixed_cache
        original_mask = signal.pthread_sigmask
        before = signal_mask()
        self.assertNotIn(signal.SIGALRM, before)
        delivered = []
        restoring = False

        def handler(_number, _frame):
            delivered.append((restoring, cache_descriptors(self.root)))
            raise KeyboardInterrupt

        def observe_restore(how, numbers):
            nonlocal restoring
            restoring = how == signal.SIG_SETMASK
            try:
                return original_mask(how, numbers)
            finally:
                restoring = False

        def stage(root):
            signal.setitimer(signal.ITIMER_REAL, delay)
            result = original_read(root)
            time.sleep(0.0002)  # allow timers longer than this small fixture's read time to become pending
            return result

        previous_timer = signal.setitimer(signal.ITIMER_REAL, 0)
        previous_handler = signal.signal(signal.SIGALRM, handler)
        try:
            with mock.patch.object(gen, '_read_fixed_cache', side_effect=stage), \
                    mock.patch.object(signal, 'pthread_sigmask', new=observe_restore):
                for trial in range(128):
                    delay = (3 + trial % 65) / 1_000_000
                    try:
                        with self.assertRaises(KeyboardInterrupt):
                            gen._verified_fixed_cache()
                    finally:
                        signal.setitimer(signal.ITIMER_REAL, 0)
                        # A failing old-red run must also release its scratch FDs.
                        for fd in cache_descriptors(self.root):
                            os.close(fd)
                    self.assertEqual(signal_mask(), before)
        finally:
            signal.signal(signal.SIGALRM, previous_handler)
            signal.setitimer(signal.ITIMER_REAL, *previous_timer)
        self.assertEqual(delivered, [(True, {})] * 128)

    def test_external_sigint_uses_default_handler_after_every_close(self):
        before = signal_mask()
        self.assertNotIn(signal.SIGINT, before)
        real_fstat, real_close = os.fstat, os.close
        fingerprint = self.root.stat()
        pending_at_close = []
        sender = box.start([box.PYTHON_PATH, '-I', '-B', str(SIGINT_SENDER)], stdin=box.PIPE,
                           env={'PATH': '/usr/bin:/bin', 'HOME': str(self.tmp)})
        previous_handler = signal.signal(signal.SIGINT, signal.default_int_handler)

        def send_when_root_is_open(fd):
            info = real_fstat(fd)
            if os.path.samestat(info, fingerprint):
                sender.stdin.write(b'!')
                sender.stdin.close()
                self.assertEqual(sender.wait(timeout=5), 0)
                self.assertIn(signal.SIGINT, signal.sigpending())
            return info

        def verify_pending_at_close(fd):
            if fd in cache_descriptors(self.root):
                pending_at_close.append(signal.SIGINT in signal.sigpending())
            return real_close(fd)

        ctx = self.ctx(FakeBox())
        try:
            with mock.patch.object(os, 'fstat', side_effect=send_when_root_is_open), \
                    mock.patch.object(os, 'close', side_effect=verify_pending_at_close), \
                    mock.patch.object(ctx, 'new_scratch') as scratch:
                with self.assertRaises(KeyboardInterrupt):
                    self.cli(('--cache-only',), ctx)
            scratch.assert_not_called()
            self.assertEqual(pending_at_close, [True] * 4)
            self.assertEqual(cache_descriptors(self.root), {})
            self.assertEqual(signal_mask(), before)
            self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
            self.assertFalse((self.repo / gen.TARGET).exists())
        finally:
            signal.signal(signal.SIGINT, previous_handler)
            sender.stdin.close()
            if sender.poll() is None:
                sender.kill()
            sender.wait(timeout=5)

    def test_invalid_direct_selectors_fail_before_path_handling(self):
        for selector in (None, 0, 1, 'true', pathlib.Path('cache'), object()):
            with self.subTest(selector=selector), \
                    mock.patch.object(gen, '_require_no_marker', side_effect=AssertionError('opened repository')):
                repo_path, ctx, out = str(self.repo), self.ctx(FakeBox()), io.StringIO()
                with self.assertRaisesRegex(gen.GenError, 'mode must be a boolean'):
                    gen.run_generator(repo_path, ctx, out, selector)

    def test_size_and_both_digest_faults_are_policy_failures(self):
        self.leaves[1].write_bytes(b'x' * (gen.TARBALL_CAP + 1))
        self.blocked(1, 'cached tarball too large: ' + self.leaves[1].name)
        self.leaves[1].write_bytes(b'changed')
        self.blocked(1, '@sveltejs/sv-utils 1.1.4: sha512')
        self.leaves[1].write_bytes(self.specs[1][1])
        specs = (self.specs[0][0], dict(self.specs[1][0], sha256='0' * 64))
        with mock.patch.object(gen, 'TARBALLS', specs):
            self.blocked(1, '@sveltejs/sv-utils 1.1.4: sha256')

    def test_oversize_read_stops_at_the_cap_plus_one_on_the_real_descriptor(self):
        leaf = self.leaves[1]
        with leaf.open('r+b') as handle:
            handle.truncate(gen.TARBALL_CAP + 1024 * 1024)
        info = leaf.stat()
        close = os.close
        offsets = []

        def record_position(fd):
            if os.path.samestat(os.fstat(fd), info):
                offsets.append(os.lseek(fd, 0, os.SEEK_CUR))
            return close(fd)

        with mock.patch.object(os, 'close', side_effect=record_position):
            self.blocked(1, 'cached tarball too large: ' + leaf.name)
        self.assertEqual(offsets, [gen.TARBALL_CAP + 1])

    def test_a_short_read_of_the_exact_pin_does_not_hide_trailing_bytes(self):
        leaf = self.leaves[1]
        pinned_size = leaf.stat().st_size
        with leaf.open('r+b') as handle:
            handle.truncate(gen.TARBALL_CAP + 2)
        info = leaf.stat()
        fdopen = os.fdopen
        requested = []

        @contextmanager
        def shorten_first_read(fd, *args, **kwargs):
            with fdopen(fd, *args, **kwargs) as handle:
                if not os.path.samestat(os.fstat(fd), info):
                    yield handle
                    return

                def read(size):
                    limit = pinned_size if not requested else size
                    requested.append(size)
                    return handle.read(min(size, limit))

                yield SimpleNamespace(read=read)

        with mock.patch.object(os, 'fdopen', side_effect=shorten_first_read):
            self.blocked(1, 'cached tarball too large: ' + leaf.name)
        self.assertEqual(requested, [gen.TARBALL_CAP + 1, gen.TARBALL_CAP + 1 - pinned_size])

    def test_open_read_and_fstat_failures_are_unavailable(self):
        leaf = self.leaves[1]
        original_open, original_fstat, original_fdopen = os.open, os.fstat, os.fdopen
        info = leaf.stat()
        fault = OSError(errno.EIO, 'simulated I/O failure')

        def open_leaf(path, *args, **kwargs):
            if path == leaf.name:
                raise fault
            return original_open(path, *args, **kwargs)

        def fstat_leaf(fd):
            result = original_fstat(fd)
            if os.path.samestat(result, info):
                raise fault
            return result

        def fdopen_leaf(fd, *args, would_block=False, **kwargs):
            if os.path.samestat(original_fstat(fd), info):
                stream = mock.MagicMock()
                read = stream.__enter__.return_value.read
                if would_block:
                    read.return_value = None
                else:
                    read.side_effect = fault
                return stream
            return original_fdopen(fd, *args, **kwargs)

        for name, replacement in (('open', open_leaf), ('fstat', fstat_leaf), ('fdopen', fdopen_leaf)):
            with self.subTest(failure=name), mock.patch.object(os, name, side_effect=replacement):
                self.blocked(2, 'cannot read cached tarball %s: simulated I/O failure' % leaf.name)
        with mock.patch.object(os, 'fdopen', side_effect=lambda *args, **kwargs: fdopen_leaf(*args, would_block=True, **kwargs)):
            self.blocked(2, 'cannot read cached tarball %s: read would block' % leaf.name)

    def test_descriptors_are_closed_when_second_read_is_interrupted(self):
        real_open, real_close, real_fdopen = os.open, os.close, os.fdopen
        leaf_stat = self.leaves[1].stat()
        live = set()
        sizes = []

        def track_open(path, *args, **kwargs):
            fd = real_open(path, *args, **kwargs)
            live.add(fd)
            return fd

        def track_close(fd):
            live.remove(fd)
            return real_close(fd)

        def interrupt(fd, *args, **kwargs):
            if os.path.samestat(os.fstat(fd), leaf_stat):
                stream = mock.MagicMock()

                def read(size):
                    sizes.append(size)
                    raise KeyboardInterrupt

                stream.__enter__.return_value.read.side_effect = read
                return stream
            return real_fdopen(fd, *args, **kwargs)

        with mock.patch.object(os, 'open', side_effect=track_open), \
                mock.patch.object(os, 'close', side_effect=track_close), \
                mock.patch.object(os, 'fdopen', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                gen._verified_fixed_cache()
        self.assertEqual(sizes, [gen.TARBALL_CAP + 1])
        self.assertEqual(live, set())

    def test_interrupt_during_descriptor_validation_closes_every_open_fd(self):
        real_fstat = os.fstat
        for path, expected_open in (
            (self.root, {self.root}),
            (self.cache, {self.root, self.cache}),
            (self.leaves[0], {self.root, self.cache, self.leaves[0]}),
        ):
            target = path.stat()
            interrupted = []

            def interrupt(fd):
                info = real_fstat(fd)
                if os.path.samestat(info, target):
                    interrupted.append(set(cache_descriptors(self.root).values()))
                    raise KeyboardInterrupt
                return info

            with self.subTest(descriptor=path.name), mock.patch.object(os, 'fstat', side_effect=interrupt):
                try:
                    with self.assertRaises(KeyboardInterrupt):
                        gen._verified_fixed_cache()
                finally:
                    retained = cache_descriptors(self.root)
                    # Close any leaked scratch FDs before reporting a regression.
                    for fd in retained:
                        os.close(fd)
                self.assertEqual(interrupted, [expected_open])
                self.assertEqual(retained, {})

    def test_directory_replacement_between_reads_cannot_redirect_second_leaf(self):
        original_read = gen._read_fixed_tarball
        moved = self.root / 'original'
        opened = []

        def swap(cache_fd, spec):
            opened.append((cache_fd, os.fstat(cache_fd).st_ino))
            result = original_read(cache_fd, spec)
            if len(opened) == 1:
                self.cache.rename(moved)
                self.cache.mkdir(mode=0o700)
                self.leaves[1].write_bytes(b'wrong handoff')
            return result

        with mock.patch.object(gen, '_read_fixed_tarball', side_effect=swap):
            self.assertEqual(gen._verified_fixed_cache(), self.specs)
        self.assertEqual(opened, [(opened[0][0], moved.stat().st_ino)] * 2)

    def test_strict_seed_refuses_bare_and_legacy_cache_runs_before_acquisition(self):
        self.seed_records('strict')
        self.blocked(1, STRICT_COMMAND, argv=(), strict_root_unopened=True)
        ctx = self.ctx(FakeBox(), cache=self.cache)
        ctx.fetch = mock.Mock(side_effect=AssertionError('fetch attempted'))
        with mock.patch.object(gen, '_cached_tarball', side_effect=AssertionError('legacy cache opened')):
            result, output = self.cli(('--c', str(self.cache)), ctx)
        self.assertEqual(result, 1, output)
        self.assertIn(STRICT_COMMAND, output)
        ctx.fetch.assert_not_called()

    def test_strict_invocation_refuses_legacy_seed_before_opening_cache(self):
        self.seed_records('legacy')
        self.blocked(1, 'use a fresh reviewed checkout', strict_root_unopened=True)

    def test_missing_unsafe_and_malformed_records_are_refused_before_opening_cache(self):
        app = self.seed_records('strict')
        manifest = app / gen.GENERATOR_MANIFEST
        record = app / gen.GENERATOR_MD
        valid_manifest, valid_record = manifest.read_bytes(), record.read_bytes()
        for path, data, message in (
            (manifest, None, "pre-seed tree holds unexpected file: 'GENERATOR.md'"),
            (manifest, b'\xff', 'cannot read the committed manifest'),
            (manifest, b'garbage\n', 'not a manifest entry'),
            (manifest, b'# n\n', 'invalid Node header'),
            (manifest, valid_manifest.replace(b'lts=Lithium', b'lts=26'), 'invalid Node header'),
            (record, None, 'GENERATOR.md is missing'),
            (record, b'changed\n', 'GENERATOR.md does not match'),
        ):
            with self.subTest(path=path.name, data=data):
                path.unlink()
                if data is not None:
                    path.write_bytes(data)
                try:
                    self.blocked(1, message, strict_root_unopened=True)
                finally:
                    path.write_bytes(valid_manifest if path == manifest else valid_record)
        for path, message in ((manifest, 'cannot read the committed manifest'), (record, 'cannot read GENERATOR.md')):
            with self.subTest(link=path.name):
                moved = path.with_name(path.name + '.saved')
                path.rename(moved)
                path.symlink_to(moved)
                self.blocked(1, message, strict_root_unopened=True)
                path.unlink()
                moved.rename(path)

    def test_first_publication_and_later_run_use_only_the_fixed_pair(self):
        app = self.repo / gen.TARGET
        preseed = {'src/lib/contract/seed.ts': b'export {};\n', 'src/lib/fixtures/seed.json': b'{}\n'}
        for name, data in preseed.items():
            path = app / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o644)
        decoy = self.tmp / 'decoy'
        decoy.mkdir()
        (decoy / self.leaves[0].name).write_bytes(b'bad tarball')
        runner = FakeBox()
        ctx = self.ctx(runner, cache=decoy)
        plain_scratch = self.ctx(runner)
        ctx.persistent = decoy
        ctx.new_scratch = plain_scratch.new_scratch
        ctx.fetch = mock.Mock(side_effect=AssertionError('injected fetcher called'))
        with mock.patch.object(gen, 'verified_tarballs', side_effect=AssertionError('legacy path used')):
            code, output = self.cli(('--cache-only',), ctx)
            self.assertEqual(code, 0, output)
            self.assertEqual(len(runner.specs), 2)
            self.assertIn('OK first run: 38 files', output)
            code, output = self.cli(('--cache-only',), ctx)
            self.assertEqual(code, 0, output)
            self.assertEqual(len(runner.specs), 3)
            self.assertIn('equals the committed manifest (38 files)', output)
        ctx.fetch.assert_not_called()
        for spec in runner.specs:
            self.assertIn('--no-install', spec.command)
            self.assertTrue(all(not box.is_under(m.src, str(self.cache)) for m in spec.mounts))
        record = (app / gen.GENERATOR_MD).read_bytes()
        self.assertEqual(record, gen.generator_md(NODE).replace(COMMAND, STRICT_COMMAND).encode())
        for name, data in (tree_files() | preseed).items():
            self.assertEqual((app / name).read_bytes(), data, name)

    def test_later_run_rereads_the_record_and_the_manifest_after_generation(self):
        ctx = self.ctx(FakeBox())
        code, output = self.cli(('--cache-only',), ctx)
        self.assertEqual(code, 0, output)
        app = self.repo / gen.TARGET
        record = app / gen.GENERATOR_MD
        original_record = record.read_bytes()
        manifest = app / gen.GENERATOR_MANIFEST

        def replace_record(_count):
            record.write_text(gen.generator_md(NODE))
            return tree_files()

        code, output = self.cli(('--cache-only',), self.ctx(FakeBox(per_call=replace_record)))
        self.assertEqual(code, 1, output)
        self.assertIn('GENERATOR.md does not match', output)
        record.write_bytes(original_record)

        def replace_manifest(_count):
            text = manifest.read_text().replace('# umask 022', '# umask 077')
            lines = [line for line in text.splitlines() if not line.endswith('\tstatic/robots.txt')]
            lines.append(('a' * 64) + '\t1\t644\tzzz.txt')
            manifest.write_text('\n'.join(lines) + '\n')
            return tree_files()

        code, output = self.cli(('--cache-only',), self.ctx(FakeBox(per_call=replace_manifest)))
        self.assertEqual(code, 1, output)
        for message in ('header line 5', "only generated: 'static/robots.txt'", "only in the manifest: 'zzz.txt'"):
            self.assertIn(message, output)


class Options(unittest.TestCase):
    def test_strict_options_are_rejected_during_parsing_before_path_handling(self):
        for argv in (
            ['--cache-only', '--cache', 'dir'], ['--c', 'dir', '--cache-only'], ['--cache-only', 'anything'],
            ['--cache-only', ''], ['--cache-only', '\0'], ['--cache-only=dir'], ['--cache-only='], ['--cache-only=\0'],
            ['--cache'], ['--c'], ['--cache-o'], ['--cache-on'], ['--cache-onl'],
        ):
            with self.subTest(argv=argv), mock.patch.object(box, 'refuse_in_sandbox') as guard, \
                    mock.patch.object(gen, 'default_context') as context, redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    gen.main(['run', *argv])
                self.assertEqual(caught.exception.code, 2)
                guard.assert_not_called()
                context.assert_not_called()

    def test_every_legacy_prefix_and_full_flag_remains_available(self):
        parser = gen.build_parser()
        for dest, spellings in (
            ('repo', ('--r', '--re', '--rep', '--repo')),
            ('image_id', ('--i', '--im', '--ima', '--imag', '--image', '--image-', '--image-i', '--image-id')),
            ('cache', ('--c', '--ca', '--cac', '--cach', '--cache')),
        ):
            for flag in spellings:
                for operands in ([flag, 'legacy'], [flag + '=legacy']):
                    with self.subTest(operands=operands):
                        parsed = parser.parse_args(['run', *operands])
                        self.assertEqual({'repo': parsed.repo, 'image_id': parsed.image_id, 'cache': parsed.cache}[dest], 'legacy')
        self.assertTrue(parser.parse_args(['run', '--cache-only']).cache_only)
        for flag in ('--h', '--he', '--hel', '--help'):
            with self.subTest(flag=flag), redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as caught:
                    parser.parse_args(['run', flag])
                self.assertEqual(caught.exception.code, 0)
                self.assertIn('usage: generate.py run', output.getvalue())

    def test_bare_record_remains_the_legacy_preview(self):
        out = io.StringIO()
        self.assertEqual(gen.main(['record'], stdout=out), 0)
        self.assertEqual(out.getvalue(), gen.generator_md(toolchain.NODE_VERSION))
        self.assertIn('\n' + COMMAND + '\n', out.getvalue())
        self.assertNotIn(STRICT_COMMAND, out.getvalue())
        with redirect_stdout(io.StringIO()) as help_output:
            parser = gen.build_parser()
            with self.assertRaises(SystemExit) as caught:
                parser.parse_args(['record', '--help'])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn('legacy GENERATOR.md preview', help_output.getvalue())


class CommitCheckRecordModes(Env):
    def test_commit_check_accepts_only_both_exact_templates(self):
        repo = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, repo, True)
        box.run_git_writer(repo, ['init', '-q', '-b', 'main'])
        self.assertEqual(gen.run_generator(str(repo), self.ctx(FakeBox()), io.StringIO()), 0)
        record = repo / gen.TARGET / gen.GENERATOR_MD
        legacy = record.read_text()
        strict = legacy.replace(COMMAND, STRICT_COMMAND)
        for template in (legacy, strict):
            with self.subTest(template=template):
                record.write_text(template)
                box.run_git_writer(repo, ['add', '-f', '--', gen.TARGET])
                self.assertEqual(gen.commit_check(str(repo)), [])
                box.run_git_writer(repo, ['commit', '-q', '-m', 'seed'])
                self.assertEqual(gen.commit_check(str(repo), 'HEAD'), [])
        record.write_text(strict.replace(STRICT_COMMAND, COMMAND + ' --cache-o'))
        box.run_git_writer(repo, ['add', '-f', '--', gen.TARGET])
        self.assertIn('GENERATOR.md is not the record the generator writes', gen.commit_check(str(repo)))
