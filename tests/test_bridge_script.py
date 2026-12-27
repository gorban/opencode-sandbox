"""Exercise the host bridge with scratch roots and offline editor and queue fixtures."""

from collections import Counter
from contextlib import contextmanager, nullcontext, redirect_stderr
import errno
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


SCRIPT = Path(__file__).resolve().parents[1] / 'oc-bridge.py'
STAGING = SCRIPT.parent / 'tests/bridge-staging-isolated.py'


def load_tests(loader, tests, _pattern):
    # Reuse the standalone fixture without changing its security.sh invocation.
    with patch.object(sys, 'argv', [str(STAGING), str(SCRIPT)]):
        staging = runpy.run_path(str(STAGING))['StagingTests']

    class ScopedStagingTests(staging):
        def setUp(self):
            self.enterContext(patch.dict(os.environ, {'OC_BRIDGE_LAUNCH': 'fixture-launch'}))
            os.environ.pop('OC_BRIDGE_SELINUX_LEVEL', None)
            super().setUp()

    tests.addTests(loader.loadTestsFromTestCase(ScopedStagingTests))
    return tests


@contextmanager
def directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


class BridgeTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.sandbox = self.root / 'sandbox'
        self.stage = self.root / 'stage'
        self.sandbox.mkdir(mode=0o700)
        self.stage.mkdir(mode=0o700)
        self.environment = {'OC_SB': str(self.sandbox), 'OC_BRIDGE_STAGE': str(self.stage),
                            'OC_CODE_BIN': '/fixture/code', 'OC_BCOMPARE_BIN': '/fixture/bcompare',
                            'HOME': str(self.root), 'OC_BRIDGE_LAUNCH': 'fixture-launch'}
        with patch.dict(os.environ, self.environment, clear=True):
            self.bridge = runpy.run_path(str(SCRIPT))['run_session'].__globals__
        self.stderr = StringIO()
        self.launch = Mock(side_effect=AssertionError('unexpected process operation'))
        self.bridge.update(sys=SimpleNamespace(stderr=self.stderr, executable=sys.executable),
                           subprocess=SimpleNamespace(Popen=self.launch, run=self.launch, DEVNULL=subprocess.DEVNULL,
                                                      CalledProcessError=subprocess.CalledProcessError))

    def put(self, name, contents=b'data'):
        target = self.sandbox / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(contents)
        return target

    def stage_one(self, name='item.txt'):
        self.put(name)
        target = self.bridge['stage_request']('code', [f'/sandbox/{name}'])
        self.assertIsNotNone(target)
        return Path(target)

    def test_diagnostics_bound_the_quoted_input_and_only_log_each_failure_once(self):
        quoted = self.bridge['quoted']
        self.assertEqual(quoted('short'), repr('short'))
        self.assertEqual(quoted('x' * 257), repr('x' * 256) + ' (truncated)')
        entry = {}
        for _ in range(2):
            self.bridge['once_per_file'](entry, '_diversions', 'fixture conflict')
        self.assertEqual(entry, {'_diversions': 2})
        self.assertEqual(self.stderr.getvalue(), 'oc-bridge: fixture conflict\n')

    def test_paths_open_only_canonical_components_and_files_require_the_right_kind(self):
        for raw in ('elsewhere/file', '/sandbox/', '/sandbox/dir/../file', '/sandbox/dir//file'):
            with self.subTest(path=raw), self.assertRaises(self.bridge['Refused']):
                self.bridge['components'](raw)
        self.assertTrue(self.bridge['canonical_parts'](['dir', 'file']))
        for parts in (('dir',), [], [123], ['nested/path'], ['nul\0name'], ['a'] * 65):
            self.assertFalse(self.bridge['canonical_parts'](parts))
        self.put('child/file')
        (self.sandbox / 'dead-link').symlink_to(self.sandbox / 'absent')
        os.mkfifo(self.sandbox / 'fifo')
        with directory(self.sandbox) as root:
            for parts in (['missing'], ['dead-link'], ['child', 'file']):
                with self.subTest(parts=parts), self.assertRaisesRegex(self.bridge['Refused'], 'cannot open directory'):
                    self.bridge['open_dirs'](root, parts)
            with self.assertRaisesRegex(self.bridge['Refused'], 'cannot open'):
                self.bridge['open_regular'](root, 'missing')
            with self.assertRaisesRegex(self.bridge['Refused'], 'not a regular file'):
                self.bridge['open_regular'](root, 'fifo')

    def test_editor_leaf_fallback_keeps_only_a_supported_suffix(self):
        leaf = self.bridge['staged_leaf']
        for source, expected in (('safe.txt', 'safe.txt'), ('with spaces.txt', 'selection.txt'),
                                 ('with spaces', 'selection'), ('with spaces.bad suffix', 'selection')):
            with self.subTest(source=source):
                self.assertEqual(leaf(source), expected)

    def test_copy_rejects_size_drift_and_an_unstable_readback(self):
        before = SimpleNamespace(st_dev=2, st_ino=3, st_mode=stat.S_IFREG | 0o600, st_nlink=1,
                                 st_size=3, st_mtime_ns=4, st_ctime_ns=5)
        later = SimpleNamespace(**{**vars(before), 'st_ctime_ns': 6})
        copy = self.bridge['copy_stable_file']
        for limit, data, after, message in (
            (2, [], before, 'copy limit'),
            (3, [b'long'], before, 'copy limit'),
            (3, [b'a', b''], before, 'changed during the copy'),
            (3, [b'abc', b''], later, 'changed during the copy'),
        ):
            with self.subTest(limit=limit, data=data):
                read, sync, stat_file = Mock(side_effect=data), Mock(), Mock(return_value=after)
                self.bridge['os'] = SimpleNamespace(read=read, fsync=sync, fstat=stat_file)
                self.bridge['write_all'] = Mock()
                with self.assertRaisesRegex(self.bridge['Refused'], message):
                    copy((80, before), 81, limit)
                if not data:
                    read.assert_not_called()
                if len(data) <= 1:
                    sync.assert_not_called()

    def test_write_rejects_zero_progress_and_failed_copy_removes_its_scratch_output(self):
        write = Mock(side_effect=[1, 2, 0])
        self.bridge['os'] = SimpleNamespace(write=write)
        write_all = self.bridge['write_all']
        write_all(80, b'abc')
        self.assertEqual(write.call_args_list, [call(80, b'abc'), call(80, b'bc')])
        with self.assertRaises(OSError) as failed:
            write_all(80, b'x')
        self.assertEqual(failed.exception.errno, errno.EIO)
        self.bridge['os'] = os
        self.bridge['copy_stable_file'] = Mock(side_effect=self.bridge['Refused']('incomplete copy'))
        with directory(self.stage) as target:
            with self.assertRaisesRegex(self.bridge['Refused'], 'incomplete copy'):
                self.bridge['copy_fd_to']((80, None), target, 'fixture', 4)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_snapshot_counts_bounded_entries_and_skips_special_files(self):
        self.put('child.txt')
        os.mkfifo(self.sandbox / 'pipe')
        errors = Counter()
        budget = {'bytes': 8, 'files': 3, 'refusals': errors}
        tree = self.bridge['snapshot_tree']
        entry = self.bridge['snapshot_entry']
        with directory(self.sandbox) as source, directory(self.stage) as target:
            with self.assertRaisesRegex(self.bridge['OverBudget'], 'too deep'):
                tree(source, target, budget, depth=self.bridge['MAX_TREE_DEPTH'])
            with self.assertRaisesRegex(self.bridge['OverBudget'], 'too many entries'):
                tree(source, target, {**budget, 'files': 0})
            entry(source, target, 'missing', budget, 0)
            entry(source, target, 'pipe', budget, 0)
            self.assertEqual(errors, {'snapshot entries': 1})
            with self.assertRaisesRegex(self.bridge['OverBudget'], 'byte limit'):
                entry(source, target, 'child.txt', {**budget, 'bytes': 0}, 0)
            tree(source, target, budget)
            self.assertEqual(budget['bytes'], 4)
        self.assertEqual([path.name for path in self.stage.iterdir()], ['child.txt'])

    def test_capacity_counts_only_immediate_session_directories_and_proven_closed_markers(self):
        (self.stage / 'unrelated').touch()
        closed = self.stage / 'closed'
        closed.mkdir()
        marker = closed / 'recovery'
        marker.touch(mode=0o600)
        with directory(self.stage) as root:
            closed_recovery = self.bridge['is_closed_recovery']
            self.assertFalse(closed_recovery(root, 'missing'))
            self.assertTrue(closed_recovery(root, 'closed'))
            self.assertEqual(self.bridge['count_sessions'](root), (0, 1))
            marker.write_text('not empty')
            self.assertFalse(closed_recovery(root, 'closed'))
            self.assertEqual(self.bridge['count_sessions'](root), (1, 1))
            self.bridge['MAX_STAGE_SESSIONS'] = 1
            self.assertEqual(self.bridge['count_sessions'](root), (1, 1))
            with self.assertRaisesRegex(self.bridge['StageCapacity'], 'capacity'):
                self.bridge['reserve_session']()
            marker.write_text('')
            self.bridge['MAX_RETAINED_SESSIONS'] = 1
            self.assertEqual(self.bridge['count_sessions'](root), (0, 1))
            with self.assertRaisesRegex(self.bridge['StageCapacity'], 'capacity'):
                self.bridge['reserve_session']()

    def test_capacity_sees_a_session_reserved_while_waiting_for_the_lock(self):
        self.bridge['MAX_STAGE_SESSIONS'] = 1
        fcntl = self.bridge['fcntl']
        flock, scandir = fcntl.flock, os.scandir
        prior = self.stage / 'prior'
        stale = set()

        def acquire(fd, operation):
            stale.add(fd)
            prior.mkdir()
            flock(fd, operation)

        def scan(fd):
            return nullcontext(iter(())) if fd in stale else scandir(fd)

        with patch.object(fcntl, 'flock', acquire), patch.object(os, 'scandir', scan):
            with self.assertRaises(self.bridge['StageCapacity']):
                self.bridge['reserve_session']()
        self.assertEqual(list(self.stage.iterdir()), [prior])

    def test_capacity_refuses_a_different_directory_and_closes_the_scan_handle(self):
        opened = os.open
        scans = []

        def redirect(path, flags, *, dir_fd):
            self.assertEqual((path, flags, dir_fd), ('.', self.bridge['DIR_FLAGS'], root))
            scans.append(opened(self.sandbox, flags))
            return scans[-1]

        with directory(self.stage) as root:
            with patch.object(os, 'open', redirect):
                with self.assertRaisesRegex(self.bridge['Refused'], 'stage directory changed'):
                    self.bridge['count_sessions'](root)
            with self.assertRaises(OSError):
                os.fstat(scans[0])
            self.assertTrue(os.path.samestat(os.fstat(root), self.stage.stat()))

    def test_stage_request_refuses_unknown_unconfigured_over_budget_and_folder_editor_paths(self):
        stage = self.bridge['stage_request']
        with self.assertRaisesRegex(self.bridge['Refused'], 'unknown tool'):
            stage('other', [])
        self.bridge['TOOLS']['code'] = ''
        with self.assertRaisesRegex(self.bridge['Refused'], 'not configured'):
            stage('code', [])
        self.bridge['TOOLS']['code'] = '/fixture/code'
        self.put('dir/file')
        refused = Counter()
        self.assertIsNone(stage('code', ['/sandbox/dir'], refused))
        self.assertEqual(refused, {'selections': 1})
        self.bridge['MAX_SESSION_BYTES'] = 1
        with self.assertRaisesRegex(self.bridge['OverBudget'], 'byte limit'):
            stage('code', ['/sandbox/dir/file'])
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_stage_files_closes_the_pinned_root_if_opening_an_empty_stage_fails(self):
        close, mkdir = Mock(), Mock()
        failure = Mock(side_effect=OSError('cannot open stage'))
        self.bridge.update(open_root=Mock(return_value=80),
                           os=SimpleNamespace(path=os.path, mkdir=mkdir, open=failure, close=close))
        with self.assertRaisesRegex(OSError, 'cannot open stage'):
            self.bridge['stage_files'](str(self.stage), 'code', [], Counter())
        close.assert_called_once_with(80)
        mkdir.assert_called_once_with(str(self.stage / 'files'), 0o700)

    def test_writeback_reports_cross_mount_and_other_errors_without_touching_host_labels(self):
        target = self.put('item.txt')
        pending = self.stage / 'pending'
        pending.write_bytes(b'updated')
        labels = Mock()
        operations = SimpleNamespace(**vars(os))
        operations.setxattr = labels
        self.bridge['os'] = operations
        with directory(self.stage) as stage, pending.open('rb') as source:
            metadata = os.fstat(source.fileno())
            entry = {'parts': ['item.txt'], 'mode': 0o600, 'target': self.bridge['ident'](target.stat())}
            publish = Mock()
            self.bridge['publish_save'] = publish
            self.bridge['SELINUX_LEVEL'] = 'invalid'
            with self.assertRaisesRegex(self.bridge['Refused'], 'invalid configured bridge SELinux'):
                self.bridge['write_back'](entry, (source.fileno(), metadata), stage)
            publish.assert_not_called()
            labels.assert_not_called()
            self.bridge['SELINUX_LEVEL'] = 's0:c1,c2'
            for code, error in ((errno.EXDEV, self.bridge['CrossMount']), (errno.EIO, OSError)):
                with self.subTest(code=code):
                    source.seek(0)
                    labels.reset_mock()
                    publish.side_effect = OSError(code, 'fixture failure')
                    with self.assertRaises(error):
                        self.bridge['write_back'](entry, (source.fileno(), metadata), stage)
                    descriptor, name, context = labels.call_args.args
                    self.assertIsInstance(descriptor, int)
                    self.assertEqual((name, context), ('security.selinux', b'system_u:object_r:container_file_t:s0:c1,c2'))
                    self.assertEqual(list(self.stage.iterdir()), [pending])
        self.assertEqual(target.read_bytes(), b'data')

    def test_publish_conflict_uses_a_new_sibling_and_checks_the_result(self):
        pending = self.stage / 'pending'
        pending.write_bytes(b'updated')
        prepared = self.bridge['ident'](pending.stat())
        self.bridge['secrets'] = SimpleNamespace(token_hex=lambda n: 'a' * (2 * n))
        publish = self.bridge['publish_save']
        with directory(self.sandbox) as parent, directory(self.stage) as stage:
            entry = {'parts': ['deleted.txt'], 'target': [0, 0, 0, 0]}
            publish(entry, parent, stage, 'pending', prepared)
            saved = self.sandbox / 'deleted.txt.host-edit'
            self.assertEqual(saved.read_bytes(), b'updated')
            self.assertFalse((self.sandbox / 'deleted.txt').exists())
            self.assertEqual(entry['_diversions'], 1)
            with self.assertRaises(FileExistsError):
                publish(entry, parent, stage, 'pending', prepared)
            self.assertEqual(saved.read_bytes(), b'updated')
            full_name = 'x' * os.fpathconf(parent, 'PC_NAME_MAX')
            entry = {'parts': [full_name], 'target': [0, 0, 0, 0]}
            publish(entry, parent, stage, 'pending', prepared)
            self.assertEqual((self.sandbox / ('host-edit-' + 'a' * 24)).read_bytes(), b'updated')
            with self.assertRaisesRegex(self.bridge['Refused'], 'published file changed'):
                publish({'parts': ['other.txt'], 'target': [0, 0, 0, 0]}, parent, stage, 'pending', [0, 0, 0, 0])

    def test_sync_keeps_retryable_failures_separate_from_known_cross_mounts(self):
        changed = SimpleNamespace(st_ino=1, st_size=2, st_mtime_ns=3)
        names = ('skipped', 'unreadable', 'different-mount', 'retry', 'updated', 'untouched')
        states = [{'kind': 'file', 'slot': slot, 'parts': [name], 'seen': [0, 0, 0]}
                  for slot, name in enumerate(names, 1)]
        states[-1]['seen'] = [1, 2, 3]
        entries = [{'kind': 'dir', 'parts': ['folder'], 'slot': 7}, *states]
        self.bridge['open_staged_file'] = Mock(side_effect=[
            self.bridge['Refused']('could not read'),
            (82, changed), (83, changed), (84, changed), (85, changed),
        ])
        self.bridge['write_back'] = Mock(side_effect=[self.bridge['CrossMount']('cross mount'), OSError(), None])
        close = Mock()
        self.bridge['os'] = SimpleNamespace(close=close)
        avoided = {('skipped',)}
        self.assertFalse(self.bridge['sync'](80, 81, entries, avoided))
        self.assertEqual(avoided, {('skipped',), ('different-mount',)})
        self.assertEqual(close.call_args_list, [call(82), call(83), call(84), call(85)])
        self.assertEqual(self.bridge['write_back'].call_args_list,
                         [call(entry, (fd, changed), 80) for entry, fd in zip(states[2:5], (82, 83, 84))])
        self.assertEqual(states[2]['_write_failures'], 1)
        self.assertEqual(states[3]['_write_failures'], 1)
        self.assertEqual(states[3]['seen'], [0, 0, 0])
        self.assertEqual(states[4]['seen'], [1, 2, 3])
        self.stderr.truncate(0)
        self.stderr.seek(0)
        self.bridge['report_repeated_saves']([{'_write_failures': 3}, {'_diversions': 2}])
        self.assertEqual(self.stderr.getvalue(), 'oc-bridge: repeated save diagnostics: 2 write failures, 1 diversions\n')

    def test_manifest_checks_record_types_tool_counts_unique_paths_and_slots(self):
        entry = {'parts': ['item.txt'], 'kind': 'file', 'slot': 1, 'mode': 0o600,
                 'seen': [1, 2, 3], 'target': [4, 5, 6, 7]}
        manifest = {'version': self.bridge['MANIFEST_VERSION'], 'tool': 'code', 'entries': [entry]}
        file = self.stage / 'manifest.json'
        read = self.bridge['read_session_manifest']
        with directory(self.stage) as stage:
            file.write_text(json.dumps(manifest))
            self.assertEqual(read(stage), ('code', [entry]))
            for data, prefix in (
                (b'{', 'invalid session manifest'),
                (b'[]', 'invalid session manifest'),
                (json.dumps({**manifest, 'tool': 'unknown'}).encode(), 'invalid or unconfigured session tool'),
                (json.dumps({**manifest, 'entries': []}).encode(), 'invalid session entry count'),
                (json.dumps({**manifest, 'entries': [entry, {**entry, 'slot': 2}]}).encode(), 'duplicate staged path'),
                (json.dumps({**manifest, 'entries': [entry, {**entry, 'parts': ['other.txt']}]}).encode(),
                 'duplicate staging slot'),
            ):
                with self.subTest(data=data):
                    file.write_bytes(data)
                    with self.assertRaisesRegex(self.bridge['Refused'], prefix):
                        read(stage)
            self.bridge['MAX_MANIFEST_BYTES'] = 1
            with self.assertRaisesRegex(self.bridge['Refused'], 'size limit'):
                read(stage)
        check = self.bridge['validate_session_entry']
        for invalid, message in (
            (None, 'non-canonical'),
            ({**entry, 'parts': ['..']}, 'non-canonical'),
            ({**entry, 'parts': ['.git']}, 'metadata is excluded'),
            ({**entry, 'slot': True}, 'invalid staging slot'),
            ({**entry, 'slot': 9}, 'invalid staging slot'),
            ({**entry, 'kind': 'dir'}, 'invalid staged entry'),
            ({**entry, 'mode': '0600'}, 'invalid staged entry'),
            ({**entry, 'seen': [1, 2]}, 'invalid staged entry'),
            ({**entry, 'target': [1, 2, 3, False]}, 'invalid staged entry'),
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(self.bridge['Refused'], message):
                check('code', invalid)

    def test_staged_leaf_readback_rejects_identity_changes_and_over_limit_files(self):
        leaf = self.stage / 'item.txt'
        leaf.write_bytes(b'payload')
        validate = self.bridge['validate_staged_leaf']
        with directory(self.stage) as stage:
            with self.assertRaisesRegex(self.bridge['Refused'], 'changed or exceeds'):
                validate(stage, 'item.txt', [0, 0, 0])
            self.bridge['MAX_FILE'] = 2
            with self.assertRaisesRegex(self.bridge['Refused'], 'changed or exceeds'):
                validate(stage, 'item.txt', self.bridge['staged_identity'](leaf.stat()))

    def test_session_cleans_up_failed_starts_and_checks_identity_before_retiring(self):
        session = self.stage_one()
        self.launch.side_effect = FileNotFoundError('fixture editor missing')
        self.bridge['run_session'](str(session))
        self.launch.assert_called_once()
        self.assertFalse(session.exists())
        self.assertIn('editor could not start', self.stderr.getvalue())
        displaced = self.stage / 'displaced'
        session = self.stage_one()

        def editor(real, _session_fd):
            self.assertEqual(Path(real), session)
            session.rename(displaced)
            session.mkdir()
            return True

        self.bridge['run_staged_editor'] = editor
        with self.assertRaisesRegex(self.bridge['Refused'], 'changed before cleanup'):
            self.bridge['run_session'](str(session))
        self.assertTrue(displaced.exists())
        self.assertTrue(session.exists())

    def test_running_editor_checks_saves_during_each_poll_and_retains_an_unverified_session(self):
        session = self.stage_one()
        proc = Mock()
        proc.poll.side_effect = [None, 3]
        self.launch.side_effect = None
        self.launch.return_value = proc
        sleep = Mock()
        self.bridge['time'] = SimpleNamespace(sleep=sleep)
        sync = Mock(return_value=True)
        self.bridge['sync'] = sync
        with directory(session) as descriptor:
            self.assertFalse(self.bridge['run_staged_editor'](str(session), descriptor))
            sync.assert_called_once()
            self.assertEqual(sync.call_args.args[0], descriptor)
            self.assertEqual(sync.call_args.args[3], set())
        sleep.assert_called_once_with(1)
        self.launch.assert_called_once_with(['/fixture/code', '--wait', '--', './files/1/item.txt'],
                                            cwd=str(session), stdin=subprocess.DEVNULL)
        self.assertTrue(session.exists())

    def test_queue_directory_open_and_unlink_handle_only_scratch_entries(self):
        bridge = self.sandbox / '.bridge'
        requests = bridge / 'requests'
        requests.mkdir(parents=True)
        (requests / 'empty').mkdir()
        folder = requests / 'nonempty'
        folder.mkdir()
        (folder / 'kept').touch()
        (requests / 'plain').touch()
        (requests / 'invalid-dir').symlink_to(self.stage, target_is_directory=True)
        self.bridge['secrets'] = SimpleNamespace(token_hex=lambda size: 'a' * (size * 2))
        with directory(bridge) as parent, directory(requests) as queue:
            open_queue = self.bridge['open_queue_dir']
            self.assertIsNone(open_queue(queue, 'missing'))
            self.assertIsNone(open_queue(queue, 'invalid-dir'))
            self.assertFalse((requests / 'invalid-dir').is_symlink())
            for name in ('missing', 'empty', 'nonempty', 'plain'):
                self.bridge['unlink_entry'](parent, queue, name)
            self.assertEqual(list(requests.iterdir()), [])
            self.assertTrue((bridge / ('ignored-' + 'a' * 24) / 'kept').exists())
        unlink = Mock(side_effect=OSError(errno.EIO, 'fixture'))
        self.bridge['os'] = SimpleNamespace(open=Mock(side_effect=OSError(errno.ENOTDIR, 'fixture')),
                                           unlink=unlink,
                                           stat=Mock(return_value=SimpleNamespace(st_mode=stat.S_IFDIR)),
                                           rmdir=Mock(side_effect=OSError(errno.EIO, 'fixture')))
        self.assertIsNone(open_queue(80, 'synthetic'))
        unlink.assert_called_once_with('synthetic', dir_fd=80)
        self.bridge['unlink_entry'](80, 81, 'synthetic')
        self.bridge['os'].rmdir.assert_called_once_with('synthetic', dir_fd=81)

    def test_request_read_checks_bounds_and_only_returns_nonempty_operands(self):
        data = b'code\n/sandbox/item.txt\n\n/sandbox/other.txt'
        path = self.put('demo.req', data)
        with directory(self.sandbox) as queue:
            self.assertEqual(self.bridge['read_request'](queue, path.name),
                             ('code', ['/sandbox/item.txt', '/sandbox/other.txt']))
            self.bridge['MAX_REQUEST_BYTES'] = 4
            with self.assertRaisesRegex(self.bridge['Refused'], 'oversized or incomplete'):
                self.bridge['read_request'](queue, path.name)
        self.bridge['MAX_REQUEST_BYTES'] = 8192
        close = Mock()
        self.bridge.update(os=SimpleNamespace(read=Mock(return_value=data), close=close),
                           open_regular=Mock(return_value=(80, SimpleNamespace(st_size=len(data) + 1))))
        with self.assertRaisesRegex(self.bridge['Refused'], 'oversized or incomplete'):
            self.bridge['read_request'](81, 'fixture.req')
        close.assert_called_once_with(80)

    def test_process_queue_closes_root_queue_and_bridge_even_without_requests(self):
        for opened, closed in (([None], [80]), ([81, None], [80, 81]), ([81, 82], [80, 82, 81])):
            with self.subTest(opened=opened):
                close = Mock()
                get = Mock(side_effect=opened)
                drain = Mock()
                self.bridge.update(open_root=lambda: 80, open_queue_dir=get, drain_queue=drain,
                                   os=SimpleNamespace(close=close))
                self.bridge['process_queue']()
                self.assertEqual(get.call_args_list, [call(80, '.bridge')] +
                                 ([call(81, 'requests')] if len(opened) == 2 else []))
                self.assertEqual(close.call_args_list, [call(fd) for fd in closed])
                if opened[-1] == 82:
                    drain.assert_called_once_with(81, 82)
                else:
                    drain.assert_not_called()

    def test_drain_dispatches_sorted_requests_and_cleans_up_after_each_refusal(self):
        names = ['w.ignore', 'e.req', 'd.req', 'a.req', 'b.req', 'c.req', 'z.req']
        scan = [SimpleNamespace(name=name) for name in names]
        self.bridge['os'] = SimpleNamespace(scandir=Mock(return_value=nullcontext(iter(scan))))
        self.bridge['MAX_QUEUE_SCAN'] = 6
        read = Mock(return_value=('code', ['/sandbox/fixture']))
        stage = Mock(side_effect=[None, '/fixture/session', self.bridge['StageCapacity'](),
                                  self.bridge['Refused'](), '/fixture/another'])
        launch = Mock(side_effect=[subprocess.CalledProcessError(1, ['fixture']), None])
        unlink = Mock()
        self.bridge.update(read_request=read, stage_request=stage, launch_session=launch, unlink_entry=unlink)
        self.bridge['drain_queue'](80, 81)
        self.assertEqual(read.call_args_list, [call(81, name) for name in sorted(names[1:-1])])
        self.assertEqual(launch.call_args_list, [call('/fixture/session'), call('/fixture/another')])
        self.assertEqual(unlink.call_args_list, [call(80, 81, name) for name in sorted(names[:6])])
        self.assertIn('1 requests, 1 requests over staging capacity, 1 unverified submissions', self.stderr.getvalue())
        self.assertIn('close editors or recover', self.stderr.getvalue())
        self.bridge['os'].scandir.return_value = nullcontext(iter([]))
        self.stderr.seek(0)
        self.stderr.truncate(0)
        self.bridge['drain_queue'](80, 81)
        self.assertEqual(self.stderr.getvalue(), '')

    def test_launch_builds_only_the_known_environment_without_starting_a_service(self):
        self.bridge['LAUNCH'] = ['fixture-host', '--collect']
        self.launch.side_effect = None
        with patch.dict(os.environ, {'OC_SB': str(self.sandbox), 'OC_CODE_BIN': '/fixture/code',
                                     'UNRELATED': 'ignore'}, clear=True):
            self.bridge['launch_session'](str(self.stage / 'fixture'))
        self.launch.assert_called_once_with(
            ['fixture-host', '--collect', f'--setenv=OC_SB={self.sandbox}', '--setenv=OC_CODE_BIN=/fixture/code',
             '--', sys.executable, '-IB', str(SCRIPT.resolve()), 'session', str(self.stage / 'fixture')],
            check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_script_entry_uses_only_scratch_queue_or_local_refusals(self):
        for args, exit_code in (([], None), (['session', str(self.sandbox)], 2), (['invalid'], 'usage')):
            with self.subTest(args=args):
                stderr = StringIO()
                with patch.object(sys, 'argv', [str(SCRIPT), *args]), \
                        patch.dict(os.environ, self.environment, clear=True), redirect_stderr(stderr), \
                        patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected editor')) as popen, \
                        patch.object(subprocess, 'run', side_effect=AssertionError('unexpected service')) as run:
                    if exit_code is None:
                        runpy.run_path(str(SCRIPT), run_name='__main__')
                    else:
                        with self.assertRaises(SystemExit) as stopped:
                            runpy.run_path(str(SCRIPT), run_name='__main__')
                        if exit_code == 'usage':
                            self.assertIn('Modes:  oc-bridge', stopped.exception.code)
                        else:
                            self.assertEqual(stopped.exception.code, exit_code)
                            self.assertIn('session directory is not in the stage directory', stderr.getvalue())
                    popen.assert_not_called()
                    run.assert_not_called()
