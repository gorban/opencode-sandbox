"""Edge cases of the CI and Sonar tooling in tools/ci that the scenario suites do not reach."""

from contextlib import ExitStack
import hashlib
import io
import json
import os
import runpy
import signal
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'ci'))

import core_coverage  # noqa: E402
import coverage_check  # noqa: E402
import run as ci_run  # noqa: E402
import sonar_checkout as checkout  # noqa: E402
import sonar_cloud as cloud  # noqa: E402
import sonar_coverage as coverage  # noqa: E402
import sonar_http as http  # noqa: E402
import sonar_publish as publish  # noqa: E402
import sonar_exec  # noqa: E402
import sonar_sandbox as sandbox  # noqa: E402
import sonar_state as state  # noqa: E402
import supervisor  # noqa: E402
from sonar_exec import PublishError  # noqa: E402


class FakePodman:
    """Answers the private store's Podman calls from a table, recording each one."""

    def __init__(self, store_root, runtime):
        self.store_root, self.runtime = store_root, runtime
        self.calls = []
        self.answers = {}

    def __call__(self, command, *, env, cwd, timeout=30, limit=1_000_000, payload=None, monitor=None,
                 label='unknown', origin=None):
        sub = next(part for part in command[1:] if not part.startswith('--') and part not in (
            str(self.store_root / 'graph'), str(self.runtime / 'run'), str(self.runtime / 'tmp')))
        self.calls.append((sub, command, payload))
        answer = self.answers.get(sub)
        if callable(answer):
            return answer(command)
        if answer is not None:
            return answer
        if sub == 'info':
            return 0, f'{self.store_root}/graph|{self.runtime}/run|vfs|true\n'.encode(), b''
        return 0, b'', b''


class SandboxEdgeTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.root = self.base / 'store'
        self.runtime = self.base / 'runtime'
        self.root.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        self.podman = FakePodman(self.root, self.runtime)
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(sandbox, 'capture', self.podman))
        stack.enter_context(patch.object(sandbox, 'owner_directory', side_effect=lambda path, private: path.lstat()))

    def store(self):
        store = sandbox.Store(self.root, self.runtime)
        self.addCleanup(store.release)
        return store

    def test_the_environment_points_podman_at_private_config_storage_and_auth(self):
        env = sandbox.podman_environment(self.root, self.runtime)
        self.assertEqual(env['CONTAINERS_CONF'], str(self.root / 'containers.conf'))
        self.assertIn('driver="vfs"', (self.root / 'storage.conf').read_text())
        self.assertEqual((self.root / 'auth.json').read_text(), '{"auths":{}}\n')
        for path in (self.root / 'home', self.root / 'graph', self.runtime / 'xdg', self.runtime / 'tmp'):
            self.assertTrue(path.is_dir())

    def test_require_and_verify_refuse_failures_and_a_foreign_store(self):
        store = self.store()
        store.verify()
        self.podman.answers['images'] = (125, b'', b'')
        with self.assertRaisesRegex(PublishError, r'Private Podman images failed \(exit 125\)'):
            store.require('images')
        self.podman.answers['info'] = (0, b'/elsewhere|/run|overlay|false\n', b'')
        with self.assertRaisesRegex(PublishError, 'expected private rootless store'):
            store.verify()

    IMAGES = f'sha256:{"a" * 64}\nsha256:{"b" * 64}\n'.encode()

    def listing(self, inventory, remaining=b''):
        # The bounded full-ID inventory and the final empty check are both `images` calls.
        return lambda command: (0, inventory if '--no-trunc' in command else remaining, b'')

    def test_cleanup_removes_everything_and_refuses_a_swapped_or_dirty_store(self):
        store = self.store()
        self.podman.answers['images'] = self.listing(self.IMAGES)
        store.cleanup()
        self.assertFalse(self.root.exists())
        self.assertFalse(self.runtime.exists())
        for sub in ('rm', 'ps', 'rmi', 'images', 'unshare'):
            self.assertIn(sub, [call[0] for call in self.podman.calls])
        self.assertEqual([call[1][-1] for call in self.podman.calls if call[0] == 'rmi'],
                         [f'sha256:{"a" * 64}', f'sha256:{"b" * 64}'])

    def fresh(self, **answers):
        for path in (self.root, self.runtime, self.base / 'old-runtime'):
            shutil.rmtree(path, ignore_errors=True)
        self.root.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        self.podman.answers = dict(answers)
        return self.store()

    def test_cleanup_refuses_changed_identities_and_leftovers(self):
        store = self.fresh()
        # Keep the old directory, so the new one cannot reuse its inode.
        os.rename(self.root / 'graph', self.root / 'old-graph')
        (self.root / 'graph').mkdir()
        with self.assertRaisesRegex(PublishError, 'store identity changed'):
            store.cleanup()
        store = self.fresh()
        os.rename(self.runtime, self.base / 'old-runtime')
        self.runtime.mkdir()
        with self.assertRaisesRegex(PublishError, 'runtime identity changed'):
            store.cleanup()
        for sub, answer, message in (('ps', (0, b'abc\n', b''), 'A container remains'),
                                     ('images', self.listing(b'', b'abc\n'), 'An image remains'),
                                     ('images', self.listing(b'abc\n'), 'image inventory is malformed')):
            with self.subTest(sub=sub, message=message):
                store = self.fresh(**{sub: answer})
                with self.assertRaisesRegex(PublishError, message):
                    store.cleanup()
                self.assertNotIn('unshare', self.destructive_calls())

    def destructive_calls(self):
        return [call[0] for call in self.podman.calls if call[0] in ('rm', 'rmi', 'unshare')]

    def test_cleanup_refuses_a_stand_in_with_the_pinned_inode_number(self):
        # samestat compares only (device, inode). A link or other non-directory that carries the
        # pinned number must still be refused before Podman removes anything.
        store = self.fresh()
        graph = self.root / 'graph'
        pinned = graph.stat()
        stand_in = os.stat_result((0o120777, *tuple(pinned)[1:]))
        real_lstat = Path.lstat
        with patch.object(Path, 'lstat', autospec=True,
                          side_effect=lambda path: stand_in if path == graph else real_lstat(path)), \
                self.assertRaisesRegex(PublishError, 'store identity changed'):
            store.cleanup()
        self.assertEqual(self.destructive_calls(), [])
        self.assertEqual(store.pins, {})

    def test_cleanup_refuses_swapped_directories_before_any_podman_call(self):
        for case in ('recreated graph', 'symlinked graph', 'recreated runtime'):
            with self.subTest(case=case):
                store = self.fresh()
                graph = self.root / 'graph'
                if case == 'recreated graph':
                    shutil.rmtree(graph)
                    graph.mkdir()
                elif case == 'symlinked graph':
                    os.rename(graph, self.root / 'old-graph')
                    graph.symlink_to(self.root / 'old-graph')
                else:
                    shutil.rmtree(self.runtime)
                    self.runtime.mkdir()
                with self.assertRaisesRegex(PublishError, 'identity changed'):
                    store.cleanup()
                self.assertEqual(self.destructive_calls(), [])
                self.assertEqual(store.pins, {})

    def test_a_swap_during_a_removal_stops_the_next_one(self):
        # Podman is given paths, so the pins are checked again before each destructive call.
        for during, stopped in (('rm', ['rmi', 'unshare']), ('rmi', ['unshare'])):
            with self.subTest(during=during):
                store = self.fresh(images=self.listing(self.IMAGES))
                graph = self.root / 'graph'

                def swap(command, graph=graph):
                    os.rename(graph, self.root / 'old-graph')
                    graph.mkdir()
                    return 0, b'', b''

                self.podman.answers[during] = swap
                with self.assertRaisesRegex(PublishError, 'store identity changed'):
                    store.cleanup()
                called = self.destructive_calls()
                self.assertEqual(called[-1], during)
                # A swap during the first image's removal stops the second one too.
                self.assertLessEqual(called.count('rmi'), 1)
                for sub in stopped:
                    self.assertNotIn(sub, called)
                self.assertEqual(store.pins, {})

    def test_a_missing_store_directory_is_a_publish_error(self):
        store = self.fresh()
        os.rename(self.root / 'graph', self.root / 'gone')
        with self.assertRaisesRegex(PublishError, 'store identity changed'):
            store.cleanup()
        self.assertEqual(self.destructive_calls(), [])

    def test_pins_are_released_after_cleanup(self):
        store = self.fresh()
        held = list(store.pins.values())
        store.cleanup()
        self.assertEqual(store.pins, {})
        for fd in held:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_an_interrupted_release_closes_each_descriptor_once(self):
        store = self.fresh()
        held = list(store.pins.values())
        closed = []
        real_close = os.close

        def close_then_interrupt(fd):
            closed.append(fd)
            real_close(fd)
            raise KeyboardInterrupt()

        with patch.object(sandbox.os, 'close', side_effect=close_then_interrupt), self.assertRaises(KeyboardInterrupt):
            store.release()
        self.assertEqual(store.pins, {})
        with patch.object(sandbox.os, 'close', side_effect=closed.append):
            store.release()
        self.assertEqual(closed, held[:1])
        real_close(held[1])

    def test_a_failed_construction_releases_the_pins_it_took(self):
        real_open = os.open
        opened = []

        def fail_on_runtime(path, flags, *args, **kwargs):
            if Path(path) == self.runtime:
                raise PermissionError('runtime refused')
            opened.append(real_open(path, flags, *args, **kwargs))
            return opened[-1]

        with patch.object(sandbox.os, 'open', side_effect=fail_on_runtime), \
                self.assertRaisesRegex(PermissionError, 'runtime refused'):
            sandbox.Store(self.root, self.runtime)
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            os.fstat(opened[0])

    def test_a_failed_verification_releases_the_pins(self):
        released = []
        root = self.base / 'verify-root'
        self.podman.store_root = root
        self.podman.answers['info'] = (0, b'/elsewhere|/run|overlay|false\n', b'')
        real_owner = sandbox.owner_directory

        def session_or_real(path, private):
            # The measurement container has no /run/user session directory.
            return None if path == Path(f'/run/user/{os.getuid()}') else real_owner(path, private=private)

        real_release = sandbox.Store.release

        def record(store):
            released.append(store)
            real_release(store)

        with patch.object(sandbox, 'owner_directory', side_effect=session_or_real), \
                patch.object(sandbox.tempfile, 'mkdtemp', return_value=str(self.runtime)), \
                patch.object(sandbox.Store, 'release', autospec=True, side_effect=record), \
                self.assertRaisesRegex(PublishError, 'expected private rootless store'):
            with sandbox.private_store(root):
                self.fail('unverified store admitted')
        self.assertEqual(len(released), 1)

    def test_a_run_with_a_payload_is_interactive_and_must_leave_no_container(self):
        store = self.store()
        self.assertEqual(store.run('image', ['--network=none'], ['-ec', 'true'], limit=8, timeout=1,
                                   payload=b'token\n'), (0, b'', b''))
        run_call = next(call for call in self.podman.calls if call[0] == 'run')
        self.assertIn('--interactive', run_call[1])
        self.assertEqual(run_call[2], b'token\n')
        self.podman.answers['ps'] = (0, b'left\n', b'')
        with self.assertRaisesRegex(PublishError, 'container was removed'):
            store.run('image', [], ['-ec', 'true'], limit=8, timeout=1)

    def test_a_verified_private_store_is_yielded_and_cleaned_up(self):
        store = Mock()
        with TemporaryDirectory() as directory, patch.object(sandbox, 'owner_directory'), \
                patch.object(sandbox.tempfile, 'mkdtemp', return_value=str(self.runtime)), \
                patch.object(sandbox, 'Store', return_value=store):
            with sandbox.private_store(Path(directory) / 'root') as yielded:
                self.assertIs(yielded, store)
        store.verify.assert_called_once_with()
        store.cleanup.assert_called_once_with()

    def test_an_unusable_session_directory_fails_before_any_runtime_exists(self):
        root = self.base / 'never'
        with patch.object(sandbox, 'owner_directory', side_effect=PublishError('session not private')), \
                self.assertRaisesRegex(PublishError, 'session not private'):
            with sandbox.private_store(root):
                self.fail('store admitted')
        self.assertFalse(root.exists())

    def test_a_failed_measurement_container_is_reported_with_its_status(self):
        store = Mock()
        store.run.return_value = (5, b'', b'')
        with self.assertRaisesRegex(PublishError, r'Coverage measurement failed in python_root \(container exit 5\)'):
            sandbox.measure(store, Path('/src'), Path('/in'), SimpleNamespace(suite_jobs=lambda _source: [('tests', 'tests', 'test_x.py')]))

    def test_scanner_exit_codes_are_named(self):
        store = Mock()
        for status, message in ((21, 'authentication or permission'), (22, 'parsing the coverage report'),
                                (23, 'task quality gate'), (9, r'Scanner container failed \(exit 9\)')):
            with self.subTest(status=status):
                store.run.return_value = (status, b'', b'')
                with self.assertRaisesRegex(PublishError, message):
                    sandbox.scanner(store, Path('/src'), Path('/in'), ['a=b'], b'token')
        store.run.return_value = (0, b'OK\nAaH_task\n', b'')
        self.assertEqual(sandbox.scanner(store, Path('/src'), Path('/in'), ['a=b'], b'token'), ['OK', 'AaH_task'])

    def test_measurement_inputs_need_the_pinned_wheel(self):
        wheel = SimpleNamespace(WHEEL_HASH='0' * 64, WHEEL='x/coverage.whl')
        with self.assertRaisesRegex(PublishError, 'checksum mismatch'):
            sandbox.measurement_inputs(self.base, wheel, b'not the wheel')
        good_wheel = SimpleNamespace(WHEEL_HASH=hashlib.sha256(b'ok').hexdigest(), WHEEL='x/coverage.whl')
        with self.assertRaisesRegex(PublishError, 'root wheel checksum mismatch'):
            sandbox.measurement_inputs(self.base, good_wheel, b'ok', root_wheel_data=b'not the root wheel')



class StateEdgeTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name)
        self.home.chmod(0o700)

    def test_directories_must_be_owner_controlled(self):
        loose = self.home / 'loose'
        loose.mkdir()
        loose.chmod(0o777)
        with self.assertRaisesRegex(PublishError, 'owner-controlled'):
            state.owner_directory(loose)

    def test_the_state_directory_is_locked_and_pinned_while_open(self):
        with state.state_directory(self.home) as (directory, fd):
            with self.assertRaisesRegex(PublishError, 'Another publisher'):
                with state.state_directory(self.home):
                    self.fail('second publisher admitted')
            with patch.object(state.os.path, 'samestat', return_value=False), \
                    self.assertRaisesRegex(PublishError, 'state directory changed'):
                state.check_directory(directory, fd)
        with patch.object(state.os.path, 'samestat', return_value=False), \
                self.assertRaisesRegex(PublishError, 'changed while opening'):
            with state.state_directory(self.home):
                self.fail('swapped directory admitted')

    def test_reading_the_baseline_needs_a_stable_private_receipt(self):
        with state.state_directory(self.home) as (directory, fd):
            with self.assertRaisesRegex(PublishError, 'No trusted main receipt'):
                state.read_baseline(directory, fd)
            state.record_baseline(directory, fd, {'head': 'a' * 40})
            self.assertEqual(state.read_baseline(directory, fd), {'head': 'a' * 40})
            real_stat = os.stat

            def other(name, **kwargs):
                # Only the receipt itself; Path.lstat also goes through os.stat on Python 3.12.
                info = real_stat(name, **kwargs)
                if name != state.BASELINE_NAME:
                    return info
                return os.stat_result((info.st_mode, info.st_ino + 1, *tuple(info)[2:]))

            with patch.object(state.os, 'stat', side_effect=other), \
                    self.assertRaisesRegex(PublishError, 'replaced during read'):
                state.read_baseline(directory, fd)
            real_fstat = os.fstat

            def larger(number):
                info = real_fstat(number)
                values = list(info)
                values[6] = info.st_size + 1
                return os.stat_result(values) if stat_is_regular(info) else info

            with patch.object(state.os, 'fstat', side_effect=larger), \
                    patch.object(state.os.path, 'samestat', return_value=True), \
                    self.assertRaisesRegex(PublishError, 'changed during read'):
                state.read_baseline(directory, fd)


def stat_is_regular(info):
    import stat as stat_module
    return stat_module.S_ISREG(info.st_mode)


class ExecEdgeTests(unittest.TestCase):
    def test_a_payload_reaches_stdin_and_a_slow_command_times_out(self):
        status, out, _ = sonar_exec.capture(['/bin/cat'], cwd=Path('/'), env={}, payload=b'token\n')
        self.assertEqual((status, out), (0, b'token\n'))
        with self.assertRaisesRegex(PublishError, 'timed out'):
            sonar_exec.capture(['/bin/sh', '-c', 'exec sleep 5'], cwd=Path('/'), env={'PATH': '/usr/bin:/bin'},
                               timeout=0.3)


class MeasurementScriptEdgeTests(unittest.TestCase):
    def test_the_coverage_check_script_runs_main(self):
        with patch.dict(os.environ, clear=True), self.assertRaises(KeyError):
            runpy.run_path(coverage_check.__file__, run_name='__main__')

    def test_the_local_measurement_script_runs_main_and_installs_the_pinned_wheel(self):
        with patch.object(core_coverage.subprocess, 'run', side_effect=RuntimeError('no venv')), \
                self.assertRaisesRegex(RuntimeError, 'no venv'):
            runpy.run_path(core_coverage.__file__, run_name='__main__')
        with TemporaryDirectory() as directory, patch.object(core_coverage.subprocess, 'run') as run:
            python = core_coverage.install_coverage(Path(directory))
            requirements = (Path(directory) / 'requirements.txt').read_text()
        self.assertEqual(python, str(Path(directory) / 'venv/bin/python'))
        self.assertIn(f'--hash=sha256:{core_coverage.WHEEL_HASH}', requirements)
        self.assertIn('--require-hashes', run.call_args.args[0])

    def test_a_measured_path_must_be_a_regular_file(self):
        with TemporaryDirectory() as directory:
            os.mkfifo(Path(directory) / 'pipe.py')
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, fd)
            with self.assertRaisesRegex(ValueError, 'not a regular file'):
                core_coverage.read_bounded('pipe.py', 'pkg/pipe.py', 100, fd)



MAIN = checkout.Revision('a' * 40, 'a' * 40)
PR = checkout.Revision('b' * 40, 'a' * 40, 7, 'fix/x', 'fork/opencode-sandbox')
NOW = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)


def _sonar(table):
    def call(endpoint, **params):
        answer = table[endpoint]
        return answer(params) if callable(answer) else answer
    return call


class CloudEdgeTests(unittest.TestCase):
    def test_download_refuses_failures_and_the_wrappers_parse_json(self):
        with patch.object(cloud, 'capture', return_value=(2, b'', b'')), \
                self.assertRaisesRegex(PublishError, 'request failed or exceeded'):
            cloud.download('https://sonarcloud.io/api/x', 10)
        with patch.object(cloud, 'download', return_value=b'{"a": 1}') as download:
            self.assertEqual(cloud.github('pulls/1'), {'a': 1})
            self.assertEqual(cloud.sonar('ce/task', id='t'), {'a': 1})
        self.assertIn('api.github.com/repos/', download.call_args_list[0].args[0])
        self.assertTrue(download.call_args_list[1].args[0].endswith('/api/ce/task?id=t'))
        with self.assertRaisesRegex(PublishError, 'lacks a time zone'):
            cloud.stamp('2026-12-02T12:00:00')

    def policy(self, **changes):
        table = {
            'navigation/component': {'qualityGate': {'key': 'g'}, 'autoscanEnabled': False},
            'qualitygates/show': {'id': 'g', 'conditions': [
                {'metric': 'new_coverage', 'op': 'LT', 'error': '100'},
                {'metric': 'new_violations', 'op': 'GT', 'error': '0'}]},
            'settings/values': {'settings': [{'key': 'sonar.leak.period', 'value': 'previous_version'}]},
        }
        table.update(changes)
        with patch.object(cloud, 'sonar', _sonar(table)):
            return cloud.mode_policy()

    def test_the_gate_policy_must_be_the_reviewed_one(self):
        automatic, policy = self.policy()
        self.assertFalse(automatic)
        self.assertEqual(policy['gate'], 'g')
        with self.assertRaisesRegex(PublishError, 'reviewed coverage and issue policies'):
            self.policy(**{'qualitygates/show': {'id': 'g', 'conditions': []}})
        with self.assertRaisesRegex(PublishError, 'new-code definition'):
            self.policy(**{'settings/values': {'settings': []}})

    def test_latest_main_and_task_snapshots(self):
        with patch.object(cloud, 'sonar', _sonar({'project_analyses/search': {'analyses': []}})):
            self.assertIsNone(cloud.latest_main(allow_none=True))
            with self.assertRaisesRegex(PublishError, 'no published main analysis'):
                cloud.latest_main()
        found = {'analyses': [{'key': 'k' * 12, 'revision': 'a' * 40, 'date': NOW.isoformat()}]}
        with patch.object(cloud, 'sonar', _sonar({'project_analyses/search': found})):
            self.assertEqual(cloud.latest_main(), ('k' * 12, 'a' * 40, NOW))
        with patch.object(cloud, '_ce_component', return_value={'queue': []}), \
                patch.object(cloud, '_ce_task', return_value={
                    'task': {'id': 'task-123456', 'componentKey': cloud.PROJECT, 'status': 'IN_PROGRESS'},
                }):
            self.assertIsNone(cloud.task_snapshot(MAIN, 'task-123456', NOW, ce_credential=b'synthetic-scanner-credential-12345'))

    def test_analysis_identity_matches_the_revision_and_timing(self):
        with patch.object(cloud, 'latest_main', return_value=('an', 'a' * 40, NOW)):
            self.assertEqual(cloud.analysis_identity(MAIN, 'an', NOW, NOW), ('a' * 40, NOW))
            with self.assertRaisesRegex(PublishError, 'superseded'):
                cloud.analysis_identity(MAIN, 'other', NOW, NOW)
            with self.assertRaisesRegex(PublishError, 'revision or timing'):
                cloud.analysis_identity(MAIN, 'an', NOW + timedelta(minutes=5), NOW + timedelta(minutes=5))
        item = {'key': '7', 'branch': 'fix/x', 'target': 'main', 'commit': {'sha': 'b' * 40},
                'analysisDate': NOW.isoformat()}
        with patch.object(cloud, 'sonar', _sonar({'project_pull_requests/list': {'pullRequests': [item]}})):
            self.assertEqual(cloud.analysis_identity(PR, 'an', NOW, NOW), ('b' * 40, NOW))
        stale = {**item, 'commit': {'sha': 'c' * 40}}
        with patch.object(cloud, 'sonar', _sonar({'project_pull_requests/list': {'pullRequests': [stale]}})), \
                self.assertRaisesRegex(PublishError, 'does not identify the approved revision'):
            cloud.pr_identity(PR)

    def test_new_lines_to_cover_reads_either_period_shape(self):
        def measure(entry):
            return _sonar({'measures/component': {'component': {'measures': [entry]}}})

        with patch.object(cloud, 'sonar', measure({'metric': 'new_lines_to_cover', 'periods': [{'value': '4'}]})):
            self.assertEqual(cloud.new_lines_to_cover(PR), 4)
        with patch.object(cloud, 'sonar', measure({'metric': 'new_lines_to_cover', 'period': {'value': 'x'}})), \
                self.assertRaisesRegex(PublishError, 'invalid count'):
            cloud.new_lines_to_cover(PR)
        with patch.object(cloud, 'sonar', _sonar({'qualitygates/project_status': {'projectStatus': {
                'status': 'ERROR'}}})), self.assertRaisesRegex(PublishError, 'does not match the scanner'):
            cloud.gate_for(MAIN, 'an', 'OK')

    def test_confirm_checks_the_receipt_and_the_identity_twice(self):
        for output in ([], ['MAYBE', 'AaH_hkQkkJctEnst8Jf9'], ['OK', 'bad id!']):
            with self.subTest(output=output), self.assertRaisesRegex(PublishError, 'valid task receipt'):
                cloud.confirm(MAIN, output, NOW, {}, set(), None, ce_credential=b'synthetic-scanner-credential-12345')
        output = ['OK', 'AaH_hkQkkJctEnst8Jf9']
        with patch.object(cloud, 'task_snapshot', return_value=None), \
                self.assertRaisesRegex(PublishError, 'did not expose the completed'):
            cloud.confirm(MAIN, output, NOW, {}, set(), None, ce_credential=b'synthetic-scanner-credential-12345')
        gate = {'conditions': [{'metricKey': 'new_coverage', 'actualValue': '100.0'}]}
        with ExitStack() as stack:
            stack.enter_context(patch.object(cloud, 'task_snapshot', return_value=('an', NOW)))
            identity = stack.enter_context(patch.object(cloud, 'analysis_identity',
                                                        return_value=('a' * 40, NOW)))
            stack.enter_context(patch.object(cloud, 'gate_for', return_value=gate))
            stack.enter_context(patch.object(cloud, 'verify_metrics', return_value={'f.py': {}}))
            result = cloud.confirm(MAIN, output, NOW, {}, set(), None, ce_credential=b'synthetic-scanner-credential-12345')
            self.assertEqual((result['gate'], result['new_coverage'], result['check']), ('OK', '100.0', None))
            identity.side_effect = [('a' * 40, NOW), ('a' * 40, NOW + timedelta(seconds=1))]
            with self.assertRaisesRegex(PublishError, 'identity changed during verification'):
                cloud.confirm(MAIN, output, NOW, {}, set(), None, ce_credential=b'synthetic-scanner-credential-12345')


class _Response:
    def __init__(self, status, body=b''):
        self.status, self.body = status, body

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, size):
        return self.body[:size]


class _Connection:
    response = _Response(200, b'{}')

    def __init__(self, host, timeout):
        self.host = host

    def request(self, method, target, headers):
        self.headers = headers

    def getresponse(self):
        return self.response

    def close(self):
        pass


class HttpEdgeTests(unittest.TestCase):
    def test_hosts_and_modes(self):
        self.assertEqual(http.api_host('api.github.com'), 'api.github.com')
        parsed = http.urlsplit('https://api.github.com/repos/x')
        host, headers = http.origin('https://api.github.com/repos/x', parsed, 'github', 'tok')
        self.assertEqual((host, headers['Authorization']), ('api.github.com', 'Bearer tok'))
        with self.assertRaisesRegex(ValueError, 'Unexpected publisher request mode'):
            http.origin('https://api.github.com/x', parsed, 'ftp', None)

    def test_only_a_200_within_the_limit_is_returned(self):
        for response, message in ((_Response(204), 'Unexpected publisher API status'),
                                  (_Response(200, b'x' * 11), 'exceeded the byte limit')):
            with self.subTest(message=message), patch.object(_Connection, 'response', response), \
                    patch.object(http, 'HTTPSConnection', _Connection), self.assertRaisesRegex(ValueError, message):
                http.request('https://sonarcloud.io/api/x', 10)

    def run_script(self, *argv, response=_Response(200, b'body'), stdin=''):
        out, err = io.BytesIO(), io.StringIO()
        with patch('http.client.HTTPSConnection', _Connection), \
                patch.object(_Connection, 'response', response), \
                patch.object(sys, 'argv', [http.__file__, *argv]), \
                patch.object(sys, 'stdin', io.StringIO(stdin)), \
                patch.object(sys, 'stdout', SimpleNamespace(buffer=out)), patch.object(sys, 'stderr', err):
            try:
                runpy.run_path(http.__file__, run_name='__main__')
                code = 0
            except SystemExit as exit_:
                code = exit_.code
        return code, out.getvalue(), err.getvalue()

    def test_the_child_script_reports_status_codes_and_failures(self):
        self.assertEqual(self.run_script('https://sonarcloud.io/api/x', '100', 'api'), (0, b'body', ''))
        self.assertEqual(self.run_script('https://api.github.com/x', '100', 'github', stdin='tok\n'),
                         (0, b'body', ''))
        self.assertEqual(self.run_script('https://sonarcloud.io/api/x', '100', 'api', response=_Response(404)),
                         (1, b'', '404\n'))
        self.assertEqual(self.run_script('http://sonarcloud.io/api/x', '100', 'api'), (2, b'', ''))



class SupervisorEdgeTests(unittest.TestCase):
    def test_prctl_failures_and_oversized_child_lists_are_errors(self):
        with patch.object(supervisor.ctypes, 'CDLL', return_value=SimpleNamespace(prctl=lambda *args: -1)), \
                patch.object(supervisor.ctypes, 'get_errno', return_value=1), self.assertRaises(OSError):
            supervisor.prctl(supervisor.PR_SET_CHILD_SUBREAPER, 1)
        with TemporaryDirectory() as directory:
            children = Path(directory) / 'children'
            children.write_text('1 ' * (32 * 1024 + 1), encoding='ascii')
            with patch.object(supervisor, 'CHILDREN', children), \
                    self.assertRaisesRegex(supervisor.CheckError, 'Too many direct children'):
                supervisor.direct_children()

    def test_signals_go_only_to_live_children_we_own(self):
        with patch.object(supervisor.os, 'pidfd_open', side_effect=ProcessLookupError()):
            self.assertFalse(supervisor.signal_child(1, signal.SIGTERM))
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, write_fd)
        with patch.object(supervisor.os, 'pidfd_open', return_value=read_fd), \
                patch.object(supervisor.os, 'waitid', return_value=SimpleNamespace(si_pid=1)), \
                patch.object(supervisor.signal, 'pidfd_send_signal') as sent:
            self.assertFalse(supervisor.signal_child(1, signal.SIGTERM))
        sent.assert_not_called()

    def test_reaping_polls_the_primary_and_yields_after_a_burst(self):
        owner = supervisor.Supervisor()
        process = Mock(returncode=None, pid=5)
        process.poll.return_value = None
        events = [SimpleNamespace(si_pid=5)] + [SimpleNamespace(si_pid=9)] * 31
        with patch.object(supervisor, 'child_event', side_effect=events), \
                patch.object(supervisor.os, 'waitpid') as waited:
            self.assertIs(owner.reap(process, set()), supervisor.Children.REAP_PENDING)
        self.assertEqual(waited.call_count, 31)
        self.assertGreaterEqual(process.poll.call_count, 2)

    def test_draining_gives_up_at_its_deadline(self):
        owner = supervisor.Supervisor()
        # term deadline, loop check, signal escalation check, then the deadline inside the child loop.
        clock = iter([0, 0, 0, 100])
        with patch.object(owner, 'reap', return_value=supervisor.Children.LIVE), \
                patch.object(supervisor, 'direct_children', return_value=(11, 12)), \
                patch.object(supervisor, 'signal_child', return_value=True), \
                patch.object(supervisor.time, 'monotonic', side_effect=lambda: next(clock, 100)), \
                patch.object(supervisor.time, 'sleep'), \
                self.assertRaisesRegex(supervisor.CheckError, 'before the cleanup deadline'):
            owner.drain(None)

    def fake_popen(self, returncode=None):
        process = Mock(pid=4321, returncode=returncode)
        process.poll.return_value = returncode
        return patch.object(supervisor.subprocess, 'Popen', return_value=process)

    def test_execute_times_out_reports_live_children_and_notes_cleanup_failures(self):
        owner = supervisor.Supervisor()
        clock = iter([0, 100])
        with self.fake_popen(), patch.object(supervisor.time, 'monotonic', side_effect=lambda: next(clock, 100)), \
                patch.object(owner, 'drain', side_effect=RuntimeError('cannot confirm')), \
                self.assertRaises(supervisor.CheckError) as raised:
            owner.execute(['x'], cwd='/', env={}, log=None, timeout=5)
        self.assertEqual(raised.exception.status, 124)
        self.assertIn('Child cleanup could not be verified: cannot confirm', raised.exception.__notes__[0])
        owner = supervisor.Supervisor()
        with self.fake_popen(returncode=0), patch.object(owner, 'reap', return_value=supervisor.Children.LIVE), \
                patch.object(owner, 'drain') as drained, \
                self.assertRaisesRegex(supervisor.CheckError, 'exited with live children'):
            owner.execute(['x'], cwd='/', env={}, log=None, timeout=5)
        drained.assert_called_once()

    def test_supervise_refuses_hosts_it_cannot_prove(self):
        with patch.object(supervisor, 'signal', SimpleNamespace()), \
                self.assertRaisesRegex(supervisor.CheckError, 'pidfd support is required'):
            with supervisor.supervise():
                self.fail('admitted')
        with TemporaryDirectory() as directory, patch.object(supervisor, 'CHILDREN', Path(directory) / 'children'), \
                self.assertRaisesRegex(supervisor.CheckError, 'single-threaded supervisor'):
            with supervisor.supervise():
                self.fail('admitted')
        with patch.object(supervisor, 'direct_children', return_value=()), \
                patch.object(supervisor.os, 'waitid', return_value=SimpleNamespace(si_pid=1)), \
                self.assertRaisesRegex(supervisor.CheckError, 'waitid ownership checks'):
            with supervisor.supervise():
                self.fail('admitted')
        handlers = {number: signal.getsignal(number) for number in
                    (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD)}
        with patch.object(supervisor, 'child_event', return_value=SimpleNamespace(si_pid=1)), \
                self.assertRaisesRegex(supervisor.CheckError, 'already has children'):
            with supervisor.supervise():
                self.fail('admitted')
        self.assertEqual({number: signal.getsignal(number) for number in handlers}, handlers)

    def test_an_undrained_supervisor_keeps_its_latches_and_subreaper(self):
        handlers = {number: signal.getsignal(number) for number in
                    (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD)}
        previous = supervisor.ctypes.c_int()
        supervisor.prctl(supervisor.PR_GET_CHILD_SUBREAPER, supervisor.ctypes.byref(previous))
        try:
            with supervisor.supervise() as owner:
                owner.drained = False
            self.assertIs(signal.getsignal(signal.SIGTERM).__func__, supervisor.Supervisor.latch)
        finally:
            # Restore what this process had, which a parent may have set.
            supervisor.prctl(supervisor.PR_SET_CHILD_SUBREAPER, previous.value)
            for number, handler in handlers.items():
                signal.signal(number, handler)



SHA = 'c' * 40


class _Flags:
    """sys.flags whose `isolated` raises, so the script's handlers run without main() going further."""

    def __init__(self, error):
        self.error = error

    @property
    def isolated(self):
        raise self.error


class PublishEdgeTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.home.chmod(0o700)

    def test_trusted_git_runs_only_listed_reads_with_a_clean_environment(self):
        with patch.object(publish.subprocess, 'check_output', return_value=b'ok') as run:
            self.assertEqual(publish.trusted_git(self.home, 'head'), b'ok')
        self.assertEqual(run.call_args.args[0][-2:], ['rev-parse', 'HEAD'])
        self.assertEqual(run.call_args.kwargs['env'], publish.GIT_ENV)

    def test_the_checkout_directory_must_be_owner_controlled_under_home_and_outside_the_sandbox(self):
        repo = self.home / 'repo'
        repo.mkdir(mode=0o700)
        publish.trusted_directory(repo, self.home)
        with self.assertRaisesRegex(ValueError, 'under your host home'):
            publish.trusted_directory(Path('/usr'), self.home)
        (self.home / 'opencode-sandbox').mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'outside the sandbox home'):
            publish.trusted_directory(self.home / 'opencode-sandbox', self.home)
        repo.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'not owner-controlled'):
            publish.trusted_directory(repo, self.home)

    def checkout_with(self, **answers):
        repo = self.home / 'repo'
        repo.mkdir(mode=0o700, exist_ok=True)
        git_dir = repo / '.git'
        git_dir.mkdir(mode=0o700, exist_ok=True)
        table = {'root': bytes(repo) + b'\n', 'common-dir': bytes(git_dir) + b'\n',
                 'git-dir': bytes(git_dir) + b'\n', 'config': b'core.bare\n', 'replacements': b'',
                 'head': SHA.encode() + b'\n', 'status': b''}
        table.update(answers)
        with patch.object(publish, 'trusted_git', side_effect=lambda _repo, operation: table[operation]):
            publish.trusted_checkout(repo, SHA, self.home)
        return git_dir

    def test_the_trusted_checkout_refuses_every_indirection_and_drift(self):
        git_dir = self.checkout_with()
        for answers, message in (({'root': b'/elsewhere\n'}, 'root of the trusted'),
                                 ({'config': b'include.path\n'}, 'external Git configuration'),
                                 ({'replacements': b'ref\n'}, 'object replacements'),
                                 ({'head': b'd' * 40 + b'\n'}, 'HEAD differs'),
                                 ({'status': b' M file\n'}, 'must be clean')):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.checkout_with(**answers)
        (git_dir / 'shallow').write_text('x')
        with self.assertRaisesRegex(ValueError, 'object indirection'):
            self.checkout_with()

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_staging_writes_the_reviewed_modules_and_the_properties(self):
        saved = list(sys.path)
        try:
            with patch.object(publish, 'publisher_blob', side_effect=lambda _repo, _sha, path: path.encode()):
                config = publish.stage_modules(self.home, SimpleNamespace(checkout=self.home, publisher=SHA))
        finally:
            sys.path[:] = saved
        self.assertEqual((self.home / 'sonar_cloud.py').read_bytes(), b'tools/ci/sonar_cloud.py')
        self.assertTrue(config.startswith(b'.sonarcloud.properties\nsonar.sca.enabled=false'))

    def test_the_token_needs_a_terminal_and_the_expected_shape(self):
        class Tty(io.StringIO):
            def __init__(self, terminal):
                super().__init__()
                self.terminal = terminal

            def isatty(self):
                return self.terminal

        for terminal, token, outcome in ((False, None, 'local terminal'), (True, 'short', 'Unexpected token format'),
                                         (True, 'a' * 40, b'a' * 40)):
            with self.subTest(terminal=terminal, token=token), \
                    patch('builtins.open', return_value=Tty(terminal)), \
                    patch.object(publish, 'getpass', return_value=token):
                if isinstance(outcome, bytes):
                    self.assertEqual(publish.token_from_terminal(), outcome)
                else:
                    with self.assertRaisesRegex(ValueError, outcome):
                        publish.token_from_terminal()

    def test_arguments_name_exact_commits_and_a_pr_needs_its_base(self):
        main = publish.parse_args(['--checkout', str(self.home), '--publisher', SHA, '--head', SHA])
        self.assertEqual((main.base, main.checkout), (SHA, self.home))
        pr = publish.parse_args(['--checkout', str(self.home), '--publisher', SHA, '--head', SHA,
                                 '--base', 'a' * 40, '--pr', '7'])
        self.assertEqual((pr.pr, pr.base), (7, 'a' * 40))
        for argv in (['--base', 'a' * 40], ['--pr', '7'], ['--pr', '0', '--base', 'a' * 40], ['--head', 'HEAD']):
            args = {'--checkout': str(self.home), '--publisher': SHA, '--head': SHA}
            pairs = dict(zip(argv[::2], argv[1::2]))
            args.update(pairs)
            with self.subTest(argv=argv), patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
                publish.parse_args([item for pair in args.items() for item in pair])

    def test_pr_scanner_properties_name_the_pull_request(self):
        properties = publish.scanner_properties(PR, cloud)
        self.assertIn('sonar.pullrequest.key=7', properties)
        self.assertIn('sonar.pullrequest.branch=fix/x', properties)

    def test_admission_rechecks_the_revision_mode_and_baseline(self):
        opts = SimpleNamespace(head=PR.head, base=PR.base, pr=7)
        remote = Mock(github=None)
        remote.mode_policy.return_value = (False, {'gate': 1})
        local = Mock()
        local.resolve.return_value = PR
        with patch.object(publish, 'verify_baseline') as baseline:
            self.assertEqual(publish.verify_admission(opts, PR, local, remote, 'state', 'id'), {'gate': 1})
        baseline.assert_called_once()
        local.resolve.return_value = MAIN
        with self.assertRaisesRegex(PublishError, 'no longer matches'):
            publish.verify_admission(opts, PR, local, remote, 'state', 'id')
        local.resolve.return_value = PR
        remote.mode_policy.return_value = (True, {'gate': 1})
        with self.assertRaisesRegex(PublishError, 'Automatic Analysis'):
            publish.verify_admission(opts, PR, local, remote, 'state', 'id')

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_main_admission_skips_the_baseline_and_a_moving_main_is_refused(self):
        remote = Mock(github=None)
        remote.mode_policy.return_value = (False, {'gate': 1})
        local = Mock()
        local.resolve.return_value = MAIN
        with patch.object(publish, 'verify_baseline') as baseline:
            publish.verify_admission(SimpleNamespace(head=MAIN.head, base=MAIN.base, pr=None), MAIN, local, remote,
                                     'state', 'id')
        baseline.assert_not_called()
        identity = {'cores': ['oc_controller.py']}
        old = {'head': PR.base, 'identity': identity, 'policy': {'gate': 1},
               'result': {'analysis': 'an', 'measures': dict.fromkeys(core_coverage.CORES, {})}}
        remote.latest_main.side_effect = [('an', PR.base, NOW), ('later', PR.base, NOW)]
        with patch.object(state, 'read_baseline', return_value=old), \
                self.assertRaisesRegex(PublishError, 'changed during verification'):
            publish.verify_baseline(remote, checkout, PR, (None, None), identity, {'gate': 1})

    def test_a_qualified_host_passes(self):
        with patch.object(publish.os, 'getuid', return_value=1000), patch.dict(os.environ, {}, clear=True), \
                patch.object(publish.Path, 'is_file', return_value=True), \
                patch.object(publish.Path, 'exists', return_value=False):
            self.assertIsNone(publish.require_host())

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def run_publish(self, *, prepare_only, measured=None, gate='OK', revision=MAIN, pr=None):
        opts = SimpleNamespace(head=MAIN.head, base=MAIN.base, pr=pr, publisher=SHA, prepare_only=prepare_only)
        root = self.home / 'run'
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir(mode=0o700)
        report = SimpleNamespace(xml=b'<coverage/>', metrics={'f.py': {}})
        store = Mock()
        out = io.StringIO()
        with ExitStack() as stack:
            enter = stack.enter_context
            enter(patch.object(checkout, 'resolve', return_value=revision))
            enter(patch.object(checkout, 'checkout', return_value=(self.home, {}, 'm' * 40)))
            enter(patch.object(checkout, 'changed_cores', return_value=set()))
            enter(patch.object(core_coverage, 'measured_files', side_effect=measured or (lambda source: ({}, set()))))
            enter(patch.object(sandbox, 'measurement_inputs'))
            enter(patch.object(cloud, 'download', return_value=b'wheel'))
            enter(patch.object(sandbox, 'private_store', side_effect=lambda path: _Yield(store)))
            enter(patch.object(sandbox, 'measure', return_value=b'raw'))
            enter(patch.object(coverage, 'canonical_report', return_value=report))
            enter(patch.object(publish, 'verify_admission', return_value={'gate': 1}))
            enter(patch.object(publish, 'token_from_terminal', return_value=b'token'))
            enter(patch.object(cloud, 'now', return_value=NOW))
            enter(patch.object(sandbox, 'scanner', return_value=['OK', 'task']))
            enter(patch.object(cloud, 'confirm', return_value={'gate': gate}))
            recorded = enter(patch.object(state, 'record_baseline'))
            enter(patch('sys.stdout', out))
            code = publish.publish(opts, root, ('dir', 3), b'config')
        return code, out.getvalue(), recorded

    def test_publish_prepares_or_publishes_and_records_a_main_baseline(self):
        code, out, recorded = self.run_publish(prepare_only=True)
        self.assertEqual(code, 0)
        self.assertIn('"phase": "prepared"', out)
        recorded.assert_not_called()
        code, out, recorded = self.run_publish(prepare_only=False, gate='ERROR')
        self.assertEqual(code, 1)
        self.assertIn('"phase": "published"', out)
        recorded.assert_called_once()
        with self.assertRaisesRegex(PublishError, 'Could not list the measured files'):
            self.run_publish(prepare_only=True, measured=ValueError('bad tree'))
        with patch.object(cloud, 'native_check_id', return_value=5):
            code, out, recorded = self.run_publish(prepare_only=False, revision=PR, pr=7)
        self.assertEqual(code, 0)
        self.assertIn('"previous_check_id": 5', out)
        recorded.assert_not_called()

    def test_run_removes_its_scratch_unless_a_private_store_remains(self):
        opts = SimpleNamespace()

        def state_directory(home):
            directory = home / 'state'
            directory.mkdir(mode=0o700, exist_ok=True)
            return _Yield((directory, 3))

        def leave_store(_opts, root, _state, _config):
            (root / 'scan-store').mkdir()
            return 0

        for action, kept in ((lambda *args: 0, False), (leave_store, True)):
            with self.subTest(kept=kept), patch.object(publish, 'stage_modules', return_value=b'config'), \
                    patch.object(state, 'state_directory', side_effect=state_directory), \
                    patch.object(publish, 'publish', side_effect=action), \
                    patch('sys.stderr', io.StringIO()) as stderr:
                self.assertEqual(publish.run(opts, self.home), 0)
            runs = list((self.home / 'state').glob('run-*'))
            self.assertEqual(bool(runs), kept)
            self.assertEqual('cleanup needs attention' in stderr.getvalue(), kept)
            for run in runs:
                shutil.rmtree(run)

    def test_signals_hosts_and_launch_mode(self):
        with self.assertRaisesRegex(KeyboardInterrupt, 'signal 15'):
            publish.stop(15, None)
        with patch.object(publish.os, 'getuid', return_value=0), self.assertRaisesRegex(ValueError, 'unprivileged'):
            publish.require_host()
        with patch.object(sys, 'argv', ['sonar_publish.py']), self.assertRaisesRegex(ValueError, 'isolated stdin'):
            publish.main()

    def test_the_script_maps_every_failure_to_an_exit_status(self):
        for error, code, message in ((KeyboardInterrupt(), 130, 'interrupted'),
                                     (ValueError('bad input'), 1, 'failed: bad input'),
                                     (OSError('disk'), 1, 'failed: OSError')):
            stderr = io.StringIO()
            with self.subTest(error=type(error).__name__), patch.object(sys, 'argv', _StdinArgv(['-'])), \
                    patch.object(sys, 'flags', _Flags(error)), patch('sys.stderr', stderr), \
                    self.assertRaises(SystemExit) as exited:
                runpy.run_path(publish.__file__, run_name='__main__')
            self.assertEqual(exited.exception.code, code)
            self.assertIn(message, stderr.getvalue())


class _StdinArgv(list):
    """argv that stays '-', as for `python -I -`, although runpy sets argv[0] to the script path."""

    def __setitem__(self, index, value):
        if index != 0:
            super().__setitem__(index, value)


class _Yield:
    """A context manager that yields a fixed value."""

    def __init__(self, value):
        self.value = value

    def __enter__(self):
        return self.value

    def __exit__(self, *_):
        return False



class CheckoutEdgeTests(unittest.TestCase):
    def test_comparisons_need_full_shas_and_a_known_status(self):
        with self.assertRaisesRegex(PublishError, 'not a full SHA'):
            checkout.comparison(lambda endpoint: {}, 'a' * 40, 'main')
        with self.assertRaisesRegex(PublishError, 'unknown commit comparison'):
            checkout.comparison(lambda endpoint: {'status': 'weird'}, 'a' * 40, 'b' * 40)

    def test_resolution_refuses_a_main_head_off_base_and_odd_branch_names(self):
        read = {'git/ref/heads/main': {'object': {'sha': 'a' * 40}}}
        with self.assertRaisesRegex(PublishError, 'Main approval must match'):
            checkout.resolve(read.__getitem__, 'b' * 40, 'a' * 40, None)
        pr = {'number': 7, 'state': 'open',
              'head': {'sha': 'b' * 40, 'ref': 'bad branch name', 'repo': {'full_name': 'fork/x'}},
              'base': {'repo': {'full_name': checkout.REPOSITORY}, 'ref': 'main', 'sha': 'a' * 40}}
        read['pulls/7'] = pr
        with self.assertRaisesRegex(PublishError, 'head branch name is unsupported'):
            checkout.resolve(read.__getitem__, 'b' * 40, 'a' * 40, 7)

    def fetch(self, revision, *, fetched=None, merge_base=None, bases=('m' * 40,), counts=(b'5', b'3')):
        answers = {'merge-base --all': '\n'.join(bases).encode()}

        def git(repo, env, *args, **kwargs):
            if args[0] == 'rev-parse':
                if args[1].startswith('refs/remotes/origin/main'):
                    return ((fetched or revision.base) if fetched is not None and not answers.get('reset')
                            else revision.base).encode() + b'\n'
                return revision.head.encode() + b'\n'
            if args[:2] == ('merge-base', '--all'):
                return answers['merge-base --all']
            if args[0] == 'merge-base':
                return (merge_base or revision.base).encode() + b'\n'
            if args[0] == 'update-ref' and args[2] == 'refs/remotes/origin/main':
                answers['reset'] = True
            if args[:2] == ('rev-list', '--count'):
                return counts[0] if args[2] == revision.base else counts[1]
            return b''

        with TemporaryDirectory() as directory, patch.object(checkout, 'git', side_effect=git), \
                patch.object(checkout, 'check_objects'), patch.object(checkout, 'materialize'):
            return checkout.checkout(Path(directory), revision, base_moved_ok=True)

    def test_a_consumer_checkout_follows_main_by_merges_but_not_a_rewrite(self):
        self.assertEqual(self.fetch(PR)[2], 'm' * 40)
        self.assertEqual(self.fetch(PR, fetched='f' * 40)[2], 'm' * 40)
        with self.assertRaisesRegex(PublishError, 'no longer contains the approved base'):
            self.fetch(PR, fetched='f' * 40, merge_base='e' * 40)
        with self.assertRaisesRegex(PublishError, 'unique pull request merge base'):
            self.fetch(PR, bases=('m' * 40, 'n' * 40))
        with self.assertRaisesRegex(PublishError, 'history exceeds'):
            self.fetch(PR, counts=(b'10001', b'3'))

    def test_the_fetch_size_check_tolerates_renames_and_enforces_its_limit(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'pack').write_bytes(b'x' * 10)
            vanished = SimpleNamespace(is_file=Mock(side_effect=FileNotFoundError()))
            with patch.object(Path, 'rglob', return_value=[vanished, root / 'pack']):
                checkout.check_fetch_size(root)
            with patch.object(checkout, 'FETCH_LIMIT', 5), self.assertRaisesRegex(PublishError, 'storage limit'):
                checkout.check_fetch_size(root)

    def test_materialized_blobs_must_match_the_tree_and_main_needs_every_core(self):
        oid = 'a' * 40
        listing = f'100644 blob {oid}       4\tfile.py\0'.encode()
        with TemporaryDirectory() as directory, \
                patch.object(checkout, 'git', side_effect=[listing, b'data']), \
                self.assertRaisesRegex(PublishError, 'differs from the tree'):
            checkout.materialize(Path(directory), {}, 'b' * 40)
        self.assertEqual(checkout.changed_cores(None, None, None, MAIN, ['a.py', 'b.py']), {'a.py', 'b.py'})



class RunnerEdgeTests(unittest.TestCase):
    def test_a_quiet_successful_command_prints_nothing(self):
        owner = SimpleNamespace(execute=lambda command, **kwargs: kwargs['log'].write(b'noise') and 0)
        with TemporaryDirectory() as directory, patch('sys.stdout', io.StringIO()) as printed:
            self.assertEqual(ci_run.run(['x'], {}, 5, owner, scratch=Path(directory), print_output=False), 'noise')
        self.assertEqual(printed.getvalue(), '')

    def test_scratch_must_be_private_and_unchanged(self):
        with TemporaryDirectory() as directory:
            scratch = Path(directory) / 'scratch'
            scratch.mkdir(mode=0o755)
            scratch.chmod(0o755)
            with self.assertRaisesRegex(ci_run.CheckError, 'unsafe ownership or permissions'):
                ci_run.scratch_identity(scratch)
            scratch.chmod(0o700)
            with self.assertRaisesRegex(ci_run.CheckError, 'identity could not be verified'):
                ci_run.remove_scratch(scratch, (0, 0), SimpleNamespace(drained=True))
            self.assertTrue(scratch.is_dir())

    def test_supervised_phases_report_notes_and_succeed_cleanly(self):
        owner = supervisor.Supervisor()

        class Supervise:
            def __enter__(self):
                return owner

            def __exit__(self, *_):
                return False

        def failing(_owner):
            error = ci_run.CheckError('broken', 3)
            error.add_note('cleanup note')
            raise error

        with patch.object(ci_run, 'supervise', Supervise), patch('sys.stderr', io.StringIO()) as stderr:
            self.assertEqual(ci_run.run_supervised(failing), 3)
            self.assertEqual(ci_run.run_supervised(lambda _owner: None), 0)
        self.assertIn('FAIL broken\ncleanup note', stderr.getvalue())

    def test_the_script_imports_its_siblings_and_parses_the_phase(self):
        with patch.object(sys, 'argv', ['run.py', 'bogus']), patch('sys.stderr', io.StringIO()), \
                self.assertRaises(SystemExit) as exited:
            runpy.run_path(ci_run.__file__, run_name='__main__')
        self.assertEqual(exited.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
