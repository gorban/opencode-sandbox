"""Edge cases of the CI and Sonar tooling in tools/ci that the scenario suites do not reach."""

from contextlib import ExitStack
import io
import json
import os
import runpy
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'ci'))

import core_coverage  # noqa: E402
import coverage_check  # noqa: E402
import sonar_exec  # noqa: E402
import sonar_sandbox as sandbox  # noqa: E402
import sonar_state as state  # noqa: E402
from sonar_exec import PublishError  # noqa: E402


class FakePodman:
    """Answers the private store's Podman calls from a table, recording each one."""

    def __init__(self, store_root, runtime):
        self.store_root, self.runtime = store_root, runtime
        self.calls = []
        self.answers = {}

    def __call__(self, command, *, env, cwd, timeout=30, limit=1_000_000, payload=None, monitor=None):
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
        return sandbox.Store(self.root, self.runtime)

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

    def test_cleanup_removes_everything_and_refuses_a_swapped_or_dirty_store(self):
        store = self.store()
        store.cleanup()
        self.assertFalse(self.root.exists())
        self.assertFalse(self.runtime.exists())
        for sub in ('rm', 'ps', 'rmi', 'images', 'unshare'):
            self.assertIn(sub, [call[0] for call in self.podman.calls])

    def fresh(self, **answers):
        for path in (self.root, self.runtime, self.base / 'old-runtime'):
            shutil.rmtree(path, ignore_errors=True)
        self.root.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        self.podman.answers = dict(answers)
        return self.store()

    def test_cleanup_refuses_changed_identities_and_leftovers(self):
        store = self.fresh()
        shutil.rmtree(self.root / 'graph')
        (self.root / 'graph').mkdir()
        with self.assertRaisesRegex(PublishError, 'store identity changed'):
            store.cleanup()
        store = self.fresh()
        os.rename(self.runtime, self.base / 'old-runtime')
        self.runtime.mkdir()
        with self.assertRaisesRegex(PublishError, 'runtime identity changed'):
            store.cleanup()
        for sub, message in (('ps', 'A container remains'), ('images', 'An image remains')):
            with self.subTest(sub=sub):
                store = self.fresh(**{sub: (0, b'abc\n', b'')})
                with self.assertRaisesRegex(PublishError, message):
                    store.cleanup()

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
        with TemporaryDirectory() as directory, \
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
        with self.assertRaisesRegex(PublishError, r'Coverage measurement failed \(container exit 5\)'):
            sandbox.measure(store, Path('/src'), Path('/in'), SimpleNamespace(SUITES=('test_x.py',)))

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
                info = real_stat(name, **kwargs)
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


if __name__ == '__main__':
    unittest.main()
