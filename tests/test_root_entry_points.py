"""Exercise the host bootstrap scripts without launching providers or using host channels."""

import ast
from contextlib import redirect_stderr, redirect_stdout
import fcntl
import importlib.util
from io import BytesIO, StringIO
import os
from pathlib import Path
import runpy
import signal
import stat
import sys
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


ROOT = Path(__file__).resolve().parents[1]
OPENAI = ROOT / 'oc-openai.py'
SESSION = ROOT / 'oc-openai-session.py'
ORCHESTRATE = ROOT / 'oc-orchestrate.py'


def script_globals(path):
    # run_path returns a copy of the script globals. The loaded functions keep the originals.
    return runpy.run_path(str(path))['main'].__globals__


def isolated_flags(**changes):
    return SimpleNamespace(**{'isolated': 1, 'dont_write_bytecode': 1, **changes})


class BootstrapFilesTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def test_guard_requires_owner_type_permissions_and_one_link_on_files(self):
        source = self.root / 'source.py'
        source.touch(mode=0o600)
        for path, name in ((OPENAI, 'trusted_node'), (SESSION, '_trusted_node')):
            guard = script_globals(path)[name]
            guard(source)
            guard(self.root, directory=True)
            for candidate, directory, message in (
                (source, True, 'type'),
                (self.root, False, 'type'),
                (Mock(lstat=Mock(return_value=SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid() + 1,
                    st_nlink=1))), False, 'owner'),
            ):
                with self.subTest(script=path.name, reason=message, directory=directory):
                    with self.assertRaisesRegex(ValueError, 'unsafe'):
                        guard(candidate, directory=directory)
            with self.subTest(script=path.name, reason='permissions'):
                source.chmod(0o620)
                try:
                    with self.assertRaisesRegex(ValueError, 'unsafe'):
                        guard(source)
                finally:
                    source.chmod(0o600)
            with self.subTest(script=path.name, reason='link count'):
                second = self.root / 'second.py'
                second.hardlink_to(source)
                try:
                    with self.assertRaisesRegex(ValueError, 'unsafe'):
                        guard(source)
                finally:
                    second.unlink()

    def test_verification_visits_nested_source_and_managed_loader_refuses_other_files(self):
        nested = self.root / 'nested'
        nested.mkdir(mode=0o700)
        module = nested / 'module.py'
        module.touch(mode=0o600)
        cli = script_globals(OPENAI)['verify_package']
        session = script_globals(SESSION)['_verify_package']
        cli(self.root)
        session(self.root)
        module.chmod(0o666)
        for verify in (cli, session):
            with self.subTest(verify=verify.__name__), self.assertRaisesRegex(ValueError, 'unsafe'):
                verify(self.root)
        module.chmod(0o600)
        cached = nested / '__pycache__'
        cached.mkdir()
        with self.assertRaisesRegex(ValueError, 'cache directory'):
            session(self.root)
        cached.rmdir()
        (nested / 'data.txt').touch()
        with self.assertRaisesRegex(ValueError, 'non-source file'):
            session(self.root)

    def test_loaders_install_only_a_module_with_a_usable_spec(self):
        name = 'scratch_package'
        package = self.root / name
        package.mkdir(mode=0o700)
        initializer = package / '__init__.py'
        initializer.write_text('answer = 42\n', encoding='ascii')
        initializer.chmod(0o600)
        for path in (OPENAI, SESSION):
            with self.subTest(script=path.name):
                namespace = script_globals(path)
                modules = {}
                namespace.update(__file__=str(self.root / path.name), sys=SimpleNamespace(modules=modules))
                with patch.object(sys, 'dont_write_bytecode', True):
                    loaded = namespace['_load_package'](name)
                self.assertIs(modules.pop(name), loaded)
                self.assertEqual(loaded.answer, 42)
                self.assertEqual(Path(loaded.__file__), initializer)
                for refused in (None, SimpleNamespace(loader=None)):
                    spec = Mock(return_value=refused)
                    namespace['importlib'] = SimpleNamespace(util=SimpleNamespace(spec_from_file_location=spec))
                    with self.assertRaisesRegex(ValueError, 'unavailable'):
                        namespace['_load_package'](name)
                    spec.assert_called_once_with(name, initializer, submodule_search_locations=[str(package)])
                    self.assertEqual(modules, {})


class OpenAIEntryPointTest(unittest.TestCase):
    def test_load_cli_requires_both_python_flags(self):
        namespace = script_globals(OPENAI)
        load_package = Mock()
        namespace['_load_package'] = load_package
        for flags in (isolated_flags(isolated=0), isolated_flags(dont_write_bytecode=0)):
            namespace['sys'] = SimpleNamespace(flags=flags)
            with self.assertRaisesRegex(ValueError, 'isolated Python'):
                namespace['load_cli']()
        load_package.assert_not_called()

    def test_load_cli_checks_optional_providers_before_openai(self):
        namespace = script_globals(OPENAI)
        load_package = Mock()
        package = ModuleType('oc_openai')
        package.cli = object()
        namespace.update(_load_package=load_package, sys=SimpleNamespace(flags=isolated_flags()))
        with TemporaryDirectory() as scratch, patch.dict(sys.modules, {'oc_openai': package}):
            namespace['__file__'] = str(Path(scratch) / OPENAI.name)
            providers = Path(scratch) / 'oc_providers'
            for kind, expected in (
                ('absent', [call('oc_openai')]),
                ('directory', [call('oc_providers'), call('oc_openai')]),
                ('dangling', [call('oc_providers'), call('oc_openai')]),
            ):
                with self.subTest(kind=kind):
                    if kind == 'directory':
                        providers.mkdir()
                    if kind == 'dangling':
                        providers.rmdir()
                        providers.symlink_to('missing')
                    load_package.reset_mock()
                    self.assertIs(namespace['load_cli'](), package.cli)
                    self.assertEqual(load_package.call_args_list, expected)

    def test_main_forwards_arguments_and_uses_the_original_streams(self):
        namespace = script_globals(OPENAI)
        streams = SimpleNamespace(argv=[str(OPENAI), '--some-option'],
                                  stdin=StringIO(), stdout=StringIO(), stderr=StringIO())
        cli = SimpleNamespace(StreamTerminal=Mock(), run=Mock(return_value=17))
        namespace.update(sys=streams, load_cli=Mock(return_value=cli))
        self.assertEqual(namespace['main'](), 17)
        cli.StreamTerminal.assert_called_once_with(streams.stdin, streams.stdout, streams.stderr)
        cli.run.assert_called_once_with(['--some-option'], terminal=cli.StreamTerminal.return_value)

    def test_script_entry_reports_a_refused_bootstrap(self):
        # With -IB, let only the OpenAI package probes fail. Without -I the flag check refuses first.
        original = importlib.util.spec_from_file_location

        def refuse_package(name, *args, **kwargs):
            if name in ('oc_providers', 'oc_openai'):
                raise ImportError('package unavailable')
            return original(name, *args, **kwargs)

        stderr = StringIO()
        with patch.object(sys, 'argv', [str(OPENAI)]), redirect_stderr(stderr), \
                patch.object(importlib.util, 'spec_from_file_location', side_effect=refuse_package), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(OPENAI), run_name='__main__')
        self.assertEqual(stopped.exception.code, 1)
        self.assertEqual(stderr.getvalue(), 'oc-sandbox openai: trusted workstation command unavailable.\n')


class SessionEntryPointTest(unittest.TestCase):
    def setUp(self):
        self.namespace = script_globals(SESSION)
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.process = self.root / 'proc'
        self.process.mkdir()

    def test_launcher_command_requires_the_owner_executable_and_direct_invocation(self):
        source = self.root / 'oc-sandbox'
        source.touch(mode=0o600)
        (self.process / 'cwd').symlink_to(self.root, target_is_directory=True)
        command = self.process / 'cmdline'
        samefile = Mock(return_value=True)
        uid = Mock(return_value=os.geteuid())
        self.namespace.update(__file__=str(self.root / SESSION.name),
                              os=SimpleNamespace(geteuid=uid, path=SimpleNamespace(samefile=samefile),
                                                 fsdecode=os.fsdecode))
        verify = self.namespace['_verify_launcher_command']
        valid_command = b'/usr/bin/bash\0-p\0oc-sandbox\0--argument\0'
        command.write_bytes(valid_command)
        self.assertIsNone(verify(self.process))
        samefile.assert_called_once_with(self.process / 'exe', '/usr/bin/bash')
        for raw, message in (
            (b'bash\0-p', 'invalid launcher command'),
            (b'bash\0-s\0oc-sandbox\0', 'invalid launcher command'),
            (b'bash\0-p\0\0', 'invalid launcher command'),
            (b'bash\0-p\0-x\0', 'invalid launcher command'),
            (b'bash\0-p\0missing\0', 'invalid launcher source'),
            (b'bash\0-p\0proc\0', 'invalid launcher source'),
        ):
            with self.subTest(command=raw):
                command.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, message):
                    verify(self.process)
        command.write_bytes(valid_command)
        samefile.return_value = False
        with self.assertRaisesRegex(ValueError, 'invalid launcher parent'):
            verify(self.process)
        self.namespace['_trusted_node'] = Mock()
        uid.return_value = os.geteuid() + 1
        samefile.reset_mock()
        with self.assertRaisesRegex(ValueError, 'invalid launcher parent'):
            verify(self.process)
        samefile.assert_not_called()

    def test_pipe_inventory_uses_the_reported_mode_and_ignores_unavailable_entries(self):
        descriptors = self.process / 'fd'
        metadata = self.process / 'fdinfo'
        descriptors.mkdir()
        metadata.mkdir()
        (descriptors / '5').touch()
        (descriptors / '6').symlink_to('gone')
        os.mkfifo(descriptors / '7')
        os.mkfifo(descriptors / '8')
        (metadata / '7').write_text('pos:\t0\nflags:\t02000001\n', encoding='ascii')
        (metadata / '8').write_text('pos:\t0\n', encoding='ascii')
        info = (descriptors / '7').stat()
        self.assertEqual(list(self.namespace['_launcher_pipe_endpoints'](self.process)),
                         [(info.st_dev, info.st_ino, os.O_WRONLY)])

    def test_admission_checks_pipes_parent_ownership_and_parent_stability_before_changing_flags(self):
        parent = 101
        read_pipe = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=2, st_ino=3)
        write_pipe = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=2, st_ino=4)
        regular = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=2, st_ino=5)
        correct_modes = [os.O_RDONLY, os.O_WRONLY]
        correct_endpoints = [(2, 3, os.O_WRONLY), (2, 4, os.O_RDONLY)]
        for label, pipes, modes, endpoints, parents, error in (
            ('valid', [read_pipe, write_pipe], correct_modes, correct_endpoints, [parent, parent], None),
            ('wrong type', [read_pipe, regular], correct_modes, correct_endpoints, [parent], 'invalid'),
            ('same pipe', [read_pipe, read_pipe], correct_modes, correct_endpoints, [parent], 'invalid'),
            ('wrong read mode', [read_pipe, write_pipe], [os.O_WRONLY], correct_endpoints, [parent], 'invalid'),
            ('wrong write mode', [read_pipe, write_pipe], [os.O_RDONLY, os.O_RDONLY],
             correct_endpoints, [parent], 'invalid'),
            ('missing endpoint', [read_pipe, write_pipe], correct_modes, correct_endpoints[:1],
             [parent], 'not owned'),
            ('changed parent', [read_pipe, write_pipe], correct_modes, correct_endpoints,
             [parent, parent + 1], 'not owned'),
        ):
            with self.subTest(label=label):
                inheritance = Mock()
                mocked_os = SimpleNamespace(getppid=Mock(side_effect=parents), fstat=Mock(side_effect=pipes),
                                            path=os.path, O_ACCMODE=os.O_ACCMODE,
                                            O_RDONLY=os.O_RDONLY, O_WRONLY=os.O_WRONLY,
                                            set_inheritable=inheritance)
                mocked_fcntl = SimpleNamespace(F_GETFL=fcntl.F_GETFL, fcntl=Mock(side_effect=modes))
                command = Mock()
                own_endpoints = Mock(return_value=endpoints)
                self.namespace.update(os=mocked_os, fcntl=mocked_fcntl, Path=Mock(return_value=self.process),
                                      _verify_launcher_command=command, _launcher_pipe_endpoints=own_endpoints)
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        self.namespace['_admission_parent']()
                    inheritance.assert_not_called()
                else:
                    self.assertEqual(self.namespace['_admission_parent'](), parent)
                    own_endpoints.assert_called_once_with(self.process)
                    self.assertEqual(mocked_fcntl.fcntl.call_args_list, [call(3, fcntl.F_GETFL), call(4, fcntl.F_GETFL)])
                    self.assertEqual(inheritance.call_args_list, [call(3, False), call(4, False)])
                command.assert_called_once_with(self.process)
                self.namespace['Path'].assert_called_once_with('/proc/101')
                self.assertEqual(mocked_os.fstat.call_args_list, [call(3), call(4)])

    def test_main_requires_flags_and_the_exact_admission_argument(self):
        parent = Mock()
        self.namespace['_admission_parent'] = parent
        for flags, argv in (
            (isolated_flags(isolated=0), ['--admission']),
            (isolated_flags(dont_write_bytecode=0), ['--admission']),
            (isolated_flags(), ['--other']),
        ):
            stderr = StringIO()
            self.namespace['sys'] = SimpleNamespace(flags=flags, argv=[str(SESSION), *argv], stderr=stderr)
            self.assertEqual(self.namespace['main'](), 2)
            self.assertIn('isolated workstation supervisor invocation required', stderr.getvalue())
        parent.assert_not_called()

    def test_main_passes_the_admitted_descriptors_parent_and_terminal_to_the_session(self):
        streams = SimpleNamespace(flags=isolated_flags(), argv=[str(SESSION), '--admission'],
                                  stdin=StringIO(), stdout=StringIO(), stderr=StringIO())
        package = ModuleType('oc_openai')
        cli = ModuleType('oc_openai.cli')
        cli.StreamTerminal = Mock()
        admission = ModuleType('oc_openai.session_admission')
        admission.AdmissionChannel = Mock()
        admission.run_admission_session = Mock(return_value=23)
        load = Mock()
        parent = Mock(return_value=101)
        self.namespace.update(sys=streams, _admission_parent=parent, _load_package=load)
        modules = {'oc_openai': package, 'oc_openai.cli': cli, 'oc_openai.session_admission': admission}
        with patch.dict(sys.modules, modules):
            self.assertEqual(self.namespace['main'](), 23)
            self.assertEqual(
                load.call_args_list,
                [call('oc_providers'), call('oc_orchestrator'), call('oc_google'), call('oc_openai')],
            )
            cli.StreamTerminal.assert_called_once_with(streams.stdin, streams.stdout, streams.stderr)
            admission.AdmissionChannel.assert_called_once_with(3, 4, 101)
            admission.run_admission_session.assert_called_once_with(
                admission.AdmissionChannel.return_value, cli.StreamTerminal.return_value)
            load.reset_mock()
            admission.run_admission_session.reset_mock()
            parent.side_effect = ValueError('refused parent')
            self.assertEqual(self.namespace['main'](), 1)
            self.assertIn('trusted workstation supervisor unavailable', streams.stderr.getvalue())
            load.assert_not_called()
            admission.run_admission_session.assert_not_called()

    def test_main_refuses_when_core_dumps_cannot_be_disabled(self):
        import ctypes
        import resource

        for responses in ([-1], [0, 1]):
            with self.subTest(responses=responses):
                stderr = StringIO()
                parent = Mock()
                calls = []
                it = iter(responses)
                libc = SimpleNamespace(prctl=lambda *a: (calls.append(a), next(it))[1])
                self.namespace.update(
                    sys=SimpleNamespace(flags=isolated_flags(), argv=[str(SESSION), '--admission'], stderr=stderr),
                    _admission_parent=parent,
                )
                with patch.object(resource, 'setrlimit') as setrlimit, \
                        patch.object(ctypes, 'CDLL', return_value=libc):
                    self.assertEqual(self.namespace['main'](), 1)
                setrlimit.assert_called_once_with(resource.RLIMIT_CORE, (0, 0))
                self.assertIn('could not disable core dumps', stderr.getvalue())
                parent.assert_not_called()

    def test_script_entry_refuses_an_unqualified_invocation(self):
        stderr = StringIO()
        with patch.object(sys, 'argv', [str(SESSION)]), redirect_stderr(stderr), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(SESSION), run_name='__main__')
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn('isolated workstation supervisor invocation required', stderr.getvalue())


class ProofFailure(Exception):
    pass


class OwnerLost(Exception):
    pass


class OrchestrateEntryPointTest(unittest.TestCase):
    def setUp(self):
        package = ModuleType('oc_orchestrator')
        owner = ModuleType('oc_orchestrator.owner')
        owner.OwnerLost = OwnerLost
        owner.accept_launch = Mock()
        owner.supervise = Mock()
        runtime = ModuleType('oc_orchestrator.runtime')
        runtime.Failure = ProofFailure
        runtime.run_proof = Mock()
        claude = ModuleType('oc_orchestrator.claude')
        claude.run_proof = Mock()
        self.modules = {module.__name__: module for module in (package, owner, runtime, claude)}
        with patch.object(sys, 'path', list(sys.path)), patch.dict(sys.modules, self.modules):
            self.namespace = script_globals(ORCHESTRATE)
        self.stdout = StringIO()
        self.stdout.buffer = BytesIO()
        self.stderr = StringIO()
        self.streams = SimpleNamespace(argv=[str(ORCHESTRATE)], stdout=self.stdout, stderr=self.stderr)
        self.signals = Mock()
        self.namespace.update(sys=self.streams, signal=SimpleNamespace(signal=self.signals,
                              SIGTERM=signal.SIGTERM, SIGHUP=signal.SIGHUP))

    def test_check_sources_refuses_bad_types_ownership_and_permissions(self):
        names = ('__init__.py', 'capture.py', 'owner.py', 'protocol.py', 'relay.py', 'runtime.py',
                 'claude.py', 'claude_fixture.py', 'claude_launch.py', 'claude_protocol.py')
        provider_names = ('__init__.py', 'contracts.py', 'seccomp.py')
        with TemporaryDirectory() as scratch:
            source = Path(scratch) / ORCHESTRATE.name
            source.touch(mode=0o600)
            package = source.parent / 'oc_orchestrator'
            package.mkdir(mode=0o700)
            for name in names:
                (package / name).touch(mode=0o600)
            providers = source.parent / 'oc_providers'
            providers.mkdir(mode=0o700)
            for name in provider_names:
                (providers / name).touch(mode=0o600)
            self.namespace['SOURCE'] = source
            check = self.namespace['check_sources']
            self.assertIsNone(check())
            source.chmod(0o666)
            with self.assertRaisesRegex(ValueError, 'unsafe offline launcher source'):
                check()
            source.chmod(0o600)
            # Hardlinked source file is refused (st_nlink != 1)
            seccomp_src = providers / 'seccomp.py'
            alias = source.parent / 'seccomp-hardlink.py'
            alias.hardlink_to(seccomp_src)
            try:
                with self.assertRaisesRegex(ValueError, 'unsafe offline launcher source'):
                    check()
            finally:
                alias.unlink()
            lstat = Path.lstat

            def other_owner(path):
                if path == package / names[-1]:
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid() + 1, st_nlink=1)
                return lstat(path)

            with patch.object(Path, 'lstat', other_owner), self.assertRaisesRegex(ValueError, 'unsafe'):
                check()
            (package / names[-1]).unlink()
            (package / names[-1]).mkdir()
            with self.assertRaisesRegex(ValueError, 'unsafe offline launcher source'):
                check()

    def test_orchestrate_check_sources_covers_oc_providers_init_imports(self):
        init_src = (ROOT / 'oc_providers' / '__init__.py').read_text(encoding='utf-8')
        tree = ast.parse(init_src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                imported.add(f'{node.module}.py')
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
        orch_src = ORCHESTRATE.read_text(encoding='utf-8')
        self.assertIn('"seccomp.py"', orch_src)
        for mod_file in imported:
            self.assertIn(f'"{mod_file}"', orch_src)

    def test_import_stops_when_a_source_cannot_be_read(self):
        lstat = Path.lstat

        def unavailable(path):
            if path == ORCHESTRATE.parent / 'oc_orchestrator':
                raise PermissionError('unavailable package')
            return lstat(path)

        with patch.object(Path, 'lstat', unavailable), self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(ORCHESTRATE))
        self.assertEqual(stopped.exception.code, 'orchestrate: unavailable trusted launcher sources')

    def test_script_entry_refuses_live_operation_by_default(self):
        stderr = StringIO()
        with patch.object(sys, 'path', list(sys.path)), patch.dict(sys.modules, self.modules), \
                patch.object(sys, 'argv', [str(ORCHESTRATE)]), redirect_stderr(stderr), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(ORCHESTRATE), run_name='__main__')
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(stderr.getvalue(), 'orchestrate: live_route_unqualified\n')
        self.namespace['supervise'].assert_not_called()

    def test_main_delegates_the_two_internal_owner_invocations(self):
        owner = Mock(return_value=7)
        self.namespace['run_owner'] = owner
        for args, expected in ((['_owner'], call()), (['_owner', 'claude'], call(provider='claude'))):
            with self.subTest(args=args):
                self.streams.argv = [str(ORCHESTRATE), *args]
                owner.reset_mock()
                self.assertEqual(self.namespace['main'](), 7)
                self.assertEqual(owner.call_args_list, [expected])
        self.signals.assert_not_called()

    def test_main_only_runs_the_default_proof_in_the_expected_placement(self):
        supervise = self.namespace['supervise']
        self.streams.argv = [str(ORCHESTRATE), 'elsewhere', '--synthetic-check']
        self.assertEqual(self.namespace['main'](), 1)
        self.assertIn('requires the qualified devbox placement', self.stderr.getvalue())
        supervise.assert_not_called()
        self.signals.assert_not_called()
        self.streams.argv = [str(ORCHESTRATE), 'distrobox', '--synthetic-check']
        for result in (5, 0):
            with self.subTest(result=result):
                self.signals.reset_mock()
                supervise.reset_mock()
                supervise.return_value = result
                with redirect_stdout(self.stdout):
                    self.assertEqual(self.namespace['main'](), result)
                self.assertEqual(self.signals.call_args_list,
                                 [call(signal.SIGTERM, self.namespace['interrupt']),
                                  call(signal.SIGHUP, self.namespace['interrupt'])])
                supervise.assert_called_once_with(ORCHESTRATE.resolve())
        self.assertEqual(self.stdout.getvalue(), 'ok\n')

    def test_main_only_writes_the_claude_reply_on_success(self):
        supervise = self.namespace['supervise']
        self.streams.argv = [str(ORCHESTRATE), 'elsewhere', '--synthetic-check', '--provider', 'claude']
        for result, written in ((5, b''), (0, b'reply')):
            with self.subTest(result=result):
                supervise.reset_mock()
                supervise.return_value = (result, b'reply')
                self.assertEqual(self.namespace['main'](), result)
                supervise.assert_called_once_with(ORCHESTRATE.resolve(), 'claude', output=True)
                self.assertEqual(self.stdout.buffer.getvalue(), written)
        self.assertEqual(self.stdout.getvalue(), '')

    def test_main_reports_interruptions_and_local_proof_errors(self):
        self.streams.argv = [str(ORCHESTRATE), 'distrobox', '--synthetic-check']
        with self.assertRaises(KeyboardInterrupt):
            self.namespace['interrupt'](signal.SIGTERM, None)
        for failure, result, message in ((KeyboardInterrupt(), 130, 'interrupted'),
                                         (OSError('unavailable'), 1, 'local proof failed')):
            with self.subTest(failure=type(failure).__name__):
                self.namespace['supervise'].side_effect = failure
                self.assertEqual(self.namespace['main'](), result)
                self.assertTrue(self.stderr.getvalue().endswith(f'orchestrate: {message}\n'))
        self.assertEqual(self.stdout.getvalue(), '')

    def test_owner_keeps_the_lifeline_and_writes_only_a_checked_reply(self):
        run_proof = self.namespace['run_proof']
        run_claude_proof = self.namespace['run_claude_proof']
        lifeline = Mock()
        self.namespace['accept_launch'].return_value = lifeline
        run_claude_proof.return_value = 'reply'
        writer = Mock()
        self.namespace['os'] = SimpleNamespace(write=writer)
        ordering = Mock()
        ordering.attach_mock(run_claude_proof, 'proof')
        ordering.attach_mock(lifeline.check, 'check')
        ordering.attach_mock(writer, 'write')
        self.assertEqual(self.namespace['run_owner'](), 0)
        run_proof.assert_called_once_with(lifeline)
        self.assertEqual(ordering.mock_calls, [])
        self.assertEqual(self.namespace['run_owner'](provider='claude'), 0)
        self.assertEqual(ordering.mock_calls, [call.proof(lifeline), call.check(), call.write(1, b'reply\n')])
        for error, message in ((OwnerLost('owner lost'), 'owner lost'),
                               (ProofFailure('proof failed'), 'proof failed'),
                               (TypeError('bad reply'), 'local proof failed')):
            with self.subTest(error=type(error).__name__):
                lifeline.check.side_effect = error
                writer.reset_mock()
                self.assertEqual(self.namespace['run_owner'](provider='claude'), 1)
                self.assertTrue(self.stderr.getvalue().endswith(f'orchestrate: {message}\n'))
                writer.assert_not_called()
