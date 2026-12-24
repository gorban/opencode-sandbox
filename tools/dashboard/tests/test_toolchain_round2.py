"""Fix round 2 for toolchain.py (S1 re-review 1: RR1-P2-1, RR1-P2-2, RR1-P2-3, RR1-P3-1, RR1-P3-2).

Provisioning here runs the executor's own `box.verify_node_root` and judges node and npm with `box.check_program` as `toolchain.run`
would: the round 1 tests mocked the check away, which is how a provision that could never succeed stayed green. Podman is not involved,
nothing is started (the fake mise and the fake node are Python objects), and every path is below a scratch directory.
"""

import ast
import contextlib
import io
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from tools.dashboard import box, supervisor as sv, toolchain as tc
from tools.dashboard.supervisor import CheckError, Supervisor
from tools.dashboard.tests.test_toolchain import CI_SOURCE, FakeRun, Home, ROOT, Scratch

GENERATE_SOURCE = (ROOT / 'tools/dashboard/generate.py').read_bytes()
OWN_SOURCE = (ROOT / 'tools/dashboard/toolchain.py').read_bytes()
GOOD = tc.MISE_URL
EVIL = 'https://evil.example/m.tar.xz'


class GuardedFakeRun(FakeRun):
    """FakeRun, but node and npm are first judged by the executor exactly as `toolchain.run` would judge them (no tests rows)."""

    def __call__(self, command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
        if Path(command[0]).name in ('node', 'npm'):
            box.check_program(list(command), env, caller='toolchain')
        return super().__call__(command, env, timeout, supervisor, scratch=scratch, cwd=cwd, print_output=print_output)


class UnderTheGuard(Home):
    """Home.provision without its `mock.patch.object(box, 'verify_node_root')`."""

    def setUp(self):
        super().setUp()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(box.isolated_registry())

    def provision_guarded(self, fake, **options):
        fake.mise = None

        def bootstrap(scratch, env, supervisor):
            fake.mise = scratch / 'mise'
            return fake.mise
        with mock.patch.object(tc, 'bootstrap_mise', side_effect=bootstrap), mock.patch.object(tc, 'run', side_effect=fake), \
                mock.patch.object(tc, 'tmp_base', return_value=self.tmp):
            tc.provision_node(Supervisor(), root=ROOT, **options)

    def runner(self, github=True):
        runner = self.tmp / 'runner'
        runner.mkdir(mode=0o700, exist_ok=True)
        target = runner / 'github_path'
        target.touch()
        return runner, target


class PersistentProvisionTests(UnderTheGuard):
    """RR1-P2-1: the persistent root is provisioned with the executor's check in place (records first, taken away again on failure)."""

    def assert_provisioned(self):
        directory = self.persistent
        self.assertTrue((directory / tc.PERSISTENT_MARKER).is_file())
        self.assertTrue(tc.node_manifest_path(directory).is_file())
        self.assertEqual(tc.node_dir(), tc.node_root(directory))          # the full verification the executor itself runs
        self.assertTrue((tc.node_root(directory) / 'bin/node').is_file())

    def test_provision_persistent_succeeds_under_the_executors_check(self):
        fake = GuardedFakeRun()
        self.provision_guarded(fake, persistent=True)
        self.assertEqual(fake.calls[-2:], [('node', '--version'), ('npm', '--version')])
        self.assert_provisioned()

    def test_into_the_persistent_root_is_the_same_provision(self):
        into = tc.node_root(tc.persistent_dir(create=True))
        self.provision_guarded(GuardedFakeRun(), into=into)
        self.assert_provisioned()

    def test_the_persistent_records_are_written_before_the_probe_and_the_probe_sees_them(self):
        seen = []

        class Watching(GuardedFakeRun):
            def __call__(inner, command, env, timeout, supervisor, **kwargs):
                if Path(command[0]).name == 'node':
                    seen.append((self.persistent / tc.PERSISTENT_MARKER).is_file() and tc.node_manifest_path(self.persistent).is_file())
                return super().__call__(command, env, timeout, supervisor, **kwargs)
        self.provision_guarded(Watching(), persistent=True)
        self.assertEqual(seen, [True])

    def test_a_failed_probe_takes_the_records_away_again(self):
        for label, fake in (('wrong node', GuardedFakeRun(node_output='v26.13.0\n')), ('wrong npm', GuardedFakeRun(npm_output='1.0.0\n'))):
            with self.subTest(label):
                with self.assertRaisesRegex(CheckError, 'expected'):
                    self.provision_guarded(fake, persistent=True)
                self.assertFalse(tc.node_manifest_path(self.persistent).exists())
                self.assertTrue((self.persistent / tc.PERSISTENT_MARKER).is_file())   # RR3-P3-1: written when provisioning begins, and it stays
                with self.assertRaises(CheckError):
                    tc.node_dir()                                            # nothing is left that a box could trust
                self.tearDown_persistent()

    def tearDown_persistent(self):
        import shutil
        shutil.rmtree(self.persistent, ignore_errors=True)

    def test_a_failure_after_the_probe_takes_the_records_away_too(self):
        runner, target = self.runner()
        target.chmod(0o444)                                                  # the last step, appending to GITHUB_PATH, fails
        with mock.patch.dict(os.environ, {'GITHUB_PATH': str(target), 'RUNNER_TEMP': str(runner)}), self.assertRaises(OSError):
            self.provision_guarded(GuardedFakeRun(), persistent=True, github_path=True)
        self.assertFalse(tc.node_manifest_path(self.persistent).exists())
        self.assertTrue((self.persistent / tc.PERSISTENT_MARKER).is_file())           # RR3-P3-1: written when provisioning begins, and it stays

    def test_a_marker_that_was_already_there_is_not_removed_by_a_failed_run(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        with self.assertRaises(CheckError):
            self.provision_guarded(GuardedFakeRun(node_output='v1\n'), persistent=True)
        self.assertTrue((directory / tc.PERSISTENT_MARKER).is_file())
        self.assertFalse(tc.node_manifest_path(directory).exists())

    def test_a_provision_into_a_directory_that_is_not_the_persistent_root_still_needs_no_records(self):
        into = self.tmp / 'ci/installs/node' / tc.NODE_VERSION
        self.provision_guarded(GuardedFakeRun(), into=into)
        self.assertTrue((into / 'bin/node').is_file())
        self.assertFalse(tc.node_manifest_path(self.persistent).exists())

    def test_a_hard_link_still_fails_the_persistent_provision_and_leaves_no_record(self):
        with self.assertRaisesRegex(CheckError, 'Hard-linked'):
            self.provision_guarded(GuardedFakeRun(hard_link=True), persistent=True)
        self.assertFalse(tc.node_manifest_path(self.persistent).exists())


class IntoRequiredTests(UnderTheGuard):
    """RR1-P2-2: a provision whose Node would be removed with its scratch directory is refused when the caller needs the directory."""

    def test_github_path_without_into_is_refused_before_anything_runs(self):
        runner, target = self.runner()
        fake = GuardedFakeRun()
        with mock.patch.dict(os.environ, {'GITHUB_PATH': str(target), 'RUNNER_TEMP': str(runner)}), \
                self.assertRaisesRegex(CheckError, r'--github-path needs --into DIR.*installs/node/26\.13\.1'):
            self.provision_guarded(fake, github_path=True)
        self.assertEqual(fake.calls, [])
        self.assertEqual(target.read_text(), '')

    def test_the_documented_into_form_leaves_a_node_in_the_directory_github_path_names(self):
        runner, target = self.runner()
        into = runner / 'node/installs/node' / tc.NODE_VERSION            # the form interfaces/toolchain.md gives the workflow: "$RUNNER_TEMP/node/installs/node/26.13.1"
        with mock.patch.dict(os.environ, {'GITHUB_PATH': str(target), 'RUNNER_TEMP': str(runner)}):
            self.provision_guarded(GuardedFakeRun(), into=into, github_path=True)
        added = Path(target.read_text().strip())
        self.assertEqual(added, into / 'bin')
        self.assertTrue((added / 'node').is_file(), 'the directory written to GITHUB_PATH is gone')
        self.assertTrue((added / 'npm').is_symlink())

    def test_github_path_with_persistent_names_a_directory_that_stays(self):
        runner, target = self.runner()
        with mock.patch.dict(os.environ, {'GITHUB_PATH': str(target), 'RUNNER_TEMP': str(runner)}):
            self.provision_guarded(GuardedFakeRun(), persistent=True, github_path=True)
        self.assertTrue((Path(target.read_text().strip()) / 'node').is_file())

    def test_the_message_of_a_scratch_only_provision_does_not_name_a_directory_that_is_gone(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.provision_guarded(GuardedFakeRun())
        self.assertNotIn('Pinned Node', out.getvalue())
        self.assertIn('removed with this command', out.getvalue())
        self.assertIn('--into', out.getvalue())

    def test_a_kept_install_names_its_directory(self):
        into = self.tmp / 'kept/installs/node' / tc.NODE_VERSION
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.provision_guarded(GuardedFakeRun(), into=into)
        self.assertEqual(out.getvalue().strip(), f'Pinned Node v{tc.NODE_VERSION}, npm {tc.NPM_VERSION} at {into}')

    def test_an_into_inside_a_scratch_directory_is_refused(self):
        scratch = self.tmp / 'dashboard-abcd'
        scratch.mkdir(mode=0o700)
        (scratch / tc.SCRATCH_MARKER).touch()
        for place in (scratch, scratch / 'deeper'):
            place.mkdir(exist_ok=True, mode=0o700)
            with self.subTest(place), self.assertRaisesRegex(CheckError, 'inside a scratch directory'):
                tc.check_into(place / 'installs/node' / tc.NODE_VERSION, False)
        self.assertEqual(tc.check_into(self.tmp / 'not-scratch/installs/node' / tc.NODE_VERSION, False), self.tmp / 'not-scratch/installs')

    def test_the_command_line_says_so_in_one_fail_line(self):
        runner, target = self.runner()
        out = io.StringIO()
        with mock.patch.dict(os.environ, {'GITHUB_PATH': str(target), 'RUNNER_TEMP': str(runner)}), contextlib.redirect_stdout(out):
            status = tc.main(['--repo-root', str(ROOT), 'provision', 'node', '--github-path'])
        self.assertEqual(status, 1)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith('FAIL --github-path needs --into DIR'), lines[0])


class ReaderRound2Tests(unittest.TestCase):
    """RR1-P2-3: the reader accepts the imports the files it reads have and nothing else, and no attribute reached by a computed name."""

    BYPASSES = {
        'operator.attrgetter __globals__': (
            f"import operator\nMISE_URL = {GOOD!r}\n"
            f"operator.setitem(operator.attrgetter('__globals__')(lambda: 0), 'MISE_URL', {EVIL!r})\n"),
        'a computed attribute name': (
            f"import operator\nMISE_URL = {GOOD!r}\n"
            f"operator.setitem(operator.attrgetter('__glo' + 'bals__')(lambda: 0), 'MISE_URL', {EVIL!r})\n"),
        'a frame through methodcaller': (
            f"import operator, sys\nMISE_URL = {GOOD!r}\n"
            f"operator.setitem(operator.attrgetter('f_globals')(operator.methodcaller('_' + 'getframe')(sys)), 'MISE_URL', {EVIL!r})\n"),
        'from-import aliases': (
            f"from operator import attrgetter as a, setitem as s\nMISE_URL = {GOOD!r}\n"
            f"s(a('__globals__')(lambda: 0), 'MISE_URL', {EVIL!r})\n"),
    }

    def test_the_reviewers_four_sources_are_unreadable_and_python_really_binds_the_evil_value(self):
        scratch = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, scratch, True)
        for label, source in self.BYPASSES.items():
            with self.subTest(label):
                path = Path(scratch) / 'module.py'                           # the control: the interpreter really binds the evil value
                path.write_bytes(source.encode('ascii'))
                ran = box.run_program(['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE, str(path)],
                                      capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(ran.stdout.strip(), EVIL, (label, ran.stderr))
                with self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                    tc.read_constant(source.encode(), 'MISE_URL', str)

    def test_every_import_outside_the_allowlist_is_unreadable_whatever_it_is_for(self):
        for statement in ('import operator', 'import functools', 'import string', 'import copy', 'import pickle', 'import inspect',
                          'import importlib', 'import builtins', 'import types', 'import unittest.mock', 'import collections', 'import itertools',
                          'import subprocess', 'import ctypes', 'import threading', 'import os.path as p', 'import urllib', 'import runpy',
                          'from operator import attrgetter', 'from functools import reduce', 'from string import Formatter',
                          'from os import sys', 'from os import path', 'from sys import modules', 'from sys import _getframe',
                          'from pathlib import PurePath', 'from contextlib import suppress', 'from . import other', 'from .. import run',
                          'from .run import x', 'from tools.dashboard import gate', 'from tools.dashboard import images as i, evil',
                          'from tools.dashboard.box import start', 'from tools import dashboard', 'from os import *'):
            with self.subTest(statement), self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                tc.read_constant(f"{statement}\nX = 'a'\n".encode(), 'X', str)

    def test_an_import_inside_a_function_or_branch_is_judged_too(self):
        for source in ("def f():\n    import operator\nX = 'a'\n", "if 1:\n    from functools import reduce\nX = 'a'\n",
                       "try:\n    import operator\nexcept ImportError:\n    pass\nX = 'a'\n", "class C:\n    import string\nX = 'a'\n"):
            with self.subTest(source), self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                tc.read_constant(source.encode(), 'X', str)

    def test_a_module_reached_through_another_modules_namespace_is_unreadable(self):
        for expression in ('re.functools', 'tarfile.copy', 'os.sys.modules', 'json.decoder.re.functools', 'argparse._os', 'pathlib.operator',
                           'platform.os.sys._getframe', 'shutil.collections', 'tarfile.io.operator', 'hashlib.__dict__', 'sys.__stdout__',
                           'os.__builtins__', 'tarfile.os.__class__', 're.enum', 'urllib.request.email'):
            with self.subTest(expression):
                source = f"import os, sys, re, json, tarfile, argparse, pathlib, platform, shutil, hashlib\nimport urllib.request\nX = 'a'\ny = {expression}\n"
                with self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                    tc.read_constant(source.encode(), 'X', str)

    def test_a_function_that_reads_an_attribute_by_a_computed_name_is_unreadable_whichever_module_it_came_from(self):
        for expression in ("m.attrgetter('x')", "m.methodcaller('y')", "m.Formatter().get_field('a', (), {})", "m.reduce(f, [])",
                           "m.singledispatch(f)", "m.itemgetter(1)"):
            with self.subTest(expression), self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                tc.read_constant(f"X = 'a'\nz = {expression}\n".encode(), 'X', str)

    def test_a_private_or_dunder_name_is_unreadable_but_the_ones_the_real_files_use_are_not(self):
        for source in ("X = 'a'\ny = m._private\n", "X = 'a'\ny = m.__wrapped__\n", "X = 'a'\ny = __spec__\n", "X = 'a'\ny = __loader__\n",
                       "X = 'a'\ny = __cached__\n", "X = 'a'\ny = __builtins__\n"):
            with self.subTest(source), self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                tc.read_constant(source.encode(), 'X', str)
        for source in ("X = 'a'\ny = __name__\nz = __file__\nd = __doc__\np = __package__\n", "X = 'a'\ny = e.__notes__\nz = f.__name__\n"):
            self.assertEqual(tc.read_constant(source.encode(), 'X', str), 'a', source)

    def test_every_import_of_the_allowlist_is_readable_and_nothing_else_is_on_it(self):
        for module in sorted(tc.READABLE_IMPORTS):
            with self.subTest(module):
                self.assertEqual(tc.read_constant(f"import {module}\nX = 'a'\n".encode(), 'X', str), 'a')
        for module, name in sorted(tc.READABLE_FROM_IMPORTS):
            with self.subTest((module, name)):
                self.assertEqual(tc.read_constant(f"from {module} import {name}\nX = 'a'\n".encode(), 'X', str), 'a')

    def test_the_allowlist_is_exactly_what_the_three_real_files_import(self):
        """Read from the real files, so neither a new import there nor a stale entry here goes unnoticed."""
        imports, from_imports = set(), set()
        for source in (CI_SOURCE, OWN_SOURCE, GENERATE_SOURCE):
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Import):
                    imports.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    from_imports.update(('.' * node.level + (node.module or ''), alias.name) for alias in node.names)
        self.assertEqual(imports, set(tc.READABLE_IMPORTS))
        self.assertEqual(from_imports, set(tc.READABLE_FROM_IMPORTS))

    def test_the_real_files_stay_readable_by_name(self):
        self.assertEqual(tc.read_mise_constants(CI_SOURCE), tc.own_mise_constants())
        for name in ('NODE_VERSION', 'NPM_VERSION', 'MISE_URL', 'ORIGIN_COMMIT'):
            self.assertIsInstance(tc.read_constant(OWN_SOURCE, name, str), str)
        self.assertEqual(tc.read_constant(OWN_SOURCE, 'MISE_BINARY_SIZE', int), tc.MISE_BINARY_SIZE)
        self.assertEqual(tc.read_constant(GENERATE_SOURCE, 'SV_VERSION', str), '1.7.1' if b"SV_VERSION = '1.7.1'" in GENERATE_SOURCE else
                         tc.read_constant(GENERATE_SOURCE, 'SV_VERSION', str))

    def test_one_more_import_in_a_real_file_makes_its_constants_unreadable(self):
        for source, name in ((CI_SOURCE, 'MISE_URL'), (OWN_SOURCE, 'NPM_VERSION'), (GENERATE_SOURCE, 'SV_VERSION')):
            for extra in (b'\nimport operator\n', b'\nfrom os import sys\n'):
                with self.subTest(name, extra=extra), self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                    tc.read_constant(source + extra, name, str)
        with self.assertRaises(CheckError):
            tc.ci_pin_differences(CI_SOURCE + b'\nimport operator\n')

    def test_the_real_files_have_no_name_or_attribute_the_reader_refuses(self):
        for label, source in (('ci', CI_SOURCE), ('own', OWN_SOURCE), ('generate', GENERATE_SOURCE)):
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, tc.DYNAMIC_ATTRIBUTES | tc.GATEWAY_ATTRIBUTES, (label, node.lineno))
                    self.assertTrue(not node.attr.startswith('_') or node.attr in tc.PLAIN_DUNDER_ATTRIBUTES, (label, node.lineno, node.attr))
                elif isinstance(node, ast.Name):
                    self.assertNotIn(node.id, tc.DYNAMIC_NAMES, (label, node.lineno))


class RefusalTests(Scratch):
    """RR1-P3-1: a refusal of the executor ends a command as one FAIL line, not a traceback; the library `run` still raises it unchanged."""

    def setUp(self):
        super().setUp()
        self.scratch = tc.make_scratch(self.tmp)
        self.env = tc.base_environment(self.scratch)

    def test_run_lets_the_refusal_through_unchanged(self):
        for command in (('/usr/bin/env', 'true'), ('/usr/bin/gpg', '--version')):
            with self.subTest(command), sv.supervise() as supervisor, self.assertRaises(box.PodmanRefused):
                tc.run(command, self.env, 5, supervisor, scratch=self.scratch)

    def test_run_supervised_prints_one_fail_line_and_returns_the_policy_status(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = tc.run_supervised(lambda sup: tc.run(('/usr/bin/env', 'true'), self.env, 5, sup, scratch=self.scratch))
        self.assertEqual(status, 1)
        lines = [line for line in out.getvalue().splitlines() if not line.startswith('  | ')]
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith('FAIL The executor refused to start a command: '), lines[0])

    def test_run_plain_does_the_same_for_a_refusal_raised_in_an_unsupervised_command(self):
        def action():
            raise box.PodmanRefused('refused: test', 1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(tc.run_plain(action), 1)
        self.assertEqual(out.getvalue().splitlines(), ['FAIL The executor refused to start a command: refused: test'])

    def test_main_ends_a_refused_provision_with_a_fail_line_and_no_traceback(self):
        def refuse(supervisor, **_options):
            raise box.PodmanRefused('refused: test', 1)
        out = io.StringIO()
        with mock.patch.object(tc, 'provision_node', side_effect=refuse), contextlib.redirect_stdout(out):
            self.assertEqual(tc.main(['--repo-root', str(ROOT), 'provision', 'node', '--persistent']), 1)
        self.assertEqual(out.getvalue().splitlines(), ['FAIL The executor refused to start a command: refused: test'])


class KeyringTests(Scratch):
    """RR1-P3-2: relock-check hands gpg an absolute keyring, which is the only form the executor accepts."""

    def setUp(self):
        super().setUp()
        self.good = (ROOT / 'tools/dashboard/mise.lock').read_bytes()

    def relock(self, keyring):
        repo = self.make_repo()
        calls = []
        sums = f'{tc.NODE_ARCHIVE_SHA}  node-v{tc.NODE_VERSION}-linux-x64.tar.gz\n'
        status = f'[GNUPG:] VALIDSIG {tc.NODE_SIGNER} 2026-11-11 1 0 4 0 1 10 00 {tc.NODE_SIGNER}\n'

        def fake(command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
            calls.append((list(command), env))
            if command[3:4] == ('lock',):
                (Path(command[2]) / 'mise.lock').write_bytes(self.good)
            elif '/usr/bin/curl' in command:
                out = Path(command[command.index('--output') + 1])
                out.write_text(sums if out.name == 'SHASUMS256.txt' else 'signature')
            elif command[0] == '/usr/bin/gpg':
                return status
            return ''
        with mock.patch.object(tc, 'bootstrap_mise', side_effect=lambda s, e, sv: s / 'mise'), mock.patch.object(tc, 'run', side_effect=fake), \
                mock.patch.object(tc.shutil, 'which', return_value='/usr/bin/gpg'), mock.patch.object(tc, 'tmp_base', return_value=self.tmp):
            tc.relock_check(Supervisor(), repo, keyring)
        return [item for item in calls if item[0][0] == '/usr/bin/gpg']

    def test_a_relative_keyring_reaches_gpg_as_an_absolute_path_the_executor_accepts(self):
        (self.tmp / 'pubring.kbx').write_bytes(b'keyring')
        before = os.getcwd()
        os.chdir(self.tmp)
        try:
            (command, env), = self.relock(Path('pubring.kbx'))
        finally:
            os.chdir(before)
        given = command[command.index('--keyring') + 1]
        self.assertEqual(given, os.path.realpath(self.tmp / 'pubring.kbx'))
        box.check_program(command, env, caller='toolchain')              # what `toolchain.run` does first: no PodmanRefused

    def test_the_form_the_old_code_passed_on_is_the_one_the_executor_refuses(self):
        command = ['/usr/bin/gpg', '--batch', '--no-default-keyring', '--keyring', 'pubring.kbx', '--homedir', '/s/gnupg',
                   '--status-fd', '1', '--verify', '/s/SHASUMS256.txt.sig', '/s/SHASUMS256.txt']
        with self.assertRaises(box.PodmanRefused):
            box.check_program(command, {'PATH': '/usr/bin:/bin'}, caller='toolchain')

    def test_a_missing_keyring_or_a_directory_is_a_could_not_check_before_any_download(self):
        (self.tmp / 'a-directory').mkdir()
        for keyring in (self.tmp / 'missing.kbx', self.tmp / 'a-directory', 'relative-missing.kbx'):
            with self.subTest(keyring), self.assertRaises(CheckError) as caught:
                self.relock(keyring)
            self.assertEqual(caught.exception.status, 2)

    def test_a_keyring_named_through_a_link_is_resolved_to_the_file(self):
        (self.tmp / 'real.kbx').write_bytes(b'keyring')
        (self.tmp / 'link.kbx').symlink_to(self.tmp / 'real.kbx')
        (command, _env), = self.relock(self.tmp / 'link.kbx')
        self.assertEqual(command[command.index('--keyring') + 1], os.path.realpath(self.tmp / 'real.kbx'))


if __name__ == '__main__':
    unittest.main()
