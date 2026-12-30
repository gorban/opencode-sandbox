"""Contract checks for the portable CI runner using scratch fixtures and stubs."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout, suppress
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import types
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.ci import core_coverage
from tools.ci import run as ci
from tools.ci import supervisor as lifecycle
from tools.ci.supervisor import Supervisor


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'ci'))

# The coverage measurement sets exactly this, and runs on a copy of the tree without .git. Only
# there may a test that needs the Git checkout skip; anywhere else a missing .git fails it.
MEASUREMENT_COPY = os.environ.get('COVERAGE_RCFILE') == '/inputs/coverage.ini'


class CoverageTests(unittest.TestCase):
    def test_checkout_cannot_shadow_coverage_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            python = root / 'venv/bin/python'
            subprocess.run([sys.executable, '-Im', 'venv', '--without-pip', str(root / 'venv')],
                           check=True, timeout=30)
            site_packages = subprocess.check_output(
                [str(python), '-IB', '-c', 'import sysconfig; print(sysconfig.get_path("purelib"))'],
                text=True, timeout=10,
            ).strip()
            self.assertTrue(Path(site_packages).resolve().is_relative_to(root.resolve()))
            package = Path(site_packages) / 'coverage'
            package.mkdir()
            (package / '__init__.py').touch()
            (package / 'cmdline.py').write_text(
                'import sys\nfrom pathlib import Path\n\n'
                'def main():\n'
                '    if sys.argv[1] == "run":\n'
                '        import core_fixture\n'
                '        assert core_fixture.loaded\n'
                '    with Path("calls").open("a") as calls:\n'
                '        print(sys.argv[1], file=calls)\n'
            )
            (root / 'core_fixture.py').write_text('loaded = True\n')
            (root / 'coverage.py').write_text('raise SystemExit(91)\n')
            with patch.object(core_coverage, 'ROOT', root), \
                    patch.object(core_coverage, 'install_coverage', return_value=str(python)), \
                    patch.object(core_coverage, 'report_coverage'):
                core_coverage.main()
            self.assertEqual((root / 'calls').read_text().splitlines(),
                             ['run'] * len(core_coverage.SUITES) + ['json', 'xml'])


    def test_main_runs_a_present_package_suite_from_its_own_directory_with_its_own_timeout(self):
        calls = []

        def record(command, **kwargs):
            calls.append((command[4:], kwargs['timeout']))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'tools/dashboard/tests').mkdir(parents=True)
            (root / 'tools/dashboard/tests/test_box.py').write_text('')
            with patch.object(core_coverage, 'ROOT', root), \
                    patch.object(core_coverage, 'install_coverage', return_value='python'), \
                    patch.object(core_coverage, 'report_coverage'), \
                    patch.object(core_coverage.subprocess, 'run', side_effect=record):
                core_coverage.main()
        runs = [(args, timeout) for args, timeout in calls if args[0] == 'run']
        self.assertEqual(len(runs), len(core_coverage.SUITES) + 1)
        self.assertEqual(runs[0][0], ['run', '--append', '-m', 'unittest', 'discover',
                                      '-s', 'tests', '-t', 'tests', '-p', core_coverage.SUITES[0]])
        self.assertEqual(runs[-1][0], ['run', '--append', '-m', 'unittest', 'discover',
                                       '-s', 'tools/dashboard/tests', '-t', '.', '-p', 'test_*.py'])
        self.assertEqual({timeout for _, timeout in runs[:-1]}, {60})
        self.assertEqual(runs[-1][1], core_coverage.OWN_SUITE_TIMEOUT)
        self.assertGreater(core_coverage.OWN_SUITE_TIMEOUT, 60)
        self.assertEqual([args[0] for args, _ in calls[-2:]], ['json', 'xml'])

    def package_tree(self, root):
        (root / 'oc_bridge_merge.py').write_text('x = 1\n')
        (root / 'oc_controller.py').write_text('x = 1\n')
        package = root / 'pkg'
        (package / 'sub').mkdir(parents=True)
        (package / '__init__.py').write_text('"""Only a docstring."""\n')
        (package / 'empty.py').write_text('')
        (package / 'code.py').write_text('"""Doc."""\nVALUE = 1\n')
        (package / 'sub/deep.py').write_text('def f():\n    return 1\n')
        (package / 'notes.txt').write_text('not python\n')
        return package

    def test_measured_files_cover_every_package_module_and_name_the_statement_free_ones(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'pkg': ('test_pkg.py',)}, clear=True):
            root = Path(directory)
            self.package_tree(root)
            required, empty = core_coverage.measured_files(root)
        self.assertEqual(required, {'oc_bridge_merge.py', 'oc_controller.py', 'pkg/code.py', 'pkg/sub/deep.py'})
        self.assertEqual(empty, {'pkg/__init__.py', 'pkg/empty.py'})

    def test_root_script_inventory_reads_only_registered_regular_files(self):
        scripts = {name: 'test_root.py' for name in ('oc-present.py', 'oc-empty.py', 'oc-absent.py')}
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.ROOT_SCRIPTS, scripts, clear=True), \
                patch.dict(core_coverage.PACKAGES, {}, clear=True):
            root = Path(directory)
            present = root / 'oc-present.py'
            present.write_text('VALUE = 1\n')
            (root / 'oc-empty.py').write_text('"""Only a docstring."""\n')
            unlisted = root / 'oc-unlisted.py'
            unlisted.write_text('unparsable ?\n')
            self.assertEqual(core_coverage.measured_files(root),
                             (set(core_coverage.CORES) | {'oc-present.py'}, {'oc-empty.py'}))
            with patch.object(core_coverage, 'INVENTORY_ENTRY_LIMIT', 1), \
                    self.assertRaisesRegex(ValueError, 'entry limit'):
                core_coverage.measured_files(root)
            with patch.object(core_coverage, 'INVENTORY_BYTE_LIMIT', 1), \
                    self.assertRaisesRegex(ValueError, 'byte limit'):
                core_coverage.measured_files(root)
            present.unlink()
            present.symlink_to(unlisted)
            with self.assertRaises(OSError):
                core_coverage.measured_files(root)
            present.unlink()
            os.mkfifo(present)
            with self.assertRaisesRegex(ValueError, 'not a regular file'):
                core_coverage.measured_files(root)
            present.unlink()
            present.mkdir()
            with self.assertRaisesRegex(ValueError, 'Measured path oc-present.py is not a regular file'):
                core_coverage.measured_files(root)

    def test_inventory_closes_an_opened_directory_before_wrapping_it_as_a_file(self):
        file = Mock(side_effect=AssertionError('wrapped a directory as a file'))
        closed = Mock()
        with patch.object(core_coverage.os, 'open', return_value=79), \
                patch.object(core_coverage.os, 'fstat', return_value=Mock(st_mode=stat.S_IFDIR)), \
                patch.object(core_coverage.os, 'fdopen', file), patch.object(core_coverage.os, 'close', closed):
            with self.assertRaisesRegex(ValueError, 'Measured path oc-directory.py is not a regular file'):
                core_coverage.read_bounded('oc-directory.py', 'oc-directory.py', 4, 80)
        file.assert_not_called()
        closed.assert_called_once_with(79)

    def test_inventory_closes_a_regular_file_when_reader_setup_fails(self):
        with patch.object(core_coverage.os, 'open', return_value=79), \
                patch.object(core_coverage.os, 'fstat', return_value=Mock(st_mode=stat.S_IFREG)), \
                patch.object(core_coverage.os, 'fdopen', side_effect=OSError('reader setup failed')) as reader, \
                patch.object(core_coverage.os, 'close') as closed:
            with self.assertRaisesRegex(OSError, 'reader setup failed'):
                core_coverage.read_bounded('oc-file.py', 'oc-file.py', 4, 80)
        reader.assert_called_once_with(79, 'rb', closefd=False)
        closed.assert_called_once_with(79)

    def test_measured_files_refuse_a_link_and_unparsable_source(self):
        for name, make, error in (
            ('link', lambda package: (package / 'link.py').symlink_to(package / 'code.py'), ValueError),
            ('syntax', lambda package: (package / 'bad.py').write_text('def (:\n'), SyntaxError),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory, \
                    patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True):
                root = Path(directory)
                make(self.package_tree(root))
                with self.assertRaises(error):
                    core_coverage.measured_files(root)

    def test_a_package_test_directory_is_not_walked_or_measured(self):
        # Its files are tests: a link, a special file or unparsable source there changes nothing.
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True), \
                patch.object(core_coverage, 'TEST_DIRECTORIES', frozenset({'pkg/sub/tests'})):
            root = Path(directory)
            package = self.package_tree(root)
            tests = package / 'sub/tests'
            (tests / 'helpers').mkdir(parents=True)
            (tests / 'test_a.py').write_text('x = 1\n')
            (tests / 'helpers/bad.py').write_text('def (:\n')
            (tests / 'link.py').symlink_to(tests / 'test_a.py')
            os.mkfifo(tests / 'pipe')
            required, empty = core_coverage.measured_files(root)
            self.assertEqual(required, {'oc_bridge_merge.py', 'oc_controller.py', 'pkg/code.py', 'pkg/sub/deep.py'})
            self.assertEqual(empty, {'pkg/__init__.py', 'pkg/empty.py'})
            # A directory of the same name elsewhere is measured as usual.
            (package / 'tests').mkdir()
            (package / 'tests/bad.py').write_text('def (:\n')
            with self.assertRaises(SyntaxError):
                core_coverage.measured_files(root)

    def test_the_scope_omits_package_test_directories(self):
        self.assertEqual(core_coverage.OMIT, ('tools/dashboard/tests/*',))
        self.assertTrue(core_coverage.within('tools/dashboard/box.py'))
        self.assertTrue(core_coverage.within('tools/dashboard/tests_support.py'))
        self.assertFalse(core_coverage.within('tools/dashboard/tests/test_box.py'))
        self.assertFalse(core_coverage.within('tools/dashboard/tests/helpers/print_text.py'))
        config = core_coverage.coverage_config()
        head, _, tail = config.partition('\nomit =\n')
        self.assertEqual(head.split('include =\n')[1].split(), list(core_coverage.INCLUDE))
        self.assertEqual(tail.split(), list(core_coverage.OMIT))
        self.assertTrue(head.startswith('[run]\nbranch = true\nrelative_files = true\n'))
        # Two containers: the files of a package of own suites belong to exactly one of them.
        self.assertEqual(core_coverage.OWN_INCLUDE, ('tools/dashboard/*',))
        root, own = core_coverage.coverage_config('root'), core_coverage.coverage_config('own')
        self.assertEqual(root.partition('\nomit =\n')[2].split(), [*core_coverage.OMIT, *core_coverage.OWN_INCLUDE])
        self.assertEqual(own.split('include =\n')[1].partition('\nomit =\n')[0].split(), list(core_coverage.OWN_INCLUDE))
        self.assertEqual(own.partition('\nomit =\n')[2].split(), list(core_coverage.OMIT))

    def test_the_measurement_and_its_hosted_jobs_allow_the_longest_suite_run(self):
        from tools.ci import sonar_coverage, sonar_sandbox

        containers = 1 + len(core_coverage.OWN_SUITES)
        # Store retirement: rm 45, ps 30, one image inventory 30, one 45-second removal per distinct
        # image the store may hold, the final image check 30 and unshare 45.
        retire = {leaf: 45 + 30 + 30 + 45 * images + 30 + 45 for leaf, images in sonar_sandbox.RETIRE_IMAGES.items()}
        self.assertEqual(retire, {'measure-store': 270, 'measure-go-store': 225, 'measure-js-store': 225,
                                  'scan-store': 225})
        # The Python store's retirement was 195 seconds of its 600-second allowance; it now needs 75 more.
        # On x86_64, prepare_tooling downloads a second pinned wheel (12 s worst-case child timeout).
        root_wheel_download = 12 * int(sonar_sandbox.WHEEL_ROOT_X86_64 != core_coverage.WHEEL)
        python = containers * (sonar_sandbox.PULL_TIMEOUT + sonar_sandbox.MEASURE_TIMEOUT) + 600
        python += retire[sonar_sandbox.MEASURE_STORE] - 195 + root_wheel_download
        self.assertEqual(python, 4287)
        # C uses the Python store. Each of Go and JavaScript needs a new store with separate
        # verification, one deadline for both empty inventories, and bounded verified cleanup.
        child_stores = sum(30 + 30 + retire[leaf] for leaf in sonar_sandbox.CHILD_STORES.values())
        c = 20 + 75 + 45 + 30
        go = 360 + 30 + 2 * (130 + 75)
        javascript = 750  # Includes the shared 120-second source custody budget.
        joint = python + c + go + javascript + child_stores
        self.assertEqual(joint, 6577)
        self.assertEqual(115 * 60 - joint, 323)

        active = bool(sonar_coverage.generic_paths())
        expected, worst = (115, joint) if active else (75, python)
        for workflow, job in (('sonar-analysis.yml', 'validate'), ('ci-baselines.yml', 'coverage')):
            text = (ci.ROOT / '.github/workflows' / workflow).read_text()
            with self.subTest(workflow=workflow, job=job):
                body, = re.findall(rf'^  {job}:\n(.*?)(?=^  \S|\Z)', text, re.MULTILINE | re.DOTALL)
                timeout, = re.findall(r'^    timeout-minutes: (\d+)$', body, re.MULTILINE)
                minutes = int(timeout)
                self.assertEqual(minutes, expected)
                self.assertLessEqual(worst, minutes * 60 - 300, 'a margin of five minutes')

    def test_root_wheel_selection_and_cp312_image_coupling(self):
        from tools.ci import sonar_http, sonar_sandbox

        self.assertEqual(sonar_http.WHEEL_ROOT_X86_64, sonar_sandbox.WHEEL_ROOT_X86_64)
        with patch.object(sonar_sandbox.os, 'uname', return_value=SimpleNamespace(machine='x86_64')):
            self.assertEqual(
                sonar_sandbox.root_wheel(),
                (sonar_sandbox.WHEEL_ROOT_X86_64, sonar_sandbox.WHEEL_ROOT_X86_64_HASH, 'CTracer'),
            )
        for machine in ('aarch64', 'riscv64'):
            with self.subTest(machine=machine), \
                    patch.object(sonar_sandbox.os, 'uname', return_value=SimpleNamespace(machine=machine)):
                self.assertEqual(
                    sonar_sandbox.root_wheel(),
                    (core_coverage.WHEEL, core_coverage.WHEEL_HASH, None),
                )
        self.assertRegex(sonar_sandbox.WHEEL_ROOT_X86_64_HASH, r'^[0-9a-f]{64}$')
        self.assertNotEqual(sonar_sandbox.WHEEL_ROOT_X86_64_HASH, core_coverage.WHEEL_HASH)
        # Keep the compiled wheel's Coverage.py version coupled to the portable wheel pin
        # and its CPython ABI tag coupled to the pinned root container image.
        portable_version = re.fullmatch(
            r'coverage-([0-9]+(?:\.[0-9]+)*)-py3-none-any\.whl',
            Path(core_coverage.WHEEL).name,
        )
        self.assertIsNotNone(portable_version)
        expected_version = re.escape(portable_version.group(1))
        image_version = re.search(r'python:(\d+)\.(\d+)-bookworm@sha256:[0-9a-f]{64}$', sonar_sandbox.PYTHON)
        self.assertIsNotNone(image_version)
        expected_tag = f'cp{image_version.group(1)}{image_version.group(2)}'
        wheel_name = Path(sonar_sandbox.WHEEL_ROOT_X86_64).name
        self.assertRegex(
            wheel_name,
            rf'^coverage-{expected_version}-{expected_tag}-{expected_tag}-manylinux.*x86_64\.whl$',
        )

    def test_root_tracer_check_enforces_expected_tracer_fail_closed(self):
        from tools.ci import sonar_sandbox

        def run_check(*, expect_tracer, reported_tracer, has_collector=True, inside_prefix=True):
            events = []
            with tempfile.TemporaryDirectory() as prefix, tempfile.TemporaryDirectory() as outside:
                cov_root = Path(prefix if inside_prefix else outside)
                fake_cov_file = cov_root / 'lib/coverage/__init__.py'
                fake_cov_file.parent.mkdir(parents=True)
                fake_cov_file.write_text('', encoding='ascii')

                class FakeCollector:
                    def tracer_name(self):
                        return reported_tracer

                class FakeCoverage:
                    def __init__(self, *, data_file='unset'):
                        events.append(('init', data_file))
                        self._collector = FakeCollector() if has_collector else None

                    def start(self):
                        events.append('start')

                    def stop(self):
                        events.append('stop')

                fake_cov = types.ModuleType('coverage')
                fake_cov.__file__ = str(fake_cov_file)
                fake_cov.Coverage = FakeCoverage

                env_patch = {'OC_COVERAGE_EXPECT_TRACER': expect_tracer} if expect_tracer is not None else {}
                with patch.dict(sys.modules, {'coverage': fake_cov}), \
                        patch.dict(os.environ, env_patch, clear=True), \
                        patch.object(sys, 'prefix', prefix):
                    try:
                        exec(compile(sonar_sandbox.ROOT_TRACER_CHECK, 'check_tracer.py', 'exec'), {'__name__': '__main__'})
                    except SystemExit as exit_exc:
                        return exit_exc.code, events
                return 0, events

        code, events = run_check(expect_tracer='CTracer', reported_tracer='CTracer')
        self.assertEqual(code, 0)
        self.assertEqual(events, [('init', None), 'start', 'stop'])

        code, events = run_check(expect_tracer='CTracer', reported_tracer='PyTracer')
        self.assertIn('CTracer', str(code))
        self.assertIn('PyTracer', str(code))
        self.assertEqual(events, [('init', None), 'start', 'stop'])

        code, events = run_check(expect_tracer='CTracer', reported_tracer=None, has_collector=False)
        self.assertIn('CTracer', str(code))

        code, events = run_check(expect_tracer=None, reported_tracer='CTracer')
        self.assertIn('OC_COVERAGE_EXPECT_TRACER', str(code))
        self.assertEqual(events, [])

        code, events = run_check(expect_tracer='CTracer', reported_tracer='CTracer', inside_prefix=False)
        self.assertIn('private environment', str(code))
        self.assertEqual(events, [])

    def test_a_measured_file_may_not_import_code_from_a_package_test_directory(self):
        # Code there is omitted from every report and from the analysis: logic moved into it would count
        # for nothing while the importing file reaches 100% through it.
        refused = {
            'absolute from': 'from tools.dashboard.tests.sub.impl import decide\n\n\ndef gate(x):\n    return decide(x)\n',
            'absolute import': 'import tools.dashboard.tests.sub.impl\n',
            'import as': 'import tools.dashboard.tests.sub.impl as impl\n',
            'the package itself': 'import tools.dashboard.tests\n',
            'a name that is a module': 'from tools.dashboard import tests\n',
            'inside a function': 'def late():\n    from tools.dashboard.tests.sub import impl\n    return impl\n',
            'relative': 'from .tests.sub import impl\n',
            'relative name': 'from . import tests\n',
            'root tests': 'import tests.helper\n',
            'importlib': 'import importlib\nimpl = importlib.import_module("tools.dashboard.tests.sub.impl")\n',
            'importlib keyword': 'import importlib\nimpl = importlib.import_module(name="tools.dashboard.tests.sub.impl")\n',
            'importlib relative': 'import importlib\nimpl = importlib.import_module(".tests.sub.impl", package="tools.dashboard")\n',
            'importlib relative positional': 'import importlib\nimpl = importlib.import_module(".tests.sub.impl", "tools.dashboard")\n',
            'importlib relative module package': 'import importlib\nimpl = importlib.import_module(".tests.sub.impl", __package__)\n',
            'importlib relative package': 'import importlib\nimpl = importlib.import_module(".sub.impl", "tools.dashboard.tests")\n',
            'importlib unknown package': 'import importlib\nimpl = importlib.import_module(".tests.sub.impl", package=chosen)\n',
            'importlib above package': 'import importlib\nimpl = importlib.import_module("....tests.impl", package="tools.dashboard")\n',
            'dunder import': 'impl = __import__("tools.dashboard.tests.sub.impl")\n',
            'dunder import keyword': 'impl = __import__(name="tools.dashboard.tests.sub.impl")\n',
            'dunder relative': 'impl = __import__("tests.sub.impl", globals(), {}, (), 1)\n',
            'dunder relative keyword': 'impl = __import__(name="tests.sub.impl", level=1)\n',
            'dunder dynamic level': 'impl = __import__("tests.sub.impl", globals(), {}, (), depth)\n',
            'dunder explicit zero level': 'impl = __import__("tools.dashboard.tests.impl", level=0)\n',
            'dunder fromlist': 'impl = __import__("tools.dashboard", fromlist=["tests"])\n',
            'dunder tuple fromlist': 'impl = __import__("tools.dashboard", fromlist=("tests",))\n',
            'dunder set fromlist': 'impl = __import__("tools.dashboard", fromlist={"tests"})\n',
            'dunder relative set fromlist': 'impl = __import__("", globals(), {}, {"tests"}, 1)\n',
            'dunder mixed fromlist': 'impl = __import__("tools.dashboard", fromlist=[42, "tests"])\n',
            'module attribute': 'from importlib import import_module\nimpl = import_module("tools.dashboard.tests")\n',
        }
        allowed = {
            'a sibling whose name starts alike': 'from tools.dashboard import tests_support\nfrom .testsuite import x\n',
            'another package': 'from tools.ci import tests\nimport os\n',
            'a dynamic name': 'import importlib\nimpl = importlib.import_module(name)\nother = __import__(name + "x")\n',
            'a dynamic fromlist': 'impl = __import__("tools.dashboard", fromlist=selected)\n',
            'a call with no name': 'import importlib\nimportlib.import_module()\nprint("tools.dashboard.tests")\n',
            'a relative import above the package': 'from ... import x\nfrom .. import y\n',
            'importlib relative sibling': 'import importlib\nimpl = importlib.import_module(".sibling", package="tools.dashboard")\n',
            'dunder relative sibling': 'impl = __import__("sibling", globals(), {}, (), 1)\n',
        }
        for name, source in {**refused, **allowed}.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory, \
                    patch.dict(core_coverage.PACKAGES, {'tools': ()}, clear=True):
                root = Path(directory)
                self.suite_tree(root, {'tools/dashboard/gate.py': source, 'tools/dashboard/tests/sub/impl.py': 'x = 1\n'})
                if name in refused:
                    with self.assertRaisesRegex(ValueError, r'tools/dashboard/gate\.py imports (tools\.dashboard\.tests|tests\.|\.)'):
                        core_coverage.measured_files(root)
                else:
                    self.assertEqual(core_coverage.measured_files(root)[0] - set(core_coverage.CORES),
                                     {'tools/dashboard/gate.py'})
        # The same rule for a module of a nested package, whose relative imports start from its own directory.
        with tempfile.TemporaryDirectory() as directory, patch.dict(core_coverage.PACKAGES, {'tools': ()}, clear=True):
            root = Path(directory)
            self.suite_tree(root, {'tools/dashboard/sub/deep.py': 'from ..tests import helper\n'})
            with self.assertRaisesRegex(ValueError, r'tools/dashboard/sub/deep\.py imports tools\.dashboard\.tests'):
                core_coverage.measured_files(root)
            self.suite_tree(root, {'tools/dashboard/sub/deep.py': 'from . import tests\n'})
            self.assertEqual(core_coverage.measured_files(root)[0] - set(core_coverage.CORES),
                             {'tools/dashboard/sub/deep.py'})
        with tempfile.TemporaryDirectory() as directory, patch.dict(core_coverage.PACKAGES, {}, clear=True):
            root = Path(directory)
            self.suite_tree(root, {'oc_bridge_merge.py': 'import tools.dashboard.tests.impl\n'})
            with self.assertRaisesRegex(ValueError, r'oc_bridge_merge\.py imports tools\.dashboard\.tests'):
                core_coverage.measured_files(root)

    def test_each_container_reports_only_its_own_files(self):
        for name, root, own in (
            ('a root package file', True, False), ('a core', True, False),
            ('a file of the own suites package', False, True),
            ('a test file of the own suites', False, False), ('a nested test file', False, False),
            ('a file nothing measures', False, False),
        ):
            path = {'a root package file': 'oc_claude/text_turn.py', 'a core': 'oc_controller.py',
                    'a file of the own suites package': 'tools/dashboard/box.py',
                    'a test file of the own suites': 'tools/dashboard/tests/test_box.py',
                    'a nested test file': 'tools/dashboard/tests/helpers/x.py',
                    'a file nothing measures': 'docs/x.py'}[name]
            with self.subTest(name):
                self.assertEqual((core_coverage.reported_by('root', path), core_coverage.reported_by('own', path)),
                                 (root, own))
        # tools/ci is a root file and tools/dashboard is not, though both are under `tools`.
        self.assertTrue(core_coverage.reported_by('root', 'tools/ci/run.py'))
        self.assertFalse(core_coverage.reported_by('own', 'tools/ci/run.py'))
        with patch.object(core_coverage, 'INCLUDE', ('tools/ci/*',)):
            self.assertFalse(core_coverage.reported_by('own', 'tools/dashboard/new.py'))

    def suite_tree(self, root, files):
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)

    def test_suite_jobs_run_the_root_suites_and_a_present_package_suite(self):
        root_jobs = [('tests', 'tests', suite) for suite in core_coverage.SUITES]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # No package at all, then a package without the test directory's first component, with
            # the parent present: nothing is added, and nothing fails.
            self.assertEqual(core_coverage.suite_jobs(root), root_jobs)
            self.suite_tree(root, {'tools/ci/x.py': ''})
            self.assertEqual(core_coverage.suite_jobs(root), root_jobs)
            self.suite_tree(root, {'tools/dashboard/box.py': 'x = 1\n'})
            self.assertEqual(core_coverage.suite_jobs(root), root_jobs)
            self.suite_tree(root, {'tools/dashboard/tests/__init__.py': '', 'tools/dashboard/tests/helper.py': '',
                                   'tools/dashboard/tests/test_box.py': ''})
            self.assertEqual(core_coverage.suite_jobs(root),
                             [*root_jobs, ('tools/dashboard/tests', '.', 'test_*.py')])
            # A new test file in the directory needs no change to the harness.
            self.suite_tree(root, {'tools/dashboard/tests/test_new.py': ''})
            self.assertEqual(core_coverage.suite_jobs(root)[-1], ('tools/dashboard/tests', '.', 'test_*.py'))

    def test_a_present_suite_directory_must_hold_a_test_file(self):
        for name, files in (
            ('empty', {}),
            ('support files only', {'tools/dashboard/tests/__init__.py': '', 'tools/dashboard/tests/run.py': '',
                                   'tools/dashboard/tests/test_.txt': ''}),
            ('only a nested support file', {'tools/dashboard/tests/sub/helper.py': ''}),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'tools/dashboard/tests').mkdir(parents=True)
                self.suite_tree(root, files)
                with self.assertRaisesRegex(ValueError, 'tools/dashboard/tests has no file matching test_'):
                    core_coverage.suite_jobs(root)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.suite_tree(root, {'tools/dashboard/tests/sub/__init__.py': '',
                                   'tools/dashboard/tests/sub/test_x.py': ''})
            self.assertIn(('tools/dashboard/tests', '.', 'test_*.py'), core_coverage.suite_jobs(root))

    def test_nested_suite_test_requires_a_discoverable_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.suite_tree(root, {
                'tools/__init__.py': '',
                'tools/dashboard/__init__.py': '',
                'tools/dashboard/tests/__init__.py': '',
                'tools/dashboard/tests/test_pass.py':
                    'import unittest\nclass Pass(unittest.TestCase):\n    def test_pass(self):\n        self.assertTrue(True)\n',
                'tools/dashboard/tests/sub/test_fail.py':
                    'import unittest\nclass Fail(unittest.TestCase):\n    def test_fail(self):\n        self.fail("nested test ran")\n',
            })
            def discover():
                return subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover',
                                       '-s', 'tools/dashboard/tests', '-p', 'test_*.py', '-t', '.'],
                                      cwd=root, env={**os.environ, 'PYTHONPATH': str(root)},
                                      capture_output=True, text=True, timeout=10)

            skipped = discover()
            self.assertEqual(skipped.returncode, 0, skipped.stderr)
            self.assertIn('Ran 1 test', skipped.stderr)
            with self.assertRaisesRegex(ValueError, 'tools/dashboard/tests/sub has tests but is not a discoverable package'):
                core_coverage.suite_jobs(root)
            self.suite_tree(root, {'tools/dashboard/tests/sub/__init__.py': ''})
            self.assertIn(('tools/dashboard/tests', '.', 'test_*.py'), core_coverage.suite_jobs(root))
            discovered = discover()
            self.assertNotEqual(discovered.returncode, 0)
            self.assertIn('Ran 2 tests', discovered.stderr)
            self.assertIn('nested test ran', discovered.stderr)

    def test_suite_file_name_must_be_discoverable(self):
        for invalid in ('test_fail-bad.py', 'test_e\u0301.py'):
            with self.subTest(invalid), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.suite_tree(root, {
                    'tools/__init__.py': '',
                    'tools/dashboard/__init__.py': '',
                    'tools/dashboard/tests/__init__.py': '',
                    'tools/dashboard/tests/test_pass.py':
                        'import unittest\nclass Pass(unittest.TestCase):\n    def test_pass(self):\n        self.assertTrue(True)\n',
                    f'tools/dashboard/tests/{invalid}':
                        'import unittest\nclass Fail(unittest.TestCase):\n    def test_fail(self):\n        self.fail("unlisted test ran")\n',
                })
                command = [sys.executable, '-B', '-m', 'unittest', 'discover',
                           '-s', 'tools/dashboard/tests', '-p', 'test_*.py', '-t', '.']
                env = {**os.environ, 'PYTHONPATH': str(root)}
                skipped = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(skipped.returncode, 0, skipped.stderr)
                self.assertIn('Ran 1 test', skipped.stderr)
                with self.assertRaisesRegex(ValueError, 'is not a discoverable test module'):
                    core_coverage.suite_jobs(root)
                (root / 'tools/dashboard/tests' / invalid).rename(root / 'tools/dashboard/tests/test_fail.py')
                self.assertIn(('tools/dashboard/tests', '.', 'test_*.py'), core_coverage.suite_jobs(root))
                discovered = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(discovered.returncode, 0)
                self.assertIn('Ran 2 tests', discovered.stderr)
                self.assertIn('unlisted test ran', discovered.stderr)

    def test_suite_jobs_refuse_a_link_a_special_file_or_a_non_directory(self):
        def link(root):
            (root / 'tools/dashboard').mkdir(parents=True)
            (root / 'elsewhere').mkdir()
            (root / 'elsewhere/test_x.py').write_text('')
            (root / 'tools/dashboard/tests').symlink_to(root / 'elsewhere', target_is_directory=True)

        def parent_link(root):
            (root / 'elsewhere/dashboard/tests').mkdir(parents=True)
            (root / 'elsewhere/dashboard/tests/test_x.py').write_text('')
            (root / 'tools').symlink_to(root / 'elsewhere', target_is_directory=True)

        def file_parent(root):
            (root / 'tools').write_text('')

        def linked_entry(root):
            (root / 'tools/dashboard/tests').mkdir(parents=True)
            (root / 'tools/dashboard/tests/test_x.py').write_text('')
            (root / 'tools/dashboard/tests/test_link.py').symlink_to(root / 'tools/dashboard/tests/test_x.py')

        def nested_link(root):
            self.suite_tree(root, {'tools/dashboard/tests/test_x.py': '', 'tools/dashboard/tests/sub/__init__.py': ''})
            (root / 'tools/dashboard/tests/sub/test_link.py').symlink_to(root / 'tools/dashboard/tests/test_x.py')

        def nested_directory_link(root):
            self.suite_tree(root, {'tools/dashboard/tests/test_x.py': ''})
            (root / 'tools/dashboard/tests/sub').symlink_to(root / 'tools/dashboard/tests', target_is_directory=True)

        def nested_fifo(root):
            self.suite_tree(root, {'tools/dashboard/tests/test_x.py': '', 'tools/dashboard/tests/sub/__init__.py': ''})
            os.mkfifo(root / 'tools/dashboard/tests/sub/pipe')

        for name, make, error in (
            ('linked test directory', link, 'is not a directory'),
            ('linked parent', parent_link, 'is not a directory'),
            ('file in place of a directory', file_parent, 'is not a directory'),
            ('linked entry', linked_entry, 'is not a regular file'),
            ('nested linked file', nested_link, 'is not a regular file'),
            ('nested linked directory', nested_directory_link, 'is not a regular file'),
            ('nested named pipe', nested_fifo, 'is not a regular file'),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                make(root)
                with self.assertRaisesRegex(ValueError, error):
                    core_coverage.suite_jobs(root)

    def test_suite_jobs_close_every_descriptor_and_pass_other_errors_on(self):
        opened, closed = [], []
        real_open, real_dup, real_close = os.open, os.dup, os.close

        def record_open(*args, **kwargs):
            descriptor = real_open(*args, **kwargs)
            opened.append(descriptor)
            return descriptor

        def record_dup(descriptor):
            duplicate = real_dup(descriptor)
            opened.append(duplicate)
            return duplicate

        def record_close(descriptor):
            closed.append(descriptor)
            real_close(descriptor)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for files in ({}, {'tools/dashboard/tests/test_x.py': ''}, {'tools/dashboard/x.py': ''}):
                self.suite_tree(root, files)
                with patch.object(core_coverage.os, 'open', record_open), \
                        patch.object(core_coverage.os, 'dup', record_dup), \
                        patch.object(core_coverage.os, 'close', record_close):
                    core_coverage.suite_jobs(root)
            denied = PermissionError(13, 'denied')
            with patch.object(core_coverage, 'open_directory', side_effect=denied), \
                    patch.object(core_coverage.os, 'open', record_open), \
                    patch.object(core_coverage.os, 'dup', record_dup), \
                    patch.object(core_coverage.os, 'close', record_close), \
                    self.assertRaises(PermissionError):
                core_coverage.suite_jobs(root)
        self.assertTrue(opened)
        self.assertEqual(sorted(opened), sorted(closed))

    def test_suite_inventory_limits_include_nested_entries_and_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.suite_tree(root, {'tools/dashboard/tests/test_x.py': '',
                                   'tools/dashboard/tests/sub/__init__.py': '',
                                   'tools/dashboard/tests/sub/test_y.py': 'x = 1\n'})
            with patch.object(core_coverage, 'INVENTORY_ENTRY_LIMIT', 3), \
                    self.assertRaisesRegex(ValueError, 'entry limit'):
                core_coverage.suite_jobs(root)
            with patch.object(core_coverage, 'INVENTORY_BYTE_LIMIT', 4), \
                    self.assertRaisesRegex(ValueError, 'byte limit'):
                core_coverage.suite_jobs(root)

    def test_measured_inventory_refuses_links_special_files_and_oversized_trees(self):
        # PR #229 review: coverage_check.py reads an ordinary checkout, so the inventory itself
        # refuses links (including a linked package root) and is bounded.
        def linked_root(root, package):
            real = root / 'elsewhere'
            package.rename(real)
            package.symlink_to(real, target_is_directory=True)

        cases = (
            ('linked package root', linked_root, 'Measured package pkg is not a directory'),
            ('package is a file', lambda root, package: (shutil.rmtree(package), package.write_text('')),
             'Measured package pkg is not a directory'),
            ('linked directory inside', lambda root, package: (package / 'loop').symlink_to(package),
             'pkg/loop is not a regular file'),
            ('linked non-Python file', lambda root, package: (package / 'data').symlink_to(package / 'notes.txt'),
             'pkg/data is not a regular file'),
            ('named pipe', lambda root, package: os.mkfifo(package / 'pipe'), 'pkg/pipe is not a regular file'),
        )
        for name, make, error in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as directory, \
                    patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True):
                root = Path(directory)
                make(root, self.package_tree(root))
                with self.assertRaisesRegex(ValueError, re.escape(error)):
                    core_coverage.measured_files(root)
        for limit, value, error in (('INVENTORY_ENTRY_LIMIT', 5, 'entry limit'),
                                    ('INVENTORY_BYTE_LIMIT', 40, 'byte limit')):
            with self.subTest(limit), tempfile.TemporaryDirectory() as directory, \
                    patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True), \
                    patch.object(core_coverage, limit, value):
                root = Path(directory)
                self.package_tree(root)
                with self.assertRaisesRegex(ValueError, error):
                    core_coverage.measured_files(root)
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True):
            self.assertEqual(core_coverage.measured_files(Path(directory)), (set(core_coverage.CORES), set()))

    def test_inventory_limits_are_shared_by_all_measured_packages(self):
        # PR #229 re-review: the entry limit is one budget across packages, not one per package.
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'one': (), 'two': ()}, clear=True), \
                patch.object(core_coverage, 'INVENTORY_ENTRY_LIMIT', 6):
            root = Path(directory)
            for package in ('one', 'two'):
                (root / package).mkdir()
                for index in range(4):
                    (root / package / f'm{index}.py').write_text('x = 1\n')
            with self.assertRaisesRegex(ValueError, 'entry limit'):
                core_coverage.measured_files(root)
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'one': (), 'two': ()}, clear=True), \
                patch.object(core_coverage, 'INVENTORY_BYTE_LIMIT', 10):
            root = Path(directory)
            for package in ('one', 'two'):
                (root / package).mkdir()
                (root / package / 'm.py').write_text('x = 1\n')
            with self.assertRaisesRegex(ValueError, 'byte limit'):
                core_coverage.measured_files(root)

    def test_inventory_reads_each_file_through_its_open_directory(self):
        # PR #229 re-review: no read resolves a parent path again after the walk checked it.
        opened = []
        real_open = os.open

        def record(path, flags, *args, dir_fd=None, **kwargs):
            descriptor = real_open(path, flags, *args, dir_fd=dir_fd, **kwargs)
            if dir_fd is not None or str(path).endswith('.py'):
                opened.append((str(path), dir_fd, flags))
            return descriptor

        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True), \
                patch.object(core_coverage.os, 'open', side_effect=record):
            root = Path(directory)
            self.package_tree(root)
            core_coverage.measured_files(root)
        reads = [(path, fd) for path, fd, flags in opened if path.endswith('.py')]
        self.assertEqual(sorted(path for path, _fd in reads),
                         ['__init__.py', 'code.py', 'deep.py', 'empty.py', 'oc_bridge_merge.py', 'oc_controller.py'])
        for path, fd, flags in opened:
            if path.endswith('.py'):
                self.assertIsInstance(fd, int)
                self.assertTrue(flags & os.O_NOFOLLOW)

    def test_a_wide_directory_is_refused_while_it_streams(self):
        # PR #229 re-review: the entry limit applies as entries arrive, not after the walk has
        # listed and sorted a whole directory.
        streamed = []
        real_scandir = os.scandir

        class Counted:
            def __init__(self, target):
                self.inner = real_scandir(target)

            def __enter__(self):
                return self

            def __exit__(self, *error):
                self.inner.close()

            def __iter__(self):
                for entry in self.inner:
                    streamed.append(entry.name)
                    yield entry

        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True), \
                patch.object(core_coverage, 'INVENTORY_ENTRY_LIMIT', 5), \
                patch.object(os, 'scandir', side_effect=Counted):
            root = Path(directory)
            (root / 'pkg').mkdir()
            for index in range(200):
                (root / 'pkg' / f'm{index}.py').write_text('')
            with self.assertRaisesRegex(ValueError, 'entry limit'):
                core_coverage.measured_files(root)
        self.assertEqual(len(streamed), 6)

    def test_the_package_is_opened_by_one_component_from_the_pinned_checkout(self):
        # PR #229 re-review: no measured path is resolved through the checkout's own ancestors
        # after the checkout directory is opened.
        opened = []
        real_open = os.open

        def record(path, flags, *args, dir_fd=None, **kwargs):
            opened.append((str(path), dir_fd, flags))
            return real_open(path, flags, *args, dir_fd=dir_fd, **kwargs)

        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True), \
                patch.object(core_coverage.os, 'open', side_effect=record):
            root = Path(directory)
            self.package_tree(root)
            core_coverage.measured_files(root)
        self.assertEqual(opened[0][:2], (str(root), None))
        for path, dir_fd, flags in opened[1:]:
            with self.subTest(path=path):
                self.assertNotIn('/', path)
                self.assertIsInstance(dir_fd, int)
                self.assertTrue(flags & os.O_NOFOLLOW)
        self.assertEqual([path for path, _fd, flags in opened if flags & os.O_DIRECTORY][1:], ['pkg', 'sub'])

    def test_byte_limit_applies_before_a_large_file_is_read_whole(self):
        # PR #229 re-review: read at most the remaining budget plus one byte, never the whole file.
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True), \
                patch.object(core_coverage, 'INVENTORY_BYTE_LIMIT', 64), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('read whole file')):
            root = Path(directory)
            (root / 'pkg').mkdir()
            (root / 'pkg/large.py').write_text('x = 1\n' * 1000)
            reads = []
            real_fdopen = os.fdopen

            def tracked(descriptor, mode, **kwargs):
                handle = real_fdopen(descriptor, mode, **kwargs)
                read = handle.read
                handle.read = lambda size=-1: reads.append(size) or read(size)
                return handle

            with patch.object(core_coverage.os, 'fdopen', side_effect=tracked), \
                    self.assertRaisesRegex(ValueError, 'byte limit'):
                core_coverage.measured_files(root)
        self.assertEqual(reads, [65])

    def test_suites_and_include_list_follow_the_cores_and_packages(self):
        self.assertEqual(core_coverage.SUITES[:2], tuple(core_coverage.CORES.values()))
        self.assertEqual(len(core_coverage.SUITES), len(set(core_coverage.SUITES)))
        for suites in core_coverage.PACKAGES.values():
            self.assertTrue(set(suites) <= set(core_coverage.SUITES))
            for suite in suites:
                # A measured suite is also an ordinary CI suite, so it fails visibly on its own.
                self.assertIn(f'tests/{suite}', {item.path for item in ci.SUITES})
        self.assertIn('oc_claude/*', core_coverage.INCLUDE)
        self.assertTrue(core_coverage.within('oc_claude/text_turn.py'))
        self.assertIn('oc_providers/*', core_coverage.INCLUDE)
        self.assertTrue(core_coverage.within('oc_providers/standing_policy.py'))
        self.assertTrue(core_coverage.within('oc_google/registration.py'))
        self.assertTrue(core_coverage.within('oc_workflow/controller_adapter.py'))
        self.assertTrue(core_coverage.within('oc_orchestrator/runtime.py'))
        self.assertTrue(core_coverage.within('tools/ci/sonar_publish.py'))
        self.assertTrue(core_coverage.within('tools/lockcmp.py'))
        self.assertTrue(core_coverage.within('tools/host_tools.py'))
        self.assertTrue(core_coverage.within('tools/nss_trust.py'))
        self.assertTrue(core_coverage.within('tools/oc_net.py'))
        self.assertTrue(core_coverage.within('tools/oc_dns.py'))
        self.assertTrue(core_coverage.within('oc_openai/session_broker.py'))
        self.assertTrue(core_coverage.within('oc_egress/policy.py'))
        self.assertIn('oc_remote/*', core_coverage.INCLUDE)
        self.assertTrue(core_coverage.within('oc_remote/ssh.py'))
        self.assertFalse(core_coverage.within('examples/oc_openai/session_broker.py'))

    def test_every_root_script_is_measured_by_a_portable_suite(self):
        self.assertEqual(set(core_coverage.ROOT_SCRIPTS), {path.name for path in ci.ROOT.glob('oc-*.py')})
        self.assertTrue(set(core_coverage.ROOT_SCRIPTS).isdisjoint(core_coverage.CORES | core_coverage.PACKAGES))
        portable_suites = {item.path: item for item in ci.SUITES}
        for name, suite in core_coverage.ROOT_SCRIPTS.items():
            with self.subTest(script=name):
                self.assertTrue(set(name).isdisjoint('/\\*?[]'))
                self.assertTrue(core_coverage.within(name))
                self.assertFalse(core_coverage.within(f'examples/{name}'))
                self.assertTrue(core_coverage.reported_by('root', name))
                self.assertFalse(core_coverage.reported_by('own', name))
                self.assertIn(suite, core_coverage.SUITES)
                self.assertRegex(suite, r'^[A-Za-z_][A-Za-z_0-9]*\.py$')
                self.assertTrue(portable_suites[f'tests/{suite}'].unittest)
        self.assertFalse(core_coverage.within('oc-unregistered.py'))

    def report(self, root, files):
        json_report, xml_report = root / 'coverage.json', root / 'coverage.xml'
        summaries = {}
        for name, (statements, missing, branches, missing_branches) in files.items():
            summaries[name] = {'summary': {
                'num_statements': statements, 'covered_lines': statements - missing, 'missing_lines': missing,
                'num_branches': branches, 'covered_branches': branches - missing_branches,
                'missing_branches': missing_branches}}
        json_report.write_text(json.dumps({'files': summaries}))
        xml_report.write_text('<coverage><packages><package><classes>'
                              + ''.join(f'<class filename="{name}"/>' for name in files)
                              + '</classes></package></packages></coverage>')
        return json_report, xml_report

    def test_report_requires_every_package_file_and_root_script_at_full_coverage(self):
        full = {'oc_bridge_merge.py': (10, 0, 4, 0), 'oc_controller.py': (10, 0, 2, 0),
                'oc-openai.py': (2, 0, 2, 0), 'pkg/code.py': (1, 0, 0, 0),
                'pkg/sub/deep.py': (2, 0, 0, 0), 'pkg/__init__.py': (0, 0, 0, 0)}
        cases = {
            'complete': (full, None),
            'uncovered core line': ({**full, 'oc_bridge_merge.py': (10, 1, 4, 0)},
                                    'fully covered: oc_bridge_merge.py'),
            'uncovered core branch': ({**full, 'oc_controller.py': (10, 0, 2, 1)}, 'fully covered: oc_controller.py'),
            'missing package file': ({k: v for k, v in full.items() if k != 'pkg/sub/deep.py'}, 'pkg/sub/deep.py'),
            'missing script': ({k: v for k, v in full.items() if k != 'oc-openai.py'}, 'oc-openai.py'),
            'uncovered script branch': ({**full, 'oc-openai.py': (2, 0, 2, 1)}, 'fully covered: oc-openai.py'),
            'uncovered line': ({**full, 'pkg/code.py': (1, 1, 0, 0)}, 'fully covered: pkg/code.py'),
            'uncovered branch': ({**full, 'pkg/sub/deep.py': (2, 0, 2, 1)}, 'fully covered: pkg/sub/deep.py'),
            'file outside the measured set': ({**full, 'other.py': (1, 0, 0, 0)}, 'exactly the measured files'),
            'statement-free outside the package': ({**full, 'other.py': (0, 0, 0, 0)}, 'exactly the measured files'),
            'core without branches': ({**full, 'oc_controller.py': (10, 0, 0, 0)}, 'branches'),
        }
        for name, (files, error) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory, \
                    patch.dict(core_coverage.PACKAGES, {'pkg': ()}, clear=True), \
                    redirect_stdout(io.StringIO()):
                root = Path(directory)
                self.package_tree(root)
                (root / 'oc-openai.py').write_text('x = 1\n')
                reports = self.report(root, files)
                if error is None:
                    core_coverage.report_coverage(*reports, root=root)
                else:
                    with self.assertRaisesRegex(ValueError, re.escape(error)):
                        core_coverage.report_coverage(*reports, root=root)


    def test_measured_files_carry_no_coverage_exclusion_pragma(self):
        # Coverage.py drops lines marked `pragma: no cover` from the report, so a measured file
        # could reach 100% by hiding code. Measured code is covered by tests or not merged.
        required, empty = core_coverage.measured_files(ci.ROOT)
        for name in sorted(required | empty):
            with self.subTest(path=name):
                self.assertNotRegex((ci.ROOT / name).read_text(), r'(?i)pragma:\s*no\s*(cover|branch)')

    def test_coverage_check_requires_full_package_coverage_and_reports_failures(self):
        from tools.ci import coverage_check as check

        full = {'lines_to_cover': 2, 'uncovered_lines': 0, 'conditions_to_cover': 2, 'uncovered_conditions': 0}
        metrics = {'oc_controller.py': {**full, 'uncovered_lines': 1},
                   'oc_bridge_merge.py': {**full, 'uncovered_conditions': 1}, 'oc_claude/a.py': full,
                   'oc_claude/b.py': {**full, 'uncovered_conditions': 1}, 'oc_claude/c.py': {**full, 'uncovered_lines': 2}}
        missing = ['oc_bridge_merge.py', 'oc_claude/b.py', 'oc_claude/c.py', 'oc_controller.py']
        self.assertEqual(check.incomplete(metrics), missing)
        self.assertEqual(check.incomplete({'oc-openai.py': {**full, 'uncovered_lines': 1}}), ['oc-openai.py'])
        report = check.coverage.Coverage(b'', {'oc_controller.py': full,
                                               'oc_claude/a.py': full})
        for name, outcome, status, message in (
            ('complete', report, 0, 'oc_claude/a.py: 2/2 lines, 2/2 branches'),
            ('incomplete', check.coverage.Coverage(b'', metrics), 1, 'fully covered: ' + ', '.join(missing)),
            ('unmeasurable', check.PublishError('Coverage measurement failed (container exit 1)'), 1,
             '::error::Coverage measurement failed (container exit 1). A measured suite'),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory, \
                    patch.dict(os.environ, {'RUNNER_TEMP': directory}), \
                    patch.object(check, 'measure', side_effect=[outcome]) as measure, \
                    redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check.main(), status)
                self.assertIn(message, out.getvalue())
                root, scratch = measure.call_args.args
                self.assertEqual((root, scratch), (ci.ROOT, Path(directory) / 'coverage-check'))
                self.assertEqual(stat.S_IMODE(scratch.stat().st_mode), 0o700)
        with patch.object(check.coverage, 'REPORT_LIMIT', 100):
            self.assertEqual(check.report_limit_notices(check.coverage.Coverage(b'x' * 80, {}, b'y' * 80)), [])
            self.assertEqual(check.report_limit_notices(check.coverage.Coverage(b'x' * 80, {}, None)), [])
            near = check.coverage.Coverage(b'x' * 81, {'oc_controller.py': full}, b'y' * 85)
            with tempfile.TemporaryDirectory() as directory, \
                    patch.dict(os.environ, {'RUNNER_TEMP': directory}), \
                    patch.object(check, 'measure', return_value=near), \
                    redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check.main(), 0)
                text = out.getvalue()
                self.assertIn('::notice::Python coverage report uses 81 of 100 bytes (81% of REPORT_LIMIT)', text)
                self.assertIn('::notice::Generic coverage report uses 85 of 100 bytes (85% of REPORT_LIMIT)', text)

    def test_coverage_check_measures_with_the_consumers_harness_and_checks(self):
        from tools.ci import coverage_check as check

        calls = {}

        class Store:
            pass

        @contextmanager
        def private_store(root, *, generic_measurement=False):
            calls['store'] = (root, generic_measurement)
            yield Store()

        def measure(store, root, tooling, wheel):
            calls['measure'] = (type(store), root, wheel)
            return b'raw'

        for machine, expected_downloads, expected_root_data in (
            (
                'x86_64',
                [
                    ((check.wheel.WHEEL, 300_000), {'mode': 'wheel', 'label': 'wheel'}),
                    ((check.sandbox.WHEEL_ROOT_X86_64, 300_000), {'mode': 'wheel', 'label': 'wheel'}),
                ],
                b'wheel',
            ),
            (
                'aarch64',
                [((check.wheel.WHEEL, 300_000), {'mode': 'wheel', 'label': 'wheel'})],
                None,
            ),
        ):
            calls.clear()
            with self.subTest(machine=machine), \
                    tempfile.TemporaryDirectory() as directory, \
                    patch.object(check.sandbox.os, 'uname', return_value=SimpleNamespace(machine=machine)), \
                    patch.object(check.coverage, 'GENERIC_COHORTS', ()), \
                    patch.object(check.sandbox.cloud, 'download', return_value=b'wheel') as download, \
                    patch.object(check.sandbox, 'measurement_inputs') as inputs, \
                    patch.object(check.sandbox, 'private_store', private_store), \
                    patch.object(check.sandbox, 'measure', side_effect=measure), \
                    patch.object(check.sandbox.coverage, 'canonical_report', return_value='report') as canonical:
                scratch = Path(directory)
                self.assertEqual(check.measure(ci.ROOT, scratch), 'report')
            self.assertEqual([(c.args, c.kwargs) for c in download.call_args_list], expected_downloads)
            self.assertEqual(inputs.call_args.args[:2], (scratch / 'tooling', check.wheel))
            self.assertEqual(inputs.call_args.kwargs, {'root_wheel_data': expected_root_data})
            self.assertEqual(calls['store'], (scratch / 'store', False))
            self.assertEqual(calls['measure'], (Store, ci.ROOT, check.wheel))
            self.assertEqual(canonical.call_args.args,
                             (b'raw', ci.ROOT, check.wheel.measured_files(ci.ROOT), check.wheel.CORES))

    def test_coverage_check_binds_the_active_local_checkout_inputs(self):
        from tools.ci import coverage_check as check

        snapshot = object()
        measured = ({'fixture.py'}, set())
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(check.wheel, 'measured_files', return_value=measured), \
                patch.object(check.coverage, 'checkout_generic_assets', return_value=snapshot) as assets, \
                patch.object(check.sandbox, 'measure_checkout', return_value='report') as measure:
            scratch = Path(directory)
            self.assertEqual(check.measure(ci.ROOT, scratch), 'report')
            assets.assert_called_once_with(ci.ROOT)
            measure.assert_called_once_with(ci.ROOT, scratch / 'tooling', scratch / 'store', measured,
                                            assets=snapshot, allow_git_worktree=True,
                                            trusted_settings=(check.TOOLS / 'sonar-project.properties').read_bytes())


def workflow_blocks(lines, indent):
    """Group workflow lines under each key at this indent; an inline value is the first entry."""
    blocks, body = {}, None
    for line in lines:
        text = line.strip()
        if not text or text.startswith('#'):
            continue
        if len(line) - len(line.lstrip()) == indent:
            key, _, value = text.partition(':')
            body = blocks[key] = [value.strip()] if value.strip() else []
        elif body is not None:
            body.append(line)
    return blocks


def stripped(lines):
    return [line.strip() for line in lines]


class BaselineWorkflowTests(unittest.TestCase):
    """The ruleset requires CodeQL results, so main needs its own analysis to compare against."""

    PR_ONLY = "if: ${{ github.event_name == 'pull_request' }}"

    def setUp(self):
        self.text = (ci.ROOT / '.github/workflows/ci-baselines.yml').read_text()
        self.top = workflow_blocks(self.text.splitlines(), 0)
        self.jobs = workflow_blocks(self.top['jobs'], 2)

    def test_codeql_scans_pull_requests_every_main_commit_and_a_weekly_refresh(self):
        *events, cron = stripped(self.top['on'])
        self.assertEqual(events, [
            'pull_request:', 'branches: [main]', 'types: [opened, synchronize, reopened, edited]',
            'push:', 'branches: [main]',
            'schedule:',
        ])
        self.assertRegex(cron, r"^- cron: '[0-5]?\d ([01]?\d|2[0-3]) \* \* [0-6]'$")
        codeql = stripped(self.jobs['codeql'])
        self.assertEqual([line for line in codeql if line.startswith('if:')], [])
        for setting in ('language: [python, actions]', 'build-mode: none',
                        'category: /language:${{ matrix.language }}', 'wait-for-processing: true'):
            self.assertIn(setting, codeql)

    def test_coverage_job_runs_the_consumers_measurement_without_a_token(self):
        coverage = stripped(self.jobs['coverage'])
        self.assertIn('name: Python coverage baseline', coverage)
        self.assertIn('- run: python3 -IB tools/ci/coverage_check.py', coverage)
        self.assertNotIn('core_coverage.py', ' '.join(coverage))
        self.assertEqual([line for line in coverage if 'secrets.' in line or 'token' in line.lower()], [])

    def test_pull_request_jobs_skip_main_and_main_runs_are_never_cancelled(self):
        self.assertEqual(stripped(self.top['concurrency']), [
            'group: ci-baselines-${{ github.event.pull_request.number || github.run_id }}',
            'cancel-in-progress: true',
        ])
        self.assertEqual(set(self.jobs), {'coverage', 'codeql', 'dependency-review'})
        for name in ('coverage', 'dependency-review'):
            with self.subTest(job=name):
                self.assertIn(self.PR_ONLY, stripped(self.jobs[name]))

    def test_least_privilege_and_pinned_actions(self):
        self.assertEqual(self.top['permissions'], ['{}'])
        self.assertEqual(
            {name: stripped(workflow_blocks(body, 4)['permissions']) for name, body in self.jobs.items()},
            {
                'coverage': ['contents: read'],
                'codeql': ['contents: read', 'security-events: write'],
                'dependency-review': ['contents: read'],
            },
        )
        uses = re.findall(r'uses: (\S+)(.*)', self.text)
        self.assertTrue(uses)
        for action, comment in uses:
            with self.subTest(action=action):
                self.assertRegex(action, r'^[\w./-]+@[0-9a-f]{40}$')
                self.assertRegex(comment, r'^ # v\d+\.\d+\.\d+$')
        checkouts = self.text.count('uses: actions/checkout@')
        self.assertGreater(checkouts, 0)
        self.assertEqual(self.text.count('persist-credentials: false'), checkouts)
        self.assertEqual(self.text.count('ref: ${{ github.sha }}'), checkouts)
        self.assertNotIn('secrets.', self.text)


class PrWorkflowTests(unittest.TestCase):
    """The required PR workflow runs tests and quality concurrently without weakening fork safety."""

    def setUp(self):
        self.text = (ci.ROOT / '.github/workflows/pr.yml').read_text()
        self.top = workflow_blocks(self.text.splitlines(), 0)
        self.jobs = workflow_blocks(self.top['jobs'], 2)

    def test_parallel_quality_concurrency_and_required_gate(self):
        self.assertEqual(self.top['permissions'], ['{}'])
        on_text = '\n'.join(self.top['on'])
        self.assertIn('pull_request:', on_text)
        self.assertIn('push:', on_text)
        self.assertEqual(stripped(self.top['concurrency']), [
            'group: ci-pr-${{ github.event.pull_request.number || github.run_id }}',
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
        ])
        self.assertEqual(
            set(self.jobs),
            {'invariants', 'tests', 'quality', 'dashboard-tool-tests', 'opencode-launch-smoke', 'required'},
        )
        invariants_job = workflow_blocks(self.jobs['invariants'], 4)
        tests_job = workflow_blocks(self.jobs['tests'], 4)
        quality_job = workflow_blocks(self.jobs['quality'], 4)
        dashboard_job = workflow_blocks(self.jobs['dashboard-tool-tests'], 4)
        smoke_job = workflow_blocks(self.jobs['opencode-launch-smoke'], 4)
        required_job = workflow_blocks(self.jobs['required'], 4)
        self.assertNotIn('needs', invariants_job)
        self.assertNotIn('needs', quality_job)
        self.assertNotIn('needs', smoke_job)
        self.assertEqual(stripped(invariants_job['permissions']), ['contents: read'])
        self.assertEqual(stripped(tests_job['permissions']), ['contents: read'])
        self.assertEqual(stripped(quality_job['permissions']), ['contents: read'])
        self.assertEqual(stripped(dashboard_job['permissions']), ['contents: read'])
        self.assertEqual(stripped(smoke_job['permissions']), ['contents: read'])
        self.assertEqual(smoke_job['timeout-minutes'], ['5'])
        self.assertEqual(dashboard_job['if'], ["${{ github.event_name == 'push' }}"])
        self.assertEqual(required_job['permissions'], ['{}'])
        self.assertEqual(required_job['name'], ['oc-sandbox / required'])
        self.assertEqual(
            required_job['needs'],
            ['[invariants, tests, quality, dashboard-tool-tests, opencode-launch-smoke]'],
        )
        self.assertEqual(required_job['if'], ['${{ always() }}'])
        invariants_text = '\n'.join(self.jobs['invariants'])
        tests_text = '\n'.join(self.jobs['tests'])
        quality_text = '\n'.join(self.jobs['quality'])
        dashboard_text = '\n'.join(self.jobs['dashboard-tool-tests'])
        smoke_text = '\n'.join(self.jobs['opencode-launch-smoke'])
        required_text = '\n'.join(self.jobs['required'])
        self.assertIn('exec python3 -B tools/ci/run.py invariants', invariants_text)
        self.assertIn('exec python3 -B tools/ci/run.py tests --jobs auto', tests_text)
        self.assertEqual(stripped(dashboard_job['env']), ["GIT_CONFIG_NOSYSTEM: '1'"])
        dashboard_cmd = '/usr/bin/python3 -I -B -m unittest discover -s tools/dashboard/tests -t .'
        self.assertIn(dashboard_cmd, dashboard_text)
        dashboard_wf = (ci.ROOT / '.github/workflows/dashboard.yml').read_text()
        dashboard_wf_jobs = workflow_blocks(workflow_blocks(dashboard_wf.splitlines(), 0)['jobs'], 2)
        dashboard_gate_job = workflow_blocks(dashboard_wf_jobs['gate'], 4)
        self.assertIn("GIT_CONFIG_NOSYSTEM: '1'", stripped(dashboard_gate_job['env']))
        self.assertIn(dashboard_cmd, '\n'.join(dashboard_wf_jobs['gate']))
        for text in (invariants_text, tests_text, quality_text, dashboard_text, smoke_text):
            self.assertIn('[[ "$checked_sha" == "$GITHUB_SHA" ]]', text)
        templates = (ci.ROOT / 'oc_remote/templates.py').read_text(encoding='utf-8')
        from_match = re.search(
            r'^FROM (ghcr\.io/anomalyco/opencode:2\.3\.0@sha256:[0-9a-f]{64})$',
            templates,
            re.MULTILINE,
        )
        self.assertIsNotNone(from_match)
        self.assertEqual(stripped(smoke_job['env']), [f'OPENCODE_IMAGE: {from_match.group(1)}'])
        self.assertIn('for attempt in 1 2; do', smoke_text)
        self.assertIn(
            'timeout --kill-after=5s 90 podman --remote=false --default-mounts-file=/dev/null pull --quiet -- "$OPENCODE_IMAGE"',
            smoke_text,
        )
        # The hosted image makes /usr/share writable for everyone, and the check refuses such a profile.
        self.assertRegex(
            smoke_text,
            r'profile=/usr/share/containers/seccomp\.json\n +sudo chmod 0644 -- "\$profile"\n'
            r""" +\[\[ "\$\(stat --format='%F %a %u' -- "\$profile"\)" == 'regular file 644 0' \]\]\n"""
            r'(?s:.)*exec python3 -IB tests/opencode_launch_smoke\.py',
        )
        self.assertIn('exec python3 -IB tests/opencode_launch_smoke.py', smoke_text)
        self.assertIn('--entrypoint /usr/local/bin/opencode', smoke_text)
        self.assertIn('--no-selinux', smoke_text)
        self.assertIn('SELinux', self.text)
        self.assertIn(
            '[[ "$INVARIANTS_RESULT" == success && "$TESTS_RESULT" == success && "$QUALITY_RESULT" == success && "$OPENCODE_SMOKE_RESULT" == success ]]',
            required_text,
        )
        self.assertIn('[[ "$DASHBOARD_TESTS_RESULT" == success ]]', required_text)
        self.assertIn('[[ "$DASHBOARD_TESTS_RESULT" == skipped ]]', required_text)

    def test_least_privilege_pinned_actions_and_no_run_interpolation(self):
        uses = re.findall(r'uses: (\S+)(.*)', self.text)
        self.assertTrue(uses)
        for action, comment in uses:
            with self.subTest(action=action):
                self.assertRegex(action, r'^[\w./-]+@[0-9a-f]{40}$')
                self.assertRegex(comment, r'^ # v\d+\.\d+\.\d+$')
        checkouts = self.text.count('uses: actions/checkout@')
        self.assertEqual(checkouts, 5)
        self.assertEqual(self.text.count('persist-credentials: false'), checkouts)
        self.assertEqual(self.text.count('ref: ${{ github.sha }}'), checkouts)
        self.assertNotIn('secrets.', self.text)
        self.assertNotIn('pull_request_target', self.text)
        for block in run_blocks(self.text):
            self.assertNotIn('${{', block)


def run_blocks(text):
    """The body of every `run:` step, including folded and literal block scalars."""
    lines, blocks = text.splitlines(), []
    for index, line in enumerate(lines):
        match = re.match(r'^(\s*)(?:- )?run: ?(.*)$', line)
        if not match:
            continue
        indent, body = len(match[1]), [match[2]]
        for following in lines[index + 1:]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            body.append(following)
        blocks.append('\n'.join(body))
    return blocks


def sonar_pattern(pattern):
    """Sonar's Ant-style path pattern as a regular expression over a repository-relative path."""
    out, index = '', 0
    while index < len(pattern):
        if pattern.startswith('**/', index):
            out, index = out + '(?:.*/)?', index + 3
        elif pattern.startswith('**', index):
            out, index = out + '.*', index + 2
        elif pattern[index] == '*':
            out, index = out + '[^/]*', index + 1
        elif pattern[index] == '?':
            out, index = out + '[^/]', index + 1
        else:
            out, index = out + re.escape(pattern[index]), index + 1
    return re.compile(out)


SONAR_COVERABLE_SUFFIXES = (
    '.py', '.c', '.h', '.cc', '.cpp', '.go', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.svelte',
)
R5_GO_SOURCE = 'docs/prds/spikes/e1/clients/go_tls.go'
R5_NATIVE_SOURCES = {
    'oc_claude/native_namespace.c', R5_GO_SOURCE,
    *('apps/dashboard/src/lib/fixtures/generate/' + name + '.mjs' for name in (
        'commands', 'common', 'crew-parts', 'crew-views', 'crew', 'design', 'events', 'gaps', 'host',
        'hostile', 'lib', 'main', 'mergemap', 'meta', 'mini', 'negative', 'policy',
    )),
}
R5_REVIEWED_ASSETS = {
    'tests/coverage/c_native_namespace.py',
    'tests/coverage/native_namespace_model.c',
    'tests/go-tls-coverage/go_tls_test.go',
    'tests/js-generator-coverage/coverage-edges.test.mjs',
    'tests/js-generator-coverage/fixture-generation.test.mjs',
    'tests/js-generator-coverage/pack.mjs',
    'tests/js-generator-coverage/expected-fixture-paths.txt',
}


def coverage_scope_errors(tracked, owners, settings):
    """Paths that are both covered and excluded, or neither, under the fixed analyzer suffix scope."""
    patterns = [sonar_pattern(item) for setting in ('sonar.exclusions', 'sonar.coverage.exclusions')
                for item in settings[setting].split(',')]
    return [name for name in sorted(tracked) if name.lower().endswith(SONAR_COVERABLE_SUFFIXES)
            and (name in owners) == any(pattern.fullmatch(name) for pattern in patterns)]


class SonarWorkflowTests(unittest.TestCase):
    """CI-based Sonar analysis (K1-A): an untrusted producer and a trusted, dormant consumer."""

    CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'

    def setUp(self):
        self.producer_text = (ci.ROOT / '.github/workflows/sonar-coverage.yml').read_text()
        self.consumer_text = (ci.ROOT / '.github/workflows/sonar-analysis.yml').read_text()
        self.producer = workflow_blocks(self.producer_text.splitlines(), 0)
        self.consumer = workflow_blocks(self.consumer_text.splitlines(), 0)
        self.consumer_jobs = workflow_blocks(self.consumer['jobs'], 2)

    def job(self, name):
        return workflow_blocks(self.consumer_jobs[name], 4)

    def artifact_steps(self, action):
        """Select scan artifact steps by action, keeping each condition beside its destination."""
        steps = []
        for line in self.job('scan')['steps']:
            if line.startswith('      - '):
                steps.append([line[8:]])
            elif steps:
                steps[-1].append(line[8:])
        result = []
        for lines in steps:
            fields = workflow_blocks(lines, 0)
            if fields.get('uses', [''])[0].startswith('actions/' + action + '-artifact@'):
                result.append((fields, workflow_blocks(fields['with'], 2)))
        return result

    @staticmethod
    def prose(text):
        """Text with comment marks, emphasis and line wrapping removed."""
        return ' '.join(text.replace('*', '').replace('#', ' ').split())

    def test_trust_claim_says_pr_code_can_still_affect_the_coverage_data(self):
        # PR #209 re-review: the harness and the artifact boundary stop a PR from replacing the
        # measurement, but its tests and measured source run beside the tracer.
        runbook = (ci.ROOT / 'docs/sonar-ci.md').read_text()
        prd = (ci.ROOT / 'docs/prds/prd_k1.md').read_text()
        self.assertNotIn('never runs PR code', self.prose(self.consumer_text))
        self.assertNotIn('Only its tests', self.prose(runbook))
        for text in (self.consumer_text, runbook, prd):
            self.assertIn('measured source', self.prose(text))
            self.assertIn('not an attestation against hostile PR code', self.prose(text))

    def test_prd_cutover_prerequisite_matches_the_runbook(self):
        # PR #209 re-review: the PRD and the runbook must give the same switch-on condition.
        prd = (ci.ROOT / 'docs/prds/prd_k1.md').read_text()
        runbook = self.prose((ci.ROOT / 'docs/sonar-ci.md').read_text())
        cutover = re.search(r'\*\*Dormant merge, attended cutover\.\*\*.*?(?=^- \[)', prd,
                            re.M | re.S)
        order = re.search(r'^5\. The merge-time current-base gate.*?(?=^6\. )', prd, re.M | re.S)
        self.assertIn('Revised Gate 1 verdict, recorded', self.prose(prd))
        for text in (runbook, self.prose(cutover.group(0)), self.prose(order.group(0))):
            self.assertIn('revised Gate 1 verdict', text)
            self.assertIn('deferral', text)
            self.assertIn('older', text)

    def test_recovery_for_a_moving_main_does_not_require_updating_the_pr(self):
        # PR #219 review: only a PR push starts a new producer run. When only `main` moves, the
        # PR needs a re-run or its next push, and updating the branch is no longer required.
        prd = (ci.ROOT / 'docs/prds/prd_k1.md').read_text()
        table = self.prose(re.search(r'^### 6\.4 .*?(?=^### )', prd, re.M | re.S).group(0))
        runbook = self.prose((ci.ROOT / 'docs/sonar-ci.md').read_text())
        self.assertNotIn('(b) requires', table)
        self.assertNotIn('`main` moved before the scan | Skips with a notice | The newer run', table)
        # sonar-ci-moving-main: merges no longer stop a run, and a dispatched retry replaces the
        # manual re-run, so the table and the runbook say so.
        self.assertIn('`main` moved before the scan | A PR binds to the newest `main` if its merge base '
                      'is unchanged', table)
        self.assertIn('`retry` dispatches the workflow again, up to twice', table)
        self.assertNotIn("A PR's producer does not run again when only `main` moves", table)
        self.assertIn('three dispatched retries could not use a newer `main`', runbook)
        self.assertIn('The branch need not be updated', table)

    def test_tag_admission_is_withdrawn_at_the_end_of_each_checkpoint(self):
        # PR #404 review: a successful tagged checkpoint must not leave temporary tag admission
        # open while the later ordinary main and PR proofs are pending. The runtime cutoff does
        # not remove the Environment permission.
        runbook = self.prose((ci.ROOT / 'docs/sonar-publisher.md').read_text())
        self.assertNotIn('before successful return to main-only admission', runbook)
        self.assertIn('At the end of each tagged checkpoint, remove temporary tag admission and '
                      'independently confirm the full main-only policy.', runbook)
        self.assertIn('verify fresh automatic publication on main and a real ordinary PR before '
                      'declaring recovery complete', runbook)
        self.assertIn('independent complete main-only policy readback within five minutes', runbook)

    def test_producer_checks_out_nothing_and_only_names_the_revision(self):
        self.assertEqual(self.producer['name'], ['oc-sandbox sonar coverage'])
        self.assertEqual(stripped(self.producer['on']), [
            'pull_request:', 'branches: [main]', 'types: [opened, synchronize, reopened, edited]',
            'push:', 'branches: [main]',
        ])
        self.assertEqual(self.producer['permissions'], ['{}'])
        jobs = workflow_blocks(self.producer['jobs'], 2)
        self.assertEqual(list(jobs), ['record'])
        record = workflow_blocks(jobs['record'], 4)
        self.assertEqual(record['permissions'], ['{}'])
        self.assertNotIn('environment', record)
        for text in ('secrets.', 'actions/checkout', 'core_coverage', 'paths:'):
            self.assertNotIn(text, self.producer_text)
        for setting in ('name: sonar-request', 'retention-days: 1', 'if-no-files-found: error'):
            self.assertIn(setting, stripped(self.producer_text.splitlines()))

    def test_consumer_is_loaded_from_main_only_and_dormant_until_switched_on(self):
        self.assertEqual(self.consumer['name'], ['oc-sandbox sonar analysis'])
        self.assertEqual(stripped(self.consumer['on']), [
            'workflow_run:', 'workflows: [oc-sandbox sonar coverage]', 'types: [completed]',
            'workflow_dispatch:', 'inputs:',
            'producer_run:', 'description: A successful pull request run of oc-sandbox sonar coverage',
            'required: true', 'type: string',
            'attempt:', 'description: Retry number, set by the retry job', 'required: false',
            "default: '1'", 'type: string'])
        self.assertEqual(self.consumer['permissions'], ['{}'])
        self.assertIn('cancel-in-progress: false', stripped(self.consumer['concurrency']))
        gate = stripped(self.job('validate')['if'])
        self.assertEqual(gate, [
            '>-',
            "vars.SONAR_CI_ANALYSIS == 'on'",
            "&& (github.event_name == 'workflow_dispatch'",
            "|| github.event.workflow_run.conclusion == 'success'",
            "&& github.event.workflow_run.path == '.github/workflows/sonar-coverage.yml'",
            "&& (github.event.workflow_run.event == 'pull_request' || github.event.workflow_run.event == 'push'))",
        ])
        self.assertEqual(self.job('scan')['if'], [
            "${{ needs.validate.result == 'success' && needs.validate.outputs.skip != 'true' }}"])
        self.assertEqual(self.job('scan')['needs'], ['validate'])

    def test_only_the_scan_step_holds_the_token_and_only_scan_has_the_environment(self):
        self.assertEqual(list(self.consumer_jobs), ['validate', 'scan', 'retry'])
        self.assertNotIn('environment', self.job('validate'))
        self.assertNotIn('secrets.', '\n'.join(self.consumer_jobs['validate']))
        self.assertEqual(self.job('scan')['environment'], ['sonar-analysis'])
        self.assertEqual(self.consumer_text.count('secrets.'), 1)
        self.assertEqual(self.consumer_text.count('SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}'), 1)
        steps = '\n'.join(self.consumer_jobs['scan']).split('\n      - ')
        holders = [step for step in steps if 'secrets.' in step]
        self.assertEqual(len(holders), 1)
        self.assertIn('sonar_ci.py scan', holders[0])
        for name in ('validate', 'scan'):
            with self.subTest(job=name):
                self.assertEqual(stripped(self.job(name)['permissions']),
                                 ['actions: read', 'contents: read', 'pull-requests: read'])

    def test_retry_job_runs_no_repository_code_and_only_dispatches_this_workflow(self):
        # The retry job is the only one with actions: write. It reads no artifact and checks out
        # nothing, so no PR byte reaches it, and it stops after three tries.
        retry = self.job('retry')
        body = '\n'.join(self.consumer_jobs['retry'])
        self.assertEqual(stripped(retry['permissions']), ['actions: write', 'pull-requests: read'])
        self.assertEqual(stripped(retry['needs']), ['[validate, scan]'])
        self.assertNotIn('environment', retry)
        for forbidden in ('actions/checkout', 'download-artifact', 'upload-artifact', 'secrets.', 'trusted/',
                          'sonar_ci.py', 'pull_request.', 'head_branch', 'head_sha'):
            self.assertNotIn(forbidden, body)
        self.assertIn('GH_TOKEN: ${{ github.token }}', body)
        self.assertIn('exec gh workflow run sonar-analysis.yml --repo "$GITHUB_REPOSITORY" --ref main', body)
        self.assertIn('(( ATTEMPT >= 3 ))', body)
        self.assertIn('=~ ^[1-9][0-9]{0,19}$ && "$ATTEMPT" =~ ^[1-9]$ && "$PR" =~ ^[1-9][0-9]{0,9}$', body)
        self.assertIn('&& "$HEAD" =~ ^[0-9a-f]{40}$ ]]', body)
        # PR #233 review: no retry of a head that a push has replaced.
        self.assertIn('if [[ "$current" != "open $HEAD" ]]; then', body)
        self.assertLess(body.index('"open $HEAD"'), body.index('exec gh workflow run'))
        self.assertEqual(self.consumer_text.count('actions: write'), 1)
        self.assertIn("needs.scan.outputs.retry == 'true'", ' '.join(stripped(retry['if'])))

    def test_a_retry_has_its_own_group_and_reads_the_named_producer_run(self):
        group = ' '.join(stripped(self.consumer['concurrency']))
        self.assertIn("github.event_name == 'workflow_dispatch' && format('retry-{0}', inputs.producer_run)", group)
        self.assertIn("github.event.workflow_run.event == 'push' && 'main'", group)
        self.assertIn('run-id: ${{ inputs.producer_run || github.event.workflow_run.id }}',
                      '\n'.join(self.consumer_jobs['validate']))
        scan = '\n'.join(self.consumer_jobs['scan'])
        self.assertIn("if: ${{ steps.prepare.outputs.skip != 'true' && steps.verify.outputs.skip != 'true' }}", scan)
        # PR #233 review: a dispatched retry and a producer run never scan the same PR at once.
        self.assertEqual(stripped(self.job('scan')['concurrency']), [
            'group: sonar-analysis-scan-${{ needs.validate.outputs.target }}', 'cancel-in-progress: false'])
        self.assertIn('target: ${{ steps.validate.outputs.target }}', '\n'.join(self.consumer_jobs['validate']))

    def test_baseline_receipts_come_only_from_main_scan_runs(self):
        uploads = self.artifact_steps('upload')
        self.assertEqual(len(uploads), 2)
        by_name = {fields['name'][0]: (step, fields) for step, fields in uploads}
        self.assertEqual(set(by_name), {'sonar-baseline-${{ github.sha }}',
                                        'sonar-baseline-${{ steps.prepare.outputs.main }}'})
        for name, (_step, fields) in by_name.items():
            with self.subTest(artifact=name):
                self.assertEqual(fields['path'], ['${{ runner.temp }}/baseline-out/'])
                self.assertEqual(fields['retention-days'], ['90'])
                self.assertEqual(fields['if-no-files-found'], ['error'])
        downloads = self.artifact_steps('download')
        self.assertEqual(len(downloads), 3)
        evidence = [(step, fields) for step, fields in downloads
                    if fields['path'] == ['${{ runner.temp }}/baseline-validated']]
        self.assertEqual(len(evidence), 1)
        step, fields = evidence[0]
        self.assertEqual(fields, {
            'name': ['sonar-validated'], 'path': ['${{ runner.temp }}/baseline-validated'],
            'run-id': ['${{ steps.prepare.outputs.baseline-run }}'],
            'github-token': ['${{ github.token }}'],
        })
        from tools.ci import sonar_ci
        self.assertEqual(sonar_ci.BOOTSTRAP_TAG, 'sonar-ce-auth-bootstrap-20261225-6b8712d4')
        self.assertEqual(stripped(step['if']), [
            '>-', f"github.ref == 'refs/tags/{sonar_ci.BOOTSTRAP_TAG}'",
            "&& steps.prepare.outputs.skip != 'true' && steps.prepare.outputs.baseline-run != ''",
        ])
        baseline = [(step, fields) for step, fields in downloads
                    if fields['path'] == ['${{ runner.temp }}/baseline']]
        self.assertEqual(len(baseline), 1)
        self.assertEqual(baseline[0][1]['name'], ['sonar-baseline-${{ steps.prepare.outputs.main }}'])
        self.assertEqual(baseline[0][1]['run-id'], ['${{ steps.prepare.outputs.baseline-run }}'])
        self.assertNotIn('sonar-baseline', '\n'.join(self.consumer_jobs['validate']))

    def test_baseline_upload_depends_only_on_a_successful_main_scan(self):
        # Each upload uses default success(), preserves its own origin, and never overrides failures.
        by_name = {fields['name'][0]: step for step, fields in self.artifact_steps('upload')}
        self.assertEqual(set(by_name), {'sonar-baseline-${{ github.sha }}',
                                        'sonar-baseline-${{ steps.prepare.outputs.main }}'})
        self.assertEqual(by_name['sonar-baseline-${{ github.sha }}']['if'], [
            "${{ github.event.workflow_run.event == 'push' && steps.scan.outputs.baseline == 'written' }}"])
        from tools.ci import sonar_ci
        self.assertEqual(sonar_ci.BOOTSTRAP_TAG, 'sonar-ce-auth-bootstrap-20261225-6b8712d4')
        self.assertEqual(stripped(by_name['sonar-baseline-${{ steps.prepare.outputs.main }}']['if']), [
            '>-', f"github.ref == 'refs/tags/{sonar_ci.BOOTSTRAP_TAG}'",
            "&& steps.scan.outputs.baseline == 'written'",
        ])
        scan = '\n'.join(self.consumer_jobs['scan'])
        self.assertNotIn('continue-on-error', scan)
        self.assertNotIn('always()', scan)
        lookup = (ci.ROOT / 'tools/ci/sonar_ci.py').read_text()
        self.assertIn("&branch=main&head_sha={base}&per_page=100", lookup)
        self.assertIn("item.get('status') == 'completed'", lookup)
        self.assertIn("item['conclusion'] == 'success'", lookup)

    def test_no_untrusted_text_in_run_lines_and_no_privileged_triggers(self):
        for name, text in (('producer', self.producer_text), ('consumer', self.consumer_text)):
            with self.subTest(workflow=name):
                blocks = run_blocks(text)
                self.assertTrue(blocks)
                for block in blocks:
                    self.assertNotIn('${{', block)
                self.assertNotIn('pull_request_target', text)
                names = re.findall(r'^\s*name: (.*)$', text, re.MULTILINE)
                self.assertFalse([value for value in names if 'SonarCloud' in value])
                self.assertEqual(text.count('uses: actions/checkout@'), text.count('persist-credentials: false'))
                for action, comment in re.findall(r'uses: (\S+)(.*)', text):
                    self.assertRegex(action, r'^[\w./-]+@[0-9a-f]{40}$')
                    self.assertRegex(comment, r'^ # v\d+\.\d+\.\d+$')
        self.assertEqual(self.consumer_text.count(self.CHECKOUT), 2)
        self.assertNotIn('actions/checkout', self.producer_text)
        self.assertNotRegex(self.consumer_text, r'(?m)^\s+ref:')
        self.assertEqual(self.consumer_text.count('path: trusted'), 2)

    def test_a_package_test_directory_is_a_test_path_and_neither_a_source_nor_a_measured_file(self):
        settings = {}
        for line in (ci.ROOT / 'tools/ci/sonar-project.properties').read_text().splitlines():
            if line and not line.startswith('#'):
                key, _, value = line.partition('=')
                settings[key] = value
        for name in ('sonar.coverage.exclusions', 'sonar.exclusions'):
            patterns = [sonar_pattern(item) for item in settings[name].split(',')]
            for _, start, pattern in core_coverage.OWN_SUITES:
                with self.subTest(setting=name, directory=start):
                    # Sonar sees the directory's files, nested ones included, as excluded.
                    for path in (f'{start}/{pattern.replace("*", "x")}', f'{start}/helpers/support.py'):
                        self.assertTrue(any(item.fullmatch(path) for item in patterns), path)
                    self.assertFalse(core_coverage.within(f'{start}/helpers/support.py'))

    def test_the_native_registry_has_the_reviewed_sources_and_assets(self):
        from tools.ci import sonar_coverage, sonar_publish

        native = sonar_coverage.generic_paths()
        self.assertEqual(len(R5_NATIVE_SOURCES), 19)
        self.assertEqual(len(R5_REVIEWED_ASSETS), 7)
        self.assertEqual(native, R5_NATIVE_SOURCES if native else set())
        expected = R5_REVIEWED_ASSETS if native else set()
        digests = sonar_coverage.generic_asset_digests()
        self.assertEqual(set(digests), expected)
        self.assertCountEqual(sonar_publish.PUBLISHER_ASSETS, expected)
        self.assertEqual(sonar_coverage.checkout_generic_assets(ci.ROOT).digests, digests)

    def test_effective_coverage_scope_enforces_ownership_exclusion_and_suffixes(self):
        settings = {'sonar.exclusions': 'apps/dashboard/.claude/**',
                    'sonar.coverage.exclusions': 'docs/prds/spikes/i4f/**'}
        old_ordinary = 'docs/prds/spikes/i4f/ordinary-dual-provider/entry-discovery/ordinary-client'
        hidden = 'apps/dashboard/.claude/deep/Fixture.TsX'
        self.assertEqual(coverage_scope_errors({old_ordinary, hidden, R5_GO_SOURCE}, {R5_GO_SOURCE}, settings), [])
        self.assertEqual(coverage_scope_errors({hidden}, {hidden}, settings), [hidden])
        new_paths = {f'future/source.{suffix}' for suffix in (
            'PY', 'C', 'H', 'CC', 'CPP', 'GO', 'JS', 'MJS', 'CJS', 'JSX', 'TS', 'TSX', 'SVELTE',
        )}
        self.assertEqual(coverage_scope_errors(new_paths | {'oc-sandbox', 'notes.txt'}, set(), settings), sorted(new_paths))
        self.assertEqual(coverage_scope_errors(new_paths, new_paths, settings), [])

    @unittest.skipIf(MEASUREMENT_COPY, 'the coverage measurement runs on a copy of the tree without .git')
    def test_every_tracked_coverable_file_has_one_owner_or_is_effectively_excluded(self):
        from tools.ci import sonar_coverage

        settings = {}
        for line in (ci.ROOT / 'tools/ci/sonar-project.properties').read_text().splitlines():
            if line and not line.startswith('#'):
                key, _, value = line.partition('=')
                settings[key] = value
        result = subprocess.run(['git', 'ls-files', '-z'], cwd=ci.ROOT, check=True, capture_output=True)
        tracked = set(result.stdout.decode().split('\0')[:-1])
        self.assertGreater(len(tracked), 100)
        required, empty = core_coverage.measured_files(ci.ROOT)
        native = sonar_coverage.generic_paths()
        self.assertIn('oc_claude/text_turn.py', required)
        self.assertFalse(required & empty)
        self.assertFalse((required | empty) & native)
        owners = required | empty | native
        self.assertLessEqual(native, tracked)
        self.assertEqual(coverage_scope_errors(tracked, owners, settings), [])

        auto = (ci.ROOT / '.sonarcloud.properties').read_text()
        for key in ('sonar.sources', 'sonar.tests', 'sonar.exclusions', 'sonar.cpd.exclusions',
                    'sonar.python.version'):
            with self.subTest(key=key):
                self.assertIn(f'{key}={settings[key]}', auto.splitlines())


class PortableTests(unittest.TestCase):
    def test_inventory_order_and_separate_clean_environments(self):
        inherited = dict.fromkeys((
            'HOME', 'TMPDIR', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_DIRS', 'PATH',
            'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_COUNT', 'GIT_TERMINAL_PROMPT',
            'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_SYSTEM',
            'GIT_DIR', 'GIT_INDEX_FILE', 'GIT_EXEC_PATH', 'GIT_TEMPLATE_DIR', 'GIT_SSH_COMMAND',
            'GIT_ASKPASS', 'SSH_ASKPASS', 'SSH_AUTH_SOCK', 'DBUS_SESSION_BUS_ADDRESS', 'WAYLAND_DISPLAY',
            'GITHUB_TOKEN', 'GITHUB_ENV', 'CONTAINER_HOST', 'CONTAINER_ID', 'DOCKER_HOST',
            'OC_TEST_SCRIPT', 'OC_TEST_LOCK_HELPER', 'OC_TEST_NO_PODMAN', 'OC_TEST_CLAUDE_CGROUP',
            'BASH_ENV', 'PYTHONPATH',
        ), '/host/authority')
        expected = [
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_controller_core.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_orchestrator_text.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_orchestrator_module_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_account_binding.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_auth_offer.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_connect.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_case_custody.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_enrollment.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_load_projection.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_enrollment_session.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_metadata_destination.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_metadata_ingress.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_metadata_workflow.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_artifacts.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_cli_verifier.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_browser.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_enrollment_acp.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_offline_acp.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_namespace.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_peer.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_proxy.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_service.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_native_transport.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_oauth_exchange.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_module_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_registration.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_text_adapter.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_text_relay.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'docs/prds/spikes/i4c/native-holder',
             '-p', 'test_evidence.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'docs/prds/spikes/i4c/native-holder',
             '-p', 'test_owner.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'docs/prds/spikes/m/ui-contract/harness',
             '-p', 'test_generated.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'bridge_merge_core.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests',
             '-p', 'test_bridge_unit_and_setup_lock.py'),
            ('python3', '-B', 'tests/setup-lifecycle.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests',
             '-p', 'test_launch_recovery_and_opencode_run.py'),
            ('python3', '-B', 'tests/host_state_leaves.py'),
            ('bash', 'tests/worktrees.sh'),
            ('python3', '-B', 'tests/worktree_review_regressions.py'),
            ('python3', '-B', 'tests/worktree_state_regressions.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_opencode_supervisor.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_opencode_update.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_opencode_launch_smoke.py'),
            ('bash', 'tests/postgres-host.sh'),
            ('python3', '-B', 'tests/parallel-isolated-test.py'),
            ('python3', '-B', 'tests/parallel-isolated.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_bridge_script.py'),
            ('bash', 'tests/security.sh'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_ci.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_ci_supervisor.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_ci_toolchain.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_ci_module_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_sonar_publisher.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_sonar_ci.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_cli.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_cli_launcher.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_root_entry_points.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_proof_harness.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_connection.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_connection_job.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_connection_transport.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_exposure.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_scoped_exposure.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_live.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_recovery.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_profile_backend.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_profiles.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_worker.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_managed_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_canary_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_session_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_connection_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_admission_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_owner_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_provider_contracts.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_provider_config.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_provider_profile_sets.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_provider_catalog.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_exposure_accounting.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_ordinary_discovery_reader.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_relay_launch_identity.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_relay_launch_observation.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_prepared_provider_route.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_mixed_provider_launch.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_picker_fixture.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s',
             'docs/prds/spikes/i4f/claude-picker/source-archive', '-p', 'test_*.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_google_picker_fixture.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_standing_approval.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_standing_policy.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_session_leases.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_session_protocol.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_session_broker.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_session_admission.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_launcher_seccomp.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_named_text_protocol.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_text_turn.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_named_text_launcher.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_text_fixture.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_native_holder.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_offline_upstream.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_t2c_multi_provider_e2e.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_t2c_egress_bridge.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_claude_t2c_profiles_and_cli.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_canary.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_openai_shell_e2e_harness.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests',
             '-p', 'test_interactive_sandbox_e2e_offline.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_remote_vm_harness.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_musl_intake.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_split_package.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_held_musl_records.py'),
            ('python3', '-IB', '-m', 'unittest', 'discover',
             '-s', 'tests/e2e', '-p', 'test_marker_effect_preflight.py'),
            ('python3', '-IB', 'tests/e2e/test_stock_worker_tools_guards.py'),
            ('python3', '-IB', 'tests/e2e/test_stock_worker_tools_turns.py'),
            ('python3', '-B', '-m', 'unittest', 'discover',
             '-s', 'docs/prds/spikes/i4f/public-text-admission', '-p', 'test_release_*.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_reconcile_phase.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_reconcile_first_reply.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_observer_adapter.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_stock_role_frame.py'),
            ('python3', '-B', 'docs/prds/spikes/i4f/stock-text-envelope/check_split_export_proof.py'),
            ('python3', '-B', '-m', 'unittest', 'discover',
             '-s', 'docs/prds/spikes/i4f/ordinary-dual-provider', '-p', 'test_two_turn_lifecycle.py'),
            ('python3', '-B', '-m', 'unittest', 'discover',
             '-s', 'docs/prds/spikes/i4f/ordinary-dual-provider', '-p', 'test_fake_pair_controller.py'),
            ('python3', '-B', '-m', 'unittest', 'discover',
             '-s', 'docs/prds/spikes/i4f/ordinary-dual-provider', '-p', 'test_attempt_closure.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_supply_chain_pins.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_module_edges.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_schema_plan.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_store.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_staging.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_engine.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_restart.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_builtin_pipeline.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_probe.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_inbox.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_wave1c.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_controller_adapter.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_supervision_schema.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_supervision_policy.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_supervision_throttler.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_workflow_supervision_runtime.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_egress_policy.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_egress_host_view.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_egress_relay.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_egress_seccomp_launcher.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_lockcmp.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_host_tools.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_nss_trust.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_net.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_oc_dns.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_remote_ssh.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_remote_bundle_preflight.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_remote_worker.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_remote_transfer.py'),
            ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_remote_session.py'),
        ]
        seen = []
        roots = set()

        def audit(command, env, timeout, supervisor, *, scratch):
            seen.append(command)
            root = Path(scratch)
            self.assertNotIn(root, roots)
            roots.add(root)
            self.assertGreater(timeout, 0)
            for directory in (root, *(Path(env[key]) for key in ci.SCRATCH_DIRS)):
                self.assertTrue(directory.is_relative_to(root))
                self.assertTrue(directory.is_dir())
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            expected_env = {
                **{key: str(root / subdir) for key, subdir in ci.SCRATCH_DIRS.items()},
                'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1',
                'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                'GIT_CONFIG_COUNT': '0', 'GIT_TERMINAL_PROMPT': '0',
            }
            if command == ('bash', 'tests/security.sh'):
                expected_env['OC_TEST_NO_PODMAN'] = '1'
            self.assertEqual(env, expected_env)
            probe = (sys.executable, '-B', '-c', 'import json, os; print(json.dumps(dict(os.environ)))')
            observed = subprocess.check_output(probe, env=env, text=True, timeout=3)
            self.assertEqual(json.loads(observed), expected_env)
            return 'Ran 1 test in 0.001s\n'

        with patch.dict(os.environ, inherited, clear=True), patch.object(ci, 'run', side_effect=audit):
            with redirect_stdout(io.StringIO()) as stdout:
                ci.tests(Supervisor())
        self.assertEqual(seen, expected)
        self.assertTrue(all(not root.exists() for root in roots))
        self.assertEqual([line for line in stdout.getvalue().splitlines() if line.startswith('SKIP')], [
            'SKIP real Podman security checks (portable profile has no configured isolated fixture)',
            'SKIP real Postgres acceptance (portable profile has no configured isolated fixture)',
            'SKIP SELinux/Wayland acceptance (portable profile has no configured isolated fixture)',
            'SKIP remote acceptance (unavailable in the portable profile)',
        ])

    def test_zero_or_missing_test_count_stops_before_next_suite(self):
        for output in ('Ran 0 tests in 0.000s\n\nOK\n', 'OK\n'):
            with self.subTest(output=output), redirect_stdout(io.StringIO()), \
                    patch.object(ci, 'run', return_value=output) as stub:
                with self.assertRaisesRegex(ci.CheckError, 'Controller core.*positive unittest count'):
                    ci.tests(Supervisor())
                self.assertEqual(stub.call_count, 1)

    def test_missing_suite_fails_before_execution(self):
        with tempfile.TemporaryDirectory() as empty, patch.object(ci, 'ROOT', Path(empty)), \
                patch.object(ci, 'run') as stub:
            with self.assertRaisesRegex(ci.CheckError, 'Missing required file tests/test_controller_core.py'):
                ci.tests(Supervisor())
            stub.assert_not_called()

    def test_suite_failure_stops_before_next_suite(self):
        with redirect_stdout(io.StringIO()), \
                patch.object(ci, 'run', side_effect=ci.CheckError('broken suite')) as stub:
            with self.assertRaisesRegex(ci.CheckError, 'broken suite'):
                ci.tests(Supervisor())
            self.assertEqual(stub.call_count, 1)

    def test_first_interrupt_stays_latched_between_suites(self):
        supervisor = Supervisor()

        def finish(command, env, timeout, owner, *, scratch):
            owner.latch(signal.SIGTERM, None)
            owner.latch(signal.SIGINT, None)
            return 'Ran 1 test in 0.001s\n'

        with redirect_stdout(io.StringIO()), patch.object(ci, 'run', side_effect=finish) as stub:
            with self.assertRaisesRegex(ci.CheckError, 'Interrupted by SIGTERM') as failure:
                ci.tests(supervisor)
        self.assertEqual(failure.exception.status, 143)
        self.assertEqual(stub.call_count, 1)
        self.assertFalse(stub.call_args.kwargs['scratch'].exists())

    def test_interruption_latched_during_supervisor_teardown(self):
        prctl = lifecycle.prctl
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=sig.name):
                sets = 0

                def interrupt_on_restore(operation, argument):
                    nonlocal sets
                    prctl(operation, argument)
                    if operation == lifecycle.PR_SET_CHILD_SUBREAPER:
                        sets += 1
                        if sets == 2:
                            signal.getsignal(sig)(sig, None)

                with patch.object(lifecycle, 'prctl', side_effect=interrupt_on_restore), \
                        patch.object(ci, 'tests') as phase, patch.object(sys, 'argv', ['ci', 'tests']), \
                        redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(ci.main(), 128 + sig)
                phase.assert_called_once()
                self.assertIn(f'Interrupted by {sig.name}', stderr.getvalue())

    def test_scratch_cleanup_error_preserves_original_base_exception(self):
        failure = KeyboardInterrupt('original portable test failure')
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent) / 'scratch'
            root.mkdir(mode=0o700)
            with patch.object(ci.tempfile, 'mkdtemp', return_value=str(root)), \
                    patch.object(ci, 'remove_scratch', side_effect=AssertionError('cleanup failed')) as cleanup, \
                    self.assertRaises(KeyboardInterrupt) as caught:
                with ci.suite_scratch(Supervisor()):
                    raise failure
        cleanup.assert_called_once()
        self.assertIs(caught.exception, failure)
        self.assertEqual(failure.__notes__, ['cleanup failed'])

    def test_supervisor_output_read_is_bounded(self):
        def finish(_command, *, cwd, env, log, timeout):
            log.write(b'ABCDEFGHIJ')
            return 0

        supervisor = Supervisor()
        with patch.object(supervisor, 'execute', side_effect=finish), patch.object(ci, 'MAX_LOG_BYTES', 5), \
                ci.suite_scratch(supervisor) as scratch, redirect_stdout(io.StringIO()) as stdout:
            with self.assertRaisesRegex(ci.CheckError, 'exceeded the 5-byte log limit'):
                ci.run(('fixture',), {}, 3, supervisor, scratch=scratch)
        self.assertEqual(stdout.getvalue(), 'ABCDE')


class _FakeProc:
    def __init__(self, pid, polls):
        self.pid = pid
        self._polls = list(polls)
        self.returncode = None

    def poll(self):
        if self.returncode is None and self._polls:
            value = self._polls.pop(0)
            if value is not None:
                self.returncode = value
        return self.returncode


class ParallelTests(unittest.TestCase):
    def _pipe_worker(self, index, suite, proc, payload=b'', *, close_write=True, deadline=10_000.0):
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        if payload:
            os.write(write_fd, payload)
        if close_write:
            os.close(write_fd)
            write_fd = None
        worker = ci.ActiveWorker(index, suite, proc, read_fd, bytearray(), deadline)
        self.addCleanup(worker.close_pipe)
        if write_fd is not None:
            self.addCleanup(lambda fd=write_fd: os.close(fd) if _fd_open(fd) else None)
        return worker, write_fd

    def test_cli_arguments_and_jobs_range_guards(self):
        with patch.object(ci.os, 'cpu_count', return_value=16):
            self.assertEqual(ci.default_jobs(), 4)
            auto_args = ci.parse_args(['tests', '--jobs', 'auto'])
            self.assertEqual((auto_args.phase, auto_args.jobs, auto_args.suite), ('tests', 4, None))
        with patch.object(ci.os, 'cpu_count', return_value=None):
            self.assertEqual(ci.default_jobs(), 2)
        default_args = ci.parse_args(['tests'])
        self.assertEqual((default_args.phase, default_args.jobs, default_args.suite), ('tests', 1, None))
        explicit_args = ci.parse_args(['tests', '--jobs', '3'])
        self.assertEqual(explicit_args.jobs, 3)
        suite_args = ci.parse_args(['tests', '--suite', '0'])
        self.assertEqual((suite_args.phase, suite_args.jobs, suite_args.suite), ('tests', None, 0))
        quality_args = ci.parse_args(['quality'])
        self.assertEqual((quality_args.phase, quality_args.jobs, quality_args.suite), ('quality', None, None))
        inv_args = ci.parse_args(['invariants'])
        self.assertEqual((inv_args.phase, inv_args.jobs, inv_args.suite), ('invariants', None, None))
        bad_argvs = (
            ['tests', '--jobs', 'nope'], ['tests', '--jobs', '0'], ['tests', '--jobs', str(ci.MAX_WORKERS + 1)],
            ['tests', '--suite', 'nope'], ['tests', '--suite', '-1'], ['tests', '--suite', str(len(ci.SUITES))],
            ['quality', '--jobs', '2'], ['quality', '--suite', '0'],
            ['invariants', '--jobs', '2'], ['invariants', '--suite', '0'],
            ['tests', '--suite', '0', '--jobs', '2'],
        )
        for argv in bad_argvs:
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exited:
                    ci.parse_args(argv)
                self.assertEqual(exited.exception.code, 2)
        for bad_jobs in (0, ci.MAX_WORKERS + 1):
            with self.subTest(jobs=bad_jobs), self.assertRaisesRegex(ci.CheckError, 'Invalid worker count'):
                ci.tests(Supervisor(), jobs=bad_jobs)

    def test_main_dispatches_quality_single_suite_and_parallel_tests(self):
        with patch.object(sys, 'argv', ['ci', 'quality']), patch.object(ci, 'quality') as quality_fn, \
                patch.object(ci, 'run_supervised', side_effect=lambda fn: (fn(Supervisor()), 0)[1]):
            self.assertEqual(ci.main(), 0)
            quality_fn.assert_called_once()
        with patch.object(sys, 'argv', ['ci', 'invariants']), patch.object(ci, 'invariants') as inv_fn, \
                patch.object(ci, 'run_supervised', side_effect=lambda fn: (fn(Supervisor()), 0)[1]):
            self.assertEqual(ci.main(), 0)
            inv_fn.assert_called_once()
        with patch.object(sys, 'argv', ['ci', 'tests', '--suite', '0']), \
                patch.object(ci, 'single_suite') as single_fn, \
                patch.object(ci, 'run_supervised', side_effect=lambda fn: (fn(Supervisor()), 0)[1]):
            self.assertEqual(ci.main(), 0)
            self.assertEqual(single_fn.call_args.args[1], 0)
        with patch.object(sys, 'argv', ['ci', 'tests', '--jobs', '2']), \
                patch.object(ci, 'tests') as tests_fn, \
                patch.object(ci, 'run_supervised', side_effect=lambda fn: (fn(Supervisor()), 0)[1]):
            self.assertEqual(ci.main(), 0)
            self.assertEqual(tests_fn.call_args.kwargs, {'jobs': 2})

    def test_invariants_phase_and_timing_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / 'summary.md'
            entries = [('Fast suite', 'tests/a.py', 0.5), ('Slow suite', 'tests/b.py', 3.25)]
            with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}, clear=False), \
                    redirect_stdout(io.StringIO()) as out:
                ci.write_timing_summary('Portable test suites', entries, 4.0, jobs=2)
            self.assertIn('TIMING total 4.00s (2 suites): Slow suite=3.25s, Fast suite=0.50s', out.getvalue())
            body = summary.read_text(encoding='utf-8')
            self.assertIn('### Portable test suites (4.00s, jobs=2)', body)
            self.assertLess(body.index('Slow suite'), body.index('Fast suite'))

            symlink = Path(tmp) / 'link.md'
            symlink.symlink_to(summary)
            with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(symlink)}, clear=False), \
                    redirect_stdout(io.StringIO()):
                with self.assertRaises(OSError):
                    ci.write_timing_summary('Portable test suites', entries, 1.0)

            fifo = Path(tmp) / 'summary.fifo'
            os.mkfifo(fifo)
            fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            try:
                with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(fifo)}, clear=False), \
                        redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(ci.CheckError, 'not a regular file'):
                        ci.write_timing_summary('Portable test suites', entries, 1.0)
            finally:
                os.close(fd)

            with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}, clear=False), \
                    redirect_stdout(io.StringIO()):
                ci.write_timing_summary('Repository-wide invariants', [('Inv', 'tests/test_ci.py', 1.2)], 1.2)
            self.assertIn('### Repository-wide invariants (1.20s)', summary.read_text(encoding='utf-8'))

            with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': ''}, clear=False), \
                    redirect_stdout(io.StringIO()) as out_no_file:
                ci.write_timing_summary('Repository-wide invariants', [('Inv', 'tests/test_ci.py', 1.2)], 1.2)
            self.assertIn('TIMING total 1.20s (1 suites): Inv=1.20s', out_no_file.getvalue())

        expected_ran = f'Ran {len(ci.INVARIANT_TESTS)} tests in 0.12s\nOK\n'
        with patch.object(ci, 'require_tools'), patch.object(ci, 'run', return_value=expected_ran) as run_fn, \
                patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': ''}, clear=False), \
                redirect_stdout(io.StringIO()) as out_inv:
            ci.invariants(Supervisor())
        self.assertEqual(run_fn.call_args.args[0], ('python3', '-B', '-m', 'unittest', *ci.INVARIANT_TESTS))
        self.assertIn('TIMING total', out_inv.getvalue())

        for bad_output in ('', 'Ran 1 test in 0.01s\nOK\n'):
            with patch.object(ci, 'require_tools'), patch.object(ci, 'run', return_value=bad_output):
                with self.assertRaisesRegex(ci.CheckError, 'Invariants expected'):
                    ci.invariants(Supervisor())

    def test_single_suite_and_dispatch_order_and_serial_marker(self):
        relay = [suite for suite in ci.SUITES if suite.path == 'tests/test_google_text_relay.py']
        self.assertEqual(len(relay), 1)
        self.assertTrue(relay[0].serial)
        parallel_indices = [index for index, suite in enumerate(ci.SUITES) if not suite.serial]
        order = ci.dispatch_order(parallel_indices)
        self.assertTrue(ci.SUITES[order[0]].stub_security)
        self.assertEqual(sorted(order), parallel_indices)
        with patch.object(ci, 'run_suites') as run_batch:
            ci.single_suite(Supervisor(), 0)
        run_batch.assert_called_once()
        self.assertEqual(run_batch.call_args.args[0], (ci.SUITES[0],))

    def test_spawn_worker_environment_and_pipe_cleanup(self):
        supervisor = Supervisor()
        created = []
        real_pipe = os.pipe

        def track_pipe():
            pair = real_pipe()
            created.append(pair)
            return pair

        with patch.object(ci.os, 'pipe', side_effect=track_pipe), \
                patch.object(ci.subprocess, 'Popen', return_value=_FakeProc(900, [0])) as popen:
            worker = ci.spawn_worker('/usr/bin/python3', '/repo/run.py', 0, ci.worker_environment(), supervisor)
            self.addCleanup(worker.close_pipe)
        self.assertFalse(supervisor.drained)
        read_fd, write_fd = created[0]
        self.assertEqual(worker.pipe_fd, read_fd)
        self.assertFalse(_fd_open(write_fd))
        self.assertTrue(_fd_open(read_fd))
        self.assertEqual(popen.call_args.args[0], ('/usr/bin/python3', '-B', '/repo/run.py', 'tests', '--suite', '0'))
        self.assertEqual(popen.call_args.kwargs['cwd'], ci.ROOT)
        self.assertEqual(popen.call_args.kwargs['env'],
                         {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'})
        self.assertIs(popen.call_args.kwargs['start_new_session'], True)
        self.assertEqual(popen.call_args.kwargs['stdin'], subprocess.DEVNULL)
        worker.close_pipe()
        worker.close_pipe()
        self.assertFalse(_fd_open(read_fd))

        with patch.object(ci.os, 'pipe', side_effect=track_pipe), \
                patch.object(ci.subprocess, 'Popen', side_effect=OSError('spawn failed')):
            with self.assertRaisesRegex(OSError, 'spawn failed'):
                ci.spawn_worker('/usr/bin/python3', '/repo/run.py', 0, ci.worker_environment(), Supervisor())
        failed_read, failed_write = created[1]
        self.assertFalse(_fd_open(failed_read))
        self.assertFalse(_fd_open(failed_write))

    def test_drain_worker_pipe_limits_and_budgets(self):
        suite_a = ci.Suite('Suite A', 'a.py', ('true',))
        suite_b = ci.Suite('Suite B', 'b.py', ('true',))

        # Live worker exceeding per-worker limit closes pipe immediately and fails closed.
        with patch.object(ci, 'WORKER_LOG_LIMIT', 5), patch.object(ci, 'TOTAL_LOG_BUDGET', 100):
            worker, write_fd = self._pipe_worker(0, suite_a, _FakeProc(10, [None]), b'123456', close_write=False)
            added, code, failure = ci.check_active_worker(worker, 0.0, 50)
            self.assertEqual((added, code), (6, None))
            self.assertIsNone(worker.pipe_fd)
            self.assertIn('exceeded the 5-byte limit', failure.message)
            os.close(write_fd)

        # Fast-exiting code == 0 burst worker exceeding per-worker limit fails immediately without queueing.
        with patch.object(ci, 'WORKER_LOG_LIMIT', 5), patch.object(ci, 'TOTAL_LOG_BUDGET', 100):
            worker, _ = self._pipe_worker(0, suite_a, _FakeProc(11, [0]), b'123456')
            active, completed = {0: worker}, {}
            failure, total = ci.poll_active_workers(active, completed, 0)
            self.assertEqual((total, active, completed), (6, {}, {}))
            self.assertIn('exceeded the 5-byte limit', failure.message)

        # Two active workers hitting aggregate TOTAL_LOG_BUDGET: first trips added >= max_extra,
        # second hits limit <= 0 in the same poll loop without over-reading.
        with patch.object(ci, 'WORKER_LOG_LIMIT', 50), patch.object(ci, 'TOTAL_LOG_BUDGET', 8):
            w0, _ = self._pipe_worker(0, suite_a, _FakeProc(12, [None]), b'AAAAAAAAA')
            w1, _ = self._pipe_worker(1, suite_b, _FakeProc(13, [None]), b'BBBB')
            active, completed = {0: w0, 1: w1}, {}
            failure, total = ci.poll_active_workers(active, completed, 0)
            self.assertEqual(total, 9)
            self.assertEqual(len(w1.output), 0)
            self.assertIn('exceeded the 8-byte total budget', failure.message)

        # BlockingIOError on an open empty pipe, EOF once closed, and no-op when already closed.
        empty, empty_write = self._pipe_worker(0, suite_a, _FakeProc(14, [None]), b'', close_write=False)
        self.assertEqual(ci.drain_worker_pipe(empty, 100), (0, False, False))
        os.close(empty_write)
        self.assertEqual(ci.drain_worker_pipe(empty, 100), (0, False, False))
        self.assertIsNone(empty.pipe_fd)
        self.assertEqual(ci.drain_worker_pipe(empty, 100), (0, False, False))

    def test_timeout_negative_signal_and_lowest_index_selection(self):
        self.assertEqual((ci.exit_status(7), ci.exit_status(-9)), (7, 137))
        s0 = ci.Suite('Slow', 'a.py', ('true',))
        s1 = ci.Suite('Killed', 'b.py', ('true',))
        s2 = ci.Suite('Failed', 'c.py', ('true',))
        w0, _ = self._pipe_worker(0, s0, _FakeProc(20, [None]), b'working', deadline=5.0)
        w1, _ = self._pipe_worker(1, s1, _FakeProc(21, [-9]), b'boom')
        w2, _ = self._pipe_worker(2, s2, _FakeProc(22, [7]), b'err')
        active, completed = {0: w0, 1: w1, 2: w2}, {}
        with patch.object(ci.time, 'monotonic', return_value=10.0):
            failure, _total = ci.poll_active_workers(active, completed, 0)
        self.assertEqual((failure.index, failure.status), (0, 124))
        self.assertIn('timed out for Slow', failure.message)
        w0.close_pipe()

        # Negative signal maps to 128 - code and beats higher-index failure.
        w1b, _ = self._pipe_worker(1, s1, _FakeProc(23, [-9]), b'boom')
        w2b, _ = self._pipe_worker(2, s2, _FakeProc(24, [7]), b'err')
        failure2, _ = ci.poll_active_workers({1: w1b, 2: w2b}, {}, 0)
        self.assertEqual((failure2.index, failure2.status), (1, 137))

    def test_primary_failure_preserved_when_reporting_raises_oserror(self):
        for status, msg in ((124, 'Worker timed out'), (143, 'Interrupted'), (7, 'Suite failed')):
            with self.subTest(status=status):
                exc = ci.CheckError(msg, status=status)
                completed = {0: bytearray(b'ok0')}
                failure = ci.WorkerFailure(1, bytearray(b'fail1'), msg, status)
                with patch('builtins.print', side_effect=OSError('broken pipe')):
                    ci.flush_pending_on_failure(completed, [0, 1, 2], 0, failure, exc)
                self.assertEqual(exc.status, status)
                self.assertEqual(len(exc.__notes__), 2)
                self.assertTrue(all('Failure log could not be reported: broken pipe' in note for note in exc.__notes__))

        exc2 = ci.CheckError('boom', status=3)
        completed2 = {0: bytearray(b'first\n')}
        failure2 = ci.WorkerFailure(2, bytearray(b'third\n'), 'boom', 3)
        with redirect_stdout(io.StringIO()) as out:
            ci.flush_pending_on_failure(completed2, [0, 1, 2], 0, failure2, exc2)
        self.assertEqual(out.getvalue(), 'first\nthird\n')

    def test_confirm_drained_stop_workers_and_wait_for_workers(self):
        # confirm_drained loops on REAP_PENDING, succeeds on DRAINED, fails on LIVE.
        sup = Supervisor()
        with patch.object(sup, 'reap', side_effect=[ci.Children.REAP_PENDING, ci.Children.DRAINED]):
            ci.confirm_drained(sup)
        with patch.object(sup, 'reap', return_value=ci.Children.LIVE), \
                self.assertRaisesRegex(ci.CheckError, 'exited with live children'):
            ci.confirm_drained(sup)

        # wait_for_workers skips waiting when empty or an idle slot can refill, uses select.poll when
        # pipe_fd is open, and time.sleep when all pipe_fds are closed.
        suite = ci.Suite('S', 's.py', ('true',))
        w_open, _ = self._pipe_worker(0, suite, _FakeProc(30, [None]), b'x')
        w_closed = ci.ActiveWorker(1, suite, _FakeProc(31, [None]), None, bytearray(), 100.0)
        with patch.object(ci.time, 'sleep') as sleep_fn, patch.object(ci.select, 'poll') as poll_cls:
            ci.wait_for_workers({}, [], 2)
            ci.wait_for_workers({0: w_open}, [1], 2)
            poll_cls.assert_not_called()
            sleep_fn.assert_not_called()
        with patch.object(ci.time, 'sleep') as sleep_fn:
            ci.wait_for_workers({0: w_open, 1: w_closed}, [], 2)
            sleep_fn.assert_not_called()
            ci.wait_for_workers({1: w_closed}, [], 1)
            sleep_fn.assert_called_once_with(ci.WORKER_POLL_INTERVAL)

        # stop_workers is idempotent when empty and drained, and breaks without sleeping
        # when every active worker exits promptly on first poll.
        idle = Supervisor()
        with patch.object(idle, 'drain') as drain_fn:
            ci.stop_workers({}, idle)
            drain_fn.assert_not_called()

        sup_fast = Supervisor()
        sup_fast.drained = False
        w_fast, _ = self._pipe_worker(0, suite, _FakeProc(39, [0]), b'')
        with patch.object(ci.time, 'sleep') as fast_sleep, \
                patch.object(sup_fast, 'drain', side_effect=lambda _p: setattr(sup_fast, 'drained', True)):
            ci.stop_workers({0: w_fast}, sup_fast)
        fast_sleep.assert_not_called()

        # stop_workers pops exited workers, SIGTERMs live ones once, drains, and syncs unpolled Popen handles.
        sup2 = Supervisor()
        sup2.drained = False
        w_exited, _ = self._pipe_worker(0, suite, _FakeProc(40, [0]), b'')
        w_stubborn, _ = self._pipe_worker(1, suite, _FakeProc(41, [None, None, None]), b'')
        w_already = ci.ActiveWorker(2, suite, _FakeProc(42, []), None, bytearray(), 100.0)
        w_already.proc.returncode = 0
        clock = iter([0.0, 0.0, 0.01, 5.0])
        active = {0: w_exited, 1: w_stubborn}

        def finish_drain(_proc):
            sup2.drained = True

        with patch.object(ci.time, 'monotonic', side_effect=lambda: next(clock, 5.0)), \
                patch.object(ci.time, 'sleep'), \
                patch.object(ci, 'signal_child', return_value=True) as sig_fn, \
                patch.object(sup2, 'drain', side_effect=finish_drain):
            ci.stop_workers(active, sup2)
        sig_fn.assert_called_once_with(41, signal.SIGTERM)
        self.assertEqual(active, {})
        self.assertEqual(w_stubborn.proc.returncode, -signal.SIGKILL)
        self.assertIsNone(w_stubborn.pipe_fd)

        # _finalize_stopped_workers preserves already-set returncode and handles drained=False.
        keep = {0: w_already}
        ci._finalize_stopped_workers(keep, False)
        self.assertEqual(keep, {0: w_already})
        ci._finalize_stopped_workers(keep, True)
        self.assertEqual(w_already.proc.returncode, 0)
        self.assertEqual(keep, {})

    def test_parallel_cleanup_attaches_note_when_stop_workers_fails(self):
        suite = ci.Suite('Broken', 'tests/test_ci.py', ('true',))
        sup = Supervisor()
        w_fail, _ = self._pipe_worker(0, suite, _FakeProc(50, [2]), b'bad\n')
        with patch.object(ci, 'SUITES', (suite,)), \
                patch.object(ci, 'spawn_worker', return_value=w_fail), \
                patch.object(ci, 'stop_workers', side_effect=ci.CheckError('drain failed')), \
                redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(ci.CheckError) as caught:
                ci.tests(sup, jobs=2)
        self.assertEqual(caught.exception.status, 2)
        self.assertIn('Worker cleanup could not be verified: drain failed', caught.exception.__notes__[0])
        self.assertEqual(out.getvalue(), 'bad\n')

    def test_parallel_interrupt_cleans_up_without_flushing_failure_output(self):
        suite = ci.Suite('S', 'tests/test_ci.py', ('true',))
        sup = Supervisor()
        sup.latch(signal.SIGTERM, None)
        with patch.object(ci, 'SUITES', (suite,)), patch.object(ci, 'stop_workers') as stop_fn, \
                patch.object(ci, 'flush_pending_on_failure') as flush_fn:
            with self.assertRaisesRegex(ci.CheckError, 'Interrupted by SIGTERM') as caught:
                ci.run_parallel_tests(sup, 2)
        self.assertEqual(caught.exception.status, 143)
        stop_fn.assert_called_once()
        flush_fn.assert_not_called()

    def test_parallel_e2e_ordering_serial_tail_and_leaked_grandchild_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 's0.py').write_text('import time; time.sleep(0.15); print("OUT-0")\n')
            (root / 's1.py').write_text('print("OUT-1")\n')
            (root / 's2.py').write_text('print("OUT-SERIAL")\n')
            suites = (
                ci.Suite('First', 's0.py', (sys.executable, '-B', str(root / 's0.py'))),
                ci.Suite('Second', 's1.py', (sys.executable, '-B', str(root / 's1.py'))),
                ci.Suite('Serial', 's2.py', (sys.executable, '-B', str(root / 's2.py')), serial=True),
            )

            def fake_spawn(python, _script, index, env, supervisor):
                suite = suites[index]
                read_fd, write_fd = os.pipe()
                os.set_blocking(read_fd, False)
                supervisor.drained = False
                try:
                    proc = subprocess.Popen(
                        suite.command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                        stdout=write_fd, stderr=subprocess.STDOUT, start_new_session=True,
                    )
                finally:
                    os.close(write_fd)
                return ci.ActiveWorker(index, suite, proc, read_fd, bytearray(), ci.time.monotonic() + 10)

            with patch.object(ci, 'ROOT', root), patch.object(ci, 'SUITES', suites), \
                    patch.object(ci, 'spawn_worker', side_effect=fake_spawn), \
                    lifecycle.supervise() as sup, redirect_stdout(io.StringIO()) as out:
                ci.tests(sup, jobs=2)
            text = out.getvalue()
            self.assertLess(text.index('OUT-0'), text.index('OUT-1'))
            self.assertLess(text.index('OUT-1'), text.index('OUT-SERIAL'))
            self.assertIn('SKIP real Podman security checks', text)

            # Real leaked grandchild keeping write_fd open after worker exits 0 does not hang
            # check_active_worker and is caught and drained fail-closed by confirm_drained.
            (root / 'leak.py').write_text(
                'import os, time\n'
                'pid = os.fork()\n'
                'if pid == 0:\n'
                '    os.setsid()\n'
                '    time.sleep(30)\n'
                '    os._exit(0)\n'
                'print("PARENT-EXIT", flush=True)\n'
            )
            leak_suites = (ci.Suite('Leak', 'leak.py', (sys.executable, '-B', str(root / 'leak.py'))),)
            with patch.object(ci, 'ROOT', root), patch.object(ci, 'SUITES', leak_suites), \
                    patch.object(ci, 'spawn_worker', side_effect=lambda py, _sc, idx, env, sup: _spawn_raw(
                        leak_suites[idx], root, env, sup, idx)), \
                    lifecycle.supervise() as sup, redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ci.CheckError, 'exited with live children'):
                    ci.run_parallel_tests(sup, 2)
                self.assertTrue(sup.drained)

            # Deadlock-free stop_workers regression: fill a live stdout pipe to EAGAIN
            # (proving a genuinely full kernel pipe regardless of PAGE_SIZE / pipe-max-size)
            # and block on a write > F_GETPIPE_SZ with a non-raising SIGTERM latch like
            # supervise(); stop_workers closes pipe_fd before signalling so the worker
            # unblocks via EPIPE, deletes its scratch dir, and exits without SIGKILL.
            with lifecycle.supervise() as sup:
                self._run_verbose_sibling_stop_check(root, sup)

            # Same guarantee through run_parallel_tests: failing suite triggers stop_workers
            # while active sibling writes 2 * F_GETPIPE_SZ bytes in its SIGTERM finally block.
            para_scratch = root / 'para-sibling-scratch'
            para_scratch.mkdir(mode=0o700)
            para_ready = root / 'para-sibling-ready'
            (root / 'fail_after_ready.py').write_text(
                'import pathlib, sys, time\n'
                f'flag = pathlib.Path({str(para_ready)!r})\n'
                'deadline = time.monotonic() + 5\n'
                'while not flag.exists() and time.monotonic() < deadline:\n'
                '    time.sleep(0.01)\n'
                'sys.exit(2)\n'
            )
            (root / 'term_writer.py').write_text(
                'import fcntl, os, pathlib, shutil, signal, time\n'
                'latched = False\n'
                'def latch(_sig, _frame):\n'
                '    global latched\n'
                '    latched = True\n'
                'signal.signal(signal.SIGTERM, latch)\n'
                'pipe_sz = fcntl.fcntl(1, fcntl.F_GETPIPE_SZ)\n'
                f'pathlib.Path({str(para_ready)!r}).touch()\n'
                'try:\n'
                '    while not latched:\n'
                '        time.sleep(0.01)\n'
                '    os.write(1, b"Y" * (pipe_sz * 2))\n'
                'except BrokenPipeError:\n'
                '    pass\n'
                'finally:\n'
                f'    shutil.rmtree({str(para_scratch)!r})\n'
            )
            para_suites = (
                ci.Suite('FailFast', 'fail_after_ready.py',
                         (sys.executable, '-B', str(root / 'fail_after_ready.py'))),
                ci.Suite('TermWriter', 'term_writer.py',
                         (sys.executable, '-B', str(root / 'term_writer.py'))),
            )
            with patch.object(ci, 'ROOT', root), patch.object(ci, 'SUITES', para_suites), \
                    patch.object(ci, 'spawn_worker', side_effect=lambda _py, _sc, idx, env, sup: (
                        _spawn_raw(para_suites[idx], root, env, sup, idx)
                    )), lifecycle.supervise() as sup, redirect_stdout(io.StringIO()):
                t0 = ci.time.monotonic()
                with self.assertRaises(ci.CheckError) as cm:
                    ci.run_parallel_tests(sup, 2)
                self.assertEqual(cm.exception.status, 2)
                self.assertLess(ci.time.monotonic() - t0, 2.0)
                self.assertTrue(sup.drained)
                self.assertFalse(para_scratch.exists())

        # Real --suite worker invocation end-to-end (use bridge_merge_core.py, which has no
        # Python 3.12+ dependency when run under /usr/bin/python3 inside the bookworm coverage image).
        bridge_idx = next(i for i, suite in enumerate(ci.SUITES) if suite.path == 'tests/bridge_merge_core.py')
        result = subprocess.run(
            (sys.executable, '-B', str(ci.ROOT / 'tools/ci/run.py'), 'tests', '--suite', str(bridge_idx)),
            cwd=ci.ROOT, env=ci.worker_environment(), text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'== {ci.SUITES[bridge_idx].name} ==', result.stdout)

    def _run_verbose_sibling_stop_check(self, root, sup, *, worker_env=None, after_ready=None):
        scratch_marker = root / 'sibling-scratch'
        scratch_marker.mkdir(mode=0o700)
        ready_flag = root / 'sibling-ready'
        ready_tmp = root / 'sibling-ready.tmp'
        (root / 'verbose_sibling.py').write_text(
            'import fcntl, os, pathlib, shutil, signal\n'
            'latched = False\n'
            'def latch(_sig, _frame):\n'
            '    global latched\n'
            '    latched = True\n'
            'signal.signal(signal.SIGTERM, latch)\n'
            'pipe_sz = fcntl.fcntl(1, fcntl.F_GETPIPE_SZ)\n'
            'assert pipe_sz > 0\n'
            'os.set_blocking(1, False)\n'
            'filled = 0\n'
            'for chunk in (b"F" * 4096, b"F"):\n'
            '    while True:\n'
            '        try:\n'
            '            filled += os.write(1, chunk)\n'
            '        except BlockingIOError:\n'
            '            break\n'
            'assert filled >= pipe_sz\n'
            'os.set_blocking(1, True)\n'
            f'tmp = pathlib.Path({str(ready_tmp)!r})\n'
            'tmp.write_text(f"{pipe_sz},{filled}")\n'
            f'os.replace(tmp, {str(ready_flag)!r})\n'
            'try:\n'
            '    os.write(1, b"X" * (pipe_sz * 2))\n'
            'except BrokenPipeError:\n'
            '    pass\n'
            'finally:\n'
            f'    shutil.rmtree({str(scratch_marker)!r})\n'
        )
        sibling_suite = ci.Suite('Verbose', 'verbose_sibling.py',
                                 (sys.executable, '-B', str(root / 'verbose_sibling.py')))
        worker = _spawn_raw(sibling_suite, root, worker_env or ci.worker_environment(), sup, 0)
        stopped = False
        try:
            deadline = ci.time.monotonic() + 5
            while not ready_flag.exists() and ci.time.monotonic() < deadline:
                ci.time.sleep(0.01)
            self.assertTrue(ready_flag.exists())
            pipe_sz_str, filled_str = ready_flag.read_text().split(',')
            self.assertGreater(int(pipe_sz_str), 0)
            self.assertGreaterEqual(int(filled_str), int(pipe_sz_str))
            self.assertIsNone(worker.proc.poll())
            if after_ready is not None:
                after_ready(worker)
            t0 = ci.time.monotonic()
            ci.stop_workers({0: worker}, sup)
            stopped = True
            self.assertLess(ci.time.monotonic() - t0, 2.0)
            self.assertTrue(sup.drained)
            self.assertFalse(scratch_marker.exists())
            self.assertNotEqual(worker.proc.returncode, -signal.SIGKILL)
        finally:
            if not stopped:
                _stop_worker_cleanup(worker, sup)

    def test_verbose_sibling_ready_marker_is_atomic_under_delayed_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = root / 'slow_site'
            site.mkdir(mode=0o700)
            (site / 'sitecustomize.py').write_text(
                'import pathlib, time\n'
                'def _slow_write_text(self, data, encoding=None, errors=None, newline=None):\n'
                '    with open(self, "w", encoding=encoding, errors=errors, newline=newline) as fh:\n'
                '        time.sleep(0.15)\n'
                '        return fh.write(data)\n'
                'pathlib.Path.write_text = _slow_write_text\n'
            )
            env = {**ci.worker_environment(), 'PYTHONPATH': str(site)}
            with lifecycle.supervise() as sup:
                self._run_verbose_sibling_stop_check(root, sup, worker_env=env)

    def test_verbose_sibling_failure_drains_worker_without_hiding_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            seen = []

            def fail_after_ready(worker):
                seen.append(worker)
                raise RuntimeError('simulated sibling assertion failure')

            with lifecycle.supervise() as sup:
                with self.assertRaisesRegex(RuntimeError, 'simulated sibling assertion failure'):
                    self._run_verbose_sibling_stop_check(root, sup, after_ready=fail_after_ready)
                self.assertTrue(sup.drained)
                self.assertEqual(len(seen), 1)
                self.assertIsNotNone(seen[0].proc.poll())
            with lifecycle.supervise() as next_sup:
                self.assertTrue(next_sup.drained)


def _stop_worker_cleanup(worker, sup):
    try:
        ci.stop_workers({0: worker}, sup)
    except Exception:
        if worker.proc.poll() is None:
            with suppress(ProcessLookupError):
                os.killpg(worker.proc.pid, signal.SIGKILL)
            with suppress(subprocess.SubprocessError):
                worker.proc.wait(timeout=2)
        if worker.pipe_fd is not None:
            with suppress(OSError):
                os.close(worker.pipe_fd)
            worker.pipe_fd = None


def _fd_open(fd):
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


def _spawn_raw(suite, root, env, supervisor, index):
    read_fd, write_fd = os.pipe()
    os.set_blocking(read_fd, False)
    supervisor.drained = False
    try:
        proc = subprocess.Popen(
            suite.command, cwd=root, env=env, stdin=subprocess.DEVNULL,
            stdout=write_fd, stderr=subprocess.STDOUT, start_new_session=True,
        )
    finally:
        os.close(write_fd)
    return ci.ActiveWorker(index, suite, proc, read_fd, bytearray(), ci.time.monotonic() + 10)


class PlanTests(unittest.TestCase):
    LEAF = 'tests/test_google_text_adapter.py'
    HELPER = 'tests/test_mixed_provider_launch.py'
    ROUTE = 'tests/test_prepared_provider_route.py'

    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix='oc-ci-plan-'))
        self.root = Path(temporary) / 'repo'
        self.root.mkdir()
        self.home = Path(temporary) / 'home'
        self.home.mkdir(mode=0o700)
        self.git_env = {
            'HOME': str(self.home), 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8',
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_AUTHOR_NAME': 'CI Fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
            'GIT_COMMITTER_NAME': 'CI Fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid',
            'GIT_AUTHOR_DATE': '2001-01-01T00:00:00+00:00',
            'GIT_COMMITTER_DATE': '2001-01-01T00:00:00+00:00',
        }
        self.git('init', '--quiet', '--initial-branch=main', '--object-format=sha1', '--template=')
        self.git('config', 'core.filemode', 'true')
        (self.root / 'tests').mkdir()
        for name, data in ((self.LEAF, 'base\n'), (self.HELPER, 'helper\n'), (self.ROUTE, 'route\n')):
            (self.root / name).write_text(data)
        (self.root / 'tools/ci').mkdir(parents=True)
        for name in ('run.py', 'supervisor.py'):
            shutil.copyfile(Path(ci.__file__).with_name(name), self.root / 'tools/ci' / name)
        self.git('add', '--all')
        self.git('commit', '--quiet', '-m', 'Fixture base')
        self.base = self.git('rev-parse', 'HEAD')
        self.head = self.branch(self.base, {self.LEAF: 'head\n'})
        self.merge = self.preview(self.base, self.head)

    def git(self, *args, input=None, directory=None):
        result = subprocess.run(('/usr/bin/git', *args), cwd=directory or self.root, input=input,
                                env=self.git_env, check=True, capture_output=True, timeout=10)
        return result.stdout.decode().strip()

    def branch(self, parent, files, *, message='Fixture head'):
        self.git('checkout', '--quiet', '--detach', parent)
        for name, data in files.items():
            target = self.root / name
            if data is None:
                target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(data)
        return self.commit(message)

    def commit(self, message):
        self.git('add', '--all')
        self.git('commit', '--quiet', '--allow-empty', '-m', message)
        return self.git('rev-parse', 'HEAD')

    def preview(self, base, head, *, tree=None, parents=None):
        if tree is None:
            tree = self.git('merge-tree', '--write-tree', base, head)
        args = [item for parent in (parents if parents is not None else (base, head))
                for item in ('-p', parent)]
        return self.git('commit-tree', tree, *args, '-m', 'Fixture synthetic preview')

    def argv(self, *, base=None, head=None, merge=None):
        return ['plan-tests', '--base', self.base if base is None else base,
                '--head', self.head if head is None else head,
                '--merge', self.merge if merge is None else merge]

    def invoke(self, argv=None, *, root=None):
        argv = self.argv() if argv is None else argv
        with patch.object(ci, 'ROOT', self.root if root is None else root), \
                patch.object(sys, 'argv', ['run.py', *argv]), \
                redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            status = ci.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def plan(self, **pins):
        status, stdout, stderr = self.invoke(self.argv(**pins))
        self.assertEqual((status, stderr), (0, ''))
        self.assertTrue(stdout.endswith('\n'))
        self.assertEqual(stdout.count('\n'), 1)
        return json.loads(stdout)

    def no_plan(self, argv=None, *, root=None):
        status, stdout, stderr = self.invoke(argv, root=root)
        self.assertEqual((status, stdout), (1, ''))
        self.assertEqual(len(stderr.splitlines()), 1)
        self.assertNotIn('fixture-private-detail', stderr)
        return stderr

    def full(self, paths, reasons, **pins):
        data = self.plan(**pins)
        self.assertEqual(data['mode'], 'full')
        self.assertEqual(data['changed_paths'], sorted(paths))
        self.assertEqual(data['reasons'], sorted(reasons))
        self.assertEqual(data['selected_suites'], [])
        self.assertEqual(data['registered_suite_count'], len(ci.SUITES))

    def test_exact_preview_shadow_is_deterministic_and_not_the_checked_out_commit(self):
        tree = self.git('rev-parse', self.merge + '^{tree}')
        self.assertNotEqual(self.git('rev-parse', 'HEAD'), self.merge)
        expected = {
            'schema': 1, 'base': self.base, 'head': self.head, 'merge': self.merge,
            'merge_base': self.base, 'tree': tree, 'changed_paths': [self.LEAF],
            'mode': 'shadow', 'reasons': [],
            'selected_suites': [index for index, suite in enumerate(ci.SUITES)
                                if suite.path in {self.LEAF, self.HELPER, self.ROUTE}],
            'registered_suite_count': len(ci.SUITES),
        }
        self.assertEqual(len(expected['selected_suites']), 3)
        self.assertEqual(self.plan(), expected)
        result = subprocess.run((sys.executable, '-B', str(self.root / 'tools/ci/run.py'), *self.argv()),
                                env=self.git_env, check=True, capture_output=True, timeout=20)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(json.loads(result.stdout), expected)
        canonical = json.dumps(expected, sort_keys=True, separators=(',', ':')) + '\n'
        self.assertEqual(result.stdout, canonical.encode())
        self.assertEqual(self.invoke()[1], canonical)

    def test_usage_errors_do_not_produce_a_plan(self):
        variants = [
            self.argv()[:-2], self.argv() + ['--jobs', '1'], self.argv() + ['--suite', '0'],
            self.argv() + ['--base', self.base], self.argv() + ['--head', self.head],
            self.argv() + ['--merge', self.merge], self.argv(base='a' * 39),
            self.argv(head='A' * 40), self.argv(merge='--path'), ['tests', '--head', self.head],
            ['quality', '--merge', self.merge], self.argv() + ['--unknown'], ['plan-tests', '--bas', self.base],
        ]
        for argv in variants:
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as error, patch.object(sys, 'argv', ['run.py', *argv]), \
                        redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                    ci.main()
                self.assertEqual((error.exception.code, stdout.getvalue()), (2, ''))
                self.assertIn('usage:', stderr.getvalue())

    def test_distinct_base_and_head_compares_both_ranges(self):
        moved = self.branch(self.base, {'README': 'base moved\n'}, message='Advance base independently')
        current_preview = self.preview(moved, self.head)
        plan = self.plan(base=moved, merge=current_preview)
        self.assertEqual((plan['base'], plan['merge_base'], plan['changed_paths']),
                         (moved, self.base, [self.LEAF]))
        self.assertEqual(plan['mode'], 'shadow')
        self.no_plan(self.argv(base=moved))
        # A structurally correct pair can still carry extra changes in the preview tree.
        modified_preview = self.branch(current_preview, {'only-in-preview': 'extra\n'})
        tree = self.git('rev-parse', modified_preview + '^{tree}')
        with_extra = self.preview(moved, self.head, tree=tree)
        self.full([self.LEAF, 'only-in-preview'], ['non_body_change', 'unmapped_path'],
                  base=moved, merge=with_extra)
        # A path present only in the head comparison must still govern classification.
        unusual_head = self.branch(self.base, {self.HELPER: 'changed helper\n'})
        base_tree = self.git('rev-parse', moved + '^{tree}')
        omitted_helper = self.preview(moved, unusual_head, tree=base_tree)
        self.full([self.HELPER], ['unmapped_path'],
                  base=moved, head=unusual_head, merge=omitted_helper)

    def test_helper_source_docs_and_unusual_names_keep_authoritative_full_command(self):
        for files in ({self.HELPER: 'changed\n'}, {self.HELPER: 'changed\n', self.LEAF: 'new leaf\n'},
                      {'README with spaces\tand\nnewline.md': 'doc\n'},
                      {'oc_google/text_adapter.py': 'source\n'}):
            with self.subTest(files=list(files)):
                head = self.branch(self.base, files)
                expected = ['unmapped_path']
                if not set(files) <= {self.HELPER, self.LEAF}:
                    expected.append('non_body_change')
                self.full(files, expected, head=head, merge=self.preview(self.base, head))

    def test_no_changes_and_non_body_changes_keep_authoritative_full_command(self):
        empty = self.branch(self.base, {})
        self.full([], ['no_changes'], head=empty, merge=self.preview(self.base, empty))
        self.git('checkout', '--quiet', '--detach', self.base)
        (self.root / self.LEAF).chmod(0o755)
        mode = self.commit('Executable bit')
        self.full([self.LEAF], ['non_body_change'], head=mode, merge=self.preview(self.base, mode))
        body_tree = self.git('rev-parse', self.head + '^{tree}')
        partial = self.preview(self.base, mode, tree=body_tree)
        self.full([self.LEAF], ['non_body_change'], head=mode, merge=partial)

        self.git('checkout', '--quiet', '--detach', self.base)
        target = self.root / self.LEAF
        target.unlink()
        target.symlink_to('missing-target')
        link = self.commit('Change file to symbolic link')
        self.full([self.LEAF], ['non_body_change'], head=link, merge=self.preview(self.base, link))

        deleted = self.branch(self.base, {self.LEAF: None})
        self.full([self.LEAF], ['non_body_change'], head=deleted, merge=self.preview(self.base, deleted))
        renamed = self.branch(self.base, {self.LEAF: None, 'tests/renamed.py': 'base\n'})
        self.full([self.LEAF, 'tests/renamed.py'], ['non_body_change', 'unmapped_path'],
                  head=renamed, merge=self.preview(self.base, renamed))

    def test_non_utf8_path_never_returns_a_plan(self):
        path = os.fsencode(self.root) + b'/tests/a\xff.py'
        with open(path, 'wb') as stream:
            stream.write(b'fixture\n')
        head = self.commit('Non-UTF-8 path')
        self.no_plan(self.argv(head=head, merge=self.preview(self.base, head)))

    def test_commit_and_parent_structure_refusals(self):
        tree = self.git('rev-parse', self.head + '^{tree}')
        blob = self.git('rev-parse', self.head + ':' + self.LEAF)
        moved = self.branch(self.base, {'unrelated': 'base\n'}, message='Unrelated third parent')
        for argv in (self.argv(base=tree), self.argv(head=blob), self.argv(merge='0' * 40),
                     self.argv(merge=self.head),
                     self.argv(merge=self.preview(self.base, self.head, parents=(self.head, self.base))),
                     self.argv(merge=self.preview(self.base, self.head, parents=(self.base, self.head, moved))),
                     self.argv(merge=self.preview(self.base, self.head, parents=()))):
            with self.subTest(argv=argv):
                self.no_plan(argv)
        original = self.plan()
        self.git('replace', self.head, moved)
        self.assertEqual(self.plan(), original)

    def test_multiple_merge_bases_are_not_collapsed_to_one(self):
        side = self.branch(self.base, {'independent-path': 'separate\n'}, message='Alternate ancestor')
        tree = self.git('rev-parse', self.head + '^{tree}')
        left = self.preview(self.head, side, tree=tree)
        right = self.preview(side, self.head, tree=tree)
        self.assertEqual(set(self.git('merge-base', '--all', left, right).splitlines()), {self.head, side})
        merge = self.preview(left, right, tree=tree)
        self.no_plan(self.argv(base=left, head=right, merge=merge))

    def test_dirty_planner_and_backing_store_refusals(self):
        status = self.no_plan(root=self.root / 'tools')
        for name, content in (
                ('tools/ci/run.py', b'# fixture-private-detail\n'),
                ('tools/ci/untracked.py', b'# fixture-private-detail\n'),
                ('.git/shallow', (self.base + '\n').encode()),
                ('.git/info/grafts', (self.head + '\n').encode()),
                ('.git/objects/info/alternates', b'/fixture-private-detail\n'),
                ('.git/objects/pack/pack-test.promisor', b'fixture-private-detail\n')):
            with self.subTest(name=name):
                path = self.root / name
                old = path.read_bytes() if path.exists() else None
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                try:
                    self.assertEqual(self.no_plan(), status)
                finally:
                    if old is None:
                        path.unlink()
                    else:
                        path.write_bytes(old)
        bare = self.root.parent / 'bare'
        bare.mkdir()
        self.git('init', '--quiet', '--bare', '--template=', directory=bare)
        self.assertEqual(self.no_plan(root=bare), status)

    def test_linked_trusted_worktree_and_hidden_dirty_planner(self):
        linked = self.root.parent / 'linked'
        self.git('worktree', 'add', '--quiet', '--detach', str(linked), self.base)
        expected = self.invoke()
        self.assertEqual(self.invoke(root=linked), expected)
        self.git('config', 'extensions.worktreeConfig', 'true')
        self.git('config', '--worktree', 'fixture.enabled', 'true', directory=linked)
        self.assertEqual(self.invoke(root=linked), expected)
        self.git('update-index', '--assume-unchanged', 'tools/ci/run.py', directory=linked)
        (linked / 'tools/ci/run.py').write_text('# fixture-private-detail\n')
        self.no_plan(root=linked)

    def test_ignored_file_in_planner_directory_is_still_dirty(self):
        self.branch(self.base, {'tools/ci/.gitignore': 'ignored_fixture.py\n'})
        self.assertEqual(self.plan()['mode'], 'shadow')
        (self.root / 'tools/ci/ignored_fixture.py').write_text('# fixture-private-detail\n')
        self.no_plan()

    def test_local_config_indirections_are_refused(self):
        for key in ('include.path', 'includeIf.gitdir:/test/.path', 'extensions.partialClone',
                    'remote.origin.promisor', 'remote.origin.partialCloneFilter'):
            with self.subTest(key=key):
                self.git('config', key, '/fixture-private-detail')
                try:
                    self.no_plan()
                finally:
                    self.git('config', '--unset-all', key)

    def test_stage_mode_and_directory_custody(self):
        path = 'tools/ci/nested/worker.py'
        self.branch(self.base, {path: 'fixture\n'})
        target = self.root / path
        target.chmod(0o755)
        self.commit('Trusted executable')
        self.assertEqual(self.plan()['mode'], 'shadow')
        original = target.read_bytes()
        target.write_bytes(b'fixture-private-detail\n')
        self.git('add', '--', path)
        self.no_plan()
        self.git('restore', '--staged', '--', path)
        target.write_bytes(original)
        extra_dir = self.root / 'tools/ci/unused'
        extra_dir.mkdir()
        self.no_plan()
        extra_dir.rmdir()
        target.unlink()
        self.no_plan()
        target.parent.rmdir()
        target.parent.symlink_to(self.home, target_is_directory=True)
        self.no_plan()

    def test_malformed_preview_commit_is_not_accepted_by_object_type_alone(self):
        tree = self.git('rev-parse', self.merge + '^{tree}')
        parents = f'parent {self.base}\nparent {self.head}\n'
        variants = (f'not-tree {tree}\n{parents}\nmessage',
                    f'tree {"0" * 40}\n{parents}\nmessage',
                    f'tree {tree}\n{parents.rstrip()}')
        for raw in variants:
            with self.subTest(raw=raw.partition('\n')[0]):
                commit = self.git('hash-object', '--literally', '-t', 'commit', '-w', '--stdin',
                                  input=raw.encode())
                self.no_plan(self.argv(merge=commit))
        self.no_plan(self.argv(head=self.base))

    def test_missing_changed_blob_refuses_instead_of_using_worktree_bytes(self):
        blob = self.git('rev-parse', self.head + ':' + self.LEAF)
        (self.root / '.git' / 'objects' / blob[:2] / blob[2:]).unlink()
        self.assertEqual((self.root / self.LEAF).read_text(), 'head\n')
        self.no_plan()

    def test_missing_unchanged_selected_blobs_refuse_shadow_even_with_worktree_bytes(self):
        full_head = self.branch(self.base, {'README': 'unmapped\n'})
        full_merge = self.preview(self.base, full_head)
        self.git('checkout', '--quiet', '--detach', self.head)
        self.assertEqual(self.plan()['mode'], 'shadow')
        for selected in (self.HELPER, self.ROUTE):
            with self.subTest(selected=selected):
                blob = self.git('rev-parse', f'{self.merge}:{selected}')
                self.assertEqual(self.git('rev-parse', f'{self.base}:{selected}'), blob)
                self.assertEqual(self.git('rev-parse', f'{self.head}:{selected}'), blob)
                target = self.root / '.git' / 'objects' / blob[:2] / blob[2:]
                original = target.read_bytes()
                working = (self.root / selected).read_bytes()
                target.unlink()
                try:
                    self.assertEqual((self.root / selected).read_bytes(), working)
                    self.no_plan()
                    self.full(['README'], ['non_body_change', 'unmapped_path'],
                              head=full_head, merge=full_merge)
                finally:
                    target.write_bytes(original)
        self.assertEqual(self.plan()['mode'], 'shadow')

    def test_selected_preview_path_must_exist_as_a_regular_file(self):
        missing = self.branch(self.base, {self.ROUTE: None})
        self.git('checkout', '--quiet', '--detach', missing)
        (self.root / self.ROUTE).symlink_to(Path(self.LEAF).name)
        symlinked = self.commit('Selected route is a symlink')
        for base in (missing, symlinked):
            with self.subTest(base=base):
                head = self.branch(base, {self.LEAF: 'body edit\n'})
                merge = self.preview(base, head)
                self.no_plan(self.argv(base=base, head=head, merge=merge))

    def test_planner_failures_emit_only_the_fixed_message(self):
        with patch.object(ci, 'PLAN_TIMEOUT', 0):
            timeout = self.no_plan()
        with patch.object(ci, 'PLAN_OUTPUT_LIMIT', 1):
            self.assertEqual(self.no_plan(), timeout)
        with patch.object(ci, 'PLAN_GIT', ('/fixture-private-detail',)):
            self.assertEqual(self.no_plan(), timeout)
        with patch.object(ci, 'PLAN_GIT', (sys.executable, '-IB', '-c', 'raise SystemExit(4)')):
            self.assertEqual(self.no_plan(), timeout)
        with patch.object(ci, '_plan_tests', side_effect=OSError('fixture-private-detail')):
            self.assertEqual(self.no_plan(), timeout)
        with patch.object(ci, '_plan_tests', return_value={'mock': 'a' * 99}), \
                patch.object(ci, 'PLAN_OUTPUT_LIMIT', 16):
            self.assertEqual(self.no_plan(), timeout)
        self.assertEqual(timeout, 'FAIL test planning unavailable\n')

    def test_caller_git_configuration_cannot_change_the_object_database(self):
        expected = self.plan()
        with patch.dict(os.environ, {
            'PATH': '/fixture-private-detail', 'GIT_DIR': '/fixture-private-detail',
            'GIT_OBJECT_DIRECTORY': '/fixture-private-detail', 'GIT_WORK_TREE': '/fixture-private-detail',
            'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.hooksPath',
            'GIT_CONFIG_VALUE_0': '/fixture-private-detail', 'GIT_CONFIG_GLOBAL': '/fixture-private-detail',
            'GIT_ALTERNATE_OBJECT_DIRECTORIES': '/fixture-private-detail',
            'GIT_CONFIG_SYSTEM': '/fixture-private-detail', 'GIT_REPLACE_REF_BASE': 'refs/other',
            'GIT_EXTERNAL_DIFF': '/fixture-private-detail',
        }):
            self.assertEqual(self.plan(), expected)

    def test_registry_identity_is_unique_and_required(self):
        self.assertEqual(self.plan()['mode'], 'shadow')
        leaf = next(suite for suite in ci.SUITES if suite.path == self.LEAF)
        for suites in (tuple(suite for suite in ci.SUITES if suite is not leaf), (*ci.SUITES, leaf)):
            with self.subTest(length=len(suites)), patch.object(ci, 'SUITES', suites):
                self.no_plan()


class PlanBoundaryTests(unittest.TestCase):
    BEFORE = b'1' * 40
    AFTER = b'2' * 40
    NIL = b'0' * 40

    @staticmethod
    def diff(path, old_mode, new_mode, old_oid, new_oid, status):
        return b':' + b' '.join((old_mode, new_mode, old_oid, new_oid, status)) + b'\0' + path + b'\0'

    def row(self, path=b'tests/row.py'):
        return self.diff(path, b'100644', b'100644', self.BEFORE, self.AFTER, b'M')

    def test_raw_diff_rejects_bad_framing_rows_paths_and_object_modes(self):
        row = self.row()
        cases = {
            'no final NUL': row[:-1],
            'unpaired descriptor': row.split(b'\0')[0] + b'\0',
            'bad descriptor': b':raw\0path\0',
            'unexpected rename': row.replace(b' M\0', b' R100\0'),
            'duplicate path': row * 2,
            'relative traversal': self.row(b'tests/../row.py'),
            'invalid bytes': self.row(b'tests/\xff.py'),
            'long UTF-8 path': self.row(('é' * (ci.PLAN_PATH_BYTES // 2 + 1)).encode()),
            'null ID on file': self.diff(b'file', b'100644', b'100644', self.NIL, self.AFTER, b'M'),
            'non-null ID on absence': self.diff(b'file', b'000000', b'100644', self.BEFORE, self.AFTER, b'A'),
            'same input and output': self.diff(b'file', b'100644', b'100644', self.BEFORE, self.BEFORE, b'M'),
            'invalid status and mode pair': self.diff(b'file', b'100644', b'100644', self.BEFORE, self.AFTER, b'D'),
            'incorrect type status': self.diff(b'file', b'100644', b'120000', self.BEFORE, self.AFTER, b'M'),
        }
        for label, raw in cases.items():
            with self.subTest(label=label), self.assertRaises((ci.PlanError, UnicodeError)):
                ci._parse_plan_diff(raw)
        gitlink = self.diff(b'path', b'000000', b'160000', self.NIL, self.AFTER, b'A')
        self.assertEqual(ci._parse_plan_diff(gitlink), ({'path': False}, {}))

    def test_raw_and_combined_path_counts_are_bounded(self):
        raw = self.row(b'first') + self.row(b'second')
        args = ci.parse_args(['plan-tests', '--base', 'a' * 40, '--head', 'b' * 40, '--merge', 'c' * 40])
        with patch.object(ci, 'PLAN_PATH_LIMIT', 1):
            with self.assertRaises(ci.PlanError):
                ci._parse_plan_diff(raw)
            git = Mock(side_effect=[self.row(b'first'), self.row(b'second')])
            with self.assertRaises(ci.PlanError):
                ci._plan_changes(git, args, args.base)
            self.assertEqual(git.call_count, 2)

    def test_malformed_git_store_locations_fail_before_open(self):
        for raw in (b'relative\n', b'/absolute', b'/one\n/two\n'):
            with self.subTest(raw=raw):
                git = Mock(return_value=raw)
                with self.assertRaises(ci.PlanError):
                    ci._plan_git_directory(git, '--git-common-dir')
                git.assert_called_once_with('rev-parse', '--path-format=absolute', '--git-common-dir')

    def test_malformed_trusted_tree_listing_refuses(self):
        metadata = b'100644 blob ' + self.BEFORE + b'\t'
        variants = (b'bad\0', metadata + b'elsewhere/file\0',
                    (metadata + b'tools/ci/file\0') * 2, b'')
        for tree in variants:
            with self.subTest(tree=tree), patch.object(ci, '_plan_open') as opened:
                with self.assertRaises(ci.PlanError):
                    ci._plan_clean_tree(Mock(side_effect=[b'', tree]))
                opened.assert_not_called()

    def test_selected_tree_listing_requires_exact_distinct_regular_paths_and_blob_types(self):
        tree = 'a' * 40
        paths = sorted((PlanTests.LEAF, PlanTests.HELPER, PlanTests.ROUTE))

        def row(path, *, mode=b'100644', kind=b'blob', oid=self.BEFORE):
            return b' '.join((mode, kind, oid)) + b'\t' + path.encode() + b'\0'

        rows = [row(paths[0]), row(paths[1], mode=b'100755'), row(paths[2], oid=self.AFTER)]
        argv = ('ls-tree', '-r', '-z', '--full-tree', tree, '--', *paths)
        for label, output in (
                ('absent', b''.join(rows[:-1])),
                ('duplicate', b''.join(rows + rows[:1])),
                ('unexpected', b''.join(rows + [row('tests/extra.py')])),
                ('symlink', b''.join(rows[:-1] + [row(paths[-1], mode=b'120000')])),
                ('directory', b''.join(rows[:-1] + [row(paths[-1] + '/entry.py')])),
                ('truncated', b''.join(rows)[:-1]),
                ('null object', b''.join(rows[:-1] + [row(paths[-1], oid=self.NIL)]))):
            with self.subTest(label=label):
                git = Mock(return_value=output)
                with self.assertRaises(ci.PlanError):
                    ci._plan_shadow_suites(git, tree)
                git.assert_called_once_with(*argv)
        expected_types = self.BEFORE + b' blob\n' + self.AFTER + b' blob\n'
        # Distinct selected paths may share the same exact blob.
        git = Mock(side_effect=[b''.join(rows), expected_types])
        self.assertIsNone(ci._plan_shadow_suites(git, tree))
        self.assertEqual(git.call_args_list[0].args, argv)
        git.assert_called_with('cat-file', '--batch-check=%(objectname) %(objecttype)',
                               payload=self.BEFORE + b'\n' + self.AFTER + b'\n')
        for wrong_type in (b'tree', b'commit', b'missing'):
            with self.subTest(wrong_type=wrong_type):
                git = Mock(side_effect=[b''.join(rows), expected_types.replace(b'blob', wrong_type, 1)])
                with self.assertRaises(ci.PlanError):
                    ci._plan_shadow_suites(git, tree)

    def test_owned_file_custody_refuses_unexpected_sizes_and_types(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / 'body'
            path.write_bytes(b'x')
            with patch.object(ci, 'PLAN_FILE_LIMIT', 0), self.assertRaises(ci.PlanError):
                ci._plan_file_identity(path, None)
            with patch.object(ci.os, 'fdopen', return_value=io.BytesIO()), self.assertRaises(ci.PlanError):
                ci._plan_file_identity(path, None)
            path.unlink()
            os.mkfifo(path)
            with self.assertRaises(ci.PlanError):
                ci._plan_file_identity(path, None)

    def test_streaming_git_cumulatively_counts_stdout_and_stderr(self):
        # Only a synthetic child runs here. It has no Git/host arguments or inherited environment.
        command = (sys.executable, '-IB', '-c',
                   "import os; os.write(2, b'EF'); os.write(1, b'AB')")
        with patch.object(ci, 'PLAN_GIT', command), patch.object(ci, 'PLAN_OUTPUT_LIMIT', 7), \
                ci.supervise() as supervisor:
            git = ci._PlanGit(supervisor)
            self.assertEqual(git(), b'AB')
            self.assertTrue(supervisor.drained)
            with self.assertRaises(ci.PlanError):
                git()
            self.assertTrue(supervisor.drained)

    def test_wait_accepts_only_confirmed_retirement_and_checks_cancellation(self):
        supervisor = Mock()
        process = Mock(returncode=None)
        git = ci._PlanGit(supervisor)
        supervisor.reap.side_effect = [ci.Children.LIVE, ci.Children.DRAINED]
        with patch.object(ci.time, 'sleep') as sleep:
            git._wait(process)
        sleep.assert_called_once()

        process.returncode = 0
        supervisor.reap.side_effect = None
        supervisor.reap.return_value = ci.Children.LIVE
        with self.assertRaises(ci.PlanError):
            git._wait(process)

        supervisor.check_interrupted.side_effect = ci.CheckError('synthetic cancellation')
        with self.assertRaisesRegex(ci.CheckError, 'synthetic cancellation'):
            git.remaining()


class ContractImportTests(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]
    guide = 'See “Host and remote execution” in docs/architecture.md.'

    def check_contract(self, root, *, file="contracts.py", refusal=None):
        command = (sys.executable, '-IBS', str(self.root / 'tests/contract_imports.py'))
        result = subprocess.run(command, cwd=root, env={}, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=5, check=False)
        message = result.stderr.decode('utf-8')
        self.assertEqual(result.stdout, b'')
        if refusal is None:
            self.assertEqual(result.returncode, 0, message)
            self.assertEqual(message, '')
        else:
            self.assertEqual(result.returncode, 1, message)
            self.assertTrue(message.startswith(f'oc_providers/{file}:{refusal}: '), message)
            self.assertTrue(message.endswith(self.guide + '\n'), message)
            self.assertEqual(len(message.splitlines()), 1)

    def test_shared_provider_contract(self):
        self.assertIn('tests/contract_imports.py', ci.PYTHON_FILES)
        self.assertIn('test_ci.py', core_coverage.SUITES)
        self.assertIn('### Host and remote execution', (self.root / 'docs/architecture.md').read_text(encoding='utf-8'))
        self.check_contract(self.root)

    def test_import_statements_in_the_contract(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / 'oc_providers/contracts.py'
            source.parent.mkdir()
            source.with_name('__init__.py').touch()
            source.write_bytes(b'import re as r\nfrom typing import Protocol as P\nraise RuntimeError\n')
            self.check_contract(work)
            for line, statement in (
                (2, 'import oc_google'),
                (2, 'import oc_claude as c'),
                (2, 'import re, oc_openai'),
                (2, 'from oc_remote import worker'),
                (2, 'from . import catalog'),
                (2, 'from .contracts import X'),
                (2, 'from typing import *'),
                (3, 'if False:\n    import oc_openai'),
                (3, 'def f():\n    from oc_egress import config'),
                (2, 'import third_party'),
            ):
                with self.subTest(statement=statement):
                    source.write_text(f'# example\n{statement}\n', encoding='utf-8')
                    self.check_contract(work, refusal=f'{line}: contract-import')

    def test_initializer_can_reexport_named_contracts_only(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / 'oc_providers/__init__.py'
            source.parent.mkdir()
            source.with_name('contracts.py').write_bytes(b'import re\n')
            self.check_contract(work, file=source.name, refusal='1: contract-source')
            source.write_bytes(b'import re\nfrom .contracts import ProviderId as Id\n')
            self.check_contract(work)
            for statement in (
                'from oc_claude import X',
                'import oc_google as vendor',
                'from .catalog import X',
                'from .contracts import *',
                'from ..contracts import X',
                'from .contracts.private import X',
                'from oc_providers.contracts import X',
                'from typing import *',
            ):
                with self.subTest(statement=statement):
                    source.write_text(f'# example\n{statement}\n', encoding='utf-8')
                    self.check_contract(work, file=source.name, refusal='2: contract-import')

    def test_unreadable_contract_source(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / 'oc_providers/contracts.py'
            source.parent.mkdir()
            self.check_contract(work, refusal='1: contract-source')
            for name, data in (
                ('syntax', b'from :'),
                ('encoding', b'# coding: notknown\n'),
                ('deep expression', b'-' * 200_000 + b'1'),
                ('oversize', b'#' * 2_000_001),
            ):
                with self.subTest(name=name):
                    source.write_bytes(data)
                    self.check_contract(work, refusal='1: contract-source')

    def test_contract_requires_regular_file_and_directory(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / 'other'
            target.mkdir()
            (target / '__init__.py').touch()
            (target / 'contracts.py').write_bytes(b'import re\n')
            source = Path(work) / 'oc_providers/contracts.py'
            source.parent.symlink_to(target)
            self.check_contract(work, refusal='1: contract-source')
            source.parent.unlink()
            source.parent.mkdir()
            source.symlink_to(target / 'contracts.py')
            self.check_contract(work, refusal='1: contract-source')
            source.unlink()
            os.mkfifo(source)
            self.check_contract(work, refusal='1: contract-source')


class QualityTests(unittest.TestCase):
    def test_scope_and_shellcheck_invocation(self):
        def fake_tools(command, env, timeout, supervisor, *, scratch, print_output=True):
            self.assertEqual(env, {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'})
            self.assertGreater(timeout, 0)
            info = scratch.stat()
            self.assertEqual((info.st_uid, info.st_mode & 0o777), (os.getuid(), 0o700))
            return '/binary/bash version\n' if command[0].endswith('/bash') else 'version: 0.9.0\n'

        shell_files = (
            'oc-sandbox', 'tests/host-tools-mise.sh', 'tests/parallel.sh', 'tests/postgres-host.sh',
            'tests/bridge-manager-fixture.sh', 'tests/security.sh', 'tests/worktrees.sh',
            'tools/desktop-entry/oc-sandbox', 'tools/ordinary-entry/oc-sandbox',
        )
        with patch.dict(os.environ, {'BASH_ENV': '/host/bashenv', 'SHELLCHECK_OPTS': '-x'}), \
                patch.object(ci, 'tool_required', side_effect=lambda name, path: f'/binary/{name}'), \
                patch.object(ci, 'run', side_effect=fake_tools) as stub, redirect_stdout(io.StringIO()):
            ci.quality(Supervisor())
        self.assertEqual([call.args[0] for call in stub.call_args_list], [
            ('/binary/bash', '--version'),
            ('/binary/shellcheck', '--version'),
            *(('/binary/bash', '-n', '--', name) for name in shell_files),
            ('/binary/shellcheck', '--norc', '--severity=error', '--', *shell_files),
        ])
        scratch_paths = {call.kwargs['scratch'] for call in stub.call_args_list}
        self.assertEqual(len(scratch_paths), 1)
        self.assertFalse(scratch_paths.pop().exists())

    def test_new_active_sources_require_explicit_inventory_entries(self):
        with tempfile.TemporaryDirectory() as scratch, patch.object(ci, 'ROOT', Path(scratch)):
            archive = ci.ROOT / 'docs/prds/spikes'
            archive.mkdir(parents=True)
            (archive / 'probe.py').touch()
            ci.validate_scope()
            for name in ('new.sh', 'tests/fixtures/new.py', 'tools/new.py', 'tools/ci/new.py', 'oc_openai/new.py', 'oc_remote/new.py', 'oc_workflow/new.py'):
                with self.subTest(name=name):
                    path = ci.ROOT / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.touch()
                    with self.assertRaisesRegex(ci.CheckError, f'Unlisted quality source {name}'):
                        ci.quality(Supervisor())
                    path.unlink()

    def test_missing_or_unsupported_shellcheck_fails(self):
        with patch.dict(os.environ, {'PATH': '/nonexistent-quality-path'}), \
                self.assertRaisesRegex(ci.CheckError, 'Missing required tool shellcheck'):
            ci.quality(Supervisor())
        with patch.object(ci, 'tool_required', side_effect=lambda name, path: f'/binary/{name}'), \
                patch.object(ci, 'run', side_effect=('bash\n', 'version: 0.10.0\n')) as stub, \
                redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ci.CheckError, 'Quality requires ShellCheck 0.9.0'):
                ci.quality(Supervisor())
            self.assertEqual(stub.call_count, 2)
            self.assertFalse(stub.call_args.kwargs['scratch'].exists())


class RenovateConfigTests(unittest.TestCase):
    """Renovate may only propose updates for the pins it is scoped to; a person merges them."""

    ROOT = Path(__file__).resolve().parents[1]

    def setUp(self):
        self.config = json.loads((self.ROOT / '.github/renovate.json').read_text(encoding='utf-8'))

    def image_pattern(self):
        (manager,) = self.config['customManagers']
        self.assertEqual(manager['customType'], 'regex')
        self.assertEqual(manager['managerFilePatterns'], ['/^oc-sandbox$/', '/^oc_remote\\/templates\\.py$/'])
        self.assertEqual(manager['datasourceTemplate'], 'docker')
        (pattern,) = manager['matchStrings']
        # Renovate uses RE2, which has no lookaround or backreferences.
        for unsupported in ('(?=', '(?!', '(?<=', '(?<!', '\\1'):
            self.assertNotIn(unsupported, pattern)
        return re.compile(pattern.replace('(?<', '(?P<'))

    def test_never_merges_or_publishes_vulnerability_state(self):
        self.assertIs(self.config['automerge'], False)
        self.assertIs(self.config['platformAutomerge'], False)
        self.assertEqual(self.config['vulnerabilityAlerts'], {'enabled': False})
        self.assertIs(self.config['osvVulnerabilityAlerts'], False)
        self.assertEqual(self.config['extends'], [':disableDependencyDashboard'])
        for rule in self.config['packageRules']:
            self.assertNotIn('automerge', rule)
            self.assertNotIn('platformAutomerge', rule)
            self.assertNotIn('vulnerabilityAlerts', rule)
            self.assertNotIn('osvVulnerabilityAlerts', rule)

    def test_schedule_and_concurrency(self):
        self.assertEqual(self.config['schedule'], ['* 0-5 * * 1'])
        self.assertEqual(self.config['prConcurrentLimit'], 3)
        self.assertEqual(self.config['prHourlyLimit'], 1)

    def test_scope_is_launcher_images_and_ci_tools(self):
        self.assertEqual(self.config['enabledManagers'], ['custom.regex', 'mise'])
        self.assertEqual(
            self.config['includePaths'],
            ['oc-sandbox', 'oc_remote/templates.py', 'tools/ci/mise.toml', 'tools/ci/mise.lock'],
        )
        self.assertEqual(self.config['minimumReleaseAge'], '7 days')
        self.assertEqual(self.config['minimumReleaseAgeBehaviour'], 'timestamp-required')
        self.assertEqual(self.config['internalChecksFilter'], 'strict')
        for rule in self.config['packageRules']:
            self.assertNotIn('minimumReleaseAge', rule)
        untimed = [rule for rule in self.config['packageRules']
                   if rule.get('minimumReleaseAgeBehaviour') == 'timestamp-optional']
        (registry_rule,) = untimed
        self.assertEqual(registry_rule['matchDatasources'], ['docker'])
        self.assertEqual(registry_rule['matchPackageNames'], ['ghcr.io/**', 'quay.io/**', 'registry.fedoraproject.org/**'])
        self.assertEqual(registry_rule['addLabels'], ['no-release-age-check'])

    def test_mise_artifacts_stay_under_manual_control(self):
        (mise_rule,) = [rule for rule in self.config['packageRules'] if rule.get('matchManagers') == ['mise']]
        self.assertIs(mise_rule['skipArtifactsUpdate'], True)
        self.assertEqual(mise_rule['addLabels'], ['needs-checksum-update'])

    def test_every_digest_pinned_launcher_image_is_matched(self):
        pattern = self.image_pattern()
        for rel in ('oc-sandbox', 'oc_remote/templates.py'):
            text = (self.ROOT / rel).read_text(encoding='utf-8')
            matches = list(pattern.finditer(text))
            self.assertGreaterEqual(len(matches), 1, rel)
            self.assertEqual(len(matches), text.count('@sha256:'), rel)
            for found in matches:
                self.assertRegex(found.group('depName'), r'^[a-z0-9.-]+\.[a-z]+/')
                self.assertTrue(found.group('currentValue'))

    def test_image_pattern_forms(self):
        pattern = self.image_pattern()
        digest = 'sha256:' + 'a' * 64
        for name, tag in (('docker.io/library/python', '3.12-alpine'), ('ghcr.io/example/tool', '2.3.0'),
                          ('quay.io/example/stable', 'v6.2.0'), ('registry.example.org/base', '45')):
            found = pattern.search(f'FROM {name}:{tag}@{digest}')
            self.assertIsNotNone(found, name)
            self.assertEqual((found.group('depName'), found.group('currentValue'), found.group('currentDigest')),
                             (name, tag, digest))
        for unpinned in ('FROM registry.example.org/base:latest', f'FROM docker.io/library/python@{digest}',
                         'IMAGE=${OC_IMAGE:-quay.io/example/stable:latest}'):
            self.assertIsNone(pattern.search(unpinned), unpinned)


class PrdStatusTests(unittest.TestCase):
    """Keep reviewed frontend boundaries visible until their acceptance is measured."""

    def test_mini_proof_keeps_remaining_attended_cases_open(self):
        text = (ci.ROOT / 'docs/prds/prd_i4f.md').read_text(encoding='utf-8')
        section = text.split('### Stock Mini model palette', 1)[1].split('## Offline Google delivery core', 1)[0]
        self.assertIn('- [ ] Complete the remaining attended cases', section)
        for case in ('trusted Mini', 'stock Full parity', 'separately cancelled Mini', 'previous-source'):
            self.assertIn(case, section)
        self.assertIn('- [x] Implement supervised Mini attach', section)
        self.assertIn('- [x] In a disposable SELinux-enforcing guest', section)
        self.assertIn('- [x] Resolve the stock Mini Ctrl-P shortcut in the explicit `--mini` launch.', text)
        self.assertNotIn('- [ ] Resolve the stock Mini model menu shortcut', text)

    def test_ordinary_composer_rejects_complete_bidi_control_set(self):
        text = (ci.ROOT / 'docs/prds/spikes/i4f/ordinary-dual-provider/WALKTHROUGH.md').read_text(
            encoding='utf-8')
        self.assertIn('full Unicode `Bidi_Control`', text)
        for value in ('U+061C', 'U+200E', 'U+200F', 'U+202A', 'U+202E', 'U+2066', 'U+2069'):
            self.assertIn(value, text)
        self.assertIn('every `Bidi_Control` code point', text)


if __name__ == '__main__':
    unittest.main()
