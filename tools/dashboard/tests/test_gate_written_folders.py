"""Regression tests refusing tracked entries in the seven dashboard written folders.

`.svelte-kit`, `build`, `coverage`, `node_modules`, `playwright-report`, `storybook-static`,
and `test-results` are generated or installed directories omitted from the dashboard file check.
Every tracked entry inside or at those names (regular file, symlink, or submodule/gitlink; any
case; any depth under `apps/dashboard`) is refused by both `exact-pins` (`EP-FORBIDDEN-FILE`)
and `register` (`RG-DEPENDENCY-PATH`, before and after the seed).
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import exact_pins_tree, neg  # noqa: E402
from tools.dashboard.tests.test_gate_pins import reg, reg_files  # noqa: E402
from tools.dashboard.tests.test_gate_round30 import pre  # noqa: E402

FOLDERS = (
    '.svelte-kit',
    'build',
    'coverage',
    'node_modules',
    'playwright-report',
    'storybook-static',
    'test-results',
)

CASE_AND_DEPTH_VARIANTS = (
    '.Svelte-Kit/output/client.js',
    'BUILD/index.js',
    'src/lib/Coverage./lcov.info',
    'src/lib/NODE_MODULES/pkg/index.js',
    'a/b/Playwright-Report/index.html',
    'STORYBOOK-STATIC/iframe.html',
    'src/nested/Test-Results/junit.xml',
)

ENTRY_MODES = (
    ('file', ('100644', b'x\n')),
    ('exec', ('100755', b'x\n')),
    ('symlink', ('120000', b'target')),
    ('submodule', ('160000', b'0' * 40)),
)


def all_bad_paths():
    for folder in FOLDERS:
        yield folder
        yield f'{folder}/item.txt'
        yield f'src/lib/deep/{folder}/nested.ts'
    yield from CASE_AND_DEPTH_VARIANTS


class WrittenFolderNamesTest(unittest.TestCase):
    def test_declared_written_folders_match_all_seven_names(self):
        self.assertEqual(tuple(gate.APP_WRITTEN_FOLDERS), FOLDERS)

    def test_every_folder_depth_and_case_variant_is_refused_and_neighbors_pass(self):
        for rel in all_bad_paths():
            with self.subTest(rel=rel):
                self.assertIsNotNone(gate.app_dependency_problem(gate.APP + '/' + rel), rel)
        for ok_rel in (
            'src/lib/build.ts',
            'src/lib/my-build/index.ts',
            'src/lib/coverage-report.ts',
            'src/lib/test-results-summary.ts',
            'src/lib/storybook-static-notes.md',
            'src/lib/playwright-report-viewer.ts',
            'src/lib/svelte-kit-helper.ts',
        ):
            with self.subTest(ok=ok_rel):
                self.assertIsNone(gate.app_dependency_problem(gate.APP + '/' + ok_rel), ok_rel)

    def test_paths_outside_apps_dashboard_are_unaffected_for_non_node_modules_folders(self):
        for outside in (
            'tests/coverage/c_native_namespace.py',
            'tools/build/helper.py',
            'docs/playwright-report/notes.md',
            'apps/other/test-results/out.xml',
        ):
            with self.subTest(outside=outside):
                self.assertIsNone(gate.app_dependency_problem(outside), outside)


class WrittenFolderJudgesTest(unittest.TestCase):
    @neg('EP-FORBIDDEN-FILE')
    def test_exact_pins_refuses_files_symlinks_and_submodules_at_any_depth_and_case(self):
        for rel in all_bad_paths():
            for label, entry in ENTRY_MODES:
                with self.subTest(rel=rel, kind=label):
                    rep = gate.Report()
                    gate.exact_pins(exact_pins_tree({gate.APP + '/' + rel: entry}), rep)
                    self.assertIn('EP-FORBIDDEN-FILE', rep.ids(), (rel, label))
        rep = gate.Report()
        gate.exact_pins(exact_pins_tree({gate.APP + '/.svelte-kit/x': ('100644', b'x\n')}), rep)
        return rep

    @neg('RG-DEPENDENCY-PATH')
    def test_register_refuses_files_symlinks_and_submodules_in_pre_seed_and_seeded_states(self):
        last = None
        for rel in all_bad_paths():
            for label, entry in ENTRY_MODES:
                with self.subTest(rel=rel, kind=label):
                    self.assertEqual(reg(pre()).findings, [])
                    self.assertIn('RG-DEPENDENCY-PATH', reg(pre({rel: entry})).ids(), (rel, label))
                    files = reg_files()
                    files[gate.APP + '/' + rel] = entry
                    last = reg(files)
                    self.assertIn('RG-DEPENDENCY-PATH', last.ids(), (rel, label))
        return last

    def test_real_tree_stays_clean(self):
        tree = gate.DirTree(ROOT)
        for judge in (gate.exact_pins, gate.register):
            rep = gate.Report()
            judge(tree, rep)
            self.assertEqual(rep.findings, [], judge.__name__)


if __name__ == '__main__':
    unittest.main()
