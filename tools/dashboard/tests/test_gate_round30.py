"""Regression tests for S4 round 30 (register accepts an explicit pre-seed state).

Main holds `apps/dashboard/src/lib/contract/**` and `src/lib/fixtures/**` from the UI contract lane before the generator has run. `register` took
"apps/dashboard exists" to mean "seeded" and failed RG-FOUNDATION for the seven records and foundation files, so the trusted gate would be red on
every pull request until the seed. The pre-seed state is explicit: GENERATOR.manifest, the other two records, package.json and both lockfiles are
absent, and every path is a regular file that a lane owns (`lane_owned`) and that is not a dot or a config file (`config_or_dot`). Anything else
without the records stays red; once GENERATOR.manifest exists every rule applies unchanged. Each red case below first asserts that the lane-only tree
is green, so each one also fails on the round 29 gate (which was red for the lane-only tree too).
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.test_gate_pins import reg, reg_files  # noqa: E402

LANE = {
    'src/lib/contract/parse.ts': 'export {};\n',
    'src/lib/contract/schema/index.json': '{}\n',
    'src/lib/fixtures/envelope.json': '{}\n',
    'src-tauri/src/main.rs': 'fn main() {}\n',
    'src/routes/status/+page.ts': 'export {};\n',
}


def pre(extra=None, drop=()):
    files = {gate.APP + '/' + k: v for k, v in LANE.items() if k not in drop}
    files.update({gate.APP + '/' + k: v for k, v in (extra or {}).items()})
    return files


class PreSeed(unittest.TestCase):
    def test_only_lane_paths_is_green_and_says_so(self):
        rep = reg(pre())
        self.assertEqual(rep.findings, [])
        self.assertTrue([l for l in rep.info if 'not been seeded yet' in l], rep.info)

    def test_one_lane_file_is_green(self):
        self.assertEqual(reg(pre(drop=[k for k in LANE if k != 'src/lib/contract/parse.ts'])).findings, [])

    def test_the_real_contract_paths_are_lane_paths(self):
        for path in ('src/lib/contract/schema/DIGEST', 'src/lib/contract/unicode.spec.ts', 'src/lib/fixtures/a/b.json', 'src/lib/contract/schema-index.cli.ts'):
            self.assertTrue(gate.lane_owned(path) and not gate.config_or_dot(path), path)

    def test_red_cases_each_beside_a_green_lane_only_tree(self):
        cases = {
            'a package.json': {'package.json': '{}\n'},
            'a lockfile': {'package-lock.json': '{}\n'},
            'the review stamp': {'package-lock.review.json': '{}\n'},
            'a dot file': {'.prettierrc': '{}\n'},
            'a dot directory': {'.vscode/extensions.json': '{}\n'},
            'a config file': {'vite.config.ts': 'export default {};\n'},
            'a non-lane file': {'README.md': 'x\n'},
            'a generated path': {'svelte.config.js': 'export default {};\n'},
            'the foundation file of the generator': {'src/routes/+layout.ts': 'export const ssr = false;\n'},
            'a reserved lib path': {'src/lib/index.ts': 'export {};\n'},
            'the page of the generator': {'src/routes/+page.svelte': '<p></p>\n'},
            'a lane path that is a dot file': {'src/lib/contract/.hidden.ts': 'x\n'},
            'a lane path in a dot directory': {'src/lib/fixtures/.cache/a.json': '{}\n'},
            'a lane path that is a config file': {'src/lib/contract/vitest.config.ts': 'export default {};\n'},
            'a lane path that is an env file': {'src/lib/fixtures/.env': 'X=1\n'},
            'the svelte-docs snapshot': {'svelte-docs/a.md': 'x\n'},
        }
        for label, extra in cases.items():
            with self.subTest(label):
                self.assertEqual(reg(pre()).findings, [])
                rep = reg(pre(extra))
                self.assertTrue(rep.findings, label)
                self.assertFalse([l for l in rep.info if 'not been seeded yet' in l], label)

    def test_a_single_generator_record_is_a_partial_seed_and_red(self):
        for record in gate.APP_RECORDS:
            with self.subTest(record):
                self.assertEqual(reg(pre()).findings, [])
                rep = reg(pre({record: 'x\n'}))
                self.assertIn('RG-FOUNDATION', rep.ids())

    def test_every_record_but_the_manifest_is_red(self):
        self.assertEqual(reg(pre()).findings, [])
        extra = {'GENERATOR.md': 'g\n', 'DEVIATIONS.md': 'd\n', 'package-lock.json': '{}\n', 'package-lock.review.json': '{}\n',
                 'src/routes/+layout.ts': 'x\n', 'playwright-image.lock': 'p\n'}
        self.assertIn('RG-FOUNDATION', reg(pre(extra)).ids())

    def test_a_nothing_under_the_app_is_still_nothing(self):
        self.assertEqual(reg({'README.md': 'x\n'}).findings, [])

    def test_a_non_regular_lane_entry_is_red(self):
        files = pre()
        tree = gate.MemTree(files)
        entries = [e for e in tree.entries()]
        self.assertTrue(all(e.is_blob() for e in entries))
        rel = {e.path[len(gate.APP) + 1:]: e for e in entries}
        self.assertTrue(gate.pre_seed(rel))

        class Link:
            path = gate.APP + '/src/lib/contract/link.ts'
            mode = '120000'

            def is_blob(self):
                return False
        rel['src/lib/contract/link.ts'] = Link()
        self.assertFalse(gate.pre_seed(rel))


class SeededUnchanged(unittest.TestCase):
    def test_a_seeded_tree_still_passes(self):
        self.assertEqual(reg(reg_files()).findings, [])

    def test_lane_files_beside_the_seed_still_pass(self):
        files = reg_files()
        files.update(pre())
        self.assertEqual(reg(files).findings, [])

    def test_each_missing_record_of_a_seeded_tree_is_red_even_with_lane_files(self):
        for record in ('GENERATOR.md', 'DEVIATIONS.md', 'package-lock.json', 'package-lock.review.json', 'src/routes/+layout.ts', 'playwright-image.lock'):
            with self.subTest(record):
                files = reg_files()
                files.update(pre())
                del files[gate.APP + '/' + record]
                self.assertIn('RG-FOUNDATION', reg(files).ids())

    def test_without_the_manifest_the_seed_is_red_not_pre_seed(self):
        files = reg_files()
        del files[gate.APP + '/GENERATOR.manifest']
        self.assertIn('RG-FOUNDATION', reg(files).ids())

    def test_an_unregistered_path_in_a_seeded_tree_is_red(self):
        files = reg_files()
        files[gate.APP + '/postcss.config.js'] = 'x'
        self.assertIn('RG-UNREGISTERED', reg(files).ids())


class TheRealTree(unittest.TestCase):
    def test_the_register_judge_has_nothing_to_say_about_this_tree(self):
        rep = gate.Report()
        gate.register(gate.DirTree(ROOT), rep)
        self.assertEqual(rep.findings, [])


if __name__ == '__main__':
    unittest.main()
