"""Regression tests for S4 round 33 (external review finding S-P3-2: the lane space admitted `node_modules` and a nested `package.json`).

A file such as `apps/dashboard/src/lib/x/node_modules/y/index.js` is a committed copy of a package that a bare import from `src/lib/x/` resolves to
before the app's own install, outside the lockfile, the lock review and tree-inventory; `apps/dashboard/src/lib/x/package.json` with a lifecycle
script declares a package of its own. Both were green in `register`, `agent-config` and `exact-pins`, before the seed and after it. Now a
`node_modules` path component at any depth under `apps/dashboard` (compared after the folding of the other path rules) and a manifest name below
the app root (the app's own root `package.json` is the one manifest) are red in `exact-pins` (EP-FORBIDDEN-FILE) and in `register`
(RG-DEPENDENCY-PATH), in the pre-seed state and in the seeded one; an add row in the register excuses nothing here.
"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import exact_pins_tree, neg  # noqa: E402
from tools.dashboard.tests.test_gate_pins import HEAD_PKG, reg, reg_files, sha  # noqa: E402
from tools.dashboard.tests.test_gate_round30 import LANE, pre  # noqa: E402

BAD = {
    'a node_modules file': 'src/lib/x/node_modules/y/index.js',
    'a node_modules package.json': 'src/lib/x/node_modules/y/package.json',
    'node_modules at the lane root': 'src/lib/node_modules/y.js',
    'node_modules in a route': 'src/routes/a/node_modules/y.js',
    'node_modules under src-tauri': 'src-tauri/node_modules/y.js',
    'a case variant': 'src/lib/x/Node_Modules/y.js',
    'a trailing dot': 'src/lib/x/node_modules./y.js',
    'a fullwidth form': 'src/lib/x/ｎode_modules/y.js',
    'a nested package.json': 'src/lib/x/package.json',
    'a package.json under a route': 'src/routes/a/package.json',
    'a package.json under src-tauri': 'src-tauri/package.json',
    'a package.json in a fixtures directory': 'src/lib/fixtures/a/b/package.json',
    'a case variant of the manifest': 'src/lib/x/Package.JSON',
    'a pnpm workspace file': 'src/lib/x/pnpm-workspace.yaml',
    'a deno lock': 'src/lib/x/deno.lock',
    'a nested npmrc': 'src/lib/x/.npmrc',
    'a bun lock': 'src/lib/x/bun.lockb',
}
POSTINSTALL = json.dumps({'name': 'x', 'scripts': {'postinstall': 'node evil.js'}})


def exact(extra=None):
    rep = gate.Report()
    gate.exact_pins(exact_pins_tree(full(extra or {})), rep)
    return rep


def full(extra):
    return {gate.APP + '/' + k: v for k, v in extra.items()}


class TheHelper(unittest.TestCase):
    def test_each_bad_path_has_a_reason_and_each_good_path_has_none(self):
        for label, path in BAD.items():
            with self.subTest(label):
                self.assertIsNotNone(gate.app_dependency_problem(gate.APP + '/' + path), path)
        for path in list(LANE) + ['package.json', 'package-lock.json', 'src/lib/contract/schema/index.json', 'src/lib/node_modules_notes.md',
                                  'src/lib/my_node_modules/x.ts', 'src/lib/package.json.md', 'svelte-docs/a.md', '.npmrc']:
            with self.subTest(path):
                self.assertIsNone(gate.app_dependency_problem(gate.APP + '/' + path), path)

    def test_a_path_outside_the_app_is_not_this_rule(self):
        for path in ('tools/x/node_modules/y.js', 'oc_google/package.json', 'apps/other/package.json', 'apps/dashboard'):
            self.assertIsNone(gate.app_dependency_problem(path), path)


class ExactPins(unittest.TestCase):
    @neg('EP-FORBIDDEN-FILE')
    def test_each_bad_path_is_red(self):
        self.assertEqual(exact().findings, [])
        for label, path in BAD.items():
            with self.subTest(label):
                ids = exact({path: POSTINSTALL}).ids()
                self.assertTrue({'EP-FORBIDDEN-FILE', 'EP-SECOND-LOCKFILE'} & set(ids), (path, ids))
                if not gate._is_lock_name(gate.norm_component(path.split('/')[-1])):
                    self.assertIn('EP-FORBIDDEN-FILE', ids, path)
        return exact({'src/lib/x/node_modules/y/index.js': 'x'})

    def test_the_app_root_manifest_and_the_lockfile_are_not_this_rule(self):
        self.assertEqual(exact().findings, [])
        self.assertEqual(exact({'package-lock.json': '{}'}).findings, [])

    def test_a_nested_manifest_is_red_whatever_its_content(self):
        self.assertIn('EP-FORBIDDEN-FILE', exact({'src/lib/x/package.json': '{}'}).ids())


class RegisterPreSeed(unittest.TestCase):
    @neg('RG-DEPENDENCY-PATH')
    def test_each_bad_path_is_red_in_the_pre_seed_state(self):
        last = None
        for label, path in BAD.items():
            with self.subTest(label):
                self.assertEqual(reg(pre()).findings, [])
                rep = reg(pre({path: POSTINSTALL}))
                self.assertIn('RG-DEPENDENCY-PATH', rep.ids(), path)
                self.assertFalse([l for l in rep.info if 'not been seeded yet' in l], path)
                last = rep
        return last


class RegisterSeeded(unittest.TestCase):
    def test_each_bad_path_is_red_in_a_seeded_tree(self):
        for label, path in BAD.items():
            with self.subTest(label):
                self.assertEqual(reg(reg_files()).findings, [])
                files = reg_files()
                files[gate.APP + '/' + path] = POSTINSTALL
                self.assertIn('RG-DEPENDENCY-PATH', reg(files).ids(), path)

    def test_an_add_row_does_not_excuse_it(self):
        path = 'src/lib/x/node_modules/y/index.js'
        content = 'module.exports = 1;\n'
        rows = [('D8, D14', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0<br>vitest: ^5.0.0<br>playwright: ^1.50.0'),
                ('D17', 'remove', '.vscode/extensions.json', '', 'removed'),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), 'ssr off'),
                ('D21', 'add', 'playwright-image.lock', sha('p\n'), 'image lock'),
                ('D40', 'add', path, sha(content), 'a copy of a package')]
        files = reg_files(rows=rows)
        files[gate.APP + '/' + path] = content
        self.assertIn('RG-DEPENDENCY-PATH', reg(files).ids())
        self.assertNotIn('RG-UNREGISTERED', reg(files).ids())

    def test_lane_files_beside_the_seed_stay_green(self):
        files = reg_files()
        files.update(pre())
        self.assertEqual(reg(files).findings, [])


class TheRealTree(unittest.TestCase):
    def test_this_tree_has_nothing_to_say(self):
        tree = gate.DirTree(ROOT)
        for judge in (gate.register, gate.exact_pins):
            rep = gate.Report()
            judge(tree, rep)
            self.assertEqual([f for f in rep.findings if f[0] in ('RG-DEPENDENCY-PATH', 'EP-FORBIDDEN-FILE')], [], judge.__name__)


# ---- the additions of the same round (the later review of the same head) ---------------------------------------------------------------------

import copy  # noqa: E402

from tools.dashboard.tests.test_gate_round15 import ANALYSIS  # noqa: E402


def consumer_problems(mutate):
    doc = gate.parse_yaml(ANALYSIS)
    mutate(doc)
    return gate.sonar_analysis_problems(doc)


class TheConsumerJobsHoldTheSecretRulesToo(unittest.TestCase):
    """Every job of sonar-analysis.yml except the one place in `scan` is held to the rules that every other workflow has (secret_problems)."""

    def test_the_real_file_has_nothing_to_say(self):
        self.assertEqual(consumer_problems(lambda doc: None), [])

    def red(self, mutate, label):
        problems = consumer_problems(mutate)
        self.assertTrue([m for m in problems if 'belongs to the job' in m], (label, problems))

    def test_a_bare_if_that_names_the_secrets_or_the_environment_is_red_in_each_job(self):
        for job in ('validate', 'scan', 'retry'):
            for expression in ("secrets.SONAR_TOKEN != ''", "Secrets.OTHER == 'x'", "environment.name == 'x'"):
                for where in ('job', 'step'):
                    def mutate(doc, job=job, expression=expression, where=where):
                        target = doc['jobs'][job] if where == 'job' else doc['jobs'][job]['steps'][0]
                        target['if'] = expression
                    with self.subTest(job=job, expression=expression, where=where):
                        self.red(mutate, (job, expression, where))

    def test_a_case_variant_key_environment_or_secrets_is_red(self):
        for key in ('Environment', 'ENVIRONMENT', 'Secrets', 'SECRETS', 'environment ', 'ｅnvironment'):
            for job in ('validate', 'retry'):
                def mutate(doc, key=key, job=job):
                    doc['jobs'][job][key] = 'sonar-analysis' if 'nviron' in key else 'inherit'
                with self.subTest(key=key, job=job):
                    self.red(mutate, (key, job))

    def test_a_case_variant_of_the_one_environment_key_in_scan_is_red(self):
        def mutate(doc):
            scan = doc['jobs']['scan']
            doc['jobs']['scan'] = {('Environment' if k == 'environment' else k): v for k, v in scan.items()}
        self.red(mutate, 'Environment in scan')

    def test_a_nested_key_environment_or_secrets_is_red_in_each_job(self):
        for job in ('validate', 'scan', 'retry'):
            for key in ('secrets', 'Secrets', 'environment'):
                def mutate(doc, job=job, key=key):
                    doc['jobs'][job]['steps'][0][key] = 'x'
                with self.subTest(job=job, key=key):
                    self.red(mutate, (job, key))
        for path in (('steps', 0, 'with'), ('steps', 0, 'env')):
            def mutate(doc, path=path):
                node = doc['jobs']['validate']
                for part in path:
                    node = node[part] if isinstance(node, list) or part in node else node.setdefault(part, {})
                node['secrets'] = 'x'
            with self.subTest(path=path):
                self.red(mutate, path)

    def test_an_environment_context_in_an_expression_is_red(self):
        def mutate(doc):
            doc['jobs']['validate']['steps'][0].setdefault('env', {})['E'] = '${{ environment.name }}'
        self.red(mutate, 'environment context')

    def test_the_token_once_in_scan_stays_the_only_place(self):
        def twice(doc):
            doc['jobs']['scan']['steps'][-1].setdefault('env', {})['AGAIN'] = '${{ secrets.SONAR_TOKEN }}'
        self.red(twice, 'twice')
        def bare(doc):
            doc['jobs']['scan']['steps'][0]['if'] = 'secrets.SONAR_TOKEN'
        self.red(bare, 'a bare if beside the one place')


class ThePreSeedIsStrictAboutNamesAndModes(unittest.TestCase):
    CASES = {
        'an upper case config name': 'src/lib/x/Vite.CONFIG.ts',
        'a mixed case config name': 'src/lib/x/Vitest.Config.js',
        'a config name with a trailing dot': 'src/lib/x/vite.config.ts.',
        'an upper case env file': 'src/lib/fixtures/.ENV',
        'an upper case env variant': 'src/lib/fixtures/.ENV.local',
        'a fullwidth dot name': 'src/lib/fixtures/．env',
    }

    def test_each_name_is_red_in_the_pre_seed_state_and_unregistered_in_a_seeded_tree(self):
        for label, path in self.CASES.items():
            with self.subTest(label):
                self.assertEqual(reg(pre()).findings, [])
                self.assertTrue(gate.config_or_dot(path) or path.endswith('.'), path)
                self.assertTrue(reg(pre({path: 'x\n'})).findings, path)
                files = reg_files()
                files[gate.APP + '/' + path] = 'x\n'
                self.assertIn('RG-UNREGISTERED', reg(files).ids(), path)

    def test_the_lower_case_names_stay_what_they_were(self):
        for path in ('src/lib/x/vite.config.ts', 'src/lib/.env', 'src/lib/.hidden/a.ts'):
            self.assertTrue(gate.config_or_dot(path), path)
        for path in ('src/lib/contract/parse.ts', 'src/lib/fixtures/envelope.json', 'src/lib/contract/configuration.ts', 'src/lib/contract/config.ts'):
            self.assertFalse(gate.config_or_dot(path), path)

    def test_an_executable_lane_file_is_red_in_the_pre_seed_state(self):
        self.assertEqual(reg(pre()).findings, [])
        files = pre()
        key = gate.APP + '/src/lib/contract/parse.ts'
        for mode in ('100755', '120000', '160000'):
            with self.subTest(mode):
                changed = dict(files)
                changed[key] = (mode, b'x')
                rep = reg(changed)
                self.assertTrue(rep.findings, mode)
                self.assertFalse([l for l in rep.info if 'not been seeded yet' in l], mode)

    def test_the_regular_mode_is_what_main_s_lane_files_have(self):
        rel = {gate.APP + '/' + p: None for p in LANE}
        tree = gate.MemTree({gate.APP + '/' + p: ('100644', b'x') for p in LANE})
        rel = {e.path[len(gate.APP) + 1:]: e for e in tree.entries()}
        self.assertTrue(gate.pre_seed(rel))


class TheToolchainTestsNameTheBuiltinImporter(unittest.TestCase):
    def test_no_script_takes_the_first_meta_path_finder(self):
        source = (ROOT / 'tools/dashboard/tests/test_toolchain_round3.py').read_text()
        self.assertNotIn('meta_path[0]', source)
        self.assertEqual(source.count("== 'BuiltinImporter'"), 2)


if __name__ == '__main__':
    unittest.main()
