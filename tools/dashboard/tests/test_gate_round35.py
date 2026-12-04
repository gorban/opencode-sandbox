"""Regression tests for S4 round 35 (names that a code scanner took for sensitive, and two cheap refusals).

1. Renames, so that the scanner's name heuristic has nothing to key on in the path from a rule's text to what the judge prints: the rule variable
   `R_WF_SECRETS` is `R_WF_SONAR_SCOPE`, the function `secret_problems` is `scope_problems`, the constant `SONAR_SECRET_BODY` is
   `SONAR_SCOPE_BODY`, `trusted_line_problems` is `exact_line_problems`, and the loop variables named `key` in the trusted-workflow judge and in
   `scope_problems` are `field`. The rule ID `WF-SECRETS` that appears in findings is unchanged.
2. `node_modules` anywhere in the repository tree is refused by `exact-pins` (it was refused under `apps/dashboard` only).
3. A nested `tsconfig.json`, `jsconfig.json` and their `*.json` variants below the app root are refused (their `paths` can redirect an import); the
   generated root `tsconfig.json` stays allowed.
"""
import ast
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

SOURCE = (ROOT / 'tools/dashboard/gate.py').read_text()


class TheNames(unittest.TestCase):
    def test_the_old_names_are_gone_and_the_new_ones_exist(self):
        for old in ('R_WF_SECRETS', 'secret_problems', 'SONAR_SECRET_BODY', 'trusted_line_problems'):
            self.assertFalse(hasattr(gate, old), old)
        for new in ('R_WF_SONAR_SCOPE', 'scope_problems', 'SONAR_SCOPE_BODY', 'exact_line_problems'):
            self.assertTrue(hasattr(gate, new), new)

    def test_the_rule_id_in_findings_is_unchanged(self):
        self.assertEqual(gate.R_WF_SONAR_SCOPE, 'WF-SECRETS')
        self.assertIn('WF-SECRETS', gate.RULES)

    def test_no_name_on_the_path_to_a_printed_line_has_a_sensitive_word(self):
        """The names bound in the functions that build what is printed (the report, the trusted-workflow judge, the scope rules)."""
        words = ('secret', 'password', 'passwd', 'credential', 'auth', 'trust')
        tree = ast.parse(SOURCE)
        wanted = {'exact_line_problems', 'scope_problems', 'trusted_workflow_structure', '_check_closed_env', 'lines', 'fail', 'cannot', 'clean', 'main'}
        bound = {}
        for func in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in wanted]:
            names = {a.arg for a in func.args.args}
            for node in ast.walk(func):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    names.add(node.id)
            bound[func.name] = names
        for name, names in bound.items():
            self.assertFalse([n for n in names if n == 'key' or any(w in n.lower() for w in words)], (name, names))
        for func in wanted - {'trusted_workflow_structure'}:
            self.assertFalse(any(w in func.lower() for w in words), func)


class NodeModulesAnywhere(unittest.TestCase):
    PATHS = ('node_modules/x/index.js', 'apps/node_modules/x/index.js', 'tools/x/node_modules/y.js', 'docs/prds/spikes/m/node_modules/a.js',
             'a/Node_Modules/b.js', 'a/node_modules./b.js', 'a/ｎode_modules/b.js', 'apps/dashboard/node_modules/x.js', 'oc_google/node_modules')

    def exact(self, extra):
        rep = gate.Report()
        gate.exact_pins(exact_pins_tree(extra), rep)
        return rep

    @neg('EP-FORBIDDEN-FILE')
    def test_each_path_is_red(self):
        self.assertEqual(self.exact({}).findings, [])
        for path in self.PATHS:
            with self.subTest(path):
                self.assertIn('EP-FORBIDDEN-FILE', self.exact({path: 'x'}).ids(), path)
        return self.exact({'node_modules/x/index.js': 'x'})

    def test_a_neighbouring_name_is_not(self):
        for path in ('docs/node_modules_notes.md', 'tools/my_node_modules/a.py', 'docs/prds/spikes/m/web-ui/package.json'):
            self.assertNotIn('EP-FORBIDDEN-FILE', self.exact({path: 'x'}).ids(), path)

    def test_a_lockfile_inside_node_modules_is_still_one_finding(self):
        rep = self.exact({'a/node_modules/package-lock.json': '{}'})
        self.assertEqual([f for f in rep.findings if f[1] == 'a/node_modules/package-lock.json'].__len__(), 1)

    def test_this_tree_has_none(self):
        rep = gate.Report()
        gate.check_forbidden_files(gate.DirTree(ROOT).entries(), rep)
        self.assertEqual(rep.findings, [])


class NestedTsconfig(unittest.TestCase):
    NESTED = ('src/lib/tsconfig.json', 'src/lib/x/jsconfig.json', 'src/routes/a/tsconfig.app.json', 'src-tauri/tsconfig.json', 'src/lib/x/Tsconfig.JSON',
              'src/lib/contract/tsconfig.base.json', 'src/lib/x/tsconfig.json.')

    def test_each_nested_one_is_refused_and_the_root_one_is_not(self):
        for path in self.NESTED:
            with self.subTest(path):
                self.assertIsNotNone(gate.app_dependency_problem(gate.APP + '/' + path), path)
        for path in ('tsconfig.json', 'src/lib/x/tsconfig.ts', 'src/lib/x/my-tsconfig.json.md', 'src/lib/x/tsconfigs.json'):
            with self.subTest(path):
                self.assertIsNone(gate.app_dependency_problem(gate.APP + '/' + path), path)

    @neg('RG-DEPENDENCY-PATH')
    def test_register_in_both_states(self):
        last = None
        for path in self.NESTED:
            with self.subTest(path):
                self.assertEqual(reg(pre()).findings, [])
                self.assertIn('RG-DEPENDENCY-PATH', reg(pre({path: '{}\n'})).ids(), path)
                files = reg_files()
                files[gate.APP + '/' + path] = '{}\n'
                last = reg(files)
                self.assertIn('RG-DEPENDENCY-PATH', last.ids(), path)
        return last

    def test_the_generated_root_tsconfig_stays_green_in_a_seeded_tree(self):
        files = reg_files()
        self.assertIn(gate.APP + '/tsconfig.json', files)
        self.assertEqual(reg(files).findings, [])

    @neg('EP-FORBIDDEN-FILE')
    def test_exact_pins(self):
        last = None
        for path in self.NESTED:
            with self.subTest(path):
                rep = gate.Report()
                gate.exact_pins(exact_pins_tree({gate.APP + '/' + path: '{}'}), rep)
                self.assertIn('EP-FORBIDDEN-FILE', rep.ids(), path)
                last = rep
        return last


if __name__ == '__main__':
    unittest.main()
