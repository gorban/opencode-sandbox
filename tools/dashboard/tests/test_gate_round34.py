"""Regression tests for S4 round 34 (more manifest names under apps/dashboard, to fail closed).

`package.yaml`, `package.json5`, `bunfig.toml`, `deno.json` and `deno.jsonc` are read by package managers and runtimes as a project's own
manifest or configuration. None belongs to the app, so each is refused at any depth under `apps/dashboard` (the app root included), in
`exact-pins` (EP-FORBIDDEN-FILE) and in `register` (RG-DEPENDENCY-PATH), before and after the seed. Names are compared after the folding of
the other path rules.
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

NAMES = ('package.yaml', 'package.json5', 'bunfig.toml', 'deno.json', 'deno.jsonc')
PLACES = ('', 'src/lib/x/', 'src/lib/contract/schema/', 'src-tauri/')


def paths():
    for name in NAMES:
        for place in PLACES:
            yield place + name
    yield 'src/lib/x/Package.YAML'
    yield 'src/lib/x/DENO.JSON'
    yield 'src/lib/x/bunfig.toml.'


class TheNames(unittest.TestCase):
    def test_the_names_are_those_of_the_brief(self):
        self.assertEqual(tuple(gate.APP_EXTRA_MANIFEST_NAMES), NAMES)

    def test_each_is_refused_at_every_depth_and_a_neighbouring_name_is_not(self):
        for path in paths():
            with self.subTest(path):
                self.assertIsNotNone(gate.app_dependency_problem(gate.APP + '/' + path), path)
        for path in ('package.yml', 'deno.lockfile.md', 'src/lib/x/package.json.md', 'src/lib/x/my-deno.json.ts', 'src/lib/bunfig.ts', 'src/lib/x/package.yaml.md'):
            with self.subTest(path):
                self.assertIsNone(gate.app_dependency_problem(gate.APP + '/' + path), path)

    def test_a_path_outside_the_app_is_not_this_rule(self):
        for path in ('deno.json', 'apps/other/package.yaml', 'tools/x/bunfig.toml', 'docs/prds/spikes/a/deno.jsonc'):
            self.assertIsNone(gate.app_dependency_problem(path), path)


class TheJudges(unittest.TestCase):
    @neg('EP-FORBIDDEN-FILE')
    def test_exact_pins(self):
        for path in paths():
            with self.subTest(path):
                rep = gate.Report()
                gate.exact_pins(exact_pins_tree({gate.APP + '/' + path: 'x'}), rep)
                self.assertIn('EP-FORBIDDEN-FILE', rep.ids(), path)
        rep = gate.Report()
        gate.exact_pins(exact_pins_tree({gate.APP + '/deno.json': 'x'}), rep)
        return rep

    @neg('RG-DEPENDENCY-PATH')
    def test_register_pre_seed_and_seeded(self):
        last = None
        for path in paths():
            with self.subTest(path):
                self.assertEqual(reg(pre()).findings, [])
                self.assertIn('RG-DEPENDENCY-PATH', reg(pre({path: 'x\n'})).ids(), path)
                files = reg_files()
                files[gate.APP + '/' + path] = 'x\n'
                last = reg(files)
                self.assertIn('RG-DEPENDENCY-PATH', last.ids(), path)
        return last


if __name__ == '__main__':
    unittest.main()
