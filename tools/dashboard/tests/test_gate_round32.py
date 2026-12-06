"""Regression tests for S4 round 32 (re-pin after the rebase onto main f82c586, and the generated-validators exclusion).

The `sonar.exclusions` line of our two mirror files gains `apps/dashboard/src/lib/contract/generated/**` (the UI contract lane lands the identical
line on main before its generated validators, so whichever pull request merges second is a no-op on that line). The three copies of the line, the
trusted settings, the automatic analysis file and `gate.SONARCLOUD_PROPERTIES`, stay equal, and the pin of the trusted settings is the regenerated one.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402

LINE = ('sonar.exclusions=tests/**,tools/dashboard/tests/**,apps/dashboard/package-lock.json,apps/dashboard/.claude/**,'
        'apps/dashboard/svelte-docs/**,apps/dashboard/src/lib/contract/generated/**')


class TheExclusionsLine(unittest.TestCase):
    def test_the_three_copies_carry_the_one_line(self):
        for name, text in (('.sonarcloud.properties', (ROOT / '.sonarcloud.properties').read_text()),
                           ('tools/ci/sonar-project.properties', (ROOT / 'tools/ci/sonar-project.properties').read_text()),
                           ('SONARCLOUD_PROPERTIES', gate.SONARCLOUD_PROPERTIES.decode())):
            with self.subTest(name):
                self.assertEqual([l for l in text.splitlines() if l.startswith('sonar.exclusions=')], [LINE])

    def test_the_trusted_settings_are_pinned_as_regenerated(self):
        path = 'tools/ci/sonar-project.properties'
        actual = gate.sonar_code_table(gate.DirTree(ROOT))[path]
        current, nxt = gate.SONAR_CODE_PINS[path]
        if (ROOT / (gate.SONAR_ANALYSIS_TEMPLATE_PATH + '.next')).exists():
            self.assertIn(actual, tuple(pin for pin in (current, nxt) if pin is not None))
        else:
            self.assertEqual(actual, current)
            self.assertIsNone(nxt)

    def test_the_old_line_is_not_accepted_by_the_agent_config_judge(self):
        old = gate.SONARCLOUD_PROPERTIES.replace(b',apps/dashboard/src/lib/contract/generated/**', b'')
        rep = gate.Report()
        gate.agent_config(gate.MemTree({'.sonarcloud.properties': old, 'AGENTS.md': 'Plain text.\n'}), rep)
        self.assertIn('AC-SONAR-CONTENT', rep.ids())


if __name__ == '__main__':
    unittest.main()
