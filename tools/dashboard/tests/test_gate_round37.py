"""Regression tests for S4 round 37 (the bootstrap step of dashboard.yml that judges workflow-pin from head).

That step holds no token, and `gate.py workflow-pin` made its one api.github.com lookup (the tag of the checkout pin) without one: shared runner
addresses are refused by the unauthenticated limit, the judge answered CANNOT-CHECK and `required` failed. The head-run line of that judge now ends
with `--no-tag-lookup`, as the line of dashboard-trusted.yml does (the pin is still compared with main's constant); the authenticated base step
keeps the lookup. The gate's expected bootstrap lines (`bootstrap_judge_line`), `dashboard.yml` and its template change together. No other judge
makes a network call.
"""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.test_workflows import DASHBOARD, judge_dashboard  # noqa: E402

TEMPLATE = (ROOT / 'tools/dashboard/dashboard.yml.template').read_text()
HEAD_LINE = '/usr/bin/python3 -I -B head/tools/dashboard/gate.py workflow-pin --repo head --rev "$HEAD" --no-tag-lookup'
BASE_LINE = '/usr/bin/python3 -I -B base/tools/dashboard/gate.py workflow-pin --repo head --rev "$HEAD"'


def messages(text):
    rep = gate.Report()
    masked, _ = gate.mask_workflow(DASHBOARD)
    gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: text}), rep, masked, skip_tags=True)
    return rep


class TheLines(unittest.TestCase):
    def test_only_workflow_pin_takes_the_flag_in_the_bootstrap_line(self):
        for name in gate.JUDGES:
            expected = gate.judge_line('head', name) + (' --no-tag-lookup' if name == 'workflow-pin' else '')
            self.assertEqual(gate.bootstrap_judge_line(name), expected, name)
        self.assertIn(HEAD_LINE, gate.BOOTSTRAP_HEAD_LINES)
        self.assertNotIn(gate.judge_line('head', 'workflow-pin'), gate.BOOTSTRAP_HEAD_LINES)

    def test_the_base_line_keeps_the_lookup(self):
        self.assertEqual(gate.judge_line('base', 'workflow-pin'), BASE_LINE)
        self.assertNotIn('--no-tag-lookup', gate.judge_line('base', 'workflow-pin'))


class TheWorkflowAndItsTemplate(unittest.TestCase):
    def test_the_head_step_carries_the_flag_and_no_token_and_the_base_step_the_token_and_no_flag(self):
        for name, text in (('dashboard.yml', DASHBOARD), ('the template', TEMPLATE)):
            with self.subTest(name):
                self.assertEqual(text.count(HEAD_LINE), 1)
                self.assertEqual(text.count(BASE_LINE), 1)
                head_step = text[text.index('Judge workflow-pin from head in the bootstrap pull request'):]
                head_step = head_step[:head_step.index('\n      - name: Judge register')]
                self.assertNotIn('TOKEN', head_step)
                base_step = text[text.index('Judge workflow-pin from base'):text.index('Judge workflow-pin from head in the bootstrap')]
                self.assertIn('GH_TOKEN: ${{ github.token }}', base_step)
                self.assertNotIn('--no-tag-lookup', base_step)

    def test_the_template_is_the_workflow_with_the_two_slots_masked(self):
        masked, _pins = gate.mask_workflow(DASHBOARD)
        self.assertEqual(masked, TEMPLATE)

    def test_the_real_workflow_is_green(self):
        self.assertEqual(judge_dashboard().findings, [])

    def test_the_head_line_without_the_flag_is_red(self):
        rep = messages(DASHBOARD.replace(HEAD_LINE, HEAD_LINE.replace(' --no-tag-lookup', '')))
        self.assertIn('WF-BOOTSTRAP', rep.ids())

    def test_the_flag_on_the_base_line_or_on_another_head_line_is_red(self):
        self.assertTrue(messages(DASHBOARD.replace(BASE_LINE, BASE_LINE + ' --no-tag-lookup')).findings)
        other = '/usr/bin/python3 -I -B head/tools/dashboard/gate.py register --repo head --rev "$HEAD"'
        self.assertIn(other, DASHBOARD)
        self.assertIn('WF-BOOTSTRAP', messages(DASHBOARD.replace(other, other + ' --no-tag-lookup')).ids())

    def test_a_token_in_the_head_step_is_still_red(self):
        step = '      - name: Judge workflow-pin from head in the bootstrap pull request\n'
        with_token = DASHBOARD.replace(step + "        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}\n",
                                       step + "        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}\n        env:\n          GH_TOKEN: ${{ github.token }}\n", 1)
        self.assertNotEqual(with_token, DASHBOARD)
        self.assertIn('WF-BOOTSTRAP', messages(with_token).ids())


class NoOtherJudgeCallsTheNetwork(unittest.TestCase):
    def test_the_one_open_of_a_url_is_in_fetch_json_and_only_the_tag_lookup_reaches_it(self):
        source = (ROOT / 'tools/dashboard/gate.py').read_text()
        self.assertEqual(len(re.findall(r'\bopener\.open\(|urlopen\(', source)), 1)
        run = source[source.index('def run(args):'):]
        for command in ('agent-config', 'exact-pins', 'register', 'svelte-docs', 'plan', 'lock-review', 'policy-changed', 'sonar-pins'):
            block = run[run.index("cmd == '%s'" % command):]
            block = block[:block.index('elif cmd ==') if 'elif cmd ==' in block else len(block)]
            self.assertNotIn('check_pin_tags', block)
            self.assertNotIn('fetch_json', block)
            self.assertNotIn('token', block)


if __name__ == '__main__':
    unittest.main()
