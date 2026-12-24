"""Regression tests for S4 round 27 (S7 -> S4, round 37: the merge checklist cannot tell which pull request head the trusted job judged).

The job prints one fixed line, after the check of the fetched head and before the merge:

    judged pr_head=<40 hex> base=<40 hex>

Both values are git's own output (`git rev-parse FETCH_HEAD` and `git rev-parse HEAD`, the two objects that the `test` lines before it tie to
the event's head and to main's commit), never text of the pull request. The gate requires the line once, in that place, byte for byte
(`gate.TRUSTED_RECORD_LINE`); the workflow and its template carry it together.
"""
import pathlib
import re
import shlex
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import good_trusted_yml, neg  # noqa: E402

LINE = 'printf \'judged pr_head=%s base=%s\\n\' "$(git rev-parse FETCH_HEAD)" "$(git rev-parse HEAD)"'
WORKFLOW = (ROOT / '.github' / 'workflows' / 'dashboard-trusted.yml').read_text()
TEMPLATE = (ROOT / 'tools' / 'dashboard' / 'dashboard-trusted.yml.template').read_text()
GOOD = good_trusted_yml()


def judged(text):
    rep = gate.Report()
    gate.check_trusted_workflow(gate.MemTree({gate.TRUSTED_PATH: text}), rep, None, skip_tags=True)
    return rep


def run_lines(text):
    doc = gate.parse_yaml(text)
    return gate.significant_lines(doc['jobs']['required']['steps'][1]['run'])


class TheLine(unittest.TestCase):
    def test_the_constant_is_exactly_the_documented_line(self):
        self.assertEqual(gate.TRUSTED_RECORD_LINE, LINE)
        self.assertEqual(gate.TRUSTED_OTHER_LINES, (LINE,))                       # the only exact line that is neither a git line nor a judge
        self.assertEqual(gate.TRUSTED_RUN_LINES, gate.TRUSTED_GIT_LINES[:3] + (LINE,) + gate.TRUSTED_GIT_LINES[3:])

    def test_the_workflow_and_its_template_carry_it_once_after_the_third_git_line(self):
        for label, text in (('workflow', WORKFLOW), ('template', TEMPLATE)):
            with self.subTest(label):
                lines = run_lines(text)
                self.assertEqual(lines.count(LINE), 1)
                self.assertEqual(lines[:6], list(gate.TRUSTED_GIT_LINES[:3]) + [LINE] + list(gate.TRUSTED_GIT_LINES[3:]))
                self.assertEqual(lines[6:], [gate.trusted_judge_line(n) for n in gate.TRUSTED_JUDGES])
        self.assertEqual(gate.mask_workflow(WORKFLOW)[0], TEMPLATE)

    def test_the_line_prints_the_two_objects_in_one_fixed_form(self):
        words = shlex.split(LINE)
        self.assertEqual(words, ['printf', 'judged pr_head=%s base=%s\\n', '$(git rev-parse FETCH_HEAD)', '$(git rev-parse HEAD)'])
        self.assertEqual(words[1].count('%'), 2)
        self.assertNotIn('$', words[1])
        for forbidden in ('PR_HEAD_SHA', 'PR_NUMBER', 'MAIN_SHA', 'github.', 'event', 'title', 'body', 'ref'):
            self.assertNotIn(forbidden, LINE.replace('rev-parse', ''), forbidden)
        # what printf makes of it, read by the checklist
        printed = words[1].replace('\\n', '\n') % ('a' * 40, 'b' * 40)
        self.assertRegex(printed, r'\Ajudged pr_head=([0-9a-f]{40}) base=([0-9a-f]{40})\n\Z')

    def test_the_real_files_pass_with_the_line(self):
        rep = gate.Report()
        gate.check_trusted_workflow(gate.DirTree(ROOT), rep, gate.load_templates(None, None, gate.TRUSTED_TEMPLATE_PATH), skip_tags=True)
        self.assertEqual(rep.findings, [])
        self.assertEqual(judged(GOOD).findings, [])
        self.assertEqual(judged(WORKFLOW).findings, [])


class TheGateRequiresIt(unittest.TestCase):
    INDENT = '          '

    def without(self, line):
        return GOOD.replace(self.INDENT + line + '\n', '', 1)

    @neg('WT-RUN')
    def test_a_missing_line_is_red(self):
        rep = judged(self.without(LINE))
        self.assertTrue([f for f in rep.findings if f[0] == 'WT-RUN' and 'record line' in f[2]], rep.findings)
        return rep

    def test_a_second_copy_is_red(self):
        text = GOOD.replace(self.INDENT + LINE + '\n', self.INDENT + LINE + '\n' + self.INDENT + LINE + '\n', 1)
        self.assertTrue([f for f in judged(text).findings if f[0] == 'WT-RUN' and 'record line' in f[2]])

    def test_a_line_in_another_place_is_red(self):
        first, third, fourth = gate.TRUSTED_GIT_LINES[0], gate.TRUSTED_GIT_LINES[2], gate.TRUSTED_GIT_LINES[3]
        judge = gate.trusted_judge_line(gate.TRUSTED_JUDGES[0])
        cases = {
            'before the first git line': GOOD.replace(self.INDENT + LINE + '\n', '', 1).replace(self.INDENT + first + '\n', self.INDENT + LINE + '\n' + self.INDENT + first + '\n', 1),
            'before the third': GOOD.replace(self.INDENT + LINE + '\n', '', 1).replace(self.INDENT + third + '\n', self.INDENT + LINE + '\n' + self.INDENT + third + '\n', 1),
            'after the merge tree line': GOOD.replace(self.INDENT + LINE + '\n', '', 1).replace(self.INDENT + fourth + '\n', self.INDENT + fourth + '\n' + self.INDENT + LINE + '\n', 1),
            'after the first judge': GOOD.replace(self.INDENT + LINE + '\n', '', 1).replace(self.INDENT + judge + '\n', self.INDENT + judge + '\n' + self.INDENT + LINE + '\n', 1),
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.assertNotEqual(text, GOOD)
                self.assertTrue([f for f in judged(text).findings if f[0] == 'WT-RUN'], label)

    def test_any_other_form_of_the_line_is_red(self):
        variants = {
            'echo': 'echo "judged pr_head=$(git rev-parse FETCH_HEAD) base=$(git rev-parse HEAD)"',
            'values from the environment': 'printf \'judged pr_head=%s base=%s\\n\' "$PR_HEAD_SHA" "$MAIN_SHA"',
            'a pull request title': 'printf \'judged pr_head=%s base=%s\\n\' "$PR_TITLE" "$(git rev-parse HEAD)"',
            'another order': 'printf \'judged base=%s pr_head=%s\\n\' "$(git rev-parse HEAD)" "$(git rev-parse FETCH_HEAD)"',
            'another word': 'printf \'checked pr_head=%s base=%s\\n\' "$(git rev-parse FETCH_HEAD)" "$(git rev-parse HEAD)"',
            'no newline': 'printf \'judged pr_head=%s base=%s\' "$(git rev-parse FETCH_HEAD)" "$(git rev-parse HEAD)"',
            'trailing text': LINE + ' extra',
            'the event field': 'printf \'judged pr_head=%s base=%s\\n\' "${{ github.event.pull_request.head.sha }}" "$(git rev-parse HEAD)"',
            'a command after it': LINE + ' && true',
        }
        for label, line in variants.items():
            with self.subTest(label):
                text = GOOD.replace(self.INDENT + LINE + '\n', self.INDENT + line + '\n', 1)
                rep = judged(text)
                self.assertTrue([f for f in rep.findings if f[0] == 'WT-RUN'], (label, rep.findings))

    def test_a_workflow_that_differs_from_its_template_only_by_the_line_is_red_by_the_pin(self):
        template = gate.Templates(TEMPLATE, None, gate.TRUSTED_TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH + '.next')
        head = gate.MemTree({gate.TRUSTED_PATH: WORKFLOW.replace('          ' + LINE + '\n', '', 1), gate.TRUSTED_TEMPLATE_PATH: TEMPLATE})
        rep = gate.Report()
        gate.check_trusted_workflow(head, rep, template, skip_tags=True)
        self.assertIn('WT-TEMPLATE', rep.ids())
        self.assertIn('WT-RUN', rep.ids())

    def test_the_other_gate_rules_on_the_workflow_still_hold_with_the_line(self):
        """No comment or blank line, no extra step, no token, no secrets: unchanged by the record line."""
        for label, text in (('a comment in the block', GOOD.replace(self.INDENT + LINE + '\n', self.INDENT + '# note\n' + self.INDENT + LINE + '\n', 1)),
                            ('a blank line', GOOD.replace(self.INDENT + LINE + '\n', self.INDENT + LINE + '\n\n', 1)),
                            ('an environment', GOOD.replace('    steps:\n', '    environment: x\n    steps:\n', 1)),
                            ('a secret', GOOD.replace('      PR_NUMBER:', '      TOKEN: ${{ secrets.X }}\n      PR_NUMBER:', 1))):
            with self.subTest(label):
                self.assertTrue(judged(text).findings, label)


if __name__ == '__main__':
    unittest.main()
