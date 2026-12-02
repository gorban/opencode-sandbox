"""Regression tests for S4 round 26 (re-review 19: N32, N33; N34 is in test_gate_round25).

N32: the round 24 expression scan (`\\$\\{\\{(.*?)\\}\\}` with finditer) and the YAML reader's `re.sub` of the same shape rescanned to the end of the
text from every `${{` that had no end: quadratic on a fork's workflow file in the required job. One linear scanner (`expression_spans`) serves
both. The same sweep found two more loops that copied the rest of the text per item (the reader's flow collections, the box.py text rule).
N33: a `}}` inside a quoted string of an expression ended the scan early, so the words after it were never judged. Inside an expression a
single quote opens a string in which `''` is an escaped quote and `}}` ends nothing; an expression or a string that never ends takes the rest.
"""
import pathlib
import re
import sys
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.test_gate_round24 import BASELINES, BASELINES_PATH, PR, PR_PATH, files, job, secrets, spoof  # noqa: E402


def timed(function, *args):
    start = time.monotonic()
    result = function(*args)
    return time.monotonic() - start, result


class TheScanner(unittest.TestCase):
    def spans(self, text):
        return [(text[s + 3:e - 2 if t else e], t) for s, e, t in gate.expression_spans(text)]

    def test_plain_expressions(self):
        self.assertEqual(self.spans('a ${{ x }} b ${{y}} c'), [(' x ', True), ('y', True)])
        self.assertEqual(self.spans('no expression'), [])
        self.assertEqual(self.spans('${{}}'), [('', True)])
        self.assertEqual(self.spans('${{ a }}${{ b }}'), [(' a ', True), (' b ', True)])
        self.assertEqual(self.spans('${{ a\n b }}'), [(' a\n b ', True)])

    def test_it_agrees_with_the_lazy_pattern_where_no_string_is_involved(self):
        old = re.compile(r'\$\{\{(.*?)\}\}', re.DOTALL)
        for text in ('x ${{ github.sha }} y', '${{ a }} ${{ b }} tail', '${{${{ a }}', 'a }} b ${{ c }} }}', '$ { { ${{ x', '${{ a }} ${{ b'):
            terminated = [(m.group(1), True) for m in old.finditer(text)]
            self.assertEqual([s for s in self.spans(text) if s[1]], terminated, text)

    def test_a_close_inside_a_string_literal_does_not_end_the_expression(self):
        """N33: GitHub's string literals are single-quoted, with two quotes as the escape."""
        self.assertEqual(self.spans("${{ format('}}', secrets.X) }}"), [(" format('}}', secrets.X) ", True)])
        self.assertEqual(self.spans("${{ 'a''}}''b' }}"), [(" 'a''}}''b' ", True)])
        self.assertEqual(self.spans("${{ format('}}{0}', environment) }} x ${{ y }}"), [(" format('}}{0}', environment) ", True), (' y ', True)])
        self.assertEqual(self.spans("${{ 'it''s' }}"), [(" 'it''s' ", True)])
        self.assertEqual(self.spans("${{ '' }}"), [(" '' ", True)])
        self.assertEqual(self.spans("${{ 'a' == 'b' && x }}"), [(" 'a' == 'b' && x ", True)])

    def test_what_never_ends_takes_the_rest_of_the_text(self):
        self.assertEqual(self.spans('a ${{ secrets.X'), [(' secrets.X', False)])
        self.assertEqual(self.spans("a ${{ 'open }} secrets.X ${{ y }}"), [(" 'open }} secrets.X ${{ y }}", False)])
        self.assertEqual(self.spans('${{ x }} ${{ y'), [(' x ', True), (' y', False)])

    def test_the_quotes_outside_an_expression_mean_nothing(self):
        self.assertEqual(self.spans("it's ${{ a }} and 'b' ${{ c }}"), [(' a ', True), (' c ', True)])

    def test_the_mask_replaces_each_expression_and_the_bodies_are_listed(self):
        self.assertEqual(gate.mask_expressions("a ${{ x }} b ${{ format('}}') }} c"), 'a X b X c')
        self.assertEqual(gate.mask_expressions('a ${{ open'), 'a X')
        self.assertEqual(gate.mask_expressions('plain'), 'plain')
        self.assertEqual(gate.expression_bodies("${{ a }} ${{ format('}}', b) }}"), [' a ', " format('}}', b) "])


class LinearTime(unittest.TestCase):
    """The same hostile text at 1 MB, in every place that scans it. The old scans took minutes at this size (about 20 minutes for the
    quadratic one by extrapolation); each bound here is a second or two."""
    MB = 350000

    def test_the_scanner(self):
        for label, text in (('${{ only', '${{' * self.MB), ('open strings', "${{ " + "'a' " * self.MB), ('string with closes', "${{ '" + '}}' * self.MB),
                            ('many ends', '${{ }} ' * (self.MB // 2)), ('quotes before a close', "${{ " + "''" * self.MB + ' }}'),
                            ('a string past each close', "${{ 'a}}b' " * (self.MB // 3)), ('closes only', '}}' * self.MB), ("lone quotes", "'" * self.MB + '${{')):
            with self.subTest(label):
                seconds, _ = timed(gate.expression_spans, text)
                self.assertLess(seconds, 1.0, label)

    def test_the_secret_scan_of_a_hostile_comment_line(self):
        for hostile in ('${{' * self.MB, "${{ " + "'a' " * self.MB):
            text = '# ' + hostile + '\n'
            doc = gate.parse_yaml(PR)
            seconds, problems = timed(gate.secret_problems, doc, PR + text)
            self.assertLess(seconds, 1.5)

    def test_the_whole_name_judge_over_a_workflow_with_a_hostile_comment(self):
        hostile = PR + '# ' + '${{' * self.MB + '\n'
        seconds, rep = timed(spoof, files(**{PR_PATH: hostile}))
        self.assertLess(seconds, 3.0)
        self.assertEqual(secrets(rep, PR_PATH), [])           # the openers name nothing; the point is the time

    def test_the_reader_on_a_plain_scalar_of_openers(self):
        for value in ('${{' * 100000, "${{ 'a' " * 30000, '${{ x }} ' * 30000):
            seconds, doc = timed(gate.parse_yaml, 'k: ' + value + '\n')
            self.assertLess(seconds, 1.5, value[:12])
            self.assertIn('k', doc)

    def test_the_reader_on_long_flow_collections(self):
        for text in ('k: [' + '"a",' * 100000 + '"b"]\n', 'k: [' + "'a'," * 100000 + "'b']\n", 'k: [' + '[],' * 80000 + '[]]\n',
                     'k: [' + '{"a": "b"},' * 40000 + '{"a": "b"}]\n', 'k: {' + ', '.join('"k%d": "v"' % i for i in range(40000)) + '}\n'):
            seconds, doc = timed(gate.parse_yaml, text)
            self.assertLess(seconds, 2.0, text[:14])
            self.assertIn('k', doc)

    def test_the_box_py_text_rule(self):
        good = gate.BOX_PREFIX + ' mcp-cli list-sections\n'
        rep = gate.Report()
        seconds, _ = timed(gate._check_boxpy, 'skill.md', 'skill', good * 20000, rep)
        self.assertLess(seconds, 1.0)
        self.assertEqual(rep.findings, [])
        rep = gate.Report()
        gate._check_boxpy('skill.md', 'skill', good * 5 + 'box.py rm -rf\n', rep)
        self.assertTrue([f for f in rep.findings if f[0] == 'AC-BOXPY-FORM'])

    def test_the_reader_still_reads_what_it_read(self):
        self.assertEqual(gate.parse_yaml('k: ["a", \'b\', [1, 2], {x: y}]\n'), {'k': ['a', 'b', [1, 2], {'x': 'y'}]})
        self.assertEqual(gate.parse_yaml("k: 'it''s'\nj: \"a\\nb\"\n"), {'k': "it's", 'j': 'a\nb'})
        self.assertEqual(gate.parse_yaml('k: ${{ a ? b : c }}\n'), {'k': '${{ a ? b : c }}'})
        with self.assertRaises(gate.YamlError):
            gate.parse_yaml('k: a: b\n')
        with self.assertRaises(gate.YamlError):
            gate.parse_yaml('k: [1, 2\n')
        self.assertEqual(gate.parse_yaml("k: ${{ format('}}: x') }}\n"), {'k': "${{ format('}}: x') }}"})      # a colon in a string of an expression is not a mapping


class TheNames(unittest.TestCase):
    """N33 through the judge: the words after a `}}` inside a string are judged."""
    FORMS = (
        "${{ format('}}', secrets.SONAR_TOKEN) }}",
        "${{ format('a''}}''b', secrets.SONAR_TOKEN) }}",
        "${{ format('}}{0}', environment) }}",
        "${{ 'x' == '}}' && secrets.X }}",
        "${{ toJSON(secrets) }}",
        "${{ secrets.X",                                    # never ends
        "${{ 'never closed }} secrets.X",                   # a string that never closes takes the rest
        "${{ '}}' }} ${{ secrets.Y }}",                     # the second expression of the same line
    )

    def places(self, expression):
        return {
            'env': job('    steps:\n      - run: echo\n        env:\n          X: %s\n' % expression),
            'with': job('    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          token: %s\n' % expression),
            'run': job('    steps:\n      - run: echo %s\n' % expression),
            'if': job('    steps:\n      - if: %s\n        run: echo\n' % expression),
            'comment': job('    steps:\n      - run: echo\n') + '# %s\n' % expression,
        }

    def test_each_form_in_each_place_is_red(self):
        for form in self.FORMS:
            for place, body in self.places(form).items():
                with self.subTest(form=form, place=place):
                    rep = spoof(files(**{BASELINES_PATH: BASELINES + body}))
                    self.assertTrue(secrets(rep, BASELINES_PATH) or [f for f in rep.findings if f[1] == BASELINES_PATH], (form, place, rep.findings))

    def test_the_judged_names_come_from_after_the_close_in_a_string(self):
        for form in self.FORMS:
            names = []
            for body in gate.expression_bodies(form):
                names += gate._context_names(body)
            self.assertTrue(names, form)

    def test_what_names_nothing_stays_green(self):
        for form in ("${{ format('}}', github.sha) }}", "${{ 'a''b' }}", "${{ github.sha }} keep secrets ${{ github.run_id }}", "${{ format('{0}}}', github.sha) }}",
                     "${{ github.sha }} it's ${{ github.run_id }}"):
            with self.subTest(form):
                rep = spoof(files(**{BASELINES_PATH: BASELINES + job('    steps:\n      - run: echo\n        env:\n          X: %s\n' % form)}))
                self.assertEqual(secrets(rep, BASELINES_PATH), [], form)

    def test_the_word_inside_a_string_literal_is_red_too(self):
        """The names are read from the whole body, strings included: a string that spells the word is refused (fail closed, no real workflow has one)."""
        for form in ("${{ 'secrets' == github.event_name }}", "${{ 'environment' }}"):
            rep = spoof(files(**{BASELINES_PATH: BASELINES + job('    steps:\n      - run: echo\n        env:\n          X: %s\n' % form)}))
            self.assertTrue(secrets(rep, BASELINES_PATH), form)


if __name__ == '__main__':
    unittest.main()
