"""Regression tests for S4 round 6 (re-review 5: N10 P2; N11, N12, N13 P3). Each one fails on the round-5 gate.py (`gate.py.before-round6`).

N10  the restricted YAML reader refuses what a YAML parser reads differently: `?` explicit keys (block and flow), comments inside a flow
     collection, plain keys outside [A-Za-z_][A-Za-z0-9_-]*, and the rest of the sweep (flow scalars, missing commas, a `:` without a space,
     tags, anchors, `|2`, a sequence in a sequence item, folded scalars, integer spellings, nesting depth).
N11  every blob under `.github/` (the two bot configuration files included) is printable ASCII plus LF; the wording says exactly what is covered.
N12  no committed gate test names a path outside the repository or the operator's home.
N13  `01` and `001` are not the integer 1; `_partial` and every other regular expression of gate.py take ASCII digits and end with `\\Z`."""
import ast
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg  # noqa: E402
from tools.dashboard.tests.test_gate_pins import reg, reg_files, sha  # noqa: E402
from tools.dashboard.tests.test_gate_round4 import (GOOD, OFFENDERS, TRUSTED, dashboard_routes, trusted_routes)  # noqa: E402

TESTS = pathlib.Path(__file__).resolve().parent
PR = (ROOT / '.github' / 'workflows' / 'pr.yml').read_text()
CI = (ROOT / '.github' / 'workflows' / 'ci-baselines.yml').read_text()
REAL = {'pr.yml': PR, 'ci-baselines.yml': CI}


def spoof(files):
    rep = gate.Report()
    gate.check_name_spoofing(gate.MemTree(files), rep)
    return rep


def parsed(text):
    try:
        return gate.parse_yaml(text)
    except gate.YamlError as exc:
        return 'YamlError: %s' % exc


class Reader(unittest.TestCase):
    def refused(self, texts):
        for text in texts:
            with self.assertRaises(gate.YamlError, msg=ascii(text)):
                gate.parse_yaml(text)

    def reads(self, cases):
        for text, expected in cases:
            self.assertEqual(gate.parse_yaml(text), expected, ascii(text))


# ---------------------------------------------------------------------------------------
# N10: `?` explicit keys
# ---------------------------------------------------------------------------------------

class ExplicitKeys(Reader):
    """`?` is the explicit-key indicator in YAML 1.1 and 1.2, in flow mappings as well as blocks, and libyaml reads it in a flow
    collection even without a space after it. A reader that takes `? checks` for a plain key named `? checks` hides a permission."""

    def test_the_reviewers_flow_cases(self):
        self.refused([
            'on: {pull_request: {branches: [main]}, ? pull_request_target : {branches: [main]}}\n',
            'on: {? pull_request_target : {branches: [main]}}\n',
            'permissions: {contents: read, ? checks : write, ? statuses : write}\n',
            'permissions: {? checks : write}\n',
            'permissions: {? contents : write, ? checks : write}\n',
            'a: {? <<: {b: 1}}\n'])

    def test_flow_variants(self):
        self.refused(['a: [x?y]\n', 'a: {b: x?y}\n', 'a: {?b: 1}\n', 'a: {? b}\n', 'a: [? b : c]\n', 'a: [?b]\n', 'a: [? b]\n', 'a: {b: {? c : d}}\n', 'a: [[? b]]\n',
                      'a: {"x": 1, ? "y" : 2}\n', 'a: {b: ? c}\n', 'a: {b: ?c}\n', 'a: [x, ?]\n', 'a: {?: 1}\n', 'a: {b: 1, ?}\n'])

    def test_block_forms(self):
        self.refused(['? a\n: b\n', '? a : b\n', '?\n  a\n: b\n', 'a:\n  ? b\n  : c\n', '- ? a\n  : b\n', '?\n', '? \n', 'a: ?\n', 'a: ? b\n',
                      'a: ?b\n', '- ?b\n', '- ?\n', '?b: 1\n', 'a:\n  ?b: 1\n', 'a:\n  - ?\n'])

    def test_a_question_mark_that_is_text_stays_text(self):
        self.reads([('a: x?\n', {'a': 'x?'}), ('a: echo ? x\n', {'a': 'echo ? x'}), ('a: "? b"\n', {'a': '? b'}), ("a: '?'\n", {'a': '?'}),
                    ('a: {b: "?x", c: \'? y\'}\n', {'a': {'b': '?x', 'c': '? y'}}), ('a: ["x?y", "?"]\n', {'a': ['x?y', '?']}),
                    ('a: |\n  ? b\n  ?c\n', {'a': '? b\n?c\n'})])


# ---------------------------------------------------------------------------------------
# N10: comments inside flow collections
# ---------------------------------------------------------------------------------------

class FlowComments(Reader):
    """A `#` after white space starts a comment in flow context too, and libyaml-style scanners ignore indentation inside a flow
    collection, so `{a: #}` followed by `, b: c}` on the next line is one mapping that holds `b`. This reader reads one line only."""

    def test_the_reviewers_cases(self):
        self.refused(['on: {pull_request: #}\n, pull_request_target: }\n', 'permissions: {actions: read #}\n    , checks: write}\n',
                      'a:\n  b: {c: d #}\n  , e: f}\n', 'a: [b #]\n    , c]\n'])

    def test_every_hash_outside_a_quoted_scalar_in_a_flow_collection(self):
        self.refused(['a: {b: c #}\n', 'a: [b #]\n', 'a: {b: #c}\n', 'a: {b: c#d}\n', 'a: [b#]\n', 'a: {#x: 1}\n', 'a: [#x]\n', 'a: [#]\n',
                      'a: {b: [c, #d]}\n', 'a: {b: c, #d: e}\n', 'a: [b, c] , #d\n', 'a: {b #x: 1}\n'])

    def test_a_comment_after_the_collection_needs_white_space(self):
        self.refused(['a: [b]#c\n', 'a: {b: c}#d\n', 'a: "x"#c\n', "a: 'x'#c\n", 'a: [b] x\n', 'a: "x" y\n'])
        self.reads([('a: [b] # c\n', {'a': ['b']}), ('a: {b: c}   # d\ne: 1\n', {'a': {'b': 'c'}, 'e': 1}), ("a: 'x' # y\n", {'a': 'x'}),
                    ('a: ["x #y", \'#z\']\n', {'a': ['x #y', '#z']}), ('a: {"b #c": "d #e"}\n', {'a': {'b #c': 'd #e'}})])


# ---------------------------------------------------------------------------------------
# N10: plain keys
# ---------------------------------------------------------------------------------------

class PlainKeys(Reader):
    """A key is a word [A-Za-z_][A-Za-z0-9_-]* or a quoted string: a continuation line such as `, pull_request_target` or `] : x` can never
    become a key, and nothing that starts with an indicator is one."""

    def test_refused_block_keys(self):
        self.refused(['a b: 1\n', 'a:b: 1\n', '-a: 1\n', '.a: 1\n', '1a: 1\n', 'a.b: 1\n', ', x: 1\n', '] : 1\n', '} : 1\n', 'x y:\n  z: 1\n',
                      'a:\n  b c: 1\n', '- a b: 1\n', '? : 1\n', ': 1\n', '${{ x }}: 1\n', 'a: 1\n, pull_request_target: 2\n',
                      'a:\n  b: 1\n  , c: 2\n', '--- a: b\n'])

    def test_refused_flow_keys(self):
        self.refused(['a: {b c: 1}\n', 'a: {b.c: 1}\n', 'a: {-b: 1}\n', 'a: {1b: 1}\n', 'a: {, b: 1}\n', 'a: {[b]: 1}\n', 'a: {{b: 1}: 2}\n',
                      'a: {b: 1, : 2}\n', 'a: {: 2}\n', 'a: {%b: 1}\n', 'a: {b}\n', 'a: {b, c: 1}\n', 'a: {b: 1, c}\n'])

    def test_words_and_quoted_keys_still_read(self):
        self.reads([('runs-on: x\n', {'runs-on': 'x'}), ('_a: 1\n', {'_a': 1}), ('A_B-c: 1\n', {'A_B-c': 1}), ('a-1: 2\n', {'a-1': 2}),
                    ('"a b": 1\n', {'a b': 1}), ("'a.b': 1\n", {'a.b': 1}), ('a :  1\n', {'a': 1}), ('a:\n  - b: 1\n    c: 2\n', {'a': [{'b': 1, 'c': 2}]}),
                    ('a: {b: 1, "c d": 2, e-f: 3}\n', {'a': {'b': 1, 'c d': 2, 'e-f': 3}}), ('on: {pull_request: {}}\n', {'on': {'pull_request': {}}})])

    def test_a_flow_key_is_a_string_as_a_block_key_is(self):
        self.assertEqual(gate.parse_yaml('a: {true: 1, null: 2}\n'), {'a': {'true': 1, 'null': 2}})
        self.assertEqual(gate.parse_yaml('a:\n  true: 1\n  null: 2\n'), {'a': {'true': 1, 'null': 2}})
        self.refused(['a: {15: 1}\n'])


# ---------------------------------------------------------------------------------------
# N10: the rest of the sweep
# ---------------------------------------------------------------------------------------

class FlowSweep(Reader):
    def test_commas_are_required_and_empty_items_are_not_items(self):
        self.refused(["a: ['a' 'b']\n", "a: [a, 'b' c]\n", "a: {a: 'x' b: 'y'}\n", 'a: {a: 1 b: 2}\n', 'a: [a, , b]\n', 'a: [,a]\n', 'a: [,]\n',
                      'a: {,}\n', 'a: {a: 1,,b: 2}\n', 'a: [a,,b]\n', 'a: {,a: 1}\n', 'a: [a}\n', 'a: {a: 1]\n', 'a: [a]]\n', 'a: [[a]\n',
                      'a: {a: [b}\n', 'a: {a: 1\n', 'a: [a\n', 'a: [a,\n', 'a: {a:\n', 'a: {a: 1,\n', 'a: [\n'])

    def test_a_colon_needs_a_space_and_a_plain_scalar_holds_none(self):
        self.refused(['a: {b:c}\n', 'a: {"b":c}\n', 'a: {b:}\n', 'a: [b:c]\n', 'a: [b: c]\n', 'a: ["b": c]\n', 'a: {b: c: d}\n', 'a: {b: c:d}\n',
                      'a: [a:]\n', 'a: {a: http://x}\n', 'a: [a, b: c]\n'])

    def test_tags_anchors_aliases_and_reserved_starts(self):
        self.refused(['a: [!!str a]\n', 'a: [&x a]\n', 'a: [*x]\n', 'a: {a: &x b}\n', 'a: {a: !t b}\n', 'a: {&k a: b}\n', 'a: {*k : b}\n',
                      'a: {!k a: b}\n', 'a: [%a]\n', 'a: [@a]\n', 'a: [`a]\n', 'a: [|a]\n', 'a: [>a]\n', 'a: [- a]\n', 'a: [-]\n', 'a: [-, a]\n',
                      'a: [a"b]\n', "a: [a'b]\n", 'a: [a, !!str]\n', 'a: {a: *x}\n', 'a: [<<]\n', 'a: {a: ?}\n', 'a: [a, ,]\n'])

    def test_multi_line_flow_and_multi_line_scalars_are_unterminated(self):
        self.refused(['a: [b,\n  c]\n', 'a: {b: c,\n  d: e}\n', 'a: [\n  b]\n', 'a: "b\n  c"\n', "a: 'b\n  c'\n", 'a: b\n  c\n', 'a:\n  - "b\n    c"\n',
                      'a: {b: "c\n  d"}\n', 'a: [b\n, c]\n'])

    def test_what_a_flow_collection_may_hold(self):
        self.reads([('a: {}\n', {'a': {}}), ('a: []\n', {'a': []}), ('a: [b, c]\n', {'a': ['b', 'c']}), ('a: [b, c,]\n', {'a': ['b', 'c']}),
                    ('a: {b: 1,}\n', {'a': {'b': 1}}), ('a: {b: , c: 2}\n', {'a': {'b': None, 'c': 2}}), ('a: {b: }\n', {'a': {'b': None}}),
                    ('a: [[1, 2], {b: c}]\n', {'a': [[1, 2], {'b': 'c'}]}),
                    ('a: [a b, c-d, e/f, g.h, ~, null, true, -1, "q", \'r\', x/**]\n', {'a': ['a b', 'c-d', 'e/f', 'g.h', None, None, True, -1, 'q', 'r', 'x/**']}),
                    ("a: [  b  ,  'c'  ]\n", {'a': ['b', 'c']}), ('a: {b: [c, d], e: {f: g}}\n', {'a': {'b': ['c', 'd'], 'e': {'f': 'g'}}})])

    def test_duplicate_keys_in_a_flow_mapping(self):
        self.refused(['a: {b: 1, b: 2}\n', 'a: {b: 1, "b": 2}\n'])

    def test_a_merge_key_is_refused_in_every_spelling(self):
        self.refused(['a: {<<: {b: 1}}\n', 'a: {"<<": {b: 1}}\n', "a: {'<<': 1}\n", 'a: {b: 1, "<<": 2}\n', 'a: {x: {"<<": 1}}\n', '"<<": 1\n',
                      "'<<': 1\n", 'a:\n  "<<": 1\n', '- "<<": 1\n'])

    def test_nesting_too_deep_is_a_yaml_error_not_a_recursion_error(self):
        self.refused(['a: ' + '[' * 5000 + ']' * 5000 + '\n', 'a: ' + '{b: ' * 3000 + '1' + '}' * 3000 + '\n',
                      ''.join(' ' * i + 'a:\n' for i in range(3000)) + ' ' * 3000 + 'b: 1\n'])


class BlockSweep(Reader):
    def test_tags_anchors_aliases_directives_and_documents(self):
        self.refused(['a: !!str b\n', 'a: &x b\n', 'a: *x\n', '&x a: b\n', '!!str a: b\n', '*x : b\n', '- !t a\n', '- &x a\n', '- *x\n', 'a: [b, !t c]\n',
                      '%YAML 1.2\n---\na: b\n', 'a: 1\n---\nb: 2\n', 'a: 1\n...\n', '- a\n--- \n- b\n', 'a: <<\n', 'a: `b\n', 'a: @b\n', 'a: %b\n',
                      '<<: {b: 1}\n', 'a:\n  <<: {b: 1}\n', '"<<": 1\n'])

    def test_block_scalar_headers_this_reader_does_not_model(self):
        self.refused(['a: |2\n  x\n', 'a: >1\n x\n', 'a: |-2\n  x\n', 'a: |2-\n  x\n', 'a: |#c\n  x\n', '- |2\n  x\n', 'a: |x\n  y\n', 'a: >+-\n  x\n',
                      'a: |\n  x\nb: >2\n   y\n', 'a: |2\nb: 1\n', 'a: >1\nb: 1\n', '- |2\n- x\n', 'a: |x\nb: 1\n', 'a: >+-\nb: 1\n'])
        self.reads([('a: |\n  x\n', {'a': 'x\n'}), ('a: |- # c\n  x\n', {'a': 'x'}), ('- >-\n  x\n', ['x'])])

    def test_a_sequence_in_a_sequence_item_and_a_sequence_as_a_value(self):
        self.refused(['- - a\n', 'a:\n  - - b\n', 'a: - b\n', 'a: -\n', '- -\n', 'a: ,b\n', 'a: ]\n', 'a: }\n', 'a: ,\n'])
        self.reads([('- a\n- b: 1\n', ['a', {'b': 1}]), ('a: -x\n', {'a': '-x'}), ('a: a - b\n', {'a': 'a - b'})])


# ---------------------------------------------------------------------------------------
# N10: folded and literal scalars
# ---------------------------------------------------------------------------------------

class BlockScalars(Reader):
    """The folding rules of YAML 1.2: a line break between two text lines is one space, k empty lines make k line breaks, a line that starts
    with a space keeps its breaks. The old reader joined with spaces and put a space beside every empty line."""

    def test_folded(self):
        self.reads([('a: >\n  x\n  y\n', {'a': 'x y\n'}), ('a: >\n  x\n\n  y\n', {'a': 'x\ny\n'}), ('a: >\n  x\n\n\n  y\n', {'a': 'x\n\ny\n'}),
                    ('a: >\n  x\n   y\n  z\n', {'a': 'x\n y\nz\n'}), ('a: >-\n  x\n  y\n', {'a': 'x y'}), ('a: >+\n  x\n\n\nb: 1\n', {'a': 'x\n\n\n', 'b': 1}),
                    ('a: >\n\n  x\n', {'a': '\nx\n'}), ('a: >\n  x\n   \n  y\n', {'a': 'x\n \ny\n'}), ('a: >\n  x\n', {'a': 'x\n'})])

    def test_literal(self):
        self.reads([('a: |\n  x\n\n  y\n', {'a': 'x\n\ny\n'}), ('a: |\n  x\n    \n  y\n', {'a': 'x\n  \ny\n'}), ('a: |\n  \n  x\n', {'a': '\nx\n'}),
                    ('a: |+\n  x\n\n', {'a': 'x\n\n'}), ('a: |\n', {'a': ''}), ('a: |\n  x\n  y\nb: 1\n', {'a': 'x\ny\n', 'b': 1})])

    def test_a_blank_line_more_indented_than_the_first_text_line_is_an_error(self):
        self.refused(['a: |\n    \n  x\n', 'a: >\n     \n  x\n'])


# ---------------------------------------------------------------------------------------
# N10 + N13: integers
# ---------------------------------------------------------------------------------------

class IntegerSpellings(Reader):
    """A leading zero is octal in YAML 1.1 and decimal in 1.2, so `010` means 8 or 10: it is read as the string it is spelled."""

    def test_leading_zero_and_other_typed_spellings_are_strings(self):
        for spelling in ('01', '001', '010', '-01', '+1', '0x1', '0o1', '1.0', '1e0', '1_0', '0b1', '.5', '\u0661', '\uff11'):
            self.assertEqual(gate.parse_yaml('a: %s\n' % spelling), {'a': spelling}, spelling)
        self.assertEqual(gate.parse_yaml('a: [01, 1, 001]\n'), {'a': ['01', 1, '001']})
        self.assertEqual(gate.parse_yaml('a: {b: 01}\n'), {'a': {'b': '01'}})

    def test_plain_decimal_integers_and_no_crash_on_a_huge_one(self):
        self.reads([('a: 0\n', {'a': 0}), ('a: -0\n', {'a': 0}), ('a: 15\n', {'a': 15}), ('a: -7\n', {'a': -7}), ('a: [1, 20]\n', {'a': [1, 20]})])
        big = '9' * 5000
        self.assertEqual(gate.parse_yaml('a: %s\n' % big), {'a': big})              # int() of 5000 digits raises ValueError in Python 3.11+

    @neg('WT-GIT')
    def test_the_env_flags_take_the_documented_spellings_only(self):
        """`01` and `001` were read as the integer 1 and accepted (re-review 5, N13). Only '1', "1" and a plain 1 are accepted."""
        rep = None
        for key in ('GIT_CONFIG_NOSYSTEM', 'GIT_ATTR_NOSYSTEM', 'GIT_NO_REPLACE_OBJECTS'):
            line = "      %s: '1'\n" % key
            self.assertIn(line, TRUSTED)
            for new in ('01', '001', '0001', '-1', '+1', '1.0', '0x1', '1_0'):
                text = TRUSTED.replace(line, '      %s: %s\n' % (key, new))
                for route, found in trusted_routes(text).items():
                    self.assertIn('WT-GIT', found.ids(), '%s: %s on route %s: %s' % (key, new, route, found.ids()))
                    rep = found
            for ok in ("'1'", '"1"', '1'):
                text = TRUSTED.replace(line, '      %s: %s\n' % (key, ok))
                self.assertEqual(trusted_routes(text)['file'].findings, [], (key, ok))
        return rep


# ---------------------------------------------------------------------------------------
# N10: every workflow file the reader parses
# ---------------------------------------------------------------------------------------

def with_on(text, on_text):
    """`text` with its `on:` block (up to the top-level `permissions: {}`) replaced by `on_text`."""
    head, rest = text.split('\npermissions: {}\n', 1)
    return head.split('\non:', 1)[0] + '\n' + on_text + '\npermissions: {}\n' + rest


def with_job_permissions(text, perms_text):
    old = '    permissions:\n      contents: read\n'
    assert old in text
    return text.replace(old, perms_text, 1)


ON_CASES = {
    'Q1 explicit key next to the real trigger': 'on: {pull_request: {branches: [main]}, ? pull_request_target : {branches: [main]}}',
    'Q3 explicit key alone': 'on: {? pull_request_target : {branches: [main]}}',
    'no space after ?': 'on: {pull_request: {}, ?pull_request_target: {branches: [main]}}',
    'workflow_run': 'on: {pull_request: {}, ? workflow_run : {workflows: [x]}}',
    'Q4 comment-continued flow mapping': 'on: {pull_request: #}\n, pull_request_target: }',
    'comment in a flow sequence': 'on: [pull_request #]\n, pull_request_target]',
    'a colon without a space': 'on: {pull_request:{}}',
    'a missing comma': 'on: {pull_request: {} pull_request_target: {}}',
    'a tag': 'on: {pull_request: !!map {}}',
}
PERM_CASES = {
    'Q2 explicit keys': '    permissions: {contents: read, ? checks : write, ? statuses : write}\n',
    'Q3 explicit keys alone': '    permissions: {? contents : write, ? checks : write}\n',
    'Q5 comment-continued flow mapping': '    permissions: {actions: read #}\n    , checks: write}\n',
    'a colon without a space': '    permissions: {contents: read, checks:write}\n',
    'an anchor': '    permissions: {contents: read, checks: &w write}\n',
    'a continuation line as a key': '    permissions:\n      contents: read\n    , checks: write\n',
}


TOP_PERMS = {
    'explicit key': 'permissions: {? contents : write}',
    'comment-continued flow mapping': 'permissions: {actions: read #}\n, checks: write}',
    'a colon without a space': 'permissions: {checks:write}',
    'an anchor': 'permissions: {checks: &w write}',
}


class WorkflowRoutes(unittest.TestCase):
    """The reader is one class used by three routes: dashboard.yml (WF-PARSE), the trusted file (WT-PARSE) and every other workflow the
    name-spoofing rule reads (WF-SPOOF, 'cannot be read'). Each refuses the spellings of the review; the real files still pass."""

    def test_the_real_files_still_pass(self):
        for name, text in REAL.items():
            self.assertEqual(spoof({'.github/workflows/' + name: text}).findings, [], name)
            self.assertIsInstance(gate.parse_yaml(text), dict, name)
        for text in (GOOD, TRUSTED):
            self.assertIsInstance(gate.parse_yaml(text), dict)
        for route, rep in dashboard_routes(GOOD).items():
            self.assertEqual(rep.findings, [], route)
        for route, rep in trusted_routes(TRUSTED).items():
            self.assertEqual(rep.findings, [], route)
        # a comment after a flow collection is legitimate and is not refused
        for name, text in REAL.items():
            commented = text.replace('    branches: [main]\n', '    branches: [main] # the base\n', 1)
            self.assertNotEqual(commented, text)
            self.assertEqual(spoof({'.github/workflows/' + name: commented}).findings, [], name)

    @neg('WF-SPOOF')
    def test_other_workflows_refuse_the_trigger_cases(self):
        rep = None
        for name, text in REAL.items():
            for label, on_text in ON_CASES.items():
                edited = with_on(text, on_text)
                self.assertNotEqual(edited, text)
                rep = spoof({'.github/workflows/' + name: edited})
                self.assertIn('WF-SPOOF', rep.ids(), '%s / %s' % (name, label))
                self.assertTrue(any('restricted YAML reader' in m for r, _, m in rep.findings if r == 'WF-SPOOF'), (name, label, rep.findings))
        return rep

    @neg('WF-SPOOF')
    def test_other_workflows_refuse_the_permission_cases(self):
        rep = None
        for name, text in REAL.items():
            for label, perms in PERM_CASES.items():
                edited = with_job_permissions(text, perms)
                rep = spoof({'.github/workflows/' + name: edited})
                self.assertIn('WF-SPOOF', rep.ids(), '%s / %s' % (name, label))
                self.assertTrue(any('restricted YAML reader' in m for r, _, m in rep.findings if r == 'WF-SPOOF'), (name, label, rep.findings))
        return rep

    @neg('WF-PARSE')
    def test_dashboard_yml_refuses_the_cases_on_every_route(self):
        rep = None
        for label, on_text in ON_CASES.items():
            text = with_on(GOOD, on_text)
            self.assertNotEqual(text, GOOD)
            for route, found in dashboard_routes(text).items():
                self.assertIn('WF-PARSE', found.ids(), '%s on route %s: %s' % (label, route, found.ids()))
                rep = found
        for label, perms in TOP_PERMS.items():
            text = GOOD.replace('permissions: {}\n', perms + '\n', 1)
            self.assertNotEqual(text, GOOD, label)
            for route, found in dashboard_routes(text).items():
                self.assertIn('WF-PARSE', found.ids(), '%s on route %s: %s' % (label, route, found.ids()))
        return rep

    @neg('WT-PARSE')
    def test_the_trusted_file_refuses_the_cases_on_every_route(self):
        rep = None
        for label, on_text in ON_CASES.items():
            text = TRUSTED.replace('on:\n  pull_request_target:\n    branches: [main]\n    types: [opened, synchronize, reopened, edited]\n', on_text + '\n', 1)
            self.assertNotEqual(text, TRUSTED, label)
            for route, found in trusted_routes(text).items():
                self.assertIn('WT-PARSE', found.ids(), '%s on route %s: %s' % (label, route, found.ids()))
                rep = found
        for label, perms in TOP_PERMS.items():
            text = TRUSTED.replace('permissions: {}\n', perms + '\n', 1)
            self.assertNotEqual(text, TRUSTED, label)
            for route, found in trusted_routes(text).items():
                self.assertIn('WT-PARSE', found.ids(), '%s on route %s: %s' % (label, route, found.ids()))
        return rep


# ---------------------------------------------------------------------------------------
# N11: every blob under .github/
# ---------------------------------------------------------------------------------------

class GithubDirChars(unittest.TestCase):
    PATHS = ('.github/dependabot.yml', '.github/renovate.json', '.github/VULNERABILITY_REPORT.yml', '.github/CODEOWNERS', '.github/ISSUE_TEMPLATE/bug.md',
             '.github/FUNDING.yml', '.github/pull_request_template.md', '.github/actions/lint/action.yml', '.github/workflows/pr.yml',
             '.github/workflows/extra.yml', '.github/workflows/noext', '.github/workflows/sub/x.yml', '.github/x')

    @neg('WF-OTHER-CHARS')
    def test_the_reviewers_cases(self):
        """A NEL hides `registries:` in a bot configuration read with write access, an LS hides `"automerge": true` in JSON5."""
        rep = None
        for path, text in {'.github/dependabot.yml': 'version: 2\n# \u0085registries:\n  x: 1\n',
                           '.github/renovate.json': '{\n  // note\u2028"automerge": true\n}\n'}.items():
            rep = spoof({path: text})
            self.assertEqual([(r, p) for r, p, _ in rep.findings], [('WF-OTHER-CHARS', path)], rep.findings)
        return rep

    @neg('WF-OTHER-CHARS')
    def test_every_offender_in_every_path_under_github_is_reported_once(self):
        rep = None
        for path in self.PATHS:
            for name, ch in OFFENDERS.items():
                rep = spoof({path: 'version: 2\n# note' + ch + 'x: y\n'})
                self.assertEqual([(r, p) for r, p, _ in rep.findings], [('WF-OTHER-CHARS', path)], (path, name, rep.findings))
            self.assertEqual(spoof({path: 'version: 2\n'}).findings if path.endswith(('.yml', '.md', '.json')) and 'workflows' not in path else [], [], path)
        invalid = spoof({'.github/renovate.json': b'{"a": "\xff"}\n'})
        self.assertIn('WF-OTHER-CHARS', invalid.ids())
        return rep

    def test_paths_outside_github_are_not_held_to_the_rule_and_the_two_dashboard_files_keep_their_own(self):
        for path in ('action.yml', 'tools/foo/action.yml', 'CODEOWNERS', 'docs/CODEOWNERS', 'renovate.json', 'dependabot.yml', '.githubx/y.yml', 'x/.github/dependabot.yml'):
            self.assertEqual(spoof({path: '# \u0085x\n'}).findings, [], path)
        for path, text in ((gate.WORKFLOW_PATH, GOOD + '# \u0085\n'), (gate.TRUSTED_PATH, TRUSTED + '# \u0085\n')):
            self.assertNotIn('WF-OTHER-CHARS', spoof({path: text}).ids(), path)

    def test_the_real_tree_under_github_is_clean(self):
        names = set()
        for path in sorted(p for p in (ROOT / '.github').rglob('*') if p.is_file()):
            names.add(path.name)
            self.assertIsNone(gate.chars_problem(path.read_bytes()), path)
        self.assertTrue({'dependabot.yml', 'renovate.json', 'pr.yml', 'ci-baselines.yml'} <= names, names)
        rep = gate.Report()
        gate.check_name_spoofing(gate.DirTree(ROOT), rep)
        self.assertEqual(rep.findings, [])

    @neg('WF-OTHER-CHARS')
    def test_the_real_bot_files_with_one_hidden_character_added(self):
        rep = None
        for name in ('dependabot.yml', 'renovate.json'):
            real = (ROOT / '.github' / name).read_text()
            self.assertEqual(spoof({'.github/' + name: real}).findings, [], name)
            for ch in ('\u0085', '\u2028', '\u2029', '\r', '\t', '\ufeff', '\x00', '\u00e9'):
                rep = spoof({'.github/' + name: real + '# note' + ch + '\n'})
                self.assertIn('WF-OTHER-CHARS', rep.ids(), (name, ascii(ch)))
        return rep

    def test_the_wording_says_exactly_what_is_covered(self):
        doc = gate.check_name_spoofing.__doc__
        self.assertNotIn('every file of a composite action', doc)
        for needle in ('blob under `.github/`', '.github/dependabot.yml', '.github/renovate.json', 'What is NOT covered', 'outside `.github/`',
                       'AC-DOT-ENTRY', 'uses: ./'):
            self.assertIn(needle, doc)
        self.assertIn('under .github/', gate.RULES['WF-OTHER-CHARS'])

    @neg('WF-SPOOF')
    def test_the_extension_of_a_workflow_is_matched_without_regard_to_case(self):
        """GitHub's reading of `EXTRA.YML` is unverified, so such a file is judged as a workflow (and refused by path as well)."""
        text = PR.replace('on:\n  pull_request:\n    branches: [main]\n    types: [opened, synchronize, reopened, edited]\n',
                          'on:\n  pull_request_target:\n    branches: [main]\n', 1)
        self.assertNotEqual(text, PR)
        rep = None
        for path in ('.github/workflows/extra.yml', '.github/workflows/extra.yaml', '.github/workflows/EXTRA.YML', '.github/workflows/extra.Yml',
                     '.github/workflows/EXTRA.YAML'):
            rep = spoof({path: text})
            self.assertTrue(any(r == 'WF-SPOOF' and 'reserved for the trusted workflow' in m for r, _, m in rep.findings), (path, rep.findings))
        self.assertEqual(spoof({'.github/workflows/extra.txt': text}).findings, [])
        return rep

    def test_the_actions_directory_is_refused_by_path_and_an_action_can_live_anywhere(self):
        """The doc says `.github/actions/` is refused by agent-config: prove it, and that the same file elsewhere is not."""
        rep = gate.Report()
        gate.check_paths(gate.MemTree({'.github/actions/a/action.yml': 'runs:\n  using: composite\n'}), rep)
        self.assertIn('AC-DOT-ENTRY', rep.ids())
        rep = gate.Report()
        gate.check_paths(gate.MemTree({'tools/foo/action.yml': 'runs:\n  using: composite\n'}), rep)
        self.assertNotIn('AC-DOT-ENTRY', rep.ids())


# ---------------------------------------------------------------------------------------
# N12: a committed test reads nothing outside the repository
# ---------------------------------------------------------------------------------------

class NoOperatorPaths(unittest.TestCase):
    def test_no_gate_file_names_an_operator_path_or_a_directory_outside_the_repository(self):
        needles = ('/ho' + 'me/', 'coordi' + 'nation')
        files = sorted(TESTS.glob('test_gate*.py')) + [TESTS / 'gate_support.py', ROOT / 'tools' / 'dashboard' / 'gate.py']
        self.assertGreaterEqual(len(files), 12)
        for path in files:
            text = path.read_text()
            for needle in needles:
                self.assertNotIn(needle, text, '%s names %r' % (path.name, needle))

    def test_no_gate_test_skips_for_a_missing_outside_file(self):
        for path in sorted(TESTS.glob('test_gate*.py')):
            text = path.read_text()
            self.assertNotIn('is not mounted' + ' in the test container', text, path.name)
            self.assertNotIn('self.skipTest(\'the coord', text, path.name)


# ---------------------------------------------------------------------------------------
# N13: ASCII digits and \Z
# ---------------------------------------------------------------------------------------

class AsciiRanges(unittest.TestCase):
    def test_partial_takes_ascii_digits_only(self):
        for text in ('\u0667.0.0', '\uff17.x', '7.\u0660.0', '7.0.\u0660', '\u0661'):
            with self.assertRaises(ValueError, msg=ascii(text)):
                gate._partial(text)
            with self.assertRaises(ValueError, msg=ascii(text)):
                gate.satisfies('7.1.0', '^' + text)
        self.assertEqual(gate._partial('7.1.x'), (7, 1, None, ()))
        self.assertTrue(gate.satisfies('7.1.0', '^7.0.0'))

    @neg('RG-D8')
    def test_a_d8_range_in_non_ascii_digits_is_outside_its_range(self):
        """An Arabic-Indic five after the caret was read as `^5.0.0` and the row passed."""
        rows = [('D8, D14', 'edit', 'package.json', sha(reg_files()[gate.APP + '/package.json']), 'svelte: ^\u0665.0.0<br>vitest: ^5.0.0'),
                ('D17', 'remove', '.vscode/extensions.json', '', 'removed'),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), 'ssr off'),
                ('D21', 'add', 'playwright-image.lock', sha('p\n'), 'image lock'), ('D19', 'note', '', '', 'ai topic omitted')]
        rep = reg(reg_files(rows=rows))
        self.assertTrue(any(r == 'RG-D8' and 'svelte' in m for r, _, m in rep.findings), rep.findings)
        good = [(rid, kind, path, committed, change.replace('\u0665', '5')) for rid, kind, path, committed, change in rows]
        self.assertEqual(reg(reg_files(rows=good)).findings, [])
        return rep


def _approximate(node):
    """The text of a constant pattern expression, with the parts that are not constants replaced by `x` (None when it is not one)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _approximate(node.left), _approximate(node.right)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left = _approximate(node.left)
        return None if left is None else left.replace('%%', '\0').replace('%s', 'x').replace('\0', '%')
    if isinstance(node, (ast.Call, ast.Name, ast.Attribute)):
        return 'x'
    return None


def _regex_parser():
    try:
        import re._parser as parser
    except ImportError:                       # Python before 3.11
        import sre_parse as parser
    return parser


def _walk(parser, tree):
    if isinstance(tree, parser.SubPattern):
        for op, av in tree.data:
            yield str(op), av
            yield from _walk(parser, av)
    elif isinstance(tree, (list, tuple)):
        for item in tree:
            yield from _walk(parser, item)


class AsciiAndAnchors(unittest.TestCase):
    """Re-review 5 N13: the S6 bug class everywhere in gate.py. `\\d` takes any Unicode digit that int() then reads; `$` also matches before a
    trailing newline, which a git path (or a value cut from a line) can end in. Every regular expression of gate.py is parsed and none holds
    `\\d` or `\\D`; the only ones that hold `$` are the classifiers below, where the looser match is the fail-closed direction."""

    # pattern -> why a `$` is safe there. Each only CLASSIFIES (the match is refused or ignored), or its text has no newline to end in.
    DOLLAR = {
        r'^mise\.[^/]+\.toml$': 'classifies a path as a tool file (then refused): a trailing newline only widens the refusal',
        r'^(agents?|claude|gemini|qwen|codex|warp|crush)([._-][^/]*)?\.mdx?$': 'classifies a path as an agent instruction file (refused)',
        r'^(opencode\.jsonc?|copilot-instructions\.md|.*\.agent\.md|.*\.prompt\.md|.*\.instructions\.md|.*\.mdc)$': 'same, the other names',
        r'^```[a-z0-9-]*$': 'a fence opener of a line (lines are split at LF, none ends in one)',
        r'^\s*```[a-z0-9-]*\s*$': 'a fence line; `\\s*` takes a newline anyway',
        r'"(?:[^"\\]|\\.)*"\s*(.*)$': 'the attribute part of a quoted .gitattributes line (`.` does not match a newline)',
        r'(>=|<=|>|<|=|\^|~)?\s*(.*)$': 'one token of a range, split on white space',
    }

    DOLLAR_D8 = ('^\\s*`?([@A-Za-z0-9._/-]+)`?\\s*:\\s*`?([^`>\u2192]+?)`?\\s*(?:(?:->|\u2192).*)?$',
                 'one D8 item of a table cell, split at LF, <br> and `;`')

    def patterns(self):
        source = (ROOT / 'tools' / 'dashboard' / 'gate.py').read_text()
        found = {}

        def add(label, pattern):
            found.setdefault(pattern, label)

        def visit(label, value):
            if isinstance(value, re.Pattern):
                add(label, value.pattern)
            elif isinstance(value, (tuple, list)):
                for item in value:
                    visit(label, item)
            elif isinstance(value, dict):
                for item in value.values():
                    visit(label, item)
        for name, value in vars(gate).items():
            visit(name, value)
        calls = {'compile', 'match', 'search', 'fullmatch', 'findall', 'finditer', 'split', 'sub', 'subn'}
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == 're' and node.func.attr in calls and node.args:
                text = _approximate(node.args[0])
                if text is not None:
                    add('line %d' % node.lineno, text)
        return found

    def test_no_digit_class_and_only_the_listed_dollars(self):
        parser = _regex_parser()
        found = self.patterns()
        self.assertGreater(len(found), 60)
        digit, dollar = [], set()
        for pattern, label in sorted(found.items(), key=lambda kv: kv[1]):
            try:
                tree = parser.parse(pattern)
            except re.error:
                continue
            for op, av in _walk(parser, tree):
                if op == 'IN' and any(str(o) == 'CATEGORY' and str(a) in ('CATEGORY_DIGIT', 'CATEGORY_NOT_DIGIT') for o, a in av):
                    digit.append((label, pattern))
                if op == 'CATEGORY' and str(av) in ('CATEGORY_DIGIT', 'CATEGORY_NOT_DIGIT'):
                    digit.append((label, pattern))
                if op == 'AT' and str(av) in ('AT_END', 'AT_END_LINE'):
                    dollar.add(pattern)
        self.assertEqual(digit, [], 'a pattern with \\d or \\D takes any Unicode digit: use [0-9]')
        allowed = set(self.DOLLAR) | {self.DOLLAR_D8[0]}
        self.assertEqual(sorted(dollar - allowed), [], 'a `$` that is not listed (use \\Z, or list it with its reason)')
        self.assertEqual(sorted(allowed - dollar), [], 'a listed `$` pattern that no longer exists')

    def test_the_accepting_patterns_end_in_the_end_of_the_string(self):
        for name in ('SLUG_RE', 'PAGE_RE', 'LICENSE_RE', 'MOUNT_SRC_RE', 'MOUNT_DST_RE', 'IMAGE_RE', 'ENV_VALUE_RE', 'USES_LINE_RE'):
            pattern = getattr(gate, name).pattern
            self.assertTrue(pattern.endswith('\\Z'), name)
        for text in ('/a\n', '/x/y\n'):
            self.assertIsNone(gate.MOUNT_DST_RE.match(text), ascii(text))
        self.assertIsNone(gate.IMAGE_RE.match('dashboard-userspace:ci\n'))
        self.assertIsNone(gate.ENV_VALUE_RE.match('PATH=/usr/bin\n'))
        self.assertIsNotNone(gate.ENV_VALUE_RE.match('PATH=/usr/bin'))
        line = 'uses: actions/checkout@' + 'a' * 40 + ' # v7.0.1'
        self.assertIsNotNone(gate.USES_LINE_RE.match(line))
        self.assertIsNone(gate.USES_LINE_RE.match(line + '\n'))
        self.assertIsNone(gate.USES_LINE_RE.match(line.replace('v7.0.1', 'v\u0667.0.1')))


if __name__ == '__main__':
    unittest.main()
