"""The code-quality round on gate.py: where a pattern or a small routine was rewritten to be linear or simpler, the new one is compared with the
old one (copied here) on every string of a small alphabet up to a length, so the rewrite keeps the exact result, including the odd cases.

The old forms are reference copies of what gate.py had before the round; nothing here is used by gate.py.
"""
import itertools
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402


def strings(alphabet, longest):
    for n in range(longest + 1):
        for chars in itertools.product(alphabet, repeat=n):
            yield ''.join(chars)


OLD_FRONTMATTER = re.compile(r'([A-Za-z][A-Za-z0-9_-]*):[ ]+(\S.*?)[ ]*')
OLD_ATTRS = re.compile(r'"(?:[^"\\]|\\.)*"\s*(.*)$')
OLD_SEPARATOR = re.compile(r'\s*\|?[\s:|-]+\|?\s*')
OLD_RANGE_TOKEN = re.compile(r'(>=|<=|>|<|=|\^|~)?\s*(.*)$')
OLD_CONFIG = re.compile(r'[^/]*\.config\.[^/]*')
OLD_ID = re.compile(r'[A-Za-z]+[0-9]+[a-z]?')
OLD_TERM = re.compile(r'([0-9]+|[xX*])(?:\.([0-9]+|[xX*]))?(?:\.([0-9]+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?')
OLD_PLAIN_KEY = re.compile(r'(.*?)[ ]*:(?:[ ]+(.*))?')
OLD_D8 = re.compile(r'^\s*`?([@A-Za-z0-9._/-]+)`?\s*:\s*`?([^`>→]+?)`?\s*(?:(?:->|→).*)?$')
OLD_BLOCK_HEADER = re.compile(r'[|>][-+]?(?:[ ]+#.*|[ ]*)')


def old_partial(text):
    """gate._partial before the round (the pattern inline)."""
    text = text.strip().lstrip('v=')
    if text in ('', '*', 'x', 'X'):
        return (None, None, None, ())
    m = OLD_TERM.fullmatch(text)
    if not m:
        raise ValueError('bad range term ' + text)
    parts = []
    for g in m.groups()[:3]:
        parts.append(None if g is None or g in 'xX*' else int(g))
    if parts[0] is None:
        return (None, None, None, ())
    if parts[1] is None:
        parts[2] = None
    pre = tuple(m.group(4).split('.')) if m.group(4) else ()
    return (parts[0], parts[1], parts[2], pre)


def old_d8(item):
    m = OLD_D8.match(item)
    return (m.group(1), m.group(2).strip()) if m else None


def old_split_plain_key(content):
    m = OLD_PLAIN_KEY.fullmatch(content)
    if not m or not gate.PLAIN_KEY_RE.fullmatch(m.group(1)):
        return None
    return m.group(1), (m.group(2) or '').strip()


class TheRewritesKeepTheirResults(unittest.TestCase):
    def test_a_frontmatter_line(self):
        for raw in strings('a:- \t', 8):
            old = OLD_FRONTMATTER.fullmatch(raw)
            new = gate.FRONTMATTER_LINE_RE.fullmatch(raw)
            self.assertEqual(old is None, new is None, repr(raw))
            if old:
                self.assertEqual((old.group(1), old.group(2)), (new.group(1), new.group(2).rstrip(' ')), repr(raw))

    def test_the_attributes_of_a_quoted_gitattributes_line(self):
        for raw in strings('" \\a\t', 8):
            line = raw.strip()
            if not line.startswith('"'):
                continue
            m = OLD_ATTRS.match(line)
            self.assertEqual(m.group(1) if m else '', gate._gitattributes_attrs(line), repr(line))

    def test_the_separator_row_of_the_register_table(self):
        for raw in strings('|:- a\t', 7):
            self.assertEqual(OLD_SEPARATOR.fullmatch(raw) is not None, re.fullmatch(r'[\s:|-]+', raw) is not None, repr(raw))

    def test_a_token_of_a_range(self):
        for tok in strings('<>=^~1x.-', 5):
            m = OLD_RANGE_TOKEN.match(tok)
            self.assertEqual((m.group(1) or '', m.group(2)), gate._split_operator(tok), repr(tok))

    def test_a_config_name(self):
        for words in itertools.product(('.', 'config', 'x', 'conf', 'ig.'), repeat=5):
            base = ''.join(words)
            self.assertEqual(OLD_CONFIG.fullmatch(base) is not None, '.config.' in base, repr(base))

    def test_the_ids_of_a_register_cell(self):
        for cell in strings('aZ1 9,\u00e9\u0661', 6):
            self.assertEqual(OLD_ID.findall(cell), gate.deviation_ids(cell), repr(cell))
        for cell in ('D8, D14', 'D2b', 'D17 and D2', 'x' * 50, 'D8' * 20 + 'zz' * 30, ''):
            self.assertEqual(OLD_ID.findall(cell), gate.deviation_ids(cell), repr(cell))

    def test_a_range_term(self):
        for text in strings('01x.-+a', 6):
            try:
                old = old_partial(text)
            except ValueError:
                old = ValueError
            try:
                new = gate._partial(text)
            except ValueError:
                new = ValueError
            self.assertEqual(old, new, repr(text))
        for text in ('1.2.3-beta.1+build.5', '^1.2', '1.2.3.4', '1.2.3-', '1+', 'v1.x', '=1.0.0', '1.2.x-pre'):
            try:
                old = old_partial(text)
            except ValueError:
                old = ValueError
            try:
                new = gate._partial(text)
            except ValueError:
                new = ValueError
            self.assertEqual(old, new, repr(text))

    def test_the_end_of_a_plain_key(self):
        for content in strings('a: #', 9):
            if not content or content[0] in '[{|>#,]}:\'"&*!%@`' or content == '-' or content.startswith('- '):
                continue
            self.assertEqual(old_split_plain_key(content), gate._Yaml('')._split_key(content), repr(content))

    def test_a_block_scalar_header(self):
        for text in strings('|>- #a', 7):
            self.assertEqual(OLD_BLOCK_HEADER.fullmatch(text) is not None, gate.BLOCK_HEADER_RE.fullmatch(text) is not None, repr(text))

    def test_a_d8_item(self):
        for alphabet, longest in (('a `:>', 8), ('a :`\u2192-', 7), ('a1\t.:>', 7)):
            for item in strings(alphabet, longest):
                self.assertEqual(old_d8(item), gate.d8_item(item), repr(item))
        for item in ('playwright: ^1.50.0', '`svelte`: `^5.0.0` -> ours', 'vitest:   ', 'vitest: -> x', 'a:  \u2192 y', '@scope/pkg: ^1 -> 2', ' x : 1',
                     'x: ' + ' ' * 40 + 'y>', 'x:' + '`' * 5, ''):
            self.assertEqual(old_d8(item), gate.d8_item(item), repr(item))

    def test_a_long_item_is_read_in_linear_time(self):
        import time
        started = time.monotonic()
        for item in ('a:' + ' ' * 200000 + 'x>', 'a: ' + 'b' * 200000, 'a:' + '`' * 100000, ' ' * 200000 + 'a'):
            gate.d8_item(item)
        self.assertLess(time.monotonic() - started, 5)


class TheAlgebraOfRanges(unittest.TestCase):
    """satisfies() was split into helpers; its answers did not change (the old text is replayed with the old pieces)."""

    @staticmethod
    def old_bounds(op, term):
        ma, mi, pa, pre = old_partial(term)
        lo = (ma or 0, mi or 0, pa or 0, pre)
        if ma is None:
            return [('>=', (0, 0, 0, ()))]
        if mi is None:
            up = (ma + 1, 0, 0, ())
        elif pa is None:
            up = (ma, mi + 1, 0, ())
        else:
            up = None
        if op in ('', '='):
            if up is None:
                return [('>=', lo), ('<=', lo)]
            return [('>=', lo), ('<', up)]
        if op == '^':
            if ma > 0 or mi is None:
                hi = (ma + 1, 0, 0, ())
            elif mi > 0 or pa is None:
                hi = (0, mi + 1, 0, ())
            else:
                hi = (0, 0, pa + 1, ())
            return [('>=', lo), ('<', hi)]
        if op == '~':
            hi = (ma, (mi or 0) + 1, 0, ()) if mi is not None else (ma + 1, 0, 0, ())
            return [('>=', lo), ('<', hi)]
        if op == '>=':
            return [('>=', lo)]
        if op == '>':
            return [('>=', up)] if up is not None else [('>', lo)]
        if op == '<':
            return [('<', lo)]
        if op == '<=':
            return [('<', up)] if up is not None else [('<=', lo)]
        raise ValueError('bad operator ' + op)

    def old_satisfies(self, version, spec):
        v = gate.parse_version(version)
        if v is None:
            return False
        for alternative in spec.split('||'):
            tokens = alternative.split()
            if not tokens:
                tokens = ['*']
            if len(tokens) == 3 and tokens[1] == '-':
                comps = self.old_bounds('>=', tokens[0]) + self.old_bounds('<=', tokens[2])
            else:
                comps = []
                for tok in tokens:
                    m = OLD_RANGE_TOKEN.match(tok)
                    comps.extend(self.old_bounds(m.group(1) or '', m.group(2)))
            ok = True
            for op, bound in comps:
                c = gate.compare_versions(v, bound)
                if (op == '>=' and c < 0) or (op == '>' and c <= 0) or (op == '<' and c >= 0) or (op == '<=' and c > 0):
                    ok = False
                    break
            if ok and v[3]:
                ok = any(b[3] and b[:3] == v[:3] for _, b in comps)
            if ok:
                return True
        return False

    def answer(self, call, version, spec):
        try:
            return call(version, spec)
        except ValueError:
            return ValueError

    def test_every_range_of_a_small_alphabet_gives_the_old_answer(self):
        versions = ('1.2.3', '0.0.1', '1.0.0-beta.1', '2.0.0', '0.3.9', '1.2.3-rc.2', '5.59.2')
        specs = [''.join(p) for n in range(1, 5) for p in itertools.product(('^', '~', '>=', '<', '1', '.2', '.x', ' ', '||', '-', '0', '*'), repeat=n)]
        for version in versions:
            for spec in specs[::7]:
                self.assertEqual(self.answer(self.old_satisfies, version, spec), self.answer(gate.satisfies, version, spec), (version, spec))
        for spec in ('^5.0.0', '~1.2', '>=1 <2', '1.x', '*', '1.2.3 - 2.3.4', '^0.0.3', '^0.2', '<=1.2', '>1', '1.0.0-beta.1', '=1.2.3', '1 || 2'):
            for version in versions:
                self.assertEqual(self.answer(self.old_satisfies, version, spec), self.answer(gate.satisfies, version, spec), (version, spec))


OLD_USES_LINE = re.compile(r'^(\s*(?:-\s+)?uses:\s*)([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})[ \t]+#[ \t]*(v[0-9]+(?:\.[0-9]+)*(?:-[0-9A-Za-z.]+)?)[ \t]*\Z')
SHA = '0123456789abcdef0123456789abcdef01234567'


class ThePinnedUsesLine(unittest.TestCase):
    """`match_uses_line` reads the line in small steps; the single pattern that it replaced is copied above, and both are run on the same lines:
    the fixed lines and the token corpus of the external review, every line of a small token alphabet, and single edits of valid lines (an inserted, deleted or
    replaced character from a list of troublesome ones, at every position). They must accept and reject the same lines, and give the same groups."""

    def same(self, line):
        old = OLD_USES_LINE.match(line)
        self.assertEqual(old.groups() if old else None, gate.match_uses_line(line), repr(line))

    def test_the_fixed_lines(self):
        for line in ('  uses: actions/checkout@' + 'a' * 40 + ' # v4.1.1', '- uses: a/b@' + 'f' * 40 + '\t#\tv1.2.3-rc.1  ',
                     'uses: a/b/c@' + '0' * 40 + ' # v1', 'uses: a/b@' + '0' * 39 + ' # v1', 'uses: a@' + '0' * 40 + ' # v1',
                     '  -  uses:x/y@' + '0' * 40 + '# v2.0', 'uses: a/b@' + '0' * 40 + ' # 1.0',
                     'uses: actions/checkout@' + SHA + ' # v7.0.1', 'uses: actions/checkout@' + SHA + ' # v7.0.1\n',
                     'uses: actions/checkout@' + SHA + ' # v٧7.0.1', 'uses: actions/checkout@' + SHA + ' # v7.0.1',
                     ' -  uses: a/b@' + SHA + ' # v1', 'uses: a/b@' + SHA.upper() + ' # v1', 'uses: a/b@' + SHA + '0 # v1',
                     'uses: a/b@' + SHA + ' # v1.2.', 'uses: a/b@' + SHA + ' # v1.2.3-', 'uses: a/b@' + SHA + ' # v1.2.3-pre.1.x ', ''):
            self.same(line)

    def test_a_corpus_of_joined_tokens(self):
        import random
        rng = random.Random(235)
        pieces = ['uses:', '@', 'actions/checkout', 'a' * 40, '# v1.2.3', 'secrets', 'environment', ' ', '\t', '- ', 'run:', 'name:', '${{ x }}', '"', "'",
                  SHA, ' # v1', 'v2.0.0-rc.1', '\n', '/', '.', '-']
        for _ in range(60000):
            self.same(''.join(rng.choice(pieces) for _ in range(rng.randint(0, 12))))

    def test_every_line_of_a_small_token_alphabet(self):
        tokens = ('uses:', ' ', '\t', '- ', 'a/b', '@', SHA, '#', 'v1', '.2', '-x', '\n')
        for count in range(0, 6):
            for combo in itertools.product(tokens, repeat=count):
                self.same(''.join(combo))
        shorter = ('uses:', ' ', '- ', 'a/b', '@', SHA, '# v1')
        for combo in itertools.product(shorter, repeat=7):
            self.same(''.join(combo))

    def test_single_edits_of_valid_lines(self):
        troublesome = (' ', '\t', '\n', '\r', '\x0b', ' ', ' ', '@', '#', 'v', '-', '/', '.', ':', '0', '9', 'a', 'A', 'g', '٧', 'é', '=')
        bases = ('uses: actions/checkout@' + SHA + ' # v7.0.1', '  - uses: owner/repo.name@' + SHA + '\t# v1.2.3-rc.1 ', 'uses:a/b@' + SHA + ' #v1')
        for base in bases:
            self.same(base)
            for i in range(len(base) + 1):
                for char in troublesome:
                    self.same(base[:i] + char + base[i:])
                    if i < len(base):
                        self.same(base[:i] + char + base[i + 1:])
                if i < len(base):
                    self.same(base[:i] + base[i + 1:])
                    self.same(base[:i] + base[i] + base[i:])

    def test_a_long_line_is_read_in_linear_time(self):
        import time
        started = time.monotonic()
        for line in ('uses:' + ' ' * 300000 + 'a/b@' + SHA + ' # v1', ' ' * 300000 + 'x', 'uses: a/b@' + SHA + ' ' * 300000 + '# v1' + ' ' * 300000 + 'x',
                     'uses: ' + 'a' * 300000, 'uses: a/' + 'b' * 300000 + '@' + SHA + ' # v1'):
            gate.match_uses_line(line)
        self.assertLess(time.monotonic() - started, 5)


class NoDuplicatedLiteralIsLeft(unittest.TestCase):
    def test_no_string_with_punctuation_occurs_three_times_in_gate_py(self):
        import ast
        import collections
        tree = ast.parse((ROOT / 'tools/dashboard/gate.py').read_text())
        docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))
                and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        counts = collections.Counter(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                                     and id(n) not in docs and len(n.value) >= 5 and not re.fullmatch(r'[A-Za-z0-9_-]+', n.value))
        self.assertEqual({k: v for k, v in counts.items() if v >= 3}, {})


if __name__ == '__main__':
    unittest.main()
