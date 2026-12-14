"""Regression tests for S4 round 7 (re-review 6: N14 P3 and N15 P3, tests). Each new-behaviour test fails on the round-6 gate.py
(`gate.py.before-round7`); the N15 tests pin behaviour that was already right (they fail on a mutant of it, see the report).

N14  Renovate reads the first of its configuration file names that exists, so a merged root `renovate.json`, `renovate.jsonc` or
     `renovate.json5` (or any other documented spelling) would replace the reviewed `.github/renovate.json`. Every spelling except
     `.github/renovate.json` is refused by path (AC-RENOVATE-CONFIG).
N15  an empty block scalar must not swallow its siblings; the dashboard exemption of the byte rules is the exact path, not a
     case-insensitive one; the byte rules read the whole file, not its first 4 KiB."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import agent, neg, paths_only  # noqa: E402
from tools.dashboard.tests.test_gate_round4 import GOOD, TRUSTED, dashboard_routes, trusted_routes  # noqa: E402
from tools.dashboard.tests.test_gate_round6 import CI, PR, spoof  # noqa: E402

ACCEPTED = '.github/renovate.json'
# Every spelling Renovate documents (and the .jsonc ones), at the root, in .github/ and in .gitlab/, and the .renovaterc family.
REFUSED = ['renovate.json', 'renovate.jsonc', 'renovate.json5',
           '.github/renovate.jsonc', '.github/renovate.json5',
           '.gitlab/renovate.json', '.gitlab/renovate.jsonc', '.gitlab/renovate.json5',
           '.renovaterc', '.renovaterc.json', '.renovaterc.jsonc', '.renovaterc.json5']
LS_JSON5 = '{ // x\u2028"automerge": true }\n'          # the reviewer's content: live keys inside what a diff shows as a comment


def ids(files):
    return [r for r, _, _ in paths_only(files).findings]


# ---------------------------------------------------------------------------------------
# N14: one Renovate configuration location
# ---------------------------------------------------------------------------------------

class RenovateConfig(unittest.TestCase):
    @neg('AC-RENOVATE-CONFIG')
    def test_every_other_documented_name_is_refused_by_path_exactly_once(self):
        rep = None
        for path in REFUSED:
            rep = paths_only({path: LS_JSON5})
            self.assertEqual([(r, p) for r, p, _ in rep.findings], [('AC-RENOVATE-CONFIG', path)], path)
        return rep

    @neg('AC-RENOVATE-CONFIG')
    def test_the_reviewers_root_files_through_the_whole_agent_config(self):
        rep = None
        for path in ('renovate.json', 'renovate.jsonc', 'renovate.json5'):
            rep = agent({path: LS_JSON5})
            self.assertIn(('AC-RENOVATE-CONFIG', path), [(r, p) for r, p, _ in rep.findings], path)
        return rep

    @neg('AC-RENOVATE-CONFIG')
    def test_the_refusal_does_not_depend_on_the_spelling_or_the_mode(self):
        rep = None
        for path in ('Renovate.json', 'RENOVATE.JSON5', 'renovate.JSONC', '.RenovateRC', '.github/Renovate.JSON5', '.GITLAB/renovate.json',
                     'renovate.json5 ', 'renovate.json5.', '\uff52enovate.json', '.github/renovate.json5. ', 'ＲＥＮＯＶＡＴＥ.json'):
            for mode in ('100644', '100755'):
                rep = gate.Report()
                gate.check_paths(gate.MemTree({path: (mode, LS_JSON5.encode())}), rep)
                self.assertIn('AC-RENOVATE-CONFIG', [r for r, _, _ in rep.findings], (path, mode))
        return rep

    def test_the_one_accepted_file_passes_and_its_spellings_are_not_a_renovate_finding(self):
        self.assertEqual(paths_only({ACCEPTED: '{}\n'}).findings, [])
        self.assertNotIn(ACCEPTED, gate.RENOVATE_REFUSED)
        # A spelling variant of the accepted name is the existing spelling rule, not a second kind of finding.
        for path in ('.github/Renovate.json', '.github/RENOVATE.JSON', '.github/renovate.json '):
            self.assertEqual(ids({path: '{}\n'}), ['AC-PATH-SPELLING'], path)

    def test_the_scope_is_what_renovate_reads(self):
        """Renovate reads these names at the root, in .github/ and in .gitlab/ only; a file of that name deeper in the tree is not a
        configuration file for the repository."""
        for path in ('docs/renovate.json', 'tools/ci/renovate.json5', 'apps/dashboard/renovate.json'):
            self.assertNotIn('AC-RENOVATE-CONFIG', ids({path: '{}\n'}), path)
        self.assertEqual(ids({'docs/renovate.json': '{}\n'}), [])

    def test_the_list_is_the_documented_names_and_nothing_else(self):
        self.assertEqual(sorted(gate.RENOVATE_REFUSED), sorted(REFUSED))
        self.assertEqual(gate.RENOVATE_ACCEPTED, ACCEPTED)
        self.assertIn(ACCEPTED, gate.GITHUB_FILES)
        self.assertEqual(len(gate.RENOVATE_REFUSED), 12)

    def test_the_real_tree_passes_and_holds_only_the_accepted_file(self):
        tree = gate.DirTree(ROOT)
        rep = gate.Report()
        try:
            found = sorted(e.path for e in tree.entries() if e.path.rsplit('/', 1)[-1].lower().startswith(('renovate', '.renovaterc')))
            gate.check_paths(tree, rep)
        finally:
            tree.close()
        self.assertEqual(found, [ACCEPTED])
        self.assertEqual(rep.findings, [])

    def test_the_rule_text_and_the_source_name_the_documentation(self):
        self.assertIn('AC-RENOVATE-CONFIG', gate.RULES)
        self.assertIn(ACCEPTED, gate.RULES['AC-RENOVATE-CONFIG'])
        source = (ROOT / 'tools/dashboard/gate.py').read_text()
        for needle in ('Configuration file names', 'first of its documented configuration file names', '.renovaterc.json5', 'package.json'):
            self.assertIn(needle, source)


# ---------------------------------------------------------------------------------------
# N15 (a): an empty block scalar does not swallow the keys that follow it at the same indentation
# ---------------------------------------------------------------------------------------

class EmptyBlockScalar(unittest.TestCase):
    HEADERS = ('|', '|-', '|+', '>', '>-', '>+', '| # c', '>- # c')

    def test_an_empty_block_scalar_ends_at_a_line_that_is_not_more_indented(self):
        for header in self.HEADERS:
            self.assertEqual(gate.parse_yaml('a:\n  b: %s\n  c: 1\n' % header), {'a': {'b': '', 'c': 1}}, header)
            self.assertEqual(gate.parse_yaml('b: %s\nc: 1\n' % header), {'b': '', 'c': 1}, header)
            self.assertEqual(gate.parse_yaml('a:\n  b: %s\n  c:\n    d: 2\n  e: 3\n' % header), {'a': {'b': '', 'c': {'d': 2}, 'e': 3}}, header)
            self.assertEqual(gate.parse_yaml('a:\n  - b: %s\n    c: 1\n' % header), {'a': [{'b': '', 'c': 1}]}, header)

    def test_a_blank_line_between_does_not_change_it(self):
        self.assertEqual(gate.parse_yaml('a:\n  b: |\n\n  c: 1\n'), {'a': {'b': '', 'c': 1}})
        self.assertEqual(gate.parse_yaml('a:\n  b: |\n    x\n  c: 1\n'), {'a': {'b': 'x\n', 'c': 1}})

    @neg('WF-SPOOF')
    def test_a_job_permission_after_an_empty_block_scalar_is_still_read(self):
        """`timeout-minutes: |` with nothing under it, then `permissions: {checks: write}` at the same indentation: a YAML parser reads
        both keys. A reader that took the permissions line for the scalar's text would lose the permission and pass the file."""
        rep = None
        for header in self.HEADERS:
            for perms in ('    permissions: {checks: write}\n', '    permissions:\n      checks: write\n', '    permissions:\n      contents: read\n      statuses: write\n'):
                text = PR.replace('    timeout-minutes: 15\n    permissions:\n      contents: read\n', '    timeout-minutes: %s\n%s' % (header, perms), 1)
                self.assertNotEqual(text, PR)
                rep = spoof({'.github/workflows/pr.yml': text})
                self.assertTrue(any(r == 'WF-SPOOF' and "job 'tests'" in m and ': write' in m for r, _, m in rep.findings), (header, perms, rep.findings))
        return rep

    @neg('WF-SPOOF')
    def test_a_top_level_permission_and_a_trigger_after_an_empty_block_scalar(self):
        rep = None
        for header in ('|', '>-'):
            text = PR.replace('permissions: {}\n', 'permissions:\n  actions: %s\n  checks: write\n' % header, 1)
            rep = spoof({'.github/workflows/pr.yml': text})
            self.assertTrue(any('top-level' in m and 'checks: write' in m for _, _, m in rep.findings), (header, rep.findings))
            text = CI.replace('on:\n', 'on:\n  workflow_dispatch: %s\n  workflow_run: {workflows: [x]}\n' % header, 1)
            self.assertNotEqual(text, CI)
            rep = spoof({'.github/workflows/ci-baselines.yml': text})
            self.assertTrue(any("'workflow_run'" in m for _, _, m in rep.findings), (header, rep.findings))
        return rep

    def test_the_real_files_still_pass(self):
        for name, text in (('pr.yml', PR), ('ci-baselines.yml', CI)):
            self.assertEqual(spoof({'.github/workflows/' + name: text}).findings, [], name)

    def test_the_reader_refuses_a_tab_in_indentation_and_a_cr_by_itself(self):
        """Every file that reaches the reader has passed the byte rules, so these two errors are a second layer. Each is pinned directly
        so that removing the second layer is noticed."""
        for text in ('a:\n\tb: 1\n', 'a:\n  \tb: 1\n', 'a:\n\t- b\n', 'a:\n  b: |\n\tx\n', '\t\n', '\t', ' \t\n', 'a: 1\n\t\n', 'a: 1\n\t# c\nb: 2\n'):
            with self.assertRaisesRegex(gate.YamlError, 'tab in indentation', msg=ascii(text)):
                gate.parse_yaml(text)
        for text in ('a: 1\r\nb: 2\n', 'a: 1\rb: 2\n', 'a: x\r\n'):
            with self.assertRaises(gate.YamlError, msg=ascii(text)):
                gate.parse_yaml(text)


# ---------------------------------------------------------------------------------------
# N15 (b): the exemption of the two dashboard files is the exact path
# ---------------------------------------------------------------------------------------

NEL, LS, PS = '\u0085', '\u2028', '\u2029'


class ExactDashboardExemption(unittest.TestCase):
    NEAR = ('.github/workflows/Dashboard.yml', '.github/workflows/DASHBOARD.YML', '.github/workflows/DASHBOARD-TRUSTED.YML',
            '.github/workflows/Dashboard-Trusted.yml', '.github/workflows/dashboard.yaml', '.github/workflows/dashboard-trusted.yaml',
            '.github/workflows/dashboard.yml ', '.github/workflows/dashboard-trusted.yml ', '.github/workflows/dashboard.YML',
            '.github/Workflows/dashboard.yml', '.github/workflows/sub/dashboard.yml')

    @neg('WF-OTHER-CHARS')
    def test_a_near_spelling_of_a_dashboard_workflow_gets_the_byte_rules(self):
        rep = None
        for path in self.NEAR:
            for ch in (NEL, LS, PS, '\r', '\t', '\ufeff', '\x00'):
                for text in (GOOD, TRUSTED):
                    rep = spoof({path: text + '# note' + ch + 'x: y\n'})
                    self.assertEqual([(r, p) for r, p, _ in rep.findings], [('WF-OTHER-CHARS', path)], (path, ascii(ch)))
        return rep

    def test_the_two_exact_paths_keep_their_own_rules_and_are_not_reported_twice(self):
        for path, text in ((gate.WORKFLOW_PATH, GOOD), (gate.TRUSTED_PATH, TRUSTED)):
            self.assertNotIn('WF-OTHER-CHARS', spoof({path: text + '# \u0085\n'}).ids(), path)
        self.assertIn('WF-CHARS', dashboard_routes(GOOD + '# \u0085\n')['file'].ids())
        self.assertIn('WT-CHARS', trusted_routes(TRUSTED + '# \u0085\n')['file'].ids())


# ---------------------------------------------------------------------------------------
# N15 (c): the byte rules read the whole file
# ---------------------------------------------------------------------------------------

def padded(text, size=9000, line=80):
    """`text` followed by comment lines until it is longer than `size` bytes (so well beyond 4 KiB)."""
    out = text
    while len(out.encode()) < size:
        out += '# ' + 'x' * line + '\n'
    return out


class WholeFile(unittest.TestCase):
    OFFENDERS = {'NEL': NEL, 'LS': LS, 'PS': PS, 'CR': '\r', 'TAB': '\t', 'NUL': '\x00', 'BOM': '\ufeff', 'e acute': '\u00e9'}

    @neg('WF-OTHER-CHARS')
    def test_an_offender_past_4_kib_in_any_file_under_github(self):
        rep = None
        files = {'.github/dependabot.yml': 'version: 2\n', '.github/renovate.json': '{\n}\n', '.github/VULNERABILITY_REPORT.yml': 'name: x\n',
                 '.github/CODEOWNERS': '* @x\n', '.github/workflows/extra.yml': 'name: x\n', '.github/workflows/pr.yml': PR,
                 '.github/workflows/ci-baselines.yml': CI}
        for path, base in files.items():
            for name, ch in self.OFFENDERS.items():
                text = padded(base) + '# tail' + ch + 'x\n'
                self.assertGreater(len(text.encode()), 8192, path)
                rep = spoof({path: text})
                self.assertEqual([(r, p) for r, p, _ in rep.findings], [('WF-OTHER-CHARS', path)], (path, name, rep.findings))
                line = text.count('\n', 0, text.index(ch)) + 1
                self.assertIn('line %d ' % line, rep.findings[0][2], (path, name))
        return rep

    def test_the_same_files_without_the_offender_pass(self):
        for path, base in {'.github/dependabot.yml': 'version: 2\n', '.github/renovate.json': '{\n}\n', '.github/workflows/pr.yml': PR,
                           '.github/workflows/ci-baselines.yml': CI}.items():
            self.assertEqual(spoof({path: padded(base)}).findings, [], path)

    @neg('WF-CHARS')
    def test_an_offender_past_4_kib_in_dashboard_yml_on_every_route(self):
        rep = None
        for name, ch in self.OFFENDERS.items():
            for route, found in dashboard_routes(padded(GOOD) + '# tail' + ch + 'x\n').items():
                self.assertIn('WF-CHARS', found.ids(), (name, route))
                rep = found
        return rep

    @neg('WT-CHARS')
    def test_an_offender_past_4_kib_in_the_trusted_workflow_on_every_route(self):
        rep = None
        for name, ch in self.OFFENDERS.items():
            for route, found in trusted_routes(padded(TRUSTED) + '# tail' + ch + 'x\n').items():
                self.assertIn('WT-CHARS', found.ids(), (name, route))
                rep = found
        return rep

    def test_chars_problem_reads_to_the_end(self):
        for ch in self.OFFENDERS.values():
            data = ('x' * 20000 + ch).encode('utf-8')
            self.assertIsNotNone(gate.chars_problem(data), ascii(ch))
        self.assertIsNone(gate.chars_problem('x' * 20000))


if __name__ == '__main__':
    unittest.main()
