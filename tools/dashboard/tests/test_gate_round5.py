"""Regression tests for S4 round 5 (re-review 4: N6 to N9, S5's mode rule, S6's regex request). Each one fails on the round-4 gate.py
(`gate.py.before-round5`).

N6  printable ASCII plus LF for every other workflow file and every file of a composite action (WF-OTHER-CHARS).
N7  the hooks/driver wording of gate.py (no claim that git runs none).
N8  `with` on the trusted run step, `<<` in a flow mapping, the exact env spelling, `${{` without a space in a YAML comment.
N9  the register's manifest parse is as strict as S5's validator; the TODO wording.
Also: the three records are mode 100644 (S5); SEMVER_RE and EXACT_SPEC_RE take ASCII digits and a full match (S6)."""
import hashlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg, with_ci_baselines  # noqa: E402
from tools.dashboard.tests.test_gate_pins import reg, reg_files, sha  # noqa: E402
from tools.dashboard.tests.test_gate_round4 import (GOOD, IND, OFFENDERS, RUN_HEAD, TRUSTED, after, dashboard_routes,  # noqa: E402
                                                    trusted_routes)

PR_OK = 'name: pr\non:\n  pull_request:\n    branches: [main]\npermissions: {}\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n'


def spoof(files):
    rep = gate.Report()
    gate.check_name_spoofing(gate.MemTree(with_ci_baselines(files)), rep)
    return rep


# ---------------------------------------------------------------------------------------
# N6: every other workflow and every composite action file
# ---------------------------------------------------------------------------------------

class OtherWorkflowChars(unittest.TestCase):
    """The reader splits lines at LF only; a YAML parser that also breaks at NEL, LS or PS (or CR) sees what this reader takes for a comment as
    a trigger or a permission. WF-SPOOF's trigger and permission rules cannot be trusted on such a file, so the file is refused unread."""

    def hidden(self, ch):
        return {
            'hidden pull_request_target trigger': PR_OK.replace(
                '    branches: [main]\n', '    branches: [main]\n  # note' + ch + '  pull_request_target:' + ch + '    branches: [main]\n', 1),
            'hidden job permissions': PR_OK.replace(
                '    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-24.04\n    # note' + ch + '    permissions:' + ch + '      checks: write' + ch
                + '      statuses: write\n', 1),
            'in a name': PR_OK.replace('name: pr\n', 'name: pr' + ch + '\n', 1),
            'at the end': PR_OK + '# end' + ch + '\n',
        }

    @neg('WF-OTHER-CHARS')
    def test_every_offender_in_another_workflow_on_every_path_form(self):
        rep = None
        for name, ch in OFFENDERS.items():
            for label, text in self.hidden(ch).items():
                for path in ('.github/workflows/extra.yml', '.github/workflows/extra.yaml', '.github/workflows/pr.yml',
                             '.github/workflows/ci-baselines.yml', '.github/workflows/EXTRA.YML'):
                    rep = spoof({path: text})
                    self.assertIn('WF-OTHER-CHARS', rep.ids(), '%s / %s / %s: %s' % (name, label, path, rep.findings[:2]))
                    self.assertTrue(all(p == path for r, p, _ in rep.findings if r == 'WF-OTHER-CHARS'), rep.findings)
                    # refused unread: no parse, so no second finding that depends on what the reader made of the file
                    self.assertEqual(set(rep.ids()), {'WF-OTHER-CHARS'}, '%s / %s / %s' % (name, label, path))
        return rep

    @neg('WF-OTHER-CHARS')
    def test_the_named_cases_of_the_review(self):
        """NEL, LS and PS inside a comment of another workflow that carries a pull_request_target trigger; CR, TAB, BOM, NUL."""
        rep = None
        for name in ('NEL', 'LS', 'PS', 'CR', 'TAB', 'BOM', 'NUL'):
            for label, text in self.hidden(OFFENDERS[name]).items():
                rep = spoof({'.github/workflows/extra.yml': text})
                self.assertIn('WF-OTHER-CHARS', rep.ids(), (name, label))
        return rep

    @neg('WF-OTHER-CHARS')
    def test_every_file_of_a_composite_action(self):
        rep = None
        for path in ('.github/actions/lint/action.yml', '.github/actions/lint/action.yaml', '.github/actions/lint/run.sh',
                     '.github/actions/lint/README.md', '.github/actions/a/b/c/deep.txt', '.github/actions/noext'):
            for name, ch in OFFENDERS.items():
                rep = spoof({path: 'name: lint\n# note' + ch + 'runs:\n'})
                self.assertIn('WF-OTHER-CHARS', rep.ids(), (path, name))
                self.assertEqual([p for r, p, _ in rep.findings], [path])
        invalid = gate.Report()
        gate.check_name_spoofing(gate.MemTree(with_ci_baselines({'.github/actions/lint/run.sh': b'echo \xff\n'})), invalid)
        self.assertIn('WF-OTHER-CHARS', invalid.ids())
        return rep

    def test_clean_files_pass_and_other_paths_are_not_held_to_the_rule(self):
        self.assertEqual(spoof({'.github/workflows/pr.yml': PR_OK}).findings, [])
        self.assertEqual(spoof({'.github/actions/lint/action.yml': 'name: lint\nruns:\n  using: composite\n', '.github/actions/lint/run.sh': 'echo hi\n'}).findings, [])
        # round 6 (N11): the rule is every blob under .github/; a path outside it is not held (a composite action elsewhere, CODEOWNERS, docs)
        for path in ('docs/x.yml', 'action.yml', 'tools/foo/action.yml', 'CODEOWNERS', 'docs/CODEOWNERS', '.githubx/y.yml', 'github/x.yml'):
            self.assertEqual(spoof({path: 'caf\u00e9\n'}).findings, [], path)

    def test_the_two_dashboard_files_keep_their_own_rules_and_report_once(self):
        """check_name_spoofing leaves them to WF-CHARS and WT-CHARS (check_workflow_pin, check_trusted_workflow)."""
        for path, text in ((gate.WORKFLOW_PATH, GOOD + '# \u0085\n'), (gate.TRUSTED_PATH, TRUSTED + '# \u0085\n')):
            self.assertNotIn('WF-OTHER-CHARS', spoof({path: text}).ids(), path)
        self.assertIn('WF-CHARS', dashboard_routes(GOOD + '# \u0085\n')['file'].ids())
        self.assertIn('WT-CHARS', trusted_routes(TRUSTED + '# \u0085\n')['file'].ids())

    def test_the_real_tree_is_clean(self):
        """The real pr.yml and ci-baselines.yml (and every other file under .github) are printable ASCII, so the rule turns nothing red."""
        paths = sorted(p for p in (ROOT / '.github').rglob('*') if p.is_file())
        names = {p.name for p in paths}
        self.assertTrue({'pr.yml', 'ci-baselines.yml'} <= names, names)
        for path in paths:
            self.assertIsNone(gate.chars_problem(path.read_bytes()), path)
        rep = gate.Report()
        gate.check_name_spoofing(gate.DirTree(ROOT), rep)
        self.assertEqual(rep.findings, [])

    @neg('WF-OTHER-CHARS')
    def test_the_real_files_with_one_hidden_character_added(self):
        """The same two real files with a NEL, an LS and a PS appended in a comment: refused. Their bytes are the real ones otherwise."""
        rep = None
        for name in ('pr.yml', 'ci-baselines.yml'):
            real = (ROOT / '.github' / 'workflows' / name).read_text()
            self.assertEqual(spoof({'.github/workflows/' + name: real}).findings, [], name)
            for ch in ('\u0085', '\u2028', '\u2029', '\r', '\t', '\ufeff', '\x00'):
                rep = spoof({'.github/workflows/' + name: real + '# note' + ch + '  pull_request_target:\n'})
                self.assertIn('WF-OTHER-CHARS', rep.ids(), (name, ascii(ch)))
        return rep


# ---------------------------------------------------------------------------------------
# N7: the wording
# ---------------------------------------------------------------------------------------

class GitHookWording(unittest.TestCase):
    def test_gate_py_does_not_claim_that_git_runs_no_hook_or_driver(self):
        source = (ROOT / 'tools' / 'dashboard' / 'gate.py').read_text()
        self.assertNotIn('run no hook, filter', source)
        self.assertNotIn('merge-tree and commit-tree run no hook', source)
        start = source.index('# The whole job env, every entry required')
        comment = source[start:source.index('TRUSTED_ENV = {', start)]
        for needle in ('reference-transaction', 'merge driver', '*.sample', 'nothing from the pull request is written into .git', 'none exists',
                       'It is NOT the whole of gate.py'):
            self.assertIn(needle, comment)


# ---------------------------------------------------------------------------------------
# N8: closed sets of the trusted file
# ---------------------------------------------------------------------------------------

class TrustedClosedSets(unittest.TestCase):
    @neg('WT-FORBIDDEN')
    def test_the_run_step_takes_no_with(self):
        rep = None
        for label, extra in {'a mapping': '        with:\n          x: y\n', 'an empty flow mapping': '        with: {}\n',
                             'a flow mapping': '        with: {x: y}\n', 'a null': '        with:\n'}.items():
            text = TRUSTED.replace(RUN_HEAD, extra + RUN_HEAD)
            self.assertNotEqual(text, TRUSTED, label)
            for route, found in trusted_routes(text).items():
                self.assertIn('WT-FORBIDDEN', found.ids(), '%s on route %s: %s' % (label, route, found.ids()))
                rep = found
        # the checkout step keeps its with
        for route, found in trusted_routes(TRUSTED).items():
            self.assertEqual(found.findings, [], route)
        return rep

    @neg('WT-PARSE')
    def test_a_merge_key_in_a_flow_mapping_is_refused_as_in_a_block_mapping(self):
        for text in ('a: {<<: {b: 1}}\n', 'a: {b: 1, <<: {c: 2}}\n', 'a:\n  - {<<: {b: 1}}\n', 'a: {x: {<<: y}}\n'):
            with self.assertRaises(gate.YamlError, msg=text):
                gate.parse_yaml(text)
        with self.assertRaises(gate.YamlError):
            gate.parse_yaml('a:\n  <<: {b: 1}\n')              # the block form was always refused
        self.assertEqual(gate.parse_yaml('a: {b: 1, c: 2}\n'), {'a': {'b': 1, 'c': 2}})
        rep = None
        for label, text in {'top-level permissions': TRUSTED.replace('permissions: {}\n', 'permissions: {<<: {contents: write}}\n', 1),
                            'env of the job': TRUSTED.replace("      GIT_CONFIG_NOSYSTEM: '1'\n", "      GIT_CONFIG_NOSYSTEM: '1'\n      X: {<<: {a: b}}\n", 1)}.items():
            self.assertNotEqual(text, TRUSTED, label)
            for route, found in trusted_routes(text).items():
                self.assertIn('WT-PARSE', found.ids(), '%s on route %s: %s' % (label, route, found.ids()))
                rep = found
        return rep

    def test_a_merge_key_in_a_flow_mapping_of_dashboard_yml_is_refused(self):
        text = GOOD.replace('permissions: {}\n', 'permissions: {<<: {contents: write}}\n', 1)
        self.assertNotEqual(text, GOOD)
        for route, found in dashboard_routes(text).items():
            self.assertIn('WF-PARSE', found.ids(), route)

    def env_cases(self):
        return ["\"'1'\"", "'\"1\"'", 'true', 'True', "'true'", '0', "''", "'1 '", '"01"', '11', 'null']

    @neg('WT-GIT')
    def test_the_env_flags_take_the_exact_spelling_only(self):
        """`"'1'"` is the three bytes '1', which git refuses as a boolean: fails closed at run time, but is not the exact value."""
        rep = None
        for key in ('GIT_CONFIG_NOSYSTEM', 'GIT_ATTR_NOSYSTEM', 'GIT_NO_REPLACE_OBJECTS'):
            line = "      %s: '1'\n" % key
            self.assertIn(line, TRUSTED)
            for new in self.env_cases():
                text = TRUSTED.replace(line, '      %s: %s\n' % (key, new))
                for route, found in trusted_routes(text).items():
                    self.assertIn('WT-GIT', found.ids(), '%s: %s on route %s: %s' % (key, new, route, found.ids()))
                    rep = found
            for ok in ("'1'", '"1"', '1'):                        # the three spellings of the one byte string 1 (plain 1 is an integer to YAML)
                text = TRUSTED.replace(line, '      %s: %s\n' % (key, ok))
                self.assertEqual(trusted_routes(text)['file'].findings, [], (key, ok))
        return rep

    def test_the_flag_tuples_hold_the_two_parsed_values_and_no_third(self):
        for key in ('GIT_CONFIG_NOSYSTEM', 'GIT_ATTR_NOSYSTEM', 'GIT_NO_REPLACE_OBJECTS'):
            self.assertEqual(gate.TRUSTED_ENV[key], ('1', 1), key)
        self.assertNotIn("'1'", [v for t in gate.TRUSTED_ENV.values() if isinstance(t, tuple) for v in t])

    @neg('WT-EXPRESSION')
    def test_an_expression_without_a_space_in_a_yaml_comment(self):
        """Re-review 4 mutant 2: a raw check that saw only `${{ ` (with a space) passed the whole suite. These sit outside every string."""
        rep = None
        cases = {
            'comment at the top': '#${{github.head_ref}}\n' + TRUSTED,
            'comment above the run key': TRUSTED.replace(RUN_HEAD, '        #${{github.event.pull_request.title}}\n' + RUN_HEAD),
            'comment between the steps': TRUSTED.replace('      - name: Test-merge the head', '      #${{github.event.pull_request.body}}\n      - name: Test-merge the head'),
            'trailing comment on an env line': TRUSTED.replace('MAIN_SHA: ${{ github.sha }}', 'MAIN_SHA: ${{ github.sha }} #${{github.sha}}'),
            'a comment holding only the opening': '#${{\n' + TRUSTED,
            'comment at the end': TRUSTED + '#${{github.head_ref}}\n',
        }
        for label, text in cases.items():
            self.assertNotEqual(text, TRUSTED, label)
            for route, found in trusted_routes(text).items():
                self.assertIn('WT-EXPRESSION', found.ids(), '%s on route %s: %s' % (label, route, found.ids()))
                rep = found
        return rep


# ---------------------------------------------------------------------------------------
# N9: the register's manifest parse against S5's validator
# ---------------------------------------------------------------------------------------

def good_manifest(node='26.13.1', lts='Lithium'):
    from tools.dashboard import generate
    return generate.render_manifest(generate.header_lines(node, lts), [(p, hashlib.sha256(p.encode()).hexdigest(), len(p), '644') for p in generate.EXPECTED_PATHS])


class ManifestParse(unittest.TestCase):
    def bad_manifests(self):
        from tools.dashboard import generate
        good = good_manifest()
        lines = good.split('\n')                 # six headers, 38 entries, ''
        headers, entries = lines[:6], lines[6:-1]
        first = entries[0].split('\t')

        def join(*parts):
            return '\n'.join(parts) + '\n'

        cases = {
            'a header changed': join(*([headers[0].replace('1.7.1', '1.7.2')] + headers[1:] + entries)),
            'the argv header changed': join(*(headers[:2] + [headers[2] + ' --extra'] + headers[3:] + entries)),
            'the umask header changed': join(*(headers[:4] + ['# umask 077'] + headers[5:] + entries)),
            'the node header is not a version': join(*(headers[:3] + ['# node 26.13 lts=Lithium'] + headers[4:] + entries)),
            'the node header has a digit in lts': join(*(headers[:3] + ['# node 26.13.1 lts=Lithium2'] + headers[4:] + entries)),
            'a header missing': join(*(headers[1:] + entries)),
            'no headers at all': join(*entries),
            'a seventh header': join(*(headers + ['# one more'] + entries)),
            'a header after the entries': join(*(headers + entries + [headers[-1]])),
            'the last header moved behind the entries': join(*(headers[:5] + entries + [headers[5]])),
            'a header between the entries': join(*(headers + entries[:5] + ['# note'] + entries[5:])),
            'a junk line': join(*(headers + entries[:5] + ['junk'] + entries[5:])),
            'a junk line at the end': join(*(headers + entries + ['junk'])),
            'an empty line inside': join(*(headers + entries[:5] + [''] + entries[5:])),
            'an upper-case hash': join(*(headers + [entries[0].replace(first[0], first[0].upper())] + entries[1:])),
            'a short hash': join(*(headers + [entries[0].replace(first[0], first[0][:-1])] + entries[1:])),
            'a size with a leading zero': join(*(headers + ['\t'.join([first[0], '0' + first[1], first[2], first[3]])] + entries[1:])),
            'a size of 17 digits': join(*(headers + ['\t'.join([first[0], '1' * 17, first[2], first[3]])] + entries[1:])),
            'a fullwidth digit in the size': join(*(headers + ['\t'.join([first[0], '\uff11', first[2], first[3]])] + entries[1:])),
            'a mode of 600': join(*(headers + ['\t'.join([first[0], first[1], '600', first[3]])] + entries[1:])),
            'a mode of 0644': join(*(headers + ['\t'.join([first[0], first[1], '0644', first[3]])] + entries[1:])),
            'a mode of 664': join(*(headers + ['\t'.join([first[0], first[1], '664', first[3]])] + entries[1:])),
            'a space for a tab': join(*(headers + [entries[0].replace('\t', ' ', 1)] + entries[1:])),
            'a duplicate path': join(*(headers + [entries[0], '\t'.join([sha('other'), first[1], first[2], first[3]])] + entries[1:])),
            'unsorted paths': join(*(headers + [entries[1], entries[0]] + entries[2:])),
            'CR line endings': good.replace('\n', '\r\n'),
            'no final newline': good[:-1],
            'two final newlines': good + '\n',
            'empty': '',
            'only headers': join(*headers),
            'a missing path': join(*(headers + entries[1:])),
            'an extra path': join(*(headers + entries + ['\t'.join([sha('x'), '1', '644', 'zzz-extra.txt'])])),
        }
        self.assertEqual(generate.manifest_problems(good), [])
        return cases

    @neg('RG-FORMAT')
    def test_every_manifest_that_s5s_validator_refuses_is_refused_by_the_register(self):
        from tools.dashboard import generate
        rep = None
        for label, text in self.bad_manifests().items():
            self.assertNotEqual(generate.manifest_problems(text), [], 'S5 accepts: ' + label)
            _, problems = gate.parse_manifest(text)
            self.assertNotEqual(problems, [], 'parse_manifest accepts: ' + label)
        for label, text in self.bad_manifests().items():
            files = reg_files(mutate=lambda f, t=text: f.update({'GENERATOR.manifest': t}))
            rep = reg(files)
            self.assertIn('RG-FORMAT', rep.ids(), label)
        return rep

    def test_the_good_manifest_passes_both_validators_and_other_node_lines_too(self):
        from tools.dashboard import generate
        for node, lts in (('26.13.1', 'Lithium'), ('24.22.3', 'Krypton'), ('26.14.0', 'Lithium')):
            text = good_manifest(node, lts)
            self.assertEqual(generate.manifest_problems(text), [])
            entries, problems = gate.parse_manifest(text)
            self.assertEqual(problems, [], (node, lts))
            self.assertEqual(len(entries), 38)
        self.assertEqual(reg(reg_files()).findings, [])

    def test_the_headers_equal_the_generators(self):
        from tools.dashboard import generate
        for node, lts in (('26.13.1', 'Lithium'), ('1.2.3', 'Abc')):
            self.assertEqual(gate.manifest_headers(node, lts), generate.header_lines(node, lts))
        self.assertEqual(len(gate.manifest_headers('26.13.1', 'Lithium')), 6)

    def test_the_line_pattern_is_the_generators(self):
        from tools.dashboard import generate
        self.assertEqual(gate.MANIFEST_LINE_RE.pattern, generate.ENTRY_PATTERN.lstrip('^').rstrip('$'))

    @neg('RG-FORMAT')
    def test_a_path_listed_twice_is_a_duplicate_and_not_only_unsorted(self):
        """Re-review 4 mutant 26: the duplicate message could be dropped without a test noticing (the 38-path check sees a set)."""
        text = good_manifest()
        lines = text.split('\n')
        dup = lines[10]                                       # an entry (headers are lines 0 to 5)
        path = dup.split('\t')[3]
        twice = '\n'.join(lines[:11] + ['\t'.join([sha('another'), '9', '644', path])] + lines[11:])
        rep = reg(reg_files(mutate=lambda f: f.update({'GENERATOR.manifest': twice})))
        self.assertTrue(any('duplicate path' in m for r, _, m in rep.findings if r == 'RG-FORMAT'), rep.findings)
        self.assertFalse(any('not sorted' in m for r, _, m in rep.findings if r == 'RG-FORMAT'), rep.findings)
        return rep

    def test_the_todo_is_a_deferral(self):
        source = (ROOT / 'tools' / 'dashboard' / 'gate.py').read_text()
        self.assertNotIn('TODO (needs a guard change', source)
        self.assertIn('Deferred: would need a guard change', source)


class RecordModes(unittest.TestCase):
    """S5's round 3: generate.commit_check requires mode 100644 for the three records. The register reads git objects, so it applies the same."""

    @neg('RG-FORMAT')
    def test_the_three_records_are_regular_non_executable_files(self):
        rep = None
        for record in gate.APP_RECORDS:
            for mode in ('100755', '120000', '160000'):
                files = reg_files()
                key = gate.APP + '/' + record
                files[key] = (mode, files[key])
                rep = reg(files)
                self.assertTrue(any(r == 'RG-FORMAT' and p == key and 'mode 100644' in m for r, p, m in rep.findings), (record, mode, rep.findings))
        self.assertEqual(reg(reg_files()).findings, [])
        return rep


class AsciiVersions(unittest.TestCase):
    def test_a_trailing_newline_and_non_ascii_digits_are_not_versions(self):
        for text in ('1.2.3\n', '1.2.3-rc.1\n', '\uff11.2.3', '1.\u0662.3', '1.2.3+b\n'):
            self.assertIsNone(gate.parse_version(text), ascii(text))
            self.assertIsNone(gate.SEMVER_RE.fullmatch(text), ascii(text))
        for text in ('1.2.3\n', '\uff11.2.3', '1.2.3-rc.1\n', '1.2.\u0663'):
            self.assertIsNone(gate.EXACT_SPEC_RE.fullmatch(text), ascii(text))
        self.assertEqual(gate.parse_version('1.2.3'), (1, 2, 3, ()))
        self.assertEqual(gate.parse_version('1.2.3-rc.1+b.2'), (1, 2, 3, ('rc', '1')))
        self.assertTrue(gate.EXACT_SPEC_RE.fullmatch('26.13.1'))
        self.assertTrue(gate.EXACT_SPEC_RE.fullmatch('1.2.3-rc.1'))


if __name__ == '__main__':
    unittest.main()
