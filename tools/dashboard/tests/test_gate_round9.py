"""Regression tests for S4 round 9 (re-review 8: N19 and N20, P3, and two cosmetic items). Each test fails on the round-8 gate.py
(`gate.py.before-round9`) except the two N20 tests, which pin behaviour that was already right and are proved by the reviewer's mutants.

N19 `useBaseBranchConfig` (`merge`, `merge-if-present`) makes Renovate merge the configuration file of other base branches, which no
    gate reads: the reviewed file may set it only to "none", and `baseBranchPatterns` / `baseBranches` only to a list of "main".
N20 (a) a mode-100755 `.github/renovate.json` is content-checked like a 100644 one.
    (b) `_json_strings` walks lists, so an escaped hidden character in an array of a svelte docs JSON file is AC-HIDDEN.
Cosmetic: no line of the Renovate comment block is 200 characters long; the comment names `compatibility:` and `npm:` as the two
          internal groups that are not read as npm packages."""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import mem, neg  # noqa: E402
from tools.dashboard.tests.test_gate_round8 import ACCEPTED, REAL, config, judged  # noqa: E402

BAD_USE = ['merge', 'merge-if-present', 'Merge', 'NONE', 'None', 'none ', ' none', '', None, True, False, 0, ['none'], {'a': 'none'}]
BAD_BRANCHES = [['main', 'release'], ['release'], ['/^release\\/.*/'], ['Main'], ['main '], ['*'], '/.*/', 'main', None, {'a': 'main'}, [None],
                [['main']], ['main', None], 7, True]
SPELLINGS = ('useBaseBranchConfig', 'usebasebranchconfig', 'USEBASEBRANCHCONFIG', 'UseBaseBranchConfig')
BRANCH_SPELLINGS = ('baseBranchPatterns', 'baseBranches', 'BASEBRANCHES', 'basebranchpatterns', 'BaseBranchPatterns')


def only(rep, rule_id):
    return [r for r, _, _ in rep.findings] == [rule_id]


class UseBaseBranchConfig(unittest.TestCase):
    def test_the_real_file_and_the_default_values_pass(self):
        self.assertEqual(gate.renovate_config_problems(REAL), [])
        for obj in ({'useBaseBranchConfig': 'none'}, {'baseBranchPatterns': ['main']}, {'baseBranches': ['main']},
                    {'baseBranchPatterns': []}, {'baseBranchPatterns': ['main', 'main']},
                    {'useBaseBranchConfig': 'none', 'baseBranchPatterns': ['main']},
                    {'packageRules': [{'useBaseBranchConfig': 'none', 'baseBranches': ['main']}]}):
            self.assertEqual(gate.renovate_config_problems(config(**obj).encode()), [], obj)

    @neg('AC-RENOVATE-EXTENDS')
    def test_use_base_branch_config_other_than_none_is_refused(self):
        rep = None
        for value in BAD_USE:
            rep = judged(config(useBaseBranchConfig=value))
            self.assertTrue(only(rep, 'AC-RENOVATE-EXTENDS'), repr(value))
        # the reviewer's reproduction
        rep = judged(config(useBaseBranchConfig='merge', baseBranchPatterns=['main', 'other']))
        self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-EXTENDS', 'AC-RENOVATE-EXTENDS'])
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_base_branch_lists_other_than_main_are_refused(self):
        rep = None
        for key in ('baseBranchPatterns', 'baseBranches'):
            for value in BAD_BRANCHES:
                rep = judged(config(**{key: value}))
                self.assertTrue(only(rep, 'AC-RENOVATE-EXTENDS'), (key, value))
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_every_spelling_of_the_keys_is_judged(self):
        rep = None
        for key in SPELLINGS:
            rep = judged(json.dumps({key: 'merge-if-present'}))
            self.assertTrue(only(rep, 'AC-RENOVATE-EXTENDS'), key)
        for key in BRANCH_SPELLINGS:
            rep = judged(json.dumps({key: ['main', 'other']}))
            self.assertTrue(only(rep, 'AC-RENOVATE-EXTENDS'), key)
        # an escaped key is the key it spells
        rep = judged('{"useBase\\u0042ranchConfig": "merge"}\n')
        self.assertTrue(only(rep, 'AC-RENOVATE-EXTENDS'))
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_the_keys_are_refused_at_any_depth(self):
        rep = None
        bad = {'useBaseBranchConfig': 'merge'}
        for obj in (
            config(packageRules=[{'matchManagers': ['mise'], **bad}]),
            config(packageRules=[{'a': 1}, {'b': {'c': [{'baseBranches': ['other']}]}}]),
            config(customManagers=[{'customType': 'regex', **bad}]),
            config(lockFileMaintenance=bad),
            json.dumps({'a': {'b': {'c': {'d': bad}}}}),
            json.dumps({'a': [[[{'baseBranchPatterns': ['x']}]]]}),
        ):
            rep = judged(obj)
            self.assertTrue(only(rep, 'AC-RENOVATE-EXTENDS'), obj)
        return rep

    def test_the_key_is_judged_once_and_the_messages_are_ascii_and_name_the_key(self):
        problems = gate.renovate_config_problems(config(useBaseBranchConfig='merge', baseBranches=['x']).encode())
        self.assertEqual(len(problems), 2)
        for _, message in problems:
            self.assertTrue(message.isascii())
        self.assertTrue(any('useBaseBranchConfig' in m for _, m in problems))
        self.assertTrue(any('baseBranches' in m for _, m in problems))

    def test_the_mode_does_not_matter_for_the_new_rule(self):
        for mode in ('100644', '100755'):
            rep = gate.Report()
            gate.agent_config(mem({ACCEPTED: (mode, config(useBaseBranchConfig='merge'))}), rep)
            self.assertEqual(rep.ids(), ['AC-RENOVATE-EXTENDS'], mode)


class ExecutableRenovateFile(unittest.TestCase):
    """N20 (a): reviewer mutants r8 and r15, the content check skipped for a mode other than 100644 or for 100755."""

    @neg('AC-RENOVATE-EXTENDS')
    def test_a_mode_100755_renovate_json_is_content_checked(self):
        rep = gate.Report()
        gate.agent_config(mem({ACCEPTED: ('100755', config(extends=['local>owner/repo']))}), rep)
        self.assertEqual(rep.ids(), ['AC-RENOVATE-EXTENDS'])
        # the same bytes in the two modes give the same findings through the content check alone
        for data in (config(extends=['local>owner/repo']), '{"a": 1, "a": 2}', REAL):
            found = {}
            for mode in ('100644', '100755'):
                rep = gate.Report()
                gate.check_content(mem({ACCEPTED: (mode, data)}), rep)
                found[mode] = rep.ids()
            self.assertEqual(found['100644'], found['100755'])
        rep = gate.Report()
        gate.check_content(mem({ACCEPTED: ('100755', '{"a": 1, "a": 2}')}), rep)
        self.assertEqual(rep.ids(), ['AC-RENOVATE-JSON'])
        rep = gate.Report()
        gate.check_content(mem({ACCEPTED: ('100755', REAL)}), rep)
        self.assertEqual(rep.findings, [])
        return judged(config(extends=['local>owner/repo']))


class SvelteDocsJsonArrays(unittest.TestCase):
    """N20 (b): reviewer mutant r14, `_json_strings` without its list branch."""

    def _agent(self, name, text):
        rep = gate.Report()
        gate.check_svelte_docs_dir(mem({gate.SVELTE_DOCS_DIR + '/' + name: text}), rep, mem({gate.SVELTE_DOCS_DIR + '/' + name: text}).entries())
        return rep

    @neg('AC-HIDDEN')
    def test_an_escaped_hidden_character_inside_an_array_is_caught(self):
        rep = None
        for name in ('manifest.json', 'sections.json'):
            for obj in (['ok', 'a​b'], {'k': ['ok', 'a​b']}, {'k': [['ok', ['a‮b']]]}, [{'k': ['a﻿b']}], {'a​b': 1}):
                text = json.dumps(obj)           # ASCII-escaped: no raw hidden byte, so only the string walk can see it
                self.assertTrue(text.isascii())
                rep = self._agent(name, text)
                self.assertIn('AC-HIDDEN', rep.ids(), (name, obj))
        return rep

    def test_the_walk_yields_every_string_of_nested_arrays_and_objects(self):
        got = sorted(gate._json_strings({'k': ['a', ['b', {'c': ['d']}]], 'e': 'f'}))
        self.assertEqual(got, ['a', 'b', 'c', 'd', 'e', 'f', 'k'])
        self.assertEqual(sorted(gate._json_strings(['x', ['y']])), ['x', 'y'])

    def test_clean_arrays_pass(self):
        self.assertNotIn('AC-HIDDEN', self._agent('manifest.json', json.dumps({'k': ['ok', 'fine']})).ids())


class CommentBlock(unittest.TestCase):
    def _block(self):
        lines = (ROOT / 'tools/dashboard/gate.py').read_text().splitlines()
        start = next(i for i, l in enumerate(lines) if l.startswith('# Renovate reads the first of its documented'))
        end = next(i for i, l in enumerate(lines) if l.startswith('RENOVATE_BRANCH_KEYS') or l.startswith('BENIGN_DOT_FILES'))
        return lines[start:end]

    def test_no_line_of_the_renovate_block_is_long(self):
        for line in self._block():
            self.assertLessEqual(len(line), 140, line[:60])
    def test_the_comment_names_the_two_internal_groups_that_are_not_npm(self):
        block = '\n'.join(self._block())
        self.assertIn('`compatibility:` and `npm:`', block)
        self.assertNotRegex(block, r'an unknown `group:name`, which Renovate reads as the npm package `renovate-config-<name>`\)')
        self.assertIn('useBaseBranchConfig', block)


if __name__ == '__main__':
    unittest.main()
