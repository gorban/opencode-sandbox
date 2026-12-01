"""Regression tests for S4 round 10 (user decision RR3-P2-2, option (a): red on any change). Each test fails on the round-9 gate.py
(`gate.py.before-round10`), except where a test says it pins behaviour that was already right.

TC-MISE is red whenever a watched tools/ci file (`gate.TC_WATCHED_PATHS`, now `tools/ci/toolchain.py`) differs between base and head by
blob id or mode: a changed byte, an addition, a removal, a mode change. The reader of the five constants is advisory: it only names
which of them changed. When the file is unchanged, the five constants are still compared with the dashboard copy."""
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg  # noqa: E402
from tools.dashboard.tests.test_gate_pins import ToolchainChanged  # noqa: E402

CI = ToolchainChanged.CI
CI_PATH = 'tools/ci/toolchain.py'
NO_ORIGINS = CI + 'ORIGIN_BLOBS = {}\n'
CONSTANTS = ('MISE_URL', 'MISE_ARCHIVE_SHA', 'MISE_BINARY_SHA', 'MISE_MEMBER', 'MISE_BINARY_SIZE')


def judged(base_ci=CI, head_ci=CI, base_mode='100644', head_mode='100644', dash=NO_ORIGINS, extra_base=None, extra_head=None):
    """The toolchain-changed judgment with `base_ci` in base and `head_ci` in head (each with its mode)."""
    tool = ToolchainChanged('test_nothing_changed_is_green')
    base, head = tool.trees(ci=CI, dash=dash)
    files = {}
    for tree, text, mode, extra in ((base, base_ci, base_mode, extra_base), (head, head_ci, head_mode, extra_head)):
        files[id(tree)] = {e.path: (e.mode, tree.read(e)) for e in tree.entries()}
        if text is None:
            del files[id(tree)][CI_PATH]
        else:
            files[id(tree)][CI_PATH] = (mode, text.encode() if isinstance(text, str) else text)
        for path, value in (extra or {}).items():
            if value is None:
                files[id(tree)].pop(path, None)
            else:
                files[id(tree)][path] = value
    base, head = gate.MemTree(files[id(base)]), gate.MemTree(files[id(head)])
    rep = gate.Report()
    gate.toolchain_changed(base, head, rep)
    return rep


def mise(rep):
    return [f for f in rep.findings if f[0] == 'TC-MISE']


class ChangedOutsideTheConstants(unittest.TestCase):
    """A head that changes the file anywhere, with the five values untouched, is red."""

    @neg('TC-MISE')
    def test_a_comment_line_is_red(self):
        rep = judged(head_ci=CI + '# a comment\n')
        self.assertEqual(len(mise(rep)), 1, rep.findings)
        self.assertEqual(rep.exit_code(), 1)
        return rep

    def test_an_added_statement_and_a_reordered_import_are_red(self):
        for label, base_ci, head_ci in (
                ('added statement', CI, CI + 'x = 1\n'),
                ('added import', CI, 'import os\n' + CI),
                ('reordered imports', 'import os\nimport sys\n' + CI, 'import sys\nimport os\n' + CI),
                ('trailing blank line', CI, CI + '\n'),
                ('a removed comment', '# note\n' + CI, CI)):
            with self.subTest(label):
                rep = judged(base_ci=base_ci, head_ci=head_ci)
                found = mise(rep)
                self.assertEqual([f[1] for f in found], [CI_PATH], rep.findings)
                self.assertIn('none of the five constants differ', found[0][2])
                self.assertEqual(rep.exit_code(), 1)

    def test_the_decision_does_not_depend_on_the_reader(self):
        """The reader reports every constant readable and equal on both sides, and the changed file is red all the same."""
        def reader(source, names, kinds=None):
            return {n: 'same' for n in names}, {}
        with mock.patch.object(gate, 'read_constants', reader):
            rep = judged(head_ci=CI + 'x = 1\n')
        self.assertEqual(len(mise(rep)), 1, rep.findings)
        self.assertEqual(rep.exit_code(), 1)

    def test_a_reader_that_reports_everything_unreadable_changes_only_the_note(self):
        def reader(source, names, kinds=None):
            return {}, {n: 'refused' for n in names}
        with mock.patch.object(gate, 'read_constants', reader):
            rep = judged(head_ci=CI + 'x = 1\n')
        found = [f for f in mise(rep) if 'between base and head' in f[2]]
        self.assertEqual(len(found), 1, rep.findings)
        self.assertIn('unreadable', found[0][2])
        self.assertEqual(rep.exit_code(), 1)

    def test_the_message_says_to_read_the_diff_and_re_pin_the_copy(self):
        found = mise(judged(head_ci=CI + '# c\n'))
        self.assertIn('read the diff of this file', found[0][2])
        self.assertIn('re-pin the dashboard copy if needed', found[0][2])
        self.assertIn('content changed', found[0][2])


class ModeAdditionRemoval(unittest.TestCase):
    @neg('TC-MISE')
    def test_a_mode_change_alone_is_red(self):
        rep = judged(head_mode='100755')
        found = mise(rep)
        self.assertEqual([f[1] for f in found], [CI_PATH], rep.findings)
        self.assertIn('mode changed', found[0][2])
        self.assertEqual(rep.exit_code(), 1)
        return rep

    def test_a_mode_change_in_either_direction_and_a_link_are_red(self):
        for base_mode, head_mode in (('100755', '100644'), ('100644', '120000'), ('100644', '160000')):
            with self.subTest((base_mode, head_mode)):
                rep = judged(base_mode=base_mode, head_mode=head_mode)
                self.assertTrue(mise(rep), rep.findings)
                self.assertEqual(rep.exit_code(), 1)

    @neg('TC-MISE')
    def test_a_file_removed_in_head_is_red(self):
        rep = judged(head_ci=None)
        self.assertTrue(any('removed between base and head' in f[2] for f in mise(rep)), rep.findings)
        self.assertEqual(rep.exit_code(), 1)
        return rep

    def test_a_file_removed_in_head_is_red_without_a_dashboard_copy(self):
        rep = judged(base_ci=CI, head_ci=None, dash=NO_ORIGINS, extra_head={'tools/dashboard/toolchain.py': None})
        self.assertTrue(any('removed between base and head' in f[2] for f in mise(rep)), rep.findings)
        self.assertEqual(rep.exit_code(), 1)

    def test_a_file_added_in_head_is_red(self):
        rep = judged(base_ci=None)
        self.assertTrue(any('added between base and head' in f[2] for f in mise(rep)), rep.findings)
        self.assertEqual(rep.exit_code(), 1)


class ConstantsNamed(unittest.TestCase):
    @neg('TC-MISE')
    def test_each_changed_constant_is_red_and_named(self):
        new = {'MISE_URL': "'other'", 'MISE_ARCHIVE_SHA': "'x'", 'MISE_BINARY_SHA': "'y'", 'MISE_MEMBER': "'z'", 'MISE_BINARY_SIZE': '6'}
        rep = None
        for name in CONSTANTS:
            line = next(l for l in CI.split('\n') if l.startswith(name))
            rep = judged(head_ci=CI.replace(line, '%s = %s' % (name, new[name])))
            found = [f for f in mise(rep) if 'between base and head' in f[2]]
            self.assertEqual(len(found), 1, (name, rep.findings))
            self.assertIn('these of the five constants differ: ' + name, found[0][2])
            for other in CONSTANTS:
                if other != name:
                    self.assertNotIn(other, found[0][2], name)
            self.assertEqual(rep.exit_code(), 1)
        return rep

    def test_two_changed_constants_are_both_named_in_order(self):
        head = CI.replace("'u'", "'other'").replace('= 5', '= 6')
        found = [f for f in mise(judged(head_ci=head)) if 'between base and head' in f[2]]
        self.assertIn('differ: MISE_URL, MISE_BINARY_SIZE', found[0][2])

    def test_an_unreadable_constant_is_named_and_red(self):
        found = [f for f in mise(judged(head_ci=CI.replace("'u'", "f'{1}'"))) if 'between base and head' in f[2]]
        self.assertEqual(len(found), 1)
        self.assertIn('unreadable on one side (counts as different): MISE_URL', found[0][2])

    def test_a_changed_non_constant_file_names_no_constant_for_another_path(self):
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', ('tools/ci/run.py',)):
            rep = judged(extra_head={'tools/ci/run.py': 'x\n'})
        found = mise(rep)
        self.assertEqual([f[1] for f in found], ['tools/ci/run.py'])
        self.assertNotIn('constants', found[0][2])


class Unchanged(unittest.TestCase):
    def test_an_identical_file_gives_no_tc_mise(self):
        rep = judged()
        self.assertEqual((rep.findings, rep.exit_code()), ([], 0))

    def test_an_identical_file_stays_green_under_a_widened_set_and_a_changed_neighbour_is_not_this_rule(self):
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', ('tools/ci/',)):
            self.assertEqual(judged().findings, [])
        # a tools/ci file outside the set is no finding
        self.assertEqual(judged(extra_base={'tools/ci/sonar_http.py': 'a\n'}, extra_head={'tools/ci/sonar_http.py': 'many changes\n'}).findings, [])

    def test_an_unchanged_file_is_still_compared_with_the_dashboard_copy(self):
        different = CI.replace("'u'", "'other'")
        rep = judged(base_ci=different, head_ci=different, dash=NO_ORIGINS)
        found = mise(rep)
        self.assertEqual(len(found), 1, rep.findings)
        self.assertIn('MISE_URL differs from the dashboard copy', found[0][2])
        self.assertNotIn('between base and head', found[0][2])
        # unreadable on the unchanged file, and a missing file with a dashboard copy present
        rep = judged(base_ci=CI.replace("'u'", "f'{1}'"), head_ci=CI.replace("'u'", "f'{1}'"))
        self.assertTrue(any('unreadable' in f[2] for f in mise(rep)), rep.findings)
        rep = judged(base_ci=None, head_ci=None)
        self.assertTrue(any('missing' in f[2] for f in mise(rep)), rep.findings)

    def test_the_watched_set_is_one_named_constant_holding_the_constants_file(self):
        self.assertIn('tools/ci/toolchain.py', gate.TC_WATCHED_PATHS)
        self.assertEqual(gate.TC_CONSTANTS_PATH, 'tools/ci/toolchain.py')
        self.assertIn('TC_WATCHED_PATHS', gate.RULES['TC-MISE'])


class WideningIsOneLine(unittest.TestCase):
    """Replacing the one constant is all it takes: a prefix or more paths, with no other edit."""

    def test_a_prefix_watches_every_file_under_it(self):
        extra = {'tools/ci/run.py': 'a\n', 'tools/ci/sub/deep.py': 'b\n', 'tools/ci_other/x.py': 'c\n'}
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', ('tools/ci/',)):
            rep = judged(extra_head=extra)
        self.assertEqual(sorted(f[1] for f in mise(rep)), ['tools/ci/run.py', 'tools/ci/sub/deep.py'], rep.findings)
        self.assertTrue(all('added between base and head' in f[2] for f in mise(rep)))

    def test_a_removed_or_mode_changed_file_under_a_prefix_is_red(self):
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', ('tools/ci/',)):
            rep = judged(extra_base={'tools/ci/run.py': 'a\n', 'tools/ci/other.py': 'b\n'},
                         extra_head={'tools/ci/other.py': ('100755', b'b\n')})
        got = {f[1]: f[2] for f in mise(rep)}
        self.assertIn('removed between base and head', got['tools/ci/run.py'])
        self.assertIn('mode changed between base and head', got['tools/ci/other.py'])

    def test_a_tuple_of_exact_paths_and_a_prefix_together(self):
        extra = {'tools/ci/run.py': 'a\n', 'tools/ci/run2.py': 'a\n', 'other/x.py': 'a\n'}
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', ('tools/ci/toolchain.py', 'tools/ci/run.py', 'other/')):
            rep = judged(head_ci=CI + '# c\n', extra_head=extra)
        # run2.py is not watched, but a path added under tools/ci/ is red (round 12)
        self.assertEqual(sorted(f[1] for f in mise(rep)), ['other/x.py', 'tools/ci/run.py', 'tools/ci/run2.py', 'tools/ci/toolchain.py'])

    def test_the_constants_note_is_given_only_for_the_file_that_holds_them(self):
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', ('tools/ci/',)):
            rep = judged(head_ci=CI + '# c\n', extra_head={'tools/ci/run.py': 'a\n'})
        got = {f[1]: f[2] for f in mise(rep)}
        self.assertIn('none of the five constants differ', got[CI_PATH])
        self.assertNotIn('constants', got['tools/ci/run.py'])


if __name__ == '__main__':
    unittest.main()
