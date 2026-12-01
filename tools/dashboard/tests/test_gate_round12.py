"""Regression tests for S4 round 12, F3 of re-review 9: a failure to read a file while judging the toolchain-changed job must add its own
line and never drop the red TC-MISE of a changed watched file or a later reason (TC-FILES, the other watched files).

Order in `toolchain_changed`: (1) every watched-path TC-MISE is recorded first with the plain message, before any read; (2) TC-FILES;
(3) the origin-blob notices; (4) the constants note of the changed constants file, then the comparison of an unchanged file with the
dashboard copy. A blob over the limit, an object that is not a regular file (a submodule) and a reader error in the note each add a
TC-MISE line. (The F2 tests of the same re-review are in test_gate_round11.py.)"""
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
DASH_PATH = 'tools/dashboard/toolchain.py'
NO_ORIGINS = CI + 'ORIGIN_BLOBS = {}\n'


class ReadingTree(gate.MemTree):
    """A MemTree whose read can fail for named paths the way GitTree.read does, and that tells a callback about every read."""

    def __init__(self, files, failing=None, on_read=None):
        super().__init__(files)
        self.failing = dict(failing or {})
        self.on_read = on_read

    def read(self, entry, limit=gate.MAX_BLOB):
        if self.on_read:
            self.on_read(entry.path)
        if entry.path in self.failing:
            raise gate.CannotCheck(self.failing[entry.path])
        return super().read(entry, limit)


def files_of(tree):
    return {e.path: (e.mode, gate.MemTree.read(tree, e)) for e in tree.entries()}


def build(head_changes=None, base_changes=None, failing=None, on_read=None, drop_dashboard_copy=False):
    """base and head trees: the default fixture files plus changes (a value of None removes the path); `failing` applies to head."""
    tool = ToolchainChanged('test_nothing_changed_is_green')
    base0, head0 = tool.trees(ci=CI, dash=NO_ORIGINS)
    base_files, head_files = files_of(base0), files_of(head0)
    for files, changes in ((base_files, base_changes), (head_files, head_changes)):
        for path, value in (changes or {}).items():
            if value is None:
                files.pop(path, None)
            else:
                files[path] = value
        if drop_dashboard_copy:
            files.pop(DASH_PATH, None)
    return gate.MemTree(base_files), ReadingTree(head_files, failing, on_read)


def judge(base, head):
    rep = gate.Report()
    gate.toolchain_changed(base, head, rep)
    return rep


def ids_and_paths(rep):
    return [(f[0], f[1]) for f in rep.findings]


# the changes that must always be reported: two watched files and a TC-FILES file, whatever fails to read
OTHER_CHANGES = {'tools/ci/run.py': 'new run\n', 'tools/dashboard/mise.toml': 'changed\n'}
OTHER_BASE = {'tools/ci/run.py': 'old run\n'}


class ReadFailureNeverDropsAReason(unittest.TestCase):
    def assert_every_reason(self, rep, extra=()):
        pairs = ids_and_paths(rep)
        self.assertIn(('TC-MISE', CI_PATH), pairs)
        self.assertIn(('TC-MISE', 'tools/ci/run.py'), pairs)
        self.assertIn(('TC-FILES', 'tools/dashboard/mise.toml'), pairs)
        plain = [f for f in rep.findings if f[1] == CI_PATH and 'between base and head' in f[2]]
        self.assertEqual(len(plain), 1, rep.findings)
        self.assertTrue(plain[0][2].startswith(CI_PATH + ' content changed between base and head: read the diff'), plain)
        for item in extra:
            self.assertTrue(any(item in f[2] for f in rep.findings), (item, rep.findings))
        self.assertEqual(rep.exit_code(), 1)

    @neg('TC-MISE')
    def test_a_blob_over_the_limit_adds_its_own_line_and_drops_nothing(self):
        big = b'x' * (gate.MAX_BLOB + 1)
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: big}), base_changes=OTHER_BASE)
        rep = judge(base, head)
        self.assert_every_reason(rep, extra=('could not be read', 'blob too large'))
        return rep

    def test_the_gitlike_over_limit_error_of_the_tree_is_handled_the_same(self):
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: CI + '# c\n'}), base_changes=OTHER_BASE,
                           failing={CI_PATH: 'blob too large: ' + ascii(CI_PATH)})
        self.assert_every_reason(judge(base, head), extra=('could not be read',))

    def test_a_submodule_in_place_of_the_constants_file_adds_its_own_line_and_drops_nothing(self):
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: ('160000', b'')}), base_changes=OTHER_BASE,
                           failing={CI_PATH: 'object missing: ' + ascii(CI_PATH)})
        rep = judge(base, head)
        self.assert_every_reason(rep, extra=('not a regular file',))

    def test_a_submodule_in_place_of_the_dashboard_copy_adds_its_own_line_and_drops_nothing(self):
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: CI + '# c\n', DASH_PATH: ('160000', b'')}), base_changes=OTHER_BASE,
                           failing={DASH_PATH: 'object missing: ' + ascii(DASH_PATH)})
        rep = judge(base, head)
        self.assert_every_reason(rep)
        self.assertIn(('TC-MISE', DASH_PATH), ids_and_paths(rep))
        self.assertTrue(any(f[1] == DASH_PATH and 'cannot be read' in f[2] for f in rep.findings), rep.findings)

    def test_an_unreadable_head_blob_of_the_dashboard_copy_adds_its_own_line_and_drops_nothing(self):
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: CI + '# c\n'}), base_changes=OTHER_BASE,
                           failing={DASH_PATH: 'blob too large: ' + ascii(DASH_PATH)})
        rep = judge(base, head)
        self.assert_every_reason(rep)
        self.assertTrue(any(f[1] == DASH_PATH and 'blob too large' in f[2] for f in rep.findings), rep.findings)

    def test_a_reader_that_raises_in_the_note_adds_its_own_line_and_drops_nothing(self):
        """With no dashboard copy in the tree, nothing else calls the reader, so the run finishes and every reason is printed."""
        def reader(source, names, kinds=None):
            raise RuntimeError('reader crashed')
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: CI + '# c\n'}), base_changes=OTHER_BASE, drop_dashboard_copy=True)
        with mock.patch.object(gate, 'read_constants', reader):
            rep = judge(base, head)
        self.assert_every_reason(rep, extra=('could not be read', 'RuntimeError'))

    def test_a_reader_that_raises_with_a_dashboard_copy_still_leaves_every_reason_in_the_report(self):
        """The comparison with the dashboard copy keeps its contract (a reader error is not swallowed: the exception reaches gate.run, exit 2),
        but every reason recorded before it is in the report."""
        def reader(source, names, kinds=None):
            raise RuntimeError('reader crashed')
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: CI + '# c\n'}), base_changes=OTHER_BASE)
        rep = gate.Report()
        with mock.patch.object(gate, 'read_constants', reader):
            with self.assertRaises(RuntimeError):
                gate.toolchain_changed(base, head, rep)
        self.assert_every_reason(rep, extra=('could not be read',))

    def test_a_prefix_set_keeps_a_later_sorted_path_when_the_constants_file_fails(self):
        base, head = build(head_changes={CI_PATH: ('160000', b''), 'tools/ci/zz.py': 'new\n', 'tools/dashboard/mise.toml': 'x\n'},
                           failing={CI_PATH: 'object missing: x'})
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', ('tools/ci/',)):
            rep = judge(base, head)
        pairs = ids_and_paths(rep)
        self.assertIn(('TC-MISE', 'tools/ci/zz.py'), pairs)
        self.assertIn(('TC-MISE', CI_PATH), pairs)
        self.assertIn(('TC-FILES', 'tools/dashboard/mise.toml'), pairs)

    def test_the_red_finding_is_recorded_before_any_file_is_read(self):
        seen = []
        rep = gate.Report()

        def on_read(path):
            seen.append((path, [(f[0], f[1]) for f in rep.findings]))
        base, head = build(head_changes=dict(OTHER_CHANGES, **{CI_PATH: CI + '# c\n'}), base_changes=OTHER_BASE, on_read=on_read)
        gate.toolchain_changed(base, head, rep)
        self.assertTrue(seen)
        first_path, recorded = seen[0]
        self.assertIn(('TC-MISE', CI_PATH), recorded)
        self.assertIn(('TC-MISE', 'tools/ci/run.py'), recorded)
        for _path, recorded in seen:
            self.assertIn(('TC-MISE', CI_PATH), recorded, _path)

    def test_a_clean_read_keeps_the_note_inside_the_one_message(self):
        base, head = build(head_changes={CI_PATH: CI.replace("'u'", "'other'")})
        rep = judge(base, head)
        found = [f for f in rep.findings if f[1] == CI_PATH and 'between base and head' in f[2]]
        self.assertEqual(len(found), 1)
        self.assertIn('these of the five constants differ: MISE_URL', found[0][2])
        self.assertFalse(any('could not be read' in f[2] for f in rep.findings))

    def test_an_unchanged_tree_is_still_green_and_an_unchanged_gitlink_is_red_not_a_crash(self):
        base, head = build()
        self.assertEqual(judge(base, head).findings, [])
        base, head = build(head_changes={CI_PATH: ('160000', b'')}, base_changes={CI_PATH: ('160000', b'')},
                           failing={CI_PATH: 'object missing'})
        rep = judge(base, head)
        self.assertEqual([f[0] for f in rep.findings], ['TC-MISE'], rep.findings)
        self.assertIn('not a regular file', rep.findings[0][2])

class AddedPathsAreRed(unittest.TestCase):
    """User decision RR9-F1: any path under tools/ci/ that is in head and not in base is a red TC-MISE naming it, whatever its depth, name
    or entry type. Edits to existing unwatched files and removals stay green."""
    ADDED = {
        'an added .py file': 'tools/ci/x.py',
        'an added package directory': 'tools/ci/x/__init__.py',
        'a second added package directory': 'tools/ci/y/__init__.py',
        'an added package marker': 'tools/ci/__init__.py',
        'an added cache file': 'tools/ci/__pycache__/x.cpython-314.pyc',
        'an added compiled file': 'tools/ci/x.so',
        'an added compiled file with a tag': 'tools/ci/x.cpython-314-x86_64-linux-gnu.so',
        'an added abi3 compiled file': 'tools/ci/x.abi3.so',
        'an added .pth file': 'tools/ci/extra.pth',
        'an added dot file': 'tools/ci/.hidden',
        'an added nested path': 'tools/ci/a/b/c/d.py',
        'a second added .py file': 'tools/ci/helper.py',
        'an added data file': 'tools/ci/notes.txt',
        'an added name with a space': 'tools/ci/a b.py',
        'an added upper-case name': 'tools/ci/Upper.PY',
    }
    MODES = ('100644', '100755', '120000', '160000')

    def one(self, path, mode='100644'):
        base, head = build(head_changes={path: (mode, b'x\n')})
        return judge(base, head)

    @neg('TC-MISE')
    def test_each_added_path_is_red_and_named(self):
        rep = None
        for label, path in self.ADDED.items():
            with self.subTest(label):
                rep = self.one(path)
                self.assertEqual([(f[0], f[1]) for f in rep.findings], [('TC-MISE', path)], rep.findings)
                self.assertTrue(rep.findings[0][2].startswith(path + ' added under tools/ci/ between base and head'), rep.findings[0][2])
                self.assertEqual(rep.exit_code(), 1)
        return rep

    def test_every_entry_type_is_red(self):
        for mode in self.MODES:
            for path in ('tools/ci/x.py', 'tools/ci/x/__init__.py', 'tools/ci/sub'):
                with self.subTest(mode=mode, path=path):
                    self.assertEqual([(f[0], f[1]) for f in self.one(path, mode).findings], [('TC-MISE', path)])

    def test_a_symlink_and_a_submodule_are_red_through_a_tree_that_cannot_read_them(self):
        for mode in ('120000', '160000'):
            base, head = build(head_changes={'tools/ci/x.py': (mode, b'')}, failing={'tools/ci/x.py': 'object missing'})
            self.assertEqual([(f[0], f[1]) for f in judge(base, head).findings], [('TC-MISE', 'tools/ci/x.py')])

    def test_a_file_is_red_whatever_its_name(self):
        """Any name counts: every standard-library module name as `<name>.py`, and every file name that exists in tools/ci today, added
        under a new directory."""
        names = ['tools/ci/%s.py' % name for name in sorted(sys.stdlib_module_names)]
        names += ['tools/ci/new/%s' % p.name for p in sorted((ROOT / 'tools/ci').iterdir()) if p.is_file()]
        self.assertGreater(len(names), 300)
        for path in names:
            findings = self.one(path).findings
            self.assertEqual([(f[0], f[1]) for f in findings], [('TC-MISE', path)], path)

    def test_a_case_variant_of_an_existing_path_is_red(self):
        """A path that differs from one in base only in case is a different path: added, red (the five watched names, and an unwatched one)."""
        present = {'tools/ci/toolchain.py': CI, 'tools/ci/run.py': 'a\n', 'tools/ci/supervisor.py': 'a\n', 'tools/ci/mise.toml': 'a\n',
                   'tools/ci/mise.lock': 'a\n', 'tools/ci/sonar_x.py': 'a\n'}
        for path in present:
            variant = path.upper().replace('TOOLS/CI/', 'tools/ci/')
            base, head = build(base_changes=present, head_changes=dict(present, **{variant: 'a\n'}))
            self.assertEqual([(f[0], f[1]) for f in judge(base, head).findings], [('TC-MISE', variant)], variant)

    def test_a_rename_is_an_add_and_the_removal_side_is_quiet(self):

        base, head = build(base_changes={'tools/ci/sonar_x.py': 'a\n'}, head_changes={'tools/ci/sonar_x.py': None, 'tools/ci/renamed.py': 'a\n'})
        self.assertEqual([(f[0], f[1]) for f in judge(base, head).findings], [('TC-MISE', 'tools/ci/renamed.py')])
        base, head = build(base_changes={'tools/ci/sonar_x.py': 'a\n'}, head_changes={'tools/ci/sonar_x.py': None, 'tools/ci/sub/sonar_x.py': 'a\n'})
        self.assertEqual([(f[0], f[1]) for f in judge(base, head).findings], [('TC-MISE', 'tools/ci/sub/sonar_x.py')])

    def test_an_edit_of_an_existing_unwatched_file_stays_green(self):
        base, head = build(base_changes={'tools/ci/sonar_state.py': 'a\n', 'tools/ci/core_coverage.py': 'c\n'},
                           head_changes={'tools/ci/sonar_state.py': 'b\n', 'tools/ci/core_coverage.py': ('100755', b'c\n')})
        self.assertEqual(judge(base, head).findings, [])

    def test_the_removal_of_an_unwatched_file_stays_green(self):
        base, head = build(base_changes={'tools/ci/sonar_state.py': 'a\n', 'tools/ci/x/y.py': 'b\n'},
                           head_changes={'tools/ci/sonar_state.py': None, 'tools/ci/x/y.py': None})
        self.assertEqual(judge(base, head).findings, [])

    def test_paths_outside_the_directory_are_not_this_rule(self):
        for path in ('tools/dashboard/new.py', 'tools/ci_other/x.py', 'tools/cix.py', 'tools/CI/x.py', 'tests/x.py', 'tools/ci'):
            with self.subTest(path):
                self.assertEqual(self.one(path).findings, [])

    def test_the_other_reasons_are_not_suppressed(self):
        base, head = build(base_changes=OTHER_BASE, head_changes=dict(OTHER_CHANGES, **{'tools/ci/x.py': 'x\n', CI_PATH: CI + '# c\n'}))
        pairs = ids_and_paths(judge(base, head))
        for pair in (('TC-MISE', 'tools/ci/x.py'), ('TC-MISE', 'tools/ci/run.py'), ('TC-MISE', CI_PATH), ('TC-FILES', 'tools/dashboard/mise.toml')):
            self.assertIn(pair, pairs)

    def test_an_added_watched_path_is_one_finding_not_two(self):
        base, head = build(head_changes={'tools/ci/run.py': 'x\n'})
        found = [f for f in judge(base, head).findings if f[1] == 'tools/ci/run.py']
        self.assertEqual(len(found), 1, found)
        self.assertIn('run.py added between base and head', found[0][2])

    def test_the_prefix_is_one_named_constant(self):
        self.assertEqual(gate.TC_ADDED_PREFIXES, ('tools/ci/',))
        self.assertIn('TC_ADDED_PREFIXES', gate.RULES['TC-MISE'])
        with mock.patch.object(gate, 'TC_ADDED_PREFIXES', ('tools/ci/', 'other/')):
            self.assertEqual([f[1] for f in self.one('other/x.py').findings], ['other/x.py'])
        with mock.patch.object(gate, 'TC_ADDED_PREFIXES', ()):
            self.assertEqual(self.one('tools/ci/x.py').findings, [])

    def test_the_note_is_still_given_only_for_the_constants_file(self):
        base, head = build(head_changes={CI_PATH: CI.replace("'u'", "'other'"), 'tools/ci/x.py': 'x\n'})
        got = {f[1]: f[2] for f in judge(base, head).findings if 'between base and head' in f[2]}
        self.assertIn('these of the five constants differ: MISE_URL', got[CI_PATH])
        self.assertNotIn('constants', got['tools/ci/x.py'])



if __name__ == '__main__':
    unittest.main()
