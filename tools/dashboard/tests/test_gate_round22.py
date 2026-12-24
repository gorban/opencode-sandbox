"""Regression tests for S4 round 22 (N31, within the operator's "Pin the code too").

The code the consumer runs lives in tools/ci/, so the required judges (`workflow-pin` through `check_name_spoofing`, and `plan`) hold the
whole recursive listing of tools/ci/: `gate.SONAR_CI_LISTING`, {path relative to tools/ci/: (current, next)}, each `file`, `symlink` or
`gitlink`. A path that is not listed, or is listed with another type, is `SA-LISTING`. A path whose name is a standard-library module, a module
the pinned code imports or the name of a pinned file in any form (a package directory, an extension module, anything under __pycache__) is
`SA-LISTING` even when it is listed. The listing changes the same two-PR way as the hash table. A removal is not red (it adds nothing); a rename
is an addition, so it is."""
import hashlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg, sonar_mirror_slot  # noqa: E402
from tools.dashboard.tests.test_gate_round21 import (  # noqa: E402
    GATE_SOURCE, NEXT_TEMPLATE, R5_MODULES, REAL, SONAR_CI, advisory, real_ci, tree,
)

PR_YML = {'.github/workflows/pr.yml': 'name: pr\non:\n  push:\n    branches: [main]\npermissions: {}\njobs: {}\n'}


def required(files):
    """The findings of both required judges (workflow-pin's name judge and plan) over `files` as head, with the real tree as base."""
    rep = gate.Report()
    gate.check_name_spoofing(tree(dict(files, **PR_YML)), rep)
    plan = gate.Report()
    gate.plan(tree(REAL), tree(files), plan)
    return [f for f in rep.findings if f[0] == 'SA-LISTING'], [f for f in plan.findings if f[0] == 'SA-LISTING']


def red(files, path):
    by_pin, by_plan = required(files)
    return any(f[1] == path for f in by_pin) and any(f[1] == path for f in by_plan)


def with_paths(*paths, kind='100644'):
    return real_ci(**{'tools/ci/' + p: (kind, b'x = 1\n') for p in paths})


def independent_code_pins():
    """Model listing-only maintenance without simultaneously staging a different entry version."""
    pins = dict(gate.SONAR_CODE_PINS)
    entry = pins[SONAR_CI]
    pins[SONAR_CI] = entry[sonar_mirror_slot()] or entry[0], None
    return pins


def require_closed_listing(test, observed, declared=None, code_pins=None):
    listing = gate.SONAR_CI_LISTING if declared is None else declared
    actual = gate.sonar_ci_listing(observed)
    pins = gate.SONAR_CODE_PINS if code_pins is None else code_pins
    transitioning = pins.get(SONAR_CI, (None, None))[1] is not None
    slot = gate.sonar_bundle_slot(observed, pins)
    test.assertIsNotNone(slot, 'the entry must identify a permitted listing bundle')
    test.assertLessEqual(actual.keys(), listing.keys())
    for path, row in sorted(listing.items()):
        test.assertIs(type(row), tuple, path)
        test.assertEqual(len(row), 2, path)
        current, nxt = row
        test.assertNotEqual(current, nxt, path)
        if not transitioning:
            test.assertIsNotNone(current, path)
            test.assertIsNone(nxt, path)
        for kind in row:
            if kind is not None:
                test.assertIn(kind, ('file', 'symlink', 'gitlink'), path)
        if path in R5_MODULES:
            test.assertTrue(all(kind in (None, 'file') for kind in row), path)
        if current is None:
            test.assertEqual(nxt, 'file', path)
            test.assertIsNotNone(pins.get(gate.TOOLS_CI_PREFIX + path, (None, None))[1], path)
        selected = row[slot] if row[slot] is not None else current
        test.assertEqual(actual.get(path), selected, path)
    return actual


class TheRealTree(unittest.TestCase):
    def test_the_listing_is_the_recursive_listing_of_the_real_tree(self):
        """Staleness: the listing and tools/ci/ hold the same paths with the same types (a new file fails this until it is listed)."""
        require_closed_listing(self, gate.DirTree(ROOT))

    def test_no_listed_or_real_path_is_named_like_a_module_the_pinned_code_uses(self):
        real = gate.DirTree(ROOT)
        reserved = set(sys.stdlib_module_names) | gate.sonar_imported_names(real)
        pinned = {p[len('tools/ci/'):] for p in gate.SONAR_CODE_PINS}
        for rel in sorted(set(gate.SONAR_CI_LISTING) | set(gate.sonar_ci_listing(real))):
            self.assertIsNone(gate.listing_name_problem(rel, reserved, pinned), rel)
        for name in ('urllib', 'json', 'hashlib', 'subprocess', 'selectors', 'sonar_exec'):
            self.assertIn(name, reserved, name)                   # the imported names and the standard library are in the reserved set

    def test_the_real_tree_passes_both_required_judges_and_the_unit(self):
        by_pin, by_plan = required(REAL)
        self.assertEqual((by_pin, by_plan), ([], []))
        rep = gate.Report()
        gate.check_ci_listing(gate.DirTree(ROOT), rep)
        self.assertEqual(rep.findings, [])

    def test_the_two_required_judges_are_in_both_jobs(self):
        for judge in ('workflow-pin', 'plan'):
            self.assertIn(judge, gate.JUDGES)
            self.assertIn(judge, gate.TRUSTED_JUDGES)


class TheProbes(unittest.TestCase):
    ADDED = {
        'a package directory named like a pinned module': 'tools/ci/sonar_exec/__init__.py',
        'a package directory named like the entry': 'tools/ci/sonar_ci/__init__.py',
        'an extension module': 'tools/ci/sonar_exec.so',
        'an extension module with a tag': 'tools/ci/sonar_exec.cpython-314-x86_64-linux-gnu.so',
        'an abi3 extension module': 'tools/ci/sonar_exec.abi3.so',
        'a windows extension module': 'tools/ci/sonar_exec.pyd',
        'a cache file': 'tools/ci/__pycache__/sonar_exec.cpython-314.pyc',
        'a cache file of any name': 'tools/ci/__pycache__/anything.pyc',
        'a package named like a standard-library package': 'tools/ci/urllib/__init__.py',
        'a package named like another standard-library package': 'tools/ci/http/__init__.py',
        'a file named like a standard-library module': 'tools/ci/json.py',
        'a file named like a standard-library module the code imports': 'tools/ci/hashlib.py',
        'a file named like a standard-library module nothing imports': 'tools/ci/tarfile.py',
        'an extension named like a standard-library module': 'tools/ci/os.so',
        'a new ordinary file': 'tools/ci/helper.py',
        'a nested path': 'tools/ci/a/b/c.py',
        'a dot file': 'tools/ci/.hidden',
        'a data file': 'tools/ci/notes.txt',
    }

    @neg('SA-LISTING')
    def test_each_added_path_is_red_in_both_required_judges(self):
        rep = None
        for label, path in self.ADDED.items():
            with self.subTest(label):
                files = with_paths(path[len('tools/ci/'):])
                self.assertTrue(red(files, path), (label, required(files)))
        rep = gate.Report()
        gate.check_ci_listing(tree(with_paths('x.py')), rep)
        return rep

    def test_every_entry_type_is_red(self):
        for mode in ('100644', '100755', '120000', '160000'):
            for rel in ('helper.py', 'sub/helper.py', 'sonar_exec.so'):
                with self.subTest(mode=mode, rel=rel):
                    self.assertTrue(red(with_paths(rel, kind=mode), 'tools/ci/' + rel))

    def test_a_listed_path_that_changes_type_is_red(self):
        for mode in ('120000', '160000'):
            for rel in ('run.py', 'mise.toml', 'sonar-project.properties'):
                with self.subTest(mode=mode, rel=rel):
                    self.assertTrue(red(real_ci(**{'tools/ci/' + rel: (mode, b'x')}), 'tools/ci/' + rel))

    def test_an_executable_bit_is_not_a_type(self):
        self.assertEqual(required(real_ci(**{'tools/ci/run.py': ('100755', REAL['tools/ci/run.py'][1])})), ([], []))

    def test_a_rename_is_an_addition_and_a_removal_alone_is_not_red(self):
        renamed = real_ci(**{'tools/ci/run.py': None, 'tools/ci/runner.py': REAL['tools/ci/run.py']})
        self.assertTrue(red(renamed, 'tools/ci/runner.py'))
        removed = real_ci(**{'tools/ci/run.py': None, 'tools/ci/mise.lock': None})
        self.assertEqual(required(removed), ([], []))

    def test_a_listed_name_of_that_kind_is_still_red(self):
        """Listing such a path cannot admit it: the name rule is not the table."""
        listing = {**gate.SONAR_CI_LISTING, 'json.py': ('file', None), 'sonar_exec.so': ('file', None),
                   '__pycache__/x.pyc': ('file', None)}
        files = with_paths('json.py', 'sonar_exec.so', '__pycache__/x.pyc')
        rep = gate.Report()
        gate.check_ci_listing(tree(files), rep, listing)
        self.assertEqual(sorted(f[1] for f in rep.findings), ['tools/ci/__pycache__/x.pyc', 'tools/ci/json.py', 'tools/ci/sonar_exec.so'])
        self.assertTrue(all('no such path may exist under tools/ci/' in f[2] for f in rep.findings))

    def test_the_names_the_code_imports_come_from_the_code_in_head(self):
        extra = real_ci(**{SONAR_CI: ('100644', REAL[SONAR_CI][1] + b'\nimport zzmodule\n')})
        extra['tools/ci/zzmodule.py'] = ('100644', b'x = 1\n')
        listing = {**gate.SONAR_CI_LISTING, 'zzmodule.py': ('file', None)}
        independent = independent_code_pins()
        rep = gate.Report()
        gate.check_ci_listing(tree(extra), rep, listing, independent)            # listed, but the entry imports it and the table does not pin it
        self.assertEqual([f[1] for f in rep.findings], ['tools/ci/zzmodule.py'])
        pins = {**independent, 'tools/ci/zzmodule.py': (('0' * 64, '100644'), None)}
        rep = gate.Report()
        gate.check_ci_listing(tree(extra), rep, listing, pins)                   # pinned (and listed): an ordinary file
        self.assertEqual(rep.findings, [])
        rep = gate.Report()
        extra2 = real_ci(**{SONAR_CI: ('100644', REAL[SONAR_CI][1] + b'\nimport zzmodule\n'), 'tools/ci/zzmodule/__init__.py': ('100644', b'')})
        gate.check_ci_listing(tree(extra2), rep, {**gate.SONAR_CI_LISTING, 'zzmodule/__init__.py': ('file', None)}, independent)
        self.assertEqual(len(rep.findings), 1, rep.findings)                    # a package directory of that name is not
        self.assertIn('the pinned code imports', rep.findings[0][2])


class StagedListingContract(unittest.TestCase):
    def test_staged_absence_and_exact_kind_are_admitted_without_widening(self):
        old, new = (b'VALUE = 0\n', b'VALUE = 1\n')
        current = {SONAR_CI: old, NEXT_TEMPLATE: b'inert fixture marker'}
        added = 'tools/ci/sonar_go.py'
        expected = {'sonar_ci.py': ('file', None), 'sonar_go.py': (None, 'file')}
        old_pin, new_pin = [(hashlib.sha256(data).hexdigest(), '100644') for data in (old, new)]
        pins = {SONAR_CI: (old_pin, new_pin), added: (None, new_pin)}
        self.assertEqual(require_closed_listing(self, tree(current), expected, pins), {'sonar_ci.py': 'file'})
        present = current | {SONAR_CI: new, added: new}
        self.assertEqual(require_closed_listing(self, tree(present), expected, pins),
                         {'sonar_ci.py': 'file', 'sonar_go.py': 'file'})

        for files, listing, declared in (
            (present, {'sonar_ci.py': ('file', None)}, pins),
            (current, expected | {'absent.py': ('file', None)}, pins),
            (current, expected | {'sonar_go.py': (None, 'invalid')}, pins),
            (current, expected | {'sonar_go.py': (None, 'symlink')}, pins),
            (current, expected | {'sonar_go.py': (None, None)}, pins),
            (current | {added: ('120000', b'target')}, expected, pins),
            (current | {added: new}, expected, pins),
            (current, expected, {SONAR_CI: (old_pin, None)}),
            (current, expected, {SONAR_CI: (old_pin, new_pin)}),
            ({SONAR_CI: b'VALUE = 2\n'}, expected, pins),
        ):
            with self.subTest(files=tuple(files), listing=listing, pins=declared):
                observed = tree(files)
                with self.assertRaises(AssertionError):
                    require_closed_listing(self, observed, listing, declared)


class TheListingIsTheWayIn(unittest.TestCase):
    def listing(self, **rows):
        base = dict(gate.SONAR_CI_LISTING)
        base.update(rows)
        return base

    def check(self, files, listing):
        rep = gate.Report()
        gate.check_ci_listing(tree(files), rep, listing)
        return rep

    def test_the_file_alone_cannot_be_added(self):
        self.assertTrue(self.check(with_paths('helper.py'), self.listing()).findings)

    def test_a_listing_change_alone_adds_the_next_form_and_is_green(self):
        self.assertEqual(self.check(REAL, self.listing(**{'helper.py': (None, 'file')})).findings, [])

    def test_next_only_path_without_a_successor_cannot_activate(self):
        listing = self.listing(**{'helper.py': (None, 'file')})
        self.assertEqual([item[:2] for item in self.check(with_paths('helper.py'), listing).findings],
                         [('SA-LISTING', 'tools/ci/helper.py')])
        self.assertEqual(self.check(REAL, listing).findings, [])

    def test_existing_non_code_path_keeps_an_independent_type_transition(self):
        listing = self.listing(**{'mise.lock': ('file', 'symlink')})
        linked = real_ci(**{'tools/ci/mise.lock': ('120000', b'fixture-target')})
        rep = gate.Report()
        gate.check_ci_listing(tree(linked), rep, listing, independent_code_pins())
        self.assertEqual(rep.findings, [])

    def test_a_type_the_listing_does_not_have_is_red(self):
        listing = self.listing(**{'helper.py': ('file', None)})
        self.assertTrue(self.check(real_ci(**{'tools/ci/helper.py': ('120000', b'x')}), listing).findings)
        self.assertEqual(self.check(with_paths('helper.py'), listing).findings, [])

    def test_a_row_with_no_form_is_not_listed(self):
        self.assertTrue(self.check(with_paths('helper.py'), self.listing(**{'helper.py': (None, None)})).findings)


class TheAdvisoryNamesTheListing(unittest.TestCase):
    def head_with(self, old, new):
        text = GATE_SOURCE.decode()
        self.assertIn(old, text)
        return dict(REAL, **{'tools/dashboard/gate.py': ('100644', text.replace(old, new, 1).encode())})

    def base(self):
        return dict(REAL, **{'tools/dashboard/gate.py': ('100644', GATE_SOURCE)})

    def test_a_row_added_removed_or_changed_is_named(self):
        added = advisory(self.base(), self.head_with("SONAR_CI_LISTING = {\n", "SONAR_CI_LISTING = {\n    'helper.py': ('file', None),\n"))
        self.assertEqual([p for p, _m in added], ['tools/ci/helper.py'])
        self.assertTrue(added[0][1].startswith('the admitted listing of tools/ci: the path added to the listing:'), added)
        self.assertIn("the paths that main's gate admits under tools/ci/ change", added[0][1])
        removed = advisory(self.base(), self.head_with("    'mise.lock': ('file', None),\n", ''))
        self.assertTrue(removed[0][1].startswith('the admitted listing of tools/ci: the path removed from the listing:'), removed)
        changed = advisory(self.base(), self.head_with("'mise.lock': ('file', None)", "'mise.lock': ('file', 'symlink')"))
        self.assertTrue(changed[0][1].startswith('the admitted listing of tools/ci: the path has another admitted type:'), changed)

    def test_an_unreadable_listing_is_named_and_an_unchanged_gate_is_not(self):
        found = advisory(self.base(), self.head_with('SONAR_CI_LISTING = {', 'SONAR_CI_LISTING = dict('))
        self.assertEqual([p for p, _m in found], ['tools/dashboard/gate.py'])
        self.assertIn('cannot be read from head', found[0][1])
        self.assertEqual(advisory(self.base(), self.base()), [])

    def test_the_pin_table_findings_are_still_named(self):
        text = GATE_SOURCE.decode()
        path = 'tools/ci/sonar_exec.py'
        old = gate.SONAR_CODE_PINS[path]
        new = (('c' * 64, old[0][1]), old[1])
        found = advisory(self.base(), self.head_with(f'{path!r}: {old!r}', f'{path!r}: {new!r}'))
        self.assertTrue(any(m.startswith('the pin table:') for _p, m in found), found)
        self.assertNotEqual(text, '')


class TheNameRule(unittest.TestCase):
    RESERVED = {'json', 'urllib', 'coverage'}
    PINNED = {'sonar_exec.py', 'sonar_ci.py', 'sonar-project.properties'}

    def test_each_form_of_a_name_is_found(self):
        for rel in ('json.py', 'json.so', 'json.abi3.so', 'json.cpython-314-x86_64-linux-gnu.so', 'json.pyd', 'json/__init__.py', 'urllib/request.py',
                    'coverage.py', 'sonar_exec/__init__.py', 'sonar_exec.so', 'sonar_exec.pyd', 'sonar_ci.abi3.so', '__pycache__/x.pyc',
                    'sub/__pycache__/x.pyc'):
            with self.subTest(rel):
                self.assertIsNotNone(gate.listing_name_problem(rel, self.RESERVED, self.PINNED), rel)

    def test_ordinary_names_and_the_pinned_files_themselves_are_not_found(self):
        for rel in ('sonar_exec.py', 'sonar_ci.py', 'sonar-project.properties', 'run.py', 'mise.toml', 'jsonx.py', 'sub/helper.py', 'my_json.py'):
            with self.subTest(rel):
                self.assertIsNone(gate.listing_name_problem(rel, self.RESERVED, self.PINNED), rel)


if __name__ == '__main__':
    unittest.main()
