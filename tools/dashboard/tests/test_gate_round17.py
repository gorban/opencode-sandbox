"""Regression tests for S4 round 17 (operator decision on N25, "Pin the file").

`.github/workflows/sonar-analysis.yml` holds the Sonar token, so it is held the way dashboard-trusted.yml is: byte for byte equal to
main's committed copy (`tools/dashboard/sonar-analysis.yml.template`) or to its optional next copy (`...template.next`), both read from the
repository of the running gate.py. Any other bytes, any mode but 100644, a symlink, a deletion and a rename are `SA-PIN`. A change to the
file is two pull requests: the tools change that adds the new copy (judged for shape), then the workflow change that equals it.

The probes of re-review 13 (an environment on `validate`, the token handed to `validate`, a checkout of the PR head in `scan`, the `if:`
guard removed, an action unpinned) are each red, and each passes the round-15 shape rule alone, so only the pin catches them."""
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg, sonar_mirror_slot  # noqa: E402
from tools.dashboard.tests.test_gate_round15 import (  # noqa: E402
    ANALYSIS, ANALYSIS_PATH, COVERAGE, COVERAGE_PATH, before_job_timeout, edit, edit_job_timeout, edit_nth, real_files, spoof,
)

TEMPLATE_PATH = gate.SONAR_ANALYSIS_TEMPLATE_PATH
NEXT_PATH = TEMPLATE_PATH + '.next'
TEMPLATE = (ROOT / TEMPLATE_PATH).read_text()
JOB_PERMISSIONS = '    permissions:\n      actions: read\n      contents: read\n      pull-requests: read\n'
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1'
OTHER_SHA = '0123456789abcdef0123456789abcdef01234567'


def pin_messages(rep, path=ANALYSIS_PATH):
    return [f[2] for f in rep.findings if f[0] == 'SA-PIN' and f[1] == path]


def keep(base_files, head_files):
    rep = gate.Report()
    gate.plan(gate.MemTree(base_files), gate.MemTree(head_files), rep)
    return rep


def assert_template_state(test, tree):
    workflow = tree.get(ANALYSIS_PATH)
    current = tree.get(TEMPLATE_PATH)
    nxt = tree.get(NEXT_PATH)
    test.assertIsNotNone(workflow, ANALYSIS_PATH)
    test.assertIsNotNone(current, TEMPLATE_PATH)
    versions = []
    for entry in (current, nxt):
        if entry is None:
            continue
        test.assertEqual(entry.mode, '100644', entry.path)
        data = tree.read(entry)
        test.assertIsNone(gate.chars_problem(data), entry.path)
        test.assertEqual(gate.sonar_analysis_problems(gate.parse_yaml(data.decode('ascii'))), [])
        versions.append(data)
    test.assertEqual(workflow.mode, '100644', ANALYSIS_PATH)
    test.assertIn(tree.read(workflow), versions)
    if nxt is not None:
        test.assertNotEqual(*versions, 'the next copy must be a distinct version')


# the five probes of re-review 13, each built from the real file
def probes():
    return {
        'an environment on validate': before_job_timeout(ANALYSIS, 'validate', '    environment: sonar-analysis\n'),
        'the token handed to validate': edit(
            ANALYSIS,
            '        env:\n          GITHUB_TOKEN: ${{ github.token }}\n        run: >-\n          exec python3 -IB trusted/tools/ci/sonar_ci.py validate',
            '        env:\n          GITHUB_TOKEN: ${{ github.token }}\n          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n        run: >-\n          exec python3 -IB trusted/tools/ci/sonar_ci.py validate'),
        'a checkout of the PR head in scan': edit_nth(ANALYSIS, '          path: trusted\n', '          path: trusted\n          ref: ${{ github.event.workflow_run.head_sha }}\n', 1),
        'the if guard removed': edit(ANALYSIS, "      && github.event.workflow_run.path == '.github/workflows/sonar-coverage.yml'\n", ''),
        'an action unpinned': edit(ANALYSIS, CHECKOUT, 'actions/checkout@v7'),
        'an action at another commit': edit(ANALYSIS, 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'actions/download-artifact@' + OTHER_SHA),
        'an action replaced': edit(ANALYSIS, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9', 'someone/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'),
        'the version comment changed': edit(ANALYSIS, '# v7.0.1', '# v7.0.2'),
    }


class TheRealTree(unittest.TestCase):
    def test_the_workflow_matches_an_exact_shaped_template(self):
        assert_template_state(self, gate.DirTree(ROOT))
        self.assertEqual(
            gate.PINNED_WORKFLOWS,
            ((ANALYSIS_PATH, TEMPLATE_PATH), (gate.CI_IMAGES_MIRROR_PATH, gate.CI_IMAGES_MIRROR_TEMPLATE_PATH)),
        )

    def test_retired_template_refuses_the_old_workflow_and_malformed_staging(self):
        previous = edit_job_timeout(ANALYSIS, 'validate', 75)
        current = edit_job_timeout(ANALYSIS, 'validate', 115)
        assert_template_state(self, gate.MemTree({ANALYSIS_PATH: current, TEMPLATE_PATH: current}))
        for files in (
            {ANALYSIS_PATH: previous, TEMPLATE_PATH: current},
            {ANALYSIS_PATH: current, NEXT_PATH: current},
            {ANALYSIS_PATH: current, TEMPLATE_PATH: current, NEXT_PATH: ('100755', previous)},
            {ANALYSIS_PATH: current, TEMPLATE_PATH: current, NEXT_PATH: current},
            {ANALYSIS_PATH: current, TEMPLATE_PATH: current,
             NEXT_PATH: before_job_timeout(previous, 'validate', '    environment: other\n')},
        ):
            with self.subTest(paths=tuple(files)):
                candidate = gate.MemTree(files)
                with self.assertRaises(AssertionError):
                    assert_template_state(self, candidate)

    def test_the_real_tree_passes_by_both_routes_and_plan_keeps_the_file(self):
        for tree in (gate.MemTree(real_files()), gate.DirTree(ROOT)):
            rep = gate.Report()
            gate.check_name_spoofing(tree, rep)
            self.assertEqual(rep.findings, [])
        self.assertEqual(keep(real_files(), real_files()).findings, [])

    def test_the_two_required_and_advisory_judges_are_the_same_functions(self):
        """dashboard.yml and the trusted job run workflow-pin and plan from the base checkout, so both read main's copy and give one verdict."""
        for judge in ('workflow-pin', 'plan'):
            self.assertIn(judge, gate.JUDGES)
            self.assertIn(judge, gate.TRUSTED_JUDGES)
        self.assertEqual(gate.TRUSTED_JUDGES[:len(gate.JUDGES)], gate.JUDGES)


class Probes(unittest.TestCase):
    @neg('SA-PIN')
    def test_each_probe_of_the_re_review_is_red_by_the_pin(self):
        rep = None
        for label, text in probes().items():
            with self.subTest(label):
                rep = spoof(real_files(**{ANALYSIS_PATH: text}))
                self.assertTrue(pin_messages(rep), (label, rep.findings))
                self.assertIn('differs from the pinned copies of main', pin_messages(rep)[0])
        return rep

    def test_the_first_five_pass_the_shape_rule_so_only_the_pin_holds_them(self):
        for label in ('a checkout of the PR head in scan', 'the if guard removed', 'an action unpinned'):
            with self.subTest(label):
                doc = gate.parse_yaml(probes()[label])
                self.assertEqual(gate.sonar_analysis_problems(doc), [])
                rep = spoof(real_files(**{ANALYSIS_PATH: probes()[label]}))
                self.assertEqual({f[0] for f in rep.findings}, {'SA-PIN'}, rep.findings)

    def test_any_change_is_red_whitespace_a_comment_and_one_byte_too(self):
        for label, text in (('a comment', ANALYSIS + '# note\n'), ('a blank line', ANALYSIS + '\n'), ('no final newline', ANALYSIS.rstrip('\n')),
                            ('a byte', edit_job_timeout(ANALYSIS, 'validate',
                                                        gate.parse_yaml(ANALYSIS)['jobs']['validate']['timeout-minutes'] + 1)),
                            ('crlf', ANALYSIS.replace('\n', '\r\n')),
                            ('empty', '')):
            with self.subTest(label):
                self.assertTrue(pin_messages(spoof(real_files(**{ANALYSIS_PATH: text}))), label)

    def test_a_mode_change_and_a_symlink_are_red(self):
        for mode in ('100755', '120000', '160000'):
            with self.subTest(mode):
                rep = spoof(real_files(**{ANALYSIS_PATH: (mode, ANALYSIS)}))
                self.assertTrue(any('regular file' in m and mode in m for m in pin_messages(rep)), rep.findings)

    def test_a_deletion_and_a_rename_are_red_by_plan(self):
        gone = {k: v for k, v in real_files().items() if k != ANALYSIS_PATH}
        rep = keep(real_files(), gone)
        self.assertEqual([(f[0], f[1]) for f in rep.findings], [('SA-PIN', ANALYSIS_PATH)])
        self.assertIn('deleted or renamed', rep.findings[0][2])
        renamed = dict(gone, **{'.github/workflows/sonar-analysis-2.yml': ANALYSIS})
        self.assertIn(('SA-PIN', ANALYSIS_PATH), [(f[0], f[1]) for f in keep(real_files(), renamed).findings])
        self.assertEqual(keep(gone, gone).findings, [])               # a tree that never had it is not a deletion
        self.assertEqual(keep(gone, real_files()).findings, [])       # adding it with the pinned bytes is not red here

    def test_the_other_files_are_not_pinned_and_the_pin_is_a_table(self):
        """sonar-coverage.yml is not pinned (see the report): its edits are judged by the ordinary rules only."""
        variant = edit(COVERAGE, 'retention-days: 1\n', 'retention-days: 2\n')
        rep = spoof(real_files(**{COVERAGE_PATH: variant}))
        self.assertEqual(rep.findings, [])
        self.assertEqual([p for p, _t in gate.PINNED_WORKFLOWS], [ANALYSIS_PATH, gate.CI_IMAGES_MIRROR_PATH])


class ThePinChangeIsTheWayIn(unittest.TestCase):
    CURRENT = edit_job_timeout(ANALYSIS, 'validate', 75)
    NEW = edit(CURRENT, 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333',
               'actions/download-artifact@' + OTHER_SHA)

    def files(self, **changes):
        files = real_files()
        files.pop(NEXT_PATH, None)
        files.update({ANALYSIS_PATH: self.CURRENT, TEMPLATE_PATH: self.CURRENT})
        files.update(changes)
        return files

    def templates(self, current=CURRENT, nxt=None):
        return gate.Templates(current, nxt, TEMPLATE_PATH, NEXT_PATH)

    def spoof_with(self, files, templates):
        # This class models a workflow-only promotion, without a simultaneous code-entry transition.
        # Round 32 separately holds each workflow to the exact staged entry's selected bundle.
        pins = dict(gate.SONAR_CODE_PINS)
        entry = pins[gate.SONAR_CODE_ENTRY]
        selected = entry[sonar_mirror_slot()] or entry[0]
        pins[gate.SONAR_CODE_ENTRY] = selected, None
        rep = gate.Report()
        with mock.patch.object(gate, 'SONAR_CODE_PINS', pins):
            gate.check_name_spoofing(gate.MemTree(files), rep, None, templates)
        return rep

    def test_the_workflow_alone_cannot_take_a_new_version(self):
        rep = self.spoof_with(self.files(**{ANALYSIS_PATH: self.NEW}), self.templates())
        self.assertTrue(pin_messages(rep))

    def test_a_tools_change_alone_adds_the_next_copy_and_is_green(self):
        files = self.files(**{NEXT_PATH: self.NEW})
        rep = self.spoof_with(files, self.templates())
        self.assertEqual(rep.findings, [])

    def test_with_the_next_copy_on_main_the_new_workflow_and_the_old_one_both_pass(self):
        templates = self.templates(self.CURRENT, self.NEW)
        self.assertEqual(self.spoof_with(self.files(**{ANALYSIS_PATH: self.NEW}), templates).findings, [])
        self.assertEqual(self.spoof_with(self.files(), templates).findings, [])
        third = edit(self.CURRENT, '# v7.0.1', '# v7.0.9')
        self.assertTrue(pin_messages(self.spoof_with(self.files(**{ANALYSIS_PATH: third}), templates)))

    def test_after_promotion_the_old_version_is_red(self):
        templates = self.templates(self.NEW, None)
        self.assertEqual(self.spoof_with(self.files(**{ANALYSIS_PATH: self.NEW}), templates).findings, [])
        self.assertTrue(pin_messages(self.spoof_with(self.files(), templates)))

    def test_a_new_copy_outside_the_one_shape_is_red_in_the_tools_change(self):
        for label, text in (('a job that writes', edit_nth(self.CURRENT, JOB_PERMISSIONS, JOB_PERMISSIONS.replace('contents: read', 'contents: write'), 0)),
                            ('another trigger', edit(self.CURRENT, '    types: [completed]\n', '    types: [completed, requested]\n')),
                            ('top-level permissions', edit(self.CURRENT, 'permissions: {}\n\n# Runs for main', 'permissions:\n  contents: read\n\n# Runs for main')),
                            ('not readable', 'a: [\n')):
            for path in (NEXT_PATH, TEMPLATE_PATH):
                with self.subTest(label=label, path=path):
                    rep = self.spoof_with(self.files(**{path: text}), self.templates())
                    self.assertTrue(pin_messages(rep, path), rep.findings)

    def test_a_template_copy_that_equals_main_is_not_judged_again(self):
        self.assertEqual(self.spoof_with(self.files(**{TEMPLATE_PATH: self.CURRENT}), self.templates()).findings, [])

    def test_no_pinned_copy_on_main_accepts_nothing(self):
        rep = self.spoof_with(self.files(), gate.Templates(None, None, TEMPLATE_PATH, NEXT_PATH))
        self.assertTrue(any('holds no pinned copy' in m for m in pin_messages(rep)), rep.findings)
        gone = {k: v for k, v in self.files().items() if k != ANALYSIS_PATH}
        self.assertEqual(self.spoof_with(gone, gate.Templates(None, None, TEMPLATE_PATH, NEXT_PATH)).findings, [])


if __name__ == '__main__':
    unittest.main()
