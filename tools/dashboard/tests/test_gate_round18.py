"""Regression tests for S4 round 18 (re-review 14, N28) and round 19 (N29): a pull request that changes the Sonar consumer workflow, or a
copy that decides which version of it main accepts, is marked.

The three files are the current pinned copy (`tools/dashboard/sonar-analysis.yml.template`), the next copy (`...template.next`) and the
consumer workflow. A change to any of them (an addition, a content change, a mode change, a removal) is a red `SA-CHANGED` finding of
the non-required `toolchain-changed` job (`plan --toolchain-changed`), one per file, saying which of the three changed. The required
judges do not report it; the job is not listed in the aggregator, so it does not block the required check."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg  # noqa: E402
from tools.dashboard.tests.test_gate_round15 import ANALYSIS, ANALYSIS_PATH, edit, real_files, spoof  # noqa: E402
from tools.dashboard.tests.test_gate_round17 import NEXT_PATH, TEMPLATE, TEMPLATE_PATH  # noqa: E402

NEW = edit(ANALYSIS, 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'actions/download-artifact@' + '0123456789abcdef0123456789abcdef01234567')
WORKFLOW_DASHBOARD = (ROOT / '.github' / 'workflows' / 'dashboard.yml').read_text()


def base_files():
    return {ANALYSIS_PATH: ANALYSIS, TEMPLATE_PATH: TEMPLATE, 'tools/dashboard/other.py': 'x\n'}


def judged(base_changes=None, head_changes=None):
    base, head = base_files(), base_files()
    for files, changes in ((base, base_changes), (head, head_changes)):
        for path, value in (changes or {}).items():
            if value is None:
                files.pop(path, None)
            else:
                files[path] = value
    rep = gate.Report()
    gate.toolchain_changed(gate.MemTree(base), gate.MemTree(head), rep)
    return rep


def marks(rep):
    return [(f[1], f[2]) for f in rep.findings if f[0] == 'SA-CHANGED']


class TheThreeFiles(unittest.TestCase):
    @neg('SA-CHANGED')
    def test_a_changed_pinned_copy_is_marked_and_says_so(self):
        rep = judged(head_changes={TEMPLATE_PATH: NEW})
        self.assertEqual([p for p, _m in marks(rep)], [TEMPLATE_PATH])
        message = marks(rep)[0][1]
        self.assertTrue(message.startswith('the pinned copy changed:'), message)
        self.assertIn('the versions of the Sonar consumer workflow that main\'s gate will accept change', message)
        self.assertIn('does not block the required check', message)
        self.assertNotIn('what runs with the Sonar token', message)
        self.assertEqual(rep.exit_code(), 1)
        return rep

    def test_the_meaning_is_what_the_check_knows_for_each_of_the_three_files(self):
        """A copy changes which versions main accepts later, not what runs after this merge; the workflow changes the consumer after merge.
        No message says that the three files are all that runs with the token."""
        for path, change, meaning in ((TEMPLATE_PATH, NEW, "the versions of the Sonar consumer workflow that main's gate will accept change"),
                                      (NEXT_PATH, NEW, "the versions of the Sonar consumer workflow that main's gate will accept change"),
                                      (ANALYSIS_PATH, NEW, 'the Sonar consumer workflow changes after merge')):
            with self.subTest(path):
                message = marks(judged(head_changes={path: change}))[0][1]
                self.assertIn(': ' + meaning + '; read it as a privileged workflow', message)
                for phrase in ('what runs with the Sonar token', 'everything', 'all that runs'):
                    self.assertNotIn(phrase, message)
        self.assertNotIn('changes after merge', marks(judged(head_changes={TEMPLATE_PATH: NEW}))[0][1])
        self.assertNotIn('will accept', marks(judged(head_changes={ANALYSIS_PATH: NEW}))[0][1])

    def test_the_rule_text_names_two_things_and_does_not_claim_to_be_complete(self):
        text = gate.RULES['SA-CHANGED']
        self.assertIn('the Sonar consumer workflow, or a copy that decides which version of it main accepts', text)
        self.assertIn('not a list of everything that runs with the Sonar token', text)
        self.assertNotIn('changes what runs with the Sonar token', text)

    def test_the_next_copy_added_changed_and_removed_is_marked_and_says_which(self):
        cases = (('added', {}, {NEXT_PATH: NEW}), ('changed', {NEXT_PATH: NEW}, {NEXT_PATH: ANALYSIS}), ('removed', {NEXT_PATH: NEW}, {NEXT_PATH: None}))
        for how, base_changes, head_changes in cases:
            with self.subTest(how):
                rep = judged(base_changes, head_changes)
                self.assertEqual([p for p, _m in marks(rep)], [NEXT_PATH])
                self.assertTrue(marks(rep)[0][1].startswith('the next pinned copy %s:' % how), marks(rep))

    def test_the_workflow_changed_added_removed_or_with_a_new_mode_is_marked_and_says_which(self):
        cases = (('changed', {}, {ANALYSIS_PATH: NEW}), ('removed', {}, {ANALYSIS_PATH: None}), ('added', {ANALYSIS_PATH: None}, {ANALYSIS_PATH: ANALYSIS}),
                 ('mode changed', {}, {ANALYSIS_PATH: ('100755', ANALYSIS.encode())}), ('changed', {}, {ANALYSIS_PATH: ('120000', b'x')}))
        for how, base_changes, head_changes in cases:
            with self.subTest(how, head=list(head_changes.values())[0] if head_changes else None):
                rep = judged(base_changes, head_changes)
                self.assertEqual([p for p, _m in marks(rep)], [ANALYSIS_PATH])
                self.assertTrue(marks(rep)[0][1].startswith('the workflow %s:' % how), marks(rep))

    def test_a_move_from_the_current_copy_to_the_next_and_back_is_marked(self):
        """The switch (the workflow equals the next copy, which is new) and the rollback each change the workflow file."""
        switch = judged(base_changes={NEXT_PATH: NEW}, head_changes={ANALYSIS_PATH: NEW, NEXT_PATH: NEW})
        self.assertEqual([p for p, _m in marks(switch)], [ANALYSIS_PATH])
        rollback = judged(base_changes={ANALYSIS_PATH: NEW, NEXT_PATH: NEW}, head_changes={ANALYSIS_PATH: ANALYSIS, NEXT_PATH: NEW})
        self.assertEqual([p for p, _m in marks(rollback)], [ANALYSIS_PATH])
        promote = judged(base_changes={ANALYSIS_PATH: NEW, NEXT_PATH: NEW}, head_changes={TEMPLATE_PATH: NEW, NEXT_PATH: None, ANALYSIS_PATH: NEW})
        self.assertEqual(sorted(p for p, _m in marks(promote)), sorted([TEMPLATE_PATH, NEXT_PATH]))

    def test_each_changed_file_is_its_own_finding_and_the_other_reasons_stay(self):
        rep = judged(head_changes={TEMPLATE_PATH: NEW, NEXT_PATH: NEW, ANALYSIS_PATH: NEW, 'tools/dashboard/mise.toml': 'changed\n'})
        self.assertEqual(sorted(p for p, _m in marks(rep)), sorted([TEMPLATE_PATH, NEXT_PATH, ANALYSIS_PATH]))
        self.assertIn(('TC-FILES', 'tools/dashboard/mise.toml'), [(f[0], f[1]) for f in rep.findings])

    def test_nothing_changed_and_unrelated_files_give_no_finding(self):
        self.assertEqual(judged().findings, [])
        self.assertEqual(judged(head_changes={'tools/dashboard/other.py': 'y\n', '.github/workflows/pr.yml': 'z\n'}).findings, [])
        self.assertEqual(judged(base_changes={NEXT_PATH: NEW}, head_changes={NEXT_PATH: NEW}).findings, [])

    def test_a_change_to_the_producer_is_not_marked(self):
        self.assertEqual(marks(judged(head_changes={'.github/workflows/sonar-coverage.yml': 'a\n'})), [])

class ModeOnlyChanges(unittest.TestCase):
    """Round 20 (N30): a change of mode alone does not change the accepted versions, and the gate reads a pinned file only as a regular file
    of mode 100644 (SA-PIN refuses any other mode or type in head), so the message says exactly that."""

    def test_a_copy_that_becomes_executable_is_refused_and_the_message_says_so(self):
        for path in (TEMPLATE_PATH, NEXT_PATH):
            with self.subTest(path):
                base_changes = {NEXT_PATH: NEW} if path == NEXT_PATH else {}
                rep = judged(base_changes, {path: ('100755', (NEW if path == NEXT_PATH else TEMPLATE).encode())})
                message = marks(rep)[0][1]
                self.assertTrue(message.startswith('the %spinned copy mode changed:' % ('next ' if path == NEXT_PATH else '')), message)
                self.assertIn("its mode is '100755': the gate refuses a pinned copy that is not a regular file of mode 100644 (SA-PIN)", message)
                self.assertNotIn('will accept change', message)
                files = real_files(**{path: ('100755', TEMPLATE.encode())})
                refused = [f for f in spoof(files).findings if f[0] == 'SA-PIN' and f[1] == path]
                self.assertTrue(any('must be a regular file (mode 100644)' in f[2] for f in refused), refused)

    def test_a_copy_that_goes_back_to_100644_says_the_accepted_versions_do_not_change(self):
        for path in (TEMPLATE_PATH, NEXT_PATH):
            with self.subTest(path):
                text = (NEW if path == NEXT_PATH else TEMPLATE).encode()
                rep = judged({path: ('100755', text)}, {path: text})
                message = marks(rep)[0][1]
                self.assertIn("its mode changed from '100755' to '100644' and its content did not: "
                              "the versions of the Sonar consumer workflow that main's gate will accept do not change", message)
                self.assertNotIn('will accept change', message)

    def test_a_workflow_that_changes_mode_only_is_not_said_to_change_after_merge(self):
        refused = marks(judged(head_changes={ANALYSIS_PATH: ('100755', ANALYSIS.encode())}))[0][1]
        self.assertIn("its mode is '100755': the gate refuses a pinned workflow that is not a regular file of mode 100644 (SA-PIN)", refused)
        restored = marks(judged({ANALYSIS_PATH: ('100755', ANALYSIS.encode())}, {ANALYSIS_PATH: ANALYSIS}))[0][1]
        self.assertIn("its mode changed from '100755' to '100644' and its content did not: the workflow is the same text", restored)
        for message in (refused, restored):
            self.assertNotIn('changes after merge', message)

    def test_a_copy_added_or_changed_as_a_symlink_or_submodule_is_refused_not_said_to_be_accepted(self):
        for mode in ('120000', '160000'):
            for path in (TEMPLATE_PATH, NEXT_PATH):
                with self.subTest(mode=mode, path=path):
                    rep = judged({}, {path: (mode, b'x')})
                    message = marks(rep)[0][1]
                    self.assertIn('the gate refuses a pinned copy that is not a regular file of mode 100644 (SA-PIN)', message)
                    self.assertNotIn('will accept change', message)
                    pins = [f for f in spoof(real_files(**{path: (mode, b'x')})).findings if f[0] == 'SA-PIN' and f[1] == path]
                    self.assertTrue(any('must be a regular file (mode 100644)' in f[2] for f in pins), pins)

    def test_a_content_change_keeps_its_meaning(self):
        self.assertIn("the versions of the Sonar consumer workflow that main's gate will accept change", marks(judged(head_changes={TEMPLATE_PATH: NEW}))[0][1])
        self.assertIn('the Sonar consumer workflow changes after merge', marks(judged(head_changes={ANALYSIS_PATH: NEW}))[0][1])
        self.assertIn('the next pinned copy removed', marks(judged({NEXT_PATH: NEW}, {NEXT_PATH: None}))[0][1])



class NotRequired(unittest.TestCase):
    """The mark is only in the advisory job: the required judges neither report it nor depend on it."""

    def test_the_required_judges_do_not_report_it(self):
        base, head = base_files(), dict(base_files(), **{TEMPLATE_PATH: NEW, NEXT_PATH: NEW})
        rep = gate.Report()
        gate.plan(gate.MemTree(base), gate.MemTree(head), rep)
        self.assertEqual([f for f in rep.findings if f[0] == 'SA-CHANGED'], [])
        self.assertEqual([f for f in spoof(real_files(**{ANALYSIS_PATH: NEW})).findings if f[0] == 'SA-CHANGED'], [])

    def test_the_job_that_reports_it_is_not_required_and_is_the_plan_toolchain_changed_call(self):
        doc = gate.parse_yaml(WORKFLOW_DASHBOARD)
        job = doc['jobs']['toolchain-changed']
        script = ' '.join(s.get('run', '') for s in job['steps'])
        self.assertIn('plan --toolchain-changed', script)
        needs = doc['jobs']['required']['needs']
        self.assertNotIn('toolchain-changed', needs if isinstance(needs, list) else [needs])
        self.assertNotIn('toolchain-changed', ' '.join(s.get('run', '') for s in doc['jobs']['required']['steps']))


if __name__ == '__main__':
    unittest.main()
