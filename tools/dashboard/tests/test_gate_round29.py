"""Regression tests for S4 round 29 (the retry job of a new pinned copy of sonar-analysis.yml is held to main's job, not to a list of refusals).

The shape rule that judges a new pinned copy of the consumer workflow refused a list of forms in the retry job's script (another `gh` command, another
ref, `curl`, `git`, `eval`, a write flag of `gh api`). A list of refused forms is never complete: `/usr/bin/gh`, a quoted `gh`, a variable that holds
`gh`, `python3 -c` with the token, `-XDELETE` after the path, and `-r feature` after `--ref main` all passed it. The rule now compares the whole
`retry` job (its steps, `run` text, `env`, permissions, condition and every other key) with main's job, through the sha256 of its canonical JSON
(`SONAR_RETRY_JOB_HASHES`, `current` and `next`); the refusals stay as diagnostics that say what changed. Each probe form below passes the
previous rule and is red now; a change to the job is admitted only by the tools change that lists its hash as `next`.
"""
import copy
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.test_gate_round15 import ANALYSIS, ANALYSIS_PATH, edit, only, real_files, spoof  # noqa: E402

EXEC = '          exec gh workflow run'


def shape(text):
    return gate.sonar_analysis_problems(gate.parse_yaml(text))


def retry_messages(text):
    return [m for m in shape(text) if m.startswith("job 'retry'")]


class TheProbeForms(unittest.TestCase):
    """The forms a reviewer found that the list of refusals let through (each one is a variant of main's file)."""
    CASES = {
        'an absolute path to gh': (EXEC, '          /usr/bin/gh run cancel "$PRODUCER"\n' + EXEC),
        'a quoted gh': (EXEC, '          "gh" run cancel "$PRODUCER"\n' + EXEC),
        'gh through a variable': (EXEC, '          x=gh; $x run cancel "$PRODUCER"\n' + EXEC),
        'python with the token': (EXEC, '          python3 -c \'import os; print(os.environ["GH_TOKEN"])\'\n' + EXEC),
        'a write flag glued to its value after the path': ('pulls/$PR" --jq', 'pulls/$PR" -XDELETE --jq'),
        'a write flag after the path, post': ('pulls/$PR" --jq', 'pulls/$PR" -XPOST --jq'),
        'a second ref after the first': ('--ref main \\\n', '--ref main -r feature \\\n'),
        'a second ref in the long form': ('--ref main \\\n', '--ref main --ref feature \\\n'),
    }

    def test_each_probe_form_is_red_in_the_shape_rule(self):
        for label, (old, new) in self.CASES.items():
            with self.subTest(label):
                variant = edit(ANALYSIS, old, new)
                self.assertNotEqual(variant, ANALYSIS)
                self.assertTrue(retry_messages(variant), label)
                self.assertTrue(only(spoof(real_files(**{ANALYSIS_PATH: variant})), ANALYSIS_PATH), label)

    def test_each_probe_form_is_red_with_the_diagnostic_that_names_the_job_held_exactly(self):
        for label, (old, new) in self.CASES.items():
            with self.subTest(label):
                variant = edit(ANALYSIS, old, new)
                self.assertTrue(any('differs from main' in m for m in retry_messages(variant)), (label, shape(variant)))


class TheWholeJobIsHeld(unittest.TestCase):
    """Anything else that changes the job is red too, not only the forms of a command."""
    CASES = {
        'a comment line in the script': ('          exec gh workflow run', '          # harmless\n          exec gh workflow run'),
        'a trailing space in the script': ('exit 0\n          fi\n          exec', 'exit 0 \n          fi\n          exec'),
        'the token from another place': ('          GH_TOKEN: ${{ github.token }}\n          PRODUCER', '          GH_TOKEN: ${{ github.token }}\n          GH_HOST: example.invalid\n          PRODUCER'),
        'an attempt limit changed': ('(( ATTEMPT >= 3 ))', '(( ATTEMPT >= 30 ))'),
        'a timeout changed': ('    timeout-minutes: 5\n    permissions:\n      actions: write', '    timeout-minutes: 50\n    permissions:\n      actions: write'),
        'the condition changed': ("    if: >-\n      always() && vars.SONAR_CI_ANALYSIS == 'on'\n      && (needs.validate", "    if: >-\n      always()\n      && (needs.validate"),
        'a runner changed': ('    name: Retry against the newer main\n    needs: [validate, scan]\n    if: >-\n      always() && vars.SONAR_CI_ANALYSIS == \'on\'\n      && (needs.validate.outputs.retry == \'true\' || needs.scan.outputs.retry == \'true\')\n    runs-on: ubuntu-24.04',
                           '    name: Retry against the newer main\n    needs: [validate, scan]\n    if: >-\n      always() && vars.SONAR_CI_ANALYSIS == \'on\'\n      && (needs.validate.outputs.retry == \'true\' || needs.scan.outputs.retry == \'true\')\n    runs-on: self-hosted'),
    }

    def test_each_change_of_the_job_is_red(self):
        for label, (old, new) in self.CASES.items():
            with self.subTest(label):
                variant = edit(ANALYSIS, old, new)
                self.assertNotEqual(variant, ANALYSIS)
                self.assertTrue(any('differs from main' in m for m in retry_messages(variant)), (label, shape(variant)))

    def test_a_step_added_beside_the_dispatch_is_red(self):
        variant = edit(ANALYSIS, '    steps:\n      - name: Dispatch a retry\n', '    steps:\n      - name: Another\n        run: echo hello\n      - name: Dispatch a retry\n')
        self.assertTrue(any('differs from main' in m for m in retry_messages(variant)))

    def test_a_new_job_that_looks_like_the_retry_job_does_not_replace_it(self):
        # the hash is of the job named `retry`; a renamed copy is another job, which may hold no write at all
        variant = edit(ANALYSIS, '  retry:\n    name: Retry against the newer main', '  retry2:\n    name: Retry against the newer main')
        self.assertTrue([m for m in shape(variant) if 'permissions' in m or 'actions' in m])

    def test_the_comments_of_the_file_are_not_the_jobs_to_judge_here(self):
        # comments do not run; the pinned bytes of the file (SA-PIN) and the template hold them, not the shape rule
        variant = edit(ANALYSIS, '    name: Retry against the newer main\n', '    # a comment\n    name: Retry against the newer main\n')
        self.assertEqual(retry_messages(variant), [])


class TheHashes(unittest.TestCase):
    def doc_job(self, text=ANALYSIS):
        return gate.parse_yaml(text)['jobs'][gate.SONAR_RETRY_JOB]

    def test_the_current_hash_is_main_s_job_and_the_next_is_empty(self):
        self.assertEqual(gate.retry_job_hash(self.doc_job()), gate.SONAR_RETRY_JOB_HASHES[0])
        self.assertIsNone(gate.SONAR_RETRY_JOB_HASHES[1])
        self.assertEqual(shape(ANALYSIS), [])

    def test_the_printed_line_is_the_constant_as_regenerated(self):
        tree = gate.DirTree(ROOT)
        self.assertEqual(gate.format_retry_hashes(tree), ['SONAR_RETRY_JOB_HASHES = (%r, None)' % gate.SONAR_RETRY_JOB_HASHES[0]])

    def test_the_command_prints_the_line_beside_the_tables(self):
        rep, code = gate.run(gate.build_parser().parse_args(['sonar-pins', '--dir', str(ROOT)]))
        self.assertIsNone(code)
        self.assertTrue(any(l.startswith('PLAN SONAR_RETRY_JOB_HASHES = (') for l in rep.lines()), rep.lines())

    def test_the_hash_does_not_depend_on_key_order_and_does_depend_on_every_value(self):
        job = self.doc_job()
        reordered = dict(reversed(list(job.items())))
        self.assertEqual(gate.retry_job_hash(reordered), gate.retry_job_hash(job))
        changed = copy.deepcopy(job)
        changed['steps'][0]['run'] += ' '
        self.assertNotEqual(gate.retry_job_hash(changed), gate.retry_job_hash(job))

    def test_a_job_that_cannot_be_hashed_is_red_not_an_error(self):
        self.assertIsNone(gate.retry_job_hash({'steps': [object()]}))
        self.assertIsNone(gate.retry_job_hash({'x': {1, 2}}))
        doc = gate.parse_yaml(ANALYSIS)
        doc['jobs']['retry']['x'] = object()
        self.assertTrue([m for m in gate.sonar_analysis_problems(doc) if 'differs from main' in m])

    def test_a_new_copy_is_admitted_once_its_hash_is_listed_as_next(self):
        variant = edit(ANALYSIS, '(( ATTEMPT >= 3 ))', '(( ATTEMPT >= 4 ))')
        self.assertTrue(retry_messages(variant))
        old = gate.SONAR_RETRY_JOB_HASHES
        gate.SONAR_RETRY_JOB_HASHES = (old[0], gate.retry_job_hash(self.doc_job(variant)))
        try:
            self.assertEqual(shape(variant), [])
            self.assertEqual(shape(ANALYSIS), [])
        finally:
            gate.SONAR_RETRY_JOB_HASHES = old
        self.assertTrue(retry_messages(variant))

    def test_none_in_the_constant_admits_nothing(self):
        old = gate.SONAR_RETRY_JOB_HASHES
        gate.SONAR_RETRY_JOB_HASHES = (old[0], None)
        try:
            self.assertTrue(retry_messages(edit(ANALYSIS, '(( ATTEMPT >= 3 ))', '(( ATTEMPT >= 4 ))')))
        finally:
            gate.SONAR_RETRY_JOB_HASHES = old


if __name__ == '__main__':
    unittest.main()
