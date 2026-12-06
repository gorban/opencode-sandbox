"""Regression tests for S4 round 15 (main's two Sonar workflows join the gate, prd_k1 sections 4 and 5).

`sonar-coverage.yml` and `sonar-analysis.yml` are in the closed list of workflow files. `workflow_run` is admitted for exactly one file,
`.github/workflows/sonar-analysis.yml`, and only in the shape main has: it watches the one workflow "oc-sandbox sonar coverage" with
`types: [completed]` and nothing else, its top-level `permissions` is exactly `{}`, and no job can write anything. Any other workflow with
`workflow_run`, and this one in any other shape, is WF-SPOOF. Every other WF-SPOOF rule (the control names, checks and statuses writers,
literal job names, reusable-workflow callers) applies to both files as to any other workflow.

The near-miss tests build a tree that holds the two REAL files plus one variant. Each asserts that the real files pass and that the
finding names the variant's path and the shape rule (so the old rule, which refused `workflow_run` everywhere, fails them: it reports the
real analysis file too, and not the shape message)."""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import agent, neg, paths_only, with_ci_baselines  # noqa: E402

WORKFLOWS = ROOT / '.github' / 'workflows'
COVERAGE_PATH = '.github/workflows/sonar-coverage.yml'
ANALYSIS_PATH = gate.SONAR_ANALYSIS_PATH
COVERAGE = (WORKFLOWS / 'sonar-coverage.yml').read_text()
ANALYSIS = (WORKFLOWS / 'sonar-analysis.yml').read_text()
TEMPLATE_PATH = gate.SONAR_ANALYSIS_TEMPLATE_PATH
NEXT_PATH = TEMPLATE_PATH + '.next'
TEMPLATE_COPY = (ROOT / TEMPLATE_PATH).read_text()
ON_BLOCK = ANALYSIS[ANALYSIS.index('  workflow_run:'):ANALYSIS.index('\npermissions: {}\n')]        # the whole `on:` body of main's consumer (round 28: workflow_run and workflow_dispatch)
JOB_PERMISSIONS = '    permissions:\n      actions: read\n      contents: read\n      pull-requests: read\n'
SHAPE = 'the trigger must be exactly workflow_run'
TOP = 'the top-level permissions must be exactly {}'
JOB = 'writes or is not a read value'


def edit(text, old, new, count=1):
    assert text.count(old) >= count, (old, text.count(old))
    return text.replace(old, new)


def edit_nth(text, old, new, n):
    """Replace the n-th (0-based) occurrence of `old`."""
    parts = text.split(old)
    assert len(parts) > n + 1, (old, len(parts))
    return old.join(parts[:n + 1]) + new + old.join(parts[n + 1:])


def timeout_anchor(text, job_id):
    jobs = re.search(r'^jobs:\n(?P<body>.*?)(?=^[^ \n#]|\Z)', text, re.MULTILINE | re.DOTALL)
    assert jobs is not None
    blocks = list(re.finditer(rf'^  {re.escape(job_id)}:\n.*?(?=^  [^ \n#]|\Z)',
                             jobs['body'], re.MULTILINE | re.DOTALL))
    assert len(blocks) == 1, (job_id, len(blocks))
    block = blocks[0]
    timeout = gate.parse_yaml(text)['jobs'][job_id]['timeout-minutes']
    anchor = f'    timeout-minutes: {timeout}\n'
    assert block[0].splitlines(keepends=True).count(anchor) == 1, (job_id, anchor)
    offset = jobs.start('body') + block.start() + block[0].index('\n' + anchor) + 1
    return offset, anchor


def edit_job_timeout(text, job_id, minutes):
    offset, anchor = timeout_anchor(text, job_id)
    return text[:offset] + f'    timeout-minutes: {minutes}\n' + text[offset + len(anchor):]


def before_job_timeout(text, job_id, lines):
    offset, _ = timeout_anchor(text, job_id)
    return text[:offset] + lines + text[offset:]


def with_reusable_caller(text, job_id):
    return before_job_timeout(text, job_id, '    uses: owner/repo/.github/workflows/x.yml@main\n')


def real_files(**changes):
    files = with_ci_baselines({
        COVERAGE_PATH: COVERAGE, ANALYSIS_PATH: ANALYSIS, TEMPLATE_PATH: TEMPLATE_COPY,
        '.github/workflows/pr.yml': 'name: pr\non:\n  pull_request:\n    branches: [main]\npermissions: {}\njobs: {}\n',
    })
    if (ROOT / NEXT_PATH).is_file():
        files[NEXT_PATH] = (ROOT / NEXT_PATH).read_text()
    files.update(changes)
    return files


def spoof(files):
    rep = gate.Report()
    gate.check_name_spoofing(gate.MemTree(files), rep)
    return rep


def only(rep, path):
    """The findings of the report must all be about `path` (the real files pass); returns their messages."""
    others = [f for f in rep.findings if f[1] != path]
    assert not others, others
    return [f[2] for f in rep.findings]


class TheRealFiles(unittest.TestCase):
    def test_the_reusable_caller_insertion_targets_only_its_named_job(self):
        record = COVERAGE.replace('jobs:\n', 'jobs:\n  decoy:\n    timeout-minutes: 5\n', 1)
        timeout = gate.parse_yaml(ANALYSIS)['jobs']['validate']['timeout-minutes']
        decoy = f'    env:\n      SAMPLE: |\n        timeout-minutes: {timeout}\n'
        consumer = before_job_timeout(ANALYSIS, 'validate', decoy)
        insertion = '    uses: owner/repo/.github/workflows/x.yml@main\n'
        for job, text in (('record', record), ('validate', consumer)):
            with self.subTest(job=job):
                expected = gate.parse_yaml(text)
                expected['jobs'][job]['uses'] = 'owner/repo/.github/workflows/x.yml@main'
                mutated = with_reusable_caller(text, job)
                self.assertEqual(gate.parse_yaml(mutated), expected)
                self.assertEqual(mutated.count(insertion), 1)
                self.assertEqual(mutated.replace(insertion, '', 1), text)

    def test_the_two_files_are_in_the_closed_list_and_the_constants_are_the_stated_shape(self):
        self.assertIn('sonar-coverage.yml', gate.WORKFLOWS_ALLOWED)
        self.assertIn('sonar-analysis.yml', gate.WORKFLOWS_ALLOWED)
        self.assertEqual(gate.SONAR_ANALYSIS_PATH, '.github/workflows/sonar-analysis.yml')
        self.assertEqual(gate.SONAR_ANALYSIS_ON['workflow_run'], {'workflows': ['oc-sandbox sonar coverage'], 'types': ['completed']})
        self.assertEqual(sorted(gate.SONAR_ANALYSIS_ON), ['workflow_dispatch', 'workflow_run'])
        self.assertEqual(gate.SONAR_ANALYSIS_ON, gate.parse_yaml(ANALYSIS)['on'])

    def test_the_real_tree_passes_the_name_judge_by_both_routes(self):
        for tree in (gate.MemTree(real_files()), gate.DirTree(ROOT)):
            rep = gate.Report()
            gate.check_name_spoofing(tree, rep)
            self.assertEqual(rep.findings, [])

    def test_the_two_files_pass_the_closed_list_and_agent_config(self):
        self.assertEqual(paths_only({COVERAGE_PATH: COVERAGE, ANALYSIS_PATH: ANALYSIS}).findings, [])
        rep = agent({COVERAGE_PATH: COVERAGE, ANALYSIS_PATH: ANALYSIS})
        self.assertEqual(rep.findings, [])

    def test_the_two_files_pass_for_the_right_reasons(self):
        """What the real files have that the other rules look at: literal names, no control name, no reusable-workflow caller, nothing
        that can post a check or a status, read-only job permissions, and the action pins and names main's own tests hold them to."""
        for text in (COVERAGE, ANALYSIS):
            folded = gate._fold(text)
            self.assertFalse([part for part in gate.CONTROL_NAME_PARTS if part in folded])
            self.assertNotIn('sonarcloud', folded)                       # main's own test forbids the SonarCloud names in these files
            doc = gate.parse_yaml(text)
            self.assertEqual(doc['permissions'], {})
            for job_id, job in doc['jobs'].items():
                self.assertNotIn('${{', job.get('name', job_id))
                self.assertNotIn('uses', job)
                self.assertEqual([k for k, v in (job.get('permissions') or {}).items() if v not in ('read', 'none')], ['actions'] if job_id == 'retry' else [])      # round 28: the retry job
                for step in job['steps']:
                    if 'uses' in step:
                        self.assertRegex(step['uses'], r'^[A-Za-z0-9_./-]+@[0-9a-f]{40}$')     # pinned by commit
        self.assertEqual(gate.parse_yaml(ANALYSIS)['on'], gate.SONAR_ANALYSIS_ON)
        self.assertEqual(gate.parse_yaml(COVERAGE)['name'], gate.SONAR_ANALYSIS_ON['workflow_run']['workflows'][0])
        self.assertEqual(set(gate.parse_yaml(COVERAGE)['on']), {'pull_request', 'push'})
        self.assertEqual(gate.parse_yaml(COVERAGE)['jobs']['record']['permissions'], {})

    def test_the_other_rules_still_judge_both_files(self):
        """A control name, a checks or statuses writer, a dynamic job name and a reusable-workflow caller are red in each file."""
        for path, text in ((COVERAGE_PATH, COVERAGE), (ANALYSIS_PATH, ANALYSIS)):
            job_id = 'record' if path == COVERAGE_PATH else 'validate'
            bad = {
                'a control name in the text': text + '# oc-sandbox dashboard\n',
                'a job named like a control': edit(text, '    name: %s\n' % ('Sonar analysis request' if job_id == 'record' else 'Measure coverage'),
                                                   '    name: oc-sandbox dashboard-trusted / required\n'),
                'a dynamic job name': edit(text, '    name: %s\n' % ('Sonar analysis request' if job_id == 'record' else 'Measure coverage'),
                                           '    name: ${{ github.actor }}\n'),
                'a reusable-workflow caller': with_reusable_caller(text, job_id),
            }
            for label, changed in bad.items():
                with self.subTest(path=path, case=label):
                    rep = spoof(real_files(**{path: changed}))
                    self.assertTrue(rep.findings, label)
                    self.assertEqual({f[1] for f in rep.findings}, {path})
                    self.assertIn('WF-SPOOF', {f[0] for f in rep.findings})
                    if label == 'a reusable-workflow caller':
                        self.assertIn(('WF-SPOOF', path, f'job {job_id!r} calls a reusable workflow'), rep.findings)
                    self.assertLessEqual({f[0] for f in rep.findings}, {'WF-SPOOF', 'SA-PIN'})       # the pinned file is also red by the pin


class ClosedList(unittest.TestCase):
    @neg('AC-WORKFLOW')
    def test_a_third_sonar_file_and_a_renamed_file_are_not_in_the_list(self):
        rep = None
        for name in ('sonar-extra.yml', 'sonar-analysis.yaml', 'sonar-analysis2.yml', 'sonar.yml', 'sonar-coverage.yaml'):
            with self.subTest(name):
                rep = paths_only({COVERAGE_PATH: COVERAGE, ANALYSIS_PATH: ANALYSIS, '.github/workflows/' + name: ANALYSIS})
                self.assertIn(('AC-WORKFLOW', '.github/workflows/' + name), [(f[0], f[1]) for f in rep.findings], name)
        rep2 = paths_only({COVERAGE_PATH: COVERAGE, ANALYSIS_PATH: ANALYSIS, '.github/workflows/Sonar-analysis.yml': ANALYSIS})      # a spelling variant is red by the spelling rule
        self.assertIn(('AC-PATH-SPELLING', '.github/workflows/Sonar-analysis.yml'), [(f[0], f[1]) for f in rep2.findings])
        return rep


class NearMissesStayRed(unittest.TestCase):
    def test_workflow_run_in_another_file(self):
        for path in (COVERAGE_PATH, '.github/workflows/pr.yml', '.github/workflows/ci-baselines.yml', '.github/workflows/other.yml'):
            with self.subTest(path):
                variant = edit(COVERAGE, '  pull_request:\n    branches: [main]\n    types: [opened, synchronize, reopened, edited]\n  push:\n    branches: [main]\n', ON_BLOCK)
                messages = only(spoof(real_files(**{path: variant})), path)
                self.assertTrue(any('reserved for the trusted workflow' in m for m in messages), messages)

    def test_the_same_text_under_another_name_is_red(self):
        for path in ('.github/workflows/sonar-analysis.yaml', '.github/workflows/Sonar-analysis.yml', '.github/workflows/sonar-analysis-2.yml',
                     '.github/workflows/analysis.yml'):
            with self.subTest(path):
                messages = only(spoof(real_files(**{path: ANALYSIS})), path)
                self.assertTrue(any('reserved for the trusted workflow' in m for m in messages), messages)

    def test_another_watched_workflow_name(self):
        for label, block in (('another name', '    workflows: [oc-sandbox pr]\n'),
                             ('two names', '    workflows: [oc-sandbox sonar coverage, oc-sandbox pr]\n'),
                             ('no name', '    workflows: []\n'),
                             ('a different case', '    workflows: [OC-Sandbox sonar coverage]\n'),
                             ('a trailing word', '    workflows: [oc-sandbox sonar coverage extra]\n')):
            with self.subTest(label):
                variant = edit(ANALYSIS, '    workflows: [oc-sandbox sonar coverage]\n', block)
                messages = only(spoof(real_files(**{ANALYSIS_PATH: variant})), ANALYSIS_PATH)
                self.assertTrue(any(SHAPE in m for m in messages), messages)

    def test_added_types_and_added_keys_under_the_trigger(self):
        for label, changed in (('added type', '    types: [completed, requested]\n'), ('requested only', '    types: [requested]\n'),
                               ('no types', ''), ('added branches', '    types: [completed]\n    branches: [main]\n'),
                               ('added branches-ignore', '    types: [completed]\n    branches-ignore: [x]\n')):
            with self.subTest(label):
                variant = edit(ANALYSIS, '    types: [completed]\n', changed)
                messages = only(spoof(real_files(**{ANALYSIS_PATH: variant})), ANALYSIS_PATH)
                self.assertTrue(any(SHAPE in m for m in messages), messages)

    def test_another_trigger_beside_it_or_in_its_place(self):
        for label, on_block in (('beside pull_request', ON_BLOCK + '  pull_request:\n    branches: [main]\n'),
                                ('beside push', ON_BLOCK + '  push:\n    branches: [main]\n'),
                                ('beside issue_comment', ON_BLOCK + '  issue_comment:\n    types: [created]\n'),
                                ('beside pull_request_target', ON_BLOCK + '  pull_request_target:\n    branches: [main]\n'),
                                ('in place', '  push:\n    branches: [main]\n'),
                                ('a string', None)):
            with self.subTest(label):
                variant = ANALYSIS.replace('on:\n' + ON_BLOCK, 'on: workflow_run\n' if on_block is None else 'on:\n' + on_block)
                self.assertNotEqual(variant, ANALYSIS)
                messages = only(spoof(real_files(**{ANALYSIS_PATH: variant})), ANALYSIS_PATH)
                self.assertTrue(any(SHAPE in m for m in messages), messages)

    def test_a_write_permission_in_either_job(self):
        keys = ('contents', 'pull-requests', 'actions', 'checks', 'statuses', 'id-token', 'packages', 'issues', 'deployments', 'security-events')
        for n, job in enumerate(('validate', 'scan')):
            for key in keys:
                with self.subTest(job=job, key=key):
                    added = JOB_PERMISSIONS + ('      %s: write\n' % key if key not in ('contents', 'pull-requests', 'actions') else '')
                    if key in ('contents', 'pull-requests', 'actions'):
                        added = JOB_PERMISSIONS.replace('      %s: read\n' % key, '      %s: write\n' % key)
                    variant = edit_nth(ANALYSIS, JOB_PERMISSIONS, added, n)
                    messages = only(spoof(real_files(**{ANALYSIS_PATH: variant})), ANALYSIS_PATH)
                    self.assertTrue(any(JOB in m and job in m for m in messages), messages)

    def test_job_permissions_that_are_not_a_mapping_of_read_values(self):
        for label, replacement in (('write-all', '    permissions: write-all\n'), ('a list', '    permissions: [contents]\n'),
                                   ('id-token read', JOB_PERMISSIONS + '      id-token: read\n'), ('a value other than read', JOB_PERMISSIONS.replace('contents: read', 'contents: admin'))):
            for n in (0, 1):
                with self.subTest(label=label, job=n):
                    variant = edit_nth(ANALYSIS, JOB_PERMISSIONS, replacement, n)
                    messages = only(spoof(real_files(**{ANALYSIS_PATH: variant})), ANALYSIS_PATH)
                    self.assertTrue(any(('must be a mapping of read values' if label in ('write-all', 'a list') else JOB) in m for m in messages), messages)

    def test_checks_or_statuses_write_stays_red_by_both_rules(self):
        for key in ('checks', 'statuses'):
            for path, text, n in ((ANALYSIS_PATH, ANALYSIS, 0), (ANALYSIS_PATH, ANALYSIS, 1), (COVERAGE_PATH, COVERAGE, None)):
                with self.subTest(key=key, path=path, job=n):
                    if n is None:
                        variant = edit(text, '    permissions: {}\n    steps:', '    permissions:\n      %s: write\n    steps:' % key)
                    else:
                        variant = edit_nth(text, JOB_PERMISSIONS, JOB_PERMISSIONS + '      %s: write\n' % key, n)
                    messages = only(spoof(real_files(**{path: variant})), path)
                    self.assertTrue(any('%s: write' % key in m for m in messages), messages)
                    if path == ANALYSIS_PATH:
                        self.assertTrue(any(JOB in m for m in messages), messages)

    def test_a_write_permission_in_the_producer_job_is_red(self):
        for key in ('contents', 'pull-requests', 'actions', 'id-token', 'checks'):
            variant = edit(COVERAGE, '    permissions: {}\n    steps:', '    permissions:\n      %s: write\n    steps:' % key)
            rep = spoof(real_files(**{COVERAGE_PATH: variant}))
            if key == 'checks':
                self.assertTrue(rep.findings)
            only(rep, COVERAGE_PATH)

    def test_top_level_permissions_that_are_not_empty(self):
        for label, top in (('contents read', 'permissions:\n  contents: read\n'), ('read-all', 'permissions: read-all\n'),
                           ('write-all', 'permissions: write-all\n'), ('contents write', 'permissions:\n  contents: write\n'),
                           ('missing', '')):
            with self.subTest(label):
                variant = edit(ANALYSIS, 'permissions: {}\n\n# Runs for main', top + '\n# Runs for main')
                messages = only(spoof(real_files(**{ANALYSIS_PATH: variant})), ANALYSIS_PATH)
                self.assertTrue(any(TOP in m for m in messages), messages)

    def test_the_producer_keeps_the_ordinary_rules(self):
        """sonar-coverage.yml gets no exception: no workflow_run, top-level permissions required."""
        variant = edit(COVERAGE, 'permissions: {}\n\n# A newer run', '\n# A newer run')
        messages = only(spoof(real_files(**{COVERAGE_PATH: variant})), COVERAGE_PATH)
        self.assertTrue(any('permissions key' in m for m in messages), messages)

class ReservedName(unittest.TestCase):
    """N26: the workflow name that sonar-analysis.yml listens for is reserved to sonar-coverage.yml, which must carry exactly it."""
    NAME = 'oc-sandbox sonar coverage'
    OTHER = {'.github/workflows/pr.yml': 'name: pr\non:\n  pull_request:\n    branches: [main]\npermissions: {}\njobs: {}\n',
             '.github/workflows/ci-baselines.yml': 'name: baselines\non:\n  push:\n    branches: [main]\npermissions: {}\njobs: {}\n',
             '.github/workflows/other.yml': 'name: other\non:\n  push:\n    branches: [main]\npermissions: {}\njobs: {}\n',
             '.github/workflows/coverage.yml': 'name: cov\non:\n  push:\n    branches: [main]\npermissions: {}\njobs: {}\n',
             '.github/workflows/sonar-coverage.yaml': 'name: cov\non:\n  push:\n    branches: [main]\npermissions: {}\njobs: {}\n',
             '.github/workflows/Sonar-Coverage.yml': 'name: cov\non:\n  push:\n    branches: [main]\npermissions: {}\njobs: {}\n'}
    ASCII_SPELLINGS = ('oc-sandbox sonar coverage', 'OC-SANDBOX SONAR COVERAGE', 'Oc-Sandbox Sonar Coverage', 'oc-sandbox  sonar coverage',
                       '"oc-sandbox sonar coverage"', "'OC-sandbox sonar COVERAGE'", '"  oc-sandbox sonar coverage "', '"oc-sandbox sonar coverage   "',
                       '"oc-sandbox   sonar    coverage"')

    def renamed(self, path, spelling):
        text = self.OTHER[path] if path in self.OTHER else ANALYSIS
        old = 'name: ' + text.split('name: ', 1)[1].split('\n', 1)[0]
        return text.replace(old, 'name: ' + spelling, 1)

    @neg('WF-SPOOF')
    def test_another_file_with_the_name_is_red_in_every_ascii_spelling(self):
        rep = None
        for path in list(self.OTHER) + [ANALYSIS_PATH]:
            for spelling in self.ASCII_SPELLINGS:
                with self.subTest(path=path, spelling=spelling):
                    rep = spoof(real_files(**{path: self.renamed(path, spelling)}))
                    messages = only(rep, path)
                    self.assertTrue(any('is reserved for sonar-coverage.yml' in m for m in messages), messages)
        return rep

    def test_the_spellings_that_are_not_ascii_are_red_too(self):
        """Fullwidth letters, a no-break space and a confusable letter are refused by the character rule before the name is read; the fold
        itself treats the first two as the name and the confusable as another name."""
        for label, spelling in (('fullwidth', '\uff4fc-sandbox sonar coverage'), ('no-break space', 'oc-sandbox\u00a0sonar coverage'),
                                ('ideographic space', 'oc-sandbox\u3000sonar coverage'), ('confusable letter', '\u043ec-sandbox sonar coverage')):
            with self.subTest(label):
                for path in ('.github/workflows/pr.yml', '.github/workflows/ci-baselines.yml'):
                    rep = spoof(real_files(**{path: self.OTHER[path].replace('name: ' + self.OTHER[path].split('name: ', 1)[1].split('\n', 1)[0], 'name: ' + spelling, 1)}))
                    self.assertTrue([f for f in rep.findings if f[1] == path], (label, path))
                    self.assertEqual({f[1] for f in rep.findings}, {path})
        self.assertEqual(gate._squash('\uff4fc-sandbox\u00a0 SONAR\u3000coverage'), gate._squash(self.NAME))
        self.assertNotEqual(gate._squash('\u043ec-sandbox sonar coverage'), gate._squash(self.NAME))

    def test_a_similar_but_different_name_is_not_this_rule(self):
        for name in ('oc-sandbox sonar coverage 2', 'oc-sandbox sonar', 'oc-sandbox-sonar-coverage', 'sonar coverage', 'oc-sandbox sonar analysis'):
            with self.subTest(name):
                rep = spoof(real_files(**{'.github/workflows/pr.yml': self.renamed('.github/workflows/pr.yml', name)}))
                self.assertEqual(rep.findings, [])

    def test_the_producer_must_carry_exactly_the_name(self):
        for label, spelling in (('another name', 'oc-sandbox sonar request'), ('upper case', 'OC-SANDBOX SONAR COVERAGE'), ('double space', 'oc-sandbox  sonar coverage'),
                                ('trailing space', '"oc-sandbox sonar coverage "'), ('a longer name', 'oc-sandbox sonar coverage and more')):
            with self.subTest(label):
                variant = edit(COVERAGE, 'name: oc-sandbox sonar coverage\n', 'name: %s\n' % spelling)
                messages = only(spoof(real_files(**{COVERAGE_PATH: variant})), COVERAGE_PATH)
                self.assertTrue(any('the workflow name must be exactly' in m for m in messages), messages)
        variant = edit(COVERAGE, 'name: oc-sandbox sonar coverage\n\n', '')
        messages = only(spoof(real_files(**{COVERAGE_PATH: variant})), COVERAGE_PATH)
        self.assertTrue(any('the workflow name must be exactly' in m for m in messages), messages)

    def test_the_real_files_carry_the_names_the_rule_holds(self):
        self.assertEqual(gate.SONAR_COVERAGE_PATH, COVERAGE_PATH)
        self.assertEqual(gate.SONAR_COVERAGE_NAME, self.NAME)
        self.assertEqual(gate.parse_yaml(COVERAGE)['name'], self.NAME)
        for path in (ANALYSIS_PATH, '.github/workflows/pr.yml', '.github/workflows/ci-baselines.yml'):
            text = ANALYSIS if path == ANALYSIS_PATH else (ROOT / path).read_text()
            self.assertNotEqual(gate._squash(gate.parse_yaml(text).get('name', '')), gate._squash(self.NAME), path)

    def test_the_real_tree_still_passes(self):
        self.assertEqual(spoof(real_files()).findings, [])



if __name__ == '__main__':
    unittest.main()
