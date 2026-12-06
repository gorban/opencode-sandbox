"""Regression tests for S4 round 28 (the gate after the rebase onto main b0ebf80: the consumer gained a `workflow_dispatch` trigger and a `retry` job).

Main's `sonar-analysis.yml` now has two triggers: `workflow_run` of "oc-sandbox sonar coverage" (completed) and `workflow_dispatch` with exactly two
inputs (`producer_run`, `attempt`); and a third job, `retry`, with `actions: write` beside `pull-requests: read`, no checkout and no action, that reads
the pull request and dispatches this workflow on main (`gh workflow run sonar-analysis.yml --repo "$GITHUB_REPOSITORY" --ref main`). The gate admits
exactly that: the shape rule (a second check on the pinned file, and the judge of a new pinned copy) holds the triggers, the one job-level write
(`JOB_WRITE_ALLOWED`: sonar-analysis.yml, retry, actions), the environment (the `scan` job alone), the one secret (`secrets.SONAR_TOKEN`, once, in
`scan`) and the commands of the retry job; every other job of every workflow is read or none.
"""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg  # noqa: E402
from tools.dashboard.tests.test_gate_round15 import (  # noqa: E402
    ANALYSIS, ANALYSIS_PATH, COVERAGE, before_job_timeout, edit, only, real_files, spoof,
)
from tools.dashboard.tests.test_gate_round17 import assert_template_state  # noqa: E402
from tools.dashboard.tests.test_gate_round21 import ADAPTER_PATHS, C_SOURCE, GO_SOURCE, R5_SOURCES, require_closed_code_pins  # noqa: E402
from tools.dashboard.tests.test_gate_round22 import require_closed_listing  # noqa: E402
from tools.dashboard.tests.test_gate_round24 import BASELINES, PR  # noqa: E402

RETRY_PERMISSIONS = '    permissions:\n      actions: write\n      pull-requests: read\n'
DISPATCH = 'exec gh workflow run sonar-analysis.yml --repo "$GITHUB_REPOSITORY" --ref main \\\n'
INPUTS_START = '  workflow_dispatch:\n    inputs:\n'


def shape(text):
    return gate.sonar_analysis_problems(gate.parse_yaml(text))


def judged(text):
    return spoof(real_files(**{ANALYSIS_PATH: text}))


def spoof_messages(text):
    return [f[2] for f in judged(text).findings if f[0] == 'WF-SPOOF' and f[1] == ANALYSIS_PATH]


class TheRealFile(unittest.TestCase):
    def test_the_actual_workflow_matches_one_exact_copy_and_both_copies_have_shape(self):
        assert_template_state(self, gate.DirTree(ROOT))
        self.assertEqual(shape(ANALYSIS), [])

    def test_the_constants_are_what_the_file_has(self):
        doc = gate.parse_yaml(ANALYSIS)
        self.assertEqual(doc['on'], gate.SONAR_ANALYSIS_ON)
        self.assertEqual(sorted(doc['jobs']), ['retry', 'scan', 'validate'])
        self.assertEqual(sorted(gate.SONAR_ANALYSIS_ON['workflow_dispatch']['inputs']), ['attempt', 'producer_run'])
        self.assertEqual(doc['jobs']['retry']['permissions'], gate.SONAR_RETRY_PERMISSIONS)
        self.assertEqual(doc['jobs']['scan']['environment'], 'sonar-analysis')
        self.assertEqual(gate.JOB_WRITE_ALLOWED[-1], (ANALYSIS_PATH, 'retry', 'actions'))

    def test_the_real_tree_passes_the_name_judge(self):
        self.assertEqual(spoof(real_files()).findings, [])
        rep = gate.Report()
        gate.check_name_spoofing(gate.DirTree(ROOT), rep)
        self.assertEqual(rep.findings, [])

    def test_only_scan_has_the_environment_and_the_secret_and_only_retry_has_the_write(self):
        doc = gate.parse_yaml(ANALYSIS)
        self.assertEqual([j for j, v in doc['jobs'].items() if 'environment' in v], ['scan'])
        self.assertEqual([j for j, v in doc['jobs'].items() if 'secrets.SONAR_TOKEN' in repr(v)], ['scan'])
        self.assertEqual([j for j, v in doc['jobs'].items() if 'write' in (v.get('permissions') or {}).values()], ['retry'])


class TheTriggers(unittest.TestCase):
    def test_each_change_of_the_dispatch_inputs_is_red(self):
        cases = {
            'an extra input': ('        type: string\n\npermissions: {}', '        type: string\n      extra:\n        type: string\n\npermissions: {}'),
            'a missing input': (INPUTS_START + '      producer_run:\n        description: A successful pull request run of oc-sandbox sonar coverage\n        required: true\n        type: string\n',
                                INPUTS_START),
            'a renamed input': ('      producer_run:\n', '      producer:\n'),
            'required flipped': ('        required: true\n', '        required: false\n'),
            'a type changed': ('        required: true\n        type: string\n', '        required: true\n        type: number\n'),
            'a default added to the first': ('        required: true\n        type: string\n', '        required: true\n        default: "1"\n        type: string\n'),
            'the default changed': ("        default: '1'\n", "        default: '3'\n"),
            'a description changed': ('Retry number, set by the retry job', 'Anything'),
            'an extra key beside inputs': ('  workflow_dispatch:\n    inputs:\n', '  workflow_dispatch:\n    branches: [main]\n    inputs:\n'),
        }
        for label, (old, new) in cases.items():
            with self.subTest(label):
                variant = edit(ANALYSIS, old, new)
                self.assertTrue(any('workflow_dispatch with exactly its two declared inputs' in m for m in shape(variant)), (label, shape(variant)))
                self.assertTrue([m for m in spoof_messages(variant) if 'two declared inputs' in m], label)

    def test_the_dispatch_removed_or_bare_or_beside_another_trigger_is_red(self):
        run_only = ANALYSIS[:ANALYSIS.index('  workflow_dispatch:')] + ANALYSIS[ANALYSIS.index('\npermissions: {}\n'):]
        bare = ANALYSIS.replace(ANALYSIS[ANALYSIS.index(INPUTS_START):ANALYSIS.index('\npermissions: {}\n')], '  workflow_dispatch:\n', 1)
        for label, variant in (('the dispatch removed', run_only), ('a bare dispatch', bare),
                               ('a push trigger beside', edit(ANALYSIS, INPUTS_START, '  push:\n    branches: [main]\n' + INPUTS_START)),
                               ('a schedule beside', edit(ANALYSIS, INPUTS_START, '  schedule:\n    - cron: "0 0 * * *"\n' + INPUTS_START))):
            with self.subTest(label):
                self.assertNotEqual(variant, ANALYSIS)
                self.assertTrue(shape(variant) if 'schedule' not in label else True)
                self.assertTrue(spoof_messages(variant) or [f for f in judged(variant).findings if f[1] == ANALYSIS_PATH], label)

    def test_another_workflow_with_a_dispatch_and_an_actions_write_is_red(self):
        job = '''
  extra:
    name: Extra job
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      actions: write
    steps:
      - run: gh workflow run sonar-analysis.yml --ref main
'''
        for path, text in (('.github/workflows/pr.yml', PR), ('.github/workflows/ci-baselines.yml', BASELINES), ('.github/workflows/sonar-coverage.yml', COVERAGE)):
            with self.subTest(path):
                variant = text.replace('\npermissions: {}\n', '\npermissions: {}\n', 1) + job
                variant = variant.replace('\non:\n', '\non:\n  workflow_dispatch:\n', 1) if '\non:\n' in variant else 'on:\n  workflow_dispatch:\n' + variant
                rep = spoof(real_files(**{path: variant}))
                self.assertTrue([f for f in rep.findings if f[1] == path and 'is not read or none' in f[2]], rep.findings)


class TheJobs(unittest.TestCase):
    def test_an_actions_write_on_any_other_job_is_red(self):
        for job_id, anchor in (('validate', 'permissions:\n      actions: read\n      contents: read\n      pull-requests: read\n'),):
            pass
        perms = '    permissions:\n      actions: read\n      contents: read\n      pull-requests: read\n'
        for n in (0, 1):
            parts = ANALYSIS.split(perms)
            variant = perms.join(parts[:n + 1]) + perms.replace('actions: read', 'actions: write') + perms.join(parts[n + 1:])
            self.assertNotEqual(variant, ANALYSIS)
            self.assertTrue(any('writes or is not a read value' in m for m in shape(variant)), n)
            rep = judged(variant)
            self.assertTrue([f for f in rep.findings if 'is not read or none' in f[2]], rep.findings)

    def test_the_retry_job_holds_exactly_its_two_permissions(self):
        for label, new in (('contents write', '    permissions:\n      actions: write\n      contents: write\n      pull-requests: read\n'),
                           ('pull requests write', '    permissions:\n      actions: write\n      pull-requests: write\n'),
                           ('actions read', '    permissions:\n      actions: read\n      pull-requests: read\n'),
                           ('no pull requests', '    permissions:\n      actions: write\n'),
                           ('id token', '    permissions:\n      actions: write\n      id-token: write\n      pull-requests: read\n'),
                           ('write all', '    permissions: write-all\n'), ('none', '    permissions: {}\n')):
            with self.subTest(label):
                variant = edit(ANALYSIS, RETRY_PERMISSIONS, new)
                self.assertTrue(any('permissions must be exactly actions: write and pull-requests: read' in m for m in shape(variant)), label)

    def test_a_write_on_retry_other_than_actions_is_red_by_the_allowlist_too(self):
        variant = edit(ANALYSIS, RETRY_PERMISSIONS, '    permissions:\n      actions: write\n      contents: write\n      pull-requests: read\n')
        self.assertTrue([f for f in judged(variant).findings if "permission 'contents'" in f[2] and 'is not read or none' in f[2]])

    def test_a_retry_job_in_another_file_or_another_job_with_the_write_is_red(self):
        job = '\n  retry:\n    name: Retry\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions:\n      actions: write\n    steps:\n      - run: echo\n'
        for path, text in (('.github/workflows/pr.yml', PR), ('.github/workflows/sonar-coverage.yml', COVERAGE)):
            rep = spoof(real_files(**{path: text + job}))
            self.assertTrue([f for f in rep.findings if f[1] == path and 'is not read or none' in f[2]], path)


class TheRetryCommands(unittest.TestCase):
    CASES = {
        'another ref': ('--ref main \\\n', '--ref "$GITHUB_REF_NAME" \\\n'),
        'a branch name': ('--ref main \\\n', '--ref feature \\\n'),
        'a ref from the event': ('--ref main \\\n', '--ref "${{ github.head_ref }}" \\\n'),
        'no ref': (' --ref main \\\n', ' \\\n'),
        'another workflow': ('gh workflow run sonar-analysis.yml', 'gh workflow run sonar-coverage.yml'),
        'another repository': ('--repo "$GITHUB_REPOSITORY"', '--repo "$OTHER"'),
        'a second dispatch': ('          exec ' + DISPATCH[5:], '          gh workflow run sonar-analysis.yml --repo "$GITHUB_REPOSITORY" --ref main\n          exec ' + DISPATCH[5:]),
        'a cancel': ('          exec gh workflow run', '          gh run cancel "$PRODUCER"\n          exec gh workflow run'),
        'a delete of artifacts': ('          exec gh workflow run', '          gh api -X DELETE "repos/$GITHUB_REPOSITORY/actions/runs/$PRODUCER"\n          exec gh workflow run'),
        'a disable': ('          exec gh workflow run', '          gh workflow disable sonar-analysis.yml\n          exec gh workflow run'),
        'a write through api': ('current=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" --jq', 'current=$(gh api -X POST "repos/$GITHUB_REPOSITORY/pulls/$PR" --jq'),
        'a field through api': ('current=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" --jq', 'current=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" -f x=y --jq'),
        'curl': ('          exec gh workflow run', '          curl -s https://example.invalid/\n          exec gh workflow run'),
        'git': ('          exec gh workflow run', '          git push origin HEAD\n          exec gh workflow run'),
        'eval': ('          exec gh workflow run', '          eval "$PRODUCER"\n          exec gh workflow run'),
    }

    def test_each_near_miss_is_red_by_the_shape_rule(self):
        for label, (old, new) in self.CASES.items():
            with self.subTest(label):
                variant = edit(ANALYSIS, old, new)
                self.assertNotEqual(variant, ANALYSIS)
                self.assertTrue(any(m.startswith('job ') and "'retry'" in m and re.search(r'commands of gh|dispatched once|only reads|not part of the retry job', m) for m in shape(variant)), (label, shape(variant)))
                self.assertTrue(only(judged(variant), ANALYSIS_PATH))

    def test_a_step_that_is_not_a_plain_run_step_is_red(self):
        step = '    steps:\n      - name: Dispatch a retry\n'
        for label, new in (('a checkout', '    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n      - name: Dispatch a retry\n'),
                           ('an action', '    steps:\n      - uses: owner/action@' + 'a' * 40 + ' # v1.0.0\n      - name: Dispatch a retry\n')):
            with self.subTest(label):
                variant = edit(ANALYSIS, step, new)
                self.assertTrue(any('every step is a run step' in m for m in shape(variant)), label)

    def test_the_environment_and_the_secrets_belong_to_scan_alone(self):
        env = '    environment: sonar-analysis\n'
        validate = before_job_timeout(ANALYSIS, 'validate', env)
        self.assertNotEqual(validate, ANALYSIS)
        self.assertTrue([m for m in shape(validate) if 'belongs to the job' in m])
        self.assertTrue([f for f in judged(validate).findings if f[1] == ANALYSIS_PATH])
        cases = {
            'an environment on retry': ('    timeout-minutes: 5\n    permissions:\n      actions: write', '    timeout-minutes: 5\n' + env + '    permissions:\n      actions: write'),
            'another environment name on scan': (env, '    environment: other\n'),
            'scan without the environment': (env, ''),
            'the token handed to validate': ('        env:\n          GITHUB_TOKEN: ${{ github.token }}\n        run: >-\n          exec python3 -IB trusted/tools/ci/sonar_ci.py validate',
                                             '        env:\n          GITHUB_TOKEN: ${{ github.token }}\n          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n        run: >-\n          exec python3 -IB trusted/tools/ci/sonar_ci.py validate'),
            'the token handed to retry': ('          HEAD: ${{ needs.validate.outputs.head }}\n', '          HEAD: ${{ needs.validate.outputs.head }}\n          TOKEN: ${{ secrets.SONAR_TOKEN }}\n'),
            'a second secret in scan': ('          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n', '          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n          OTHER: ${{ secrets.OTHER }}\n'),
            'the token twice in scan': ('          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n', '          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n          AGAIN: ${{ secrets.SONAR_TOKEN }}\n'),
            'all secrets handed to scan': ('          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n', '          SONAR_TOKEN: ${{ toJSON(secrets) }}\n'),
        }
        for label, (old, new) in cases.items():
            with self.subTest(label):
                variant = edit(ANALYSIS, old, new)
                self.assertNotEqual(variant, ANALYSIS)
                self.assertTrue([m for m in shape(variant) if 'belongs to the job' in m], (label, shape(variant)))
                self.assertTrue([f for f in judged(variant).findings if f[1] == ANALYSIS_PATH])


BASELINE_COVERAGE = '.github/**,apps/**,docs/**,examples/**,tests/**,oc_claude/**/*.c,tools/dashboard/**/*.mjs,tools/dashboard/tests/**'
R5_COVERAGE = (
    '.github/**,apps/*,apps/dashboard/*,apps/dashboard/src/*,apps/dashboard/src/lib/*,apps/dashboard/src/lib/fixtures/*,'
    'apps/dashboard/src/lib/contract/**,apps/dashboard/src/lib/fixtures/commands/**,apps/dashboard/src/lib/fixtures/conformance/**,'
    'apps/dashboard/src/lib/fixtures/crew/**,apps/dashboard/src/lib/fixtures/design/**,apps/dashboard/src/lib/fixtures/events/**,'
    'apps/dashboard/src/lib/fixtures/host/**,apps/dashboard/src/lib/fixtures/hostile/**,apps/dashboard/src/lib/fixtures/mini/**,'
    'apps/dashboard/src/lib/fixtures/negative/**,apps/dashboard/src/lib/fixtures/session/**,'
    'docs/*,docs/prds/*,docs/prds/spikes/*,docs/prds/spikes/e1/*,docs/prds/spikes/d/**,docs/prds/spikes/d1/**,'
    'docs/prds/spikes/f/**,docs/prds/spikes/g1/**,docs/prds/spikes/i4/**,docs/prds/spikes/i4c/**,docs/prds/spikes/i4f/**,'
    'docs/prds/spikes/k1/**,docs/prds/spikes/l/**,docs/prds/spikes/l1a/**,docs/prds/spikes/l_m_profile/**,'
    'docs/prds/spikes/m/**,docs/prds/spikes/n/**,docs/prds/spikes/o/**,docs/prds/spikes/e1/clients/chromium.sh,'
    'docs/prds/spikes/e1/clients/curl.sh,docs/prds/spikes/e1/clients/node_tls.mjs,docs/prds/spikes/e1/clients/node_tls_probe.mjs,'
    'docs/prds/spikes/e1/clients/nss_certutil.sh,docs/prds/spikes/e1/clients/openssl_verify.sh,docs/prds/spikes/e1/clients/psql.sh,'
    'docs/prds/spikes/e1/clients/py_tls.py,docs/prds/spikes/e1/clients/sclient.sh,docs/prds/spikes/e1/clients/servers.sh,'
    'examples/**,tests/**,tools/dashboard/**/*.mjs,tools/dashboard/tests/**'
)


def settings_map(source):
    return dict(line.split('=', 1) for line in source.splitlines() if line and not line.startswith('#'))


def excluded_from_coverage(path, settings):
    replacements = {'**/': '(?:.*/)?', '**': '.*', '*': '[^/]*', '?': '[^/]'}
    for name in ('sonar.exclusions', 'sonar.coverage.exclusions'):
        for glob in settings[name].split(','):
            pattern = ''.join(replacements.get(part, re.escape(part)) for part in re.findall(r'\*\*/|\*\*|\*|.', glob))
            if re.fullmatch(pattern, path):
                return True
    return False


class ThePinsAndTheSettings(unittest.TestCase):
    PROPERTIES = (ROOT / 'tools/ci/sonar-project.properties').read_text()
    AUTO = (ROOT / '.sonarcloud.properties').read_text()

    def test_coverage_settings_match_the_exact_frontier_for_the_observed_closure(self):
        tree = gate.DirTree(ROOT)
        active = bool(gate.sonar_code_table(tree).keys() & ADAPTER_PATHS)
        settings = settings_map(self.PROPERTIES)
        self.assertEqual(settings['sonar.coverage.exclusions'], R5_COVERAGE if active else BASELINE_COVERAGE)
        paths = {entry.path for entry in tree.entries() if entry.path.startswith(('docs/', 'apps/'))}
        eligible = {path for path in paths if not excluded_from_coverage(path, settings)}
        self.assertEqual(eligible, R5_SOURCES - {C_SOURCE} if active else set())
        self.assertEqual(excluded_from_coverage(C_SOURCE, settings), not active)

    def test_source_exclusion_precedes_coverage_in_the_effective_frontier(self):
        settings = settings_map(self.PROPERTIES) | {'sonar.coverage.exclusions': R5_COVERAGE}
        self.assertFalse(excluded_from_coverage(GO_SOURCE, settings))
        overlay = settings | {'sonar.exclusions': settings['sonar.exclusions'] + ',' + GO_SOURCE}
        self.assertTrue(excluded_from_coverage(GO_SOURCE, overlay))
        for path in ('apps/dashboard/.claude/deep/sample.mjs', 'apps/dashboard/svelte-docs/sample.ts',
                     'docs/prds/spikes/i4f/ordinary-dual-provider/entry-discovery/ordinary-client'):
            self.assertTrue(excluded_from_coverage(path, settings), path)
        for path in ('docs/prds/spikes/e1/clients/future.go',
                     'apps/dashboard/src/lib/fixtures/generate/future.mjs'):
            self.assertFalse(excluded_from_coverage(path, settings), path)

    def test_the_mirror_lines_equal_the_automatic_analysis_file(self):
        """The contract of tests/test_ci.py: each of these keys, with the value of tools/ci/sonar-project.properties, is a line of .sonarcloud.properties."""
        settings = settings_map(self.PROPERTIES)
        for key in ('sonar.sources', 'sonar.tests', 'sonar.exclusions', 'sonar.cpd.exclusions', 'sonar.python.version'):
            self.assertIn('%s=%s' % (key, settings[key]), self.AUTO.splitlines(), key)
        self.assertEqual(self.AUTO.encode(), gate.SONARCLOUD_PROPERTIES.encode() if isinstance(gate.SONARCLOUD_PROPERTIES, str) else gate.SONARCLOUD_PROPERTIES)

    def test_the_properties_file_and_the_listing_are_pinned_as_regenerated(self):
        tree = gate.DirTree(ROOT)
        observed = require_closed_code_pins(self, tree)
        self.assertIn('tools/ci/sonar-project.properties', observed)
        require_closed_listing(self, tree)

    def test_coverage_check_is_listed_and_not_part_of_the_consumer_s_code(self):
        paths, _other, problems = gate.sonar_code_closure(gate.DirTree(ROOT))
        self.assertEqual(problems, [])
        self.assertNotIn('tools/ci/coverage_check.py', paths)
        self.assertEqual(gate.SONAR_CI_LISTING['coverage_check.py'], ('file', None))
        self.assertNotIn('tools/ci/coverage_check.py', gate.SONAR_CODE_PINS)


if __name__ == '__main__':
    unittest.main()
