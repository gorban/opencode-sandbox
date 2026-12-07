"""Keep the live automatic and trusted Sonar mirrors paired throughout the transition."""
import hashlib
from itertools import product
import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import (  # noqa: E402
    live_sonar_properties, sonar_mirror_fixture, sonar_mirror_slot,
)

AUTOMATIC = '.sonarcloud.properties'
TRUSTED = 'tools/ci/sonar-project.properties'
GENERATED = b'apps/dashboard/src/lib/contract/generated/**'
SHARED = (b'sonar.sources', b'sonar.tests', b'sonar.exclusions',
          b'sonar.cpd.exclusions', b'sonar.python.version')


def shared_settings(source):
    return {key: [line for line in source.splitlines() if line.startswith(key + b'=')] for key in SHARED}


class TheExclusionsLine(unittest.TestCase):
    def test_live_automatic_and_trusted_mirrors_match_the_expected_phase(self):
        auto = (ROOT / AUTOMATIC).read_bytes()
        trusted = (ROOT / TRUSTED).read_bytes()
        self.assertEqual(auto, live_sonar_properties())
        auto_settings = shared_settings(auto)
        self.assertEqual(auto_settings, shared_settings(trusted))
        for key, lines in auto_settings.items():
            with self.subTest(key=key):
                self.assertEqual(len(lines), 1)
        [exclusions] = auto_settings[b'sonar.exclusions']
        self.assertIn(GENERATED, exclusions.partition(b'=')[2].split(b','))

    def test_the_trusted_settings_are_pinned_as_regenerated(self):
        actual = gate.sonar_code_table(gate.DirTree(ROOT))[TRUSTED]
        current, nxt = gate.SONAR_CODE_PINS[TRUSTED]
        if gate.SONAR_CODE_PINS[gate.SONAR_CODE_ENTRY][1] is None:
            self.assertIsNone(nxt)
            self.assertIsNone(gate.SONARCLOUD_PROPERTIES_NEXT)
        expected = nxt if sonar_mirror_slot() and nxt is not None else current
        self.assertEqual(actual, expected)

    def test_trusted_mirror_bytes_must_match_the_accepted_automatic_version(self):
        tree = gate.MemTree(sonar_mirror_fixture() | {TRUSTED: b'# different settings\n'})
        report = gate.Report()
        gate._check_sonar_properties(tree, report)
        self.assertEqual(report.findings, [
            (gate.R_SONAR, TRUSTED, 'trusted settings do not match the automatic mirror version'),
        ])

    def test_removing_generated_exclusion_from_an_admitted_mirror_is_refused(self):
        versions = [gate.SONARCLOUD_PROPERTIES]
        if gate.SONARCLOUD_PROPERTIES_NEXT is not None:
            versions.append(gate.SONARCLOUD_PROPERTIES_NEXT)
        for version in versions:
            with self.subTest(bytes=len(version)):
                invalid = version.replace(b',' + GENERATED, b'')
                self.assertNotEqual(invalid, version)
                rep = gate.Report()
                files = sonar_mirror_fixture() | {AUTOMATIC: invalid, 'AGENTS.md': 'Plain text.\n'}
                gate.agent_config(gate.MemTree(files), rep)
                self.assertTrue(any(item[:2] == ('AC-SONAR-CONTENT', AUTOMATIC) for item in rep.findings))


class TheBundle(unittest.TestCase):
    entry = 'tools/ci/sonar_ci.py'
    role = 'tools/ci/sonar_ts.py'
    baseline_path = gate.CI_BASELINES_PATH
    protected_path = gate.SONAR_ANALYSIS_PATH
    entry_source = (b'VALUE = 0\n', b'VALUE = 1\n')
    mirrors = (b'sonar.tests=tests\n', b'sonar.tests=tests,fixtures\n')
    trusted = (b'sonar.tests=tests\n# current\n', b'sonar.tests=tests,fixtures\n# next\n')
    role_source = b'VALUE = 2\n'

    @staticmethod
    def pin(data):
        return hashlib.sha256(data).hexdigest(), '100644'

    @staticmethod
    def projection(text):
        doc = gate.parse_yaml(text)
        coverage = doc.pop('jobs')['coverage']
        return gate.retry_job_hash({'workflow': doc, 'coverage': coverage})

    def setUp(self):
        baseline = (ROOT / self.baseline_path).read_text()
        from tools.dashboard.tests.test_gate_round15 import edit_job_timeout

        current = gate.parse_yaml(baseline)['jobs']['coverage']['timeout-minutes']
        self.ordinary = baseline, edit_job_timeout(baseline, 'coverage', current + 2)
        protected = (ROOT / self.protected_path).read_text()
        self.protected = protected, protected + '# approved fixture sibling\n'
        self.pins = {
            self.entry: tuple(map(self.pin, self.entry_source)),
            TRUSTED: tuple(map(self.pin, self.trusted)),
            self.role: (None, self.pin(self.role_source)),
        }
        self.listing = {
            'sonar_ci.py': ('file', None),
            'sonar-project.properties': ('file', None),
            'sonar_ts.py': (None, 'file'),
        }

    def observe(self, files, *, templates=None, **changes):
        options = {
            'SONARCLOUD_PROPERTIES': self.mirrors[0],
            'SONARCLOUD_PROPERTIES_NEXT': self.mirrors[1],
            'SONAR_CODE_PINS': self.pins,
            'SONAR_CI_LISTING': self.listing,
            'CI_BASELINE_COVERAGE_HASHES': tuple(map(self.projection, self.ordinary)),
        }
        head = gate.MemTree(files)
        report = gate.Report()
        with patch.multiple(gate, **(options | changes)):
            gate._check_sonar_properties(head, report)
            gate.check_name_spoofing(head, report, sonar_templates=templates or gate.Templates(*self.protected))
        return {(rule, path) for rule, path, _ in report.findings}

    def controls(self, slot):
        files = {
            self.entry: self.entry_source[slot],
            AUTOMATIC: self.mirrors[slot],
            TRUSTED: self.trusted[slot],
            self.baseline_path: self.ordinary[slot],
            self.protected_path: self.protected[slot],
            gate.SONAR_ANALYSIS_TEMPLATE_PATH: self.protected[0],
        }
        if slot == 1:
            files[self.role] = self.role_source
        return files

    def test_dormant_data_has_no_active_next_artifact(self):
        if gate.SONAR_CODE_PINS[self.entry][1] is None:
            self.assertIsNone(gate.SONARCLOUD_PROPERTIES_NEXT)
            self.assertIsNone(gate.SONAR_CODE_PINS[TRUSTED][1])
            self.assertIsNone(gate.SONAR_CI_LISTING.get('sonar_ts_source.py', (None, None))[1])

    def test_no_successor_entry_keeps_listed_file_and_both_next_mirrors_dormant(self):
        files = self.controls(0) | {AUTOMATIC: self.mirrors[1], TRUSTED: self.trusted[1], self.role: self.role_source}
        pins = self.pins | {self.entry: (self.pins[self.entry][0], None)}
        self.assertEqual(self.observe(files, SONAR_CODE_PINS=pins),
                         {(gate.R_SONAR, AUTOMATIC), (gate.R_SA_LISTING, self.role), (gate.R_SA_CODE, self.role)})

    def test_next_only_listing_requires_its_own_code_pin(self):
        pins = {path: row for path, row in self.pins.items() if path != self.role}
        self.assertEqual(self.observe(self.controls(1), SONAR_CODE_PINS=pins),
                         {(gate.R_SA_LISTING, self.role)})

    def test_no_successor_refuses_next_mirrors_with_other_files_current(self):
        early = self.controls(0) | {AUTOMATIC: self.mirrors[1], TRUSTED: self.trusted[1]}
        pins = self.pins | {self.entry: (self.pins[self.entry][0], None)}
        self.assertEqual(self.observe(early, SONAR_CODE_PINS=pins), {(gate.R_SONAR, AUTOMATIC)})

    def test_current_entry_refuses_exactly_pinned_future_file(self):
        files = self.controls(0) | {self.role: self.role_source}
        self.assertEqual(self.observe(files),
                         {(gate.R_SA_LISTING, self.role), (gate.R_SA_CODE, self.role)})

    def test_automatic_and_trusted_mirrors_follow_exact_entry(self):
        for slot in (0, 1):
            for automatic, trusted in product((0, 1), repeat=2):
                with self.subTest(entry=slot, automatic=automatic, trusted=trusted):
                    files = self.controls(slot) | {AUTOMATIC: self.mirrors[automatic], TRUSTED: self.trusted[trusted]}
                    expected = set()
                    if automatic != slot:
                        expected.add((gate.R_SONAR, AUTOMATIC))
                    if trusted != slot:
                        expected.add((gate.R_SA_CODE, TRUSTED))
                        if automatic == slot:
                            expected.add((gate.R_SONAR, TRUSTED))
                    self.assertEqual(self.observe(files), expected)

    def test_workflows_follow_exact_entry_both_directions(self):
        for slot, ordinary, protected in product((0, 1), repeat=3):
            with self.subTest(entry=slot, ordinary=ordinary, protected=protected):
                files = self.controls(slot) | {
                    self.baseline_path: self.ordinary[ordinary], self.protected_path: self.protected[protected],
                }
                expected = set()
                if ordinary != slot:
                    expected.add((gate.R_WF_SPOOF, self.baseline_path))
                if protected != slot:
                    expected.add((gate.R_SA_PIN, self.protected_path))
                self.assertEqual(self.observe(files), expected)

    def test_unknown_missing_and_nonregular_staged_entry_have_no_active_slot(self):
        for entry in (None, b'VALUE = 3\n', ('120000', b'fixture-target')):
            with self.subTest(entry=entry):
                files = self.controls(1)
                if entry is None:
                    del files[self.entry]
                else:
                    files[self.entry] = entry
                result = self.observe(files)
                self.assertIn((gate.R_SONAR, AUTOMATIC), result)
                self.assertIn((gate.R_SA_LISTING, TRUSTED), result)
                self.assertIn((gate.R_WF_SPOOF, self.baseline_path), result)
                self.assertIn((gate.R_SA_PIN, self.protected_path), result)
                self.assertIn((gate.R_SA_CODE, self.entry), result)

    def test_protected_legacy_and_unrelated_job_keep_existing_admission(self):
        for slot in (0, 1):
            with self.subTest(slot=slot):
                files = self.controls(slot)
                files[self.baseline_path] += '  ordinary-extra:\n    name: Independent job\n    runs-on: ubuntu-24.04\n'
                self.assertEqual(self.observe(files), set())
        standalone = {self.entry: (self.pins[self.entry][0], None), TRUSTED: self.pins[TRUSTED]}
        legacy = self.controls(0) | {self.protected_path: self.protected[1]}
        self.assertEqual(self.observe(legacy, SONAR_CODE_PINS=standalone), set())

    def test_workflow_pairing_applies_without_a_specific_role_pin(self):
        pins = {path: row for path, row in self.pins.items() if path != self.role}
        early = self.controls(0) | {self.protected_path: self.protected[1]}
        self.assertEqual(self.observe(early, SONAR_CODE_PINS=pins), {(gate.R_SA_PIN, self.protected_path)})

    def test_entry_maintenance_keeps_unchanged_workflows_on_both_slots(self):
        hashes = self.projection(self.ordinary[0]), None
        templates = gate.Templates(self.protected[0])
        role_sources = self.role_source, b'VALUE = 3\n'
        pins = self.pins | {self.role: tuple(map(self.pin, role_sources))}
        listing = self.listing | {'sonar_ts.py': ('file', None)}
        for slot in (0, 1):
            with self.subTest(slot=slot):
                files = self.controls(slot) | {
                    self.role: role_sources[slot], self.baseline_path: self.ordinary[0], self.protected_path: self.protected[0],
                }
                self.assertEqual(self.observe(files, templates=templates, CI_BASELINE_COVERAGE_HASHES=hashes,
                                              SONAR_CODE_PINS=pins, SONAR_CI_LISTING=listing), set())

    def test_present_next_workflow_still_requires_its_selected_version(self):
        hashes = self.projection(self.ordinary[0]), None
        protected_next_only = self.controls(1) | {self.baseline_path: self.ordinary[0]}
        self.assertEqual(self.observe(protected_next_only, CI_BASELINE_COVERAGE_HASHES=hashes), set())
        protected_stale = protected_next_only | {self.protected_path: self.protected[0]}
        self.assertEqual(self.observe(protected_stale, CI_BASELINE_COVERAGE_HASHES=hashes),
                         {(gate.R_SA_PIN, self.protected_path)})

        templates = gate.Templates(self.protected[0])
        ordinary_next_only = self.controls(1) | {self.protected_path: self.protected[0]}
        self.assertEqual(self.observe(ordinary_next_only, templates=templates), set())
        ordinary_stale = ordinary_next_only | {self.baseline_path: self.ordinary[0]}
        self.assertEqual(self.observe(ordinary_stale, templates=templates), {(gate.R_WF_SPOOF, self.baseline_path)})

    def test_unchanged_ordinary_projection_falls_back_to_current(self):
        unchanged = self.controls(1) | {self.baseline_path: self.ordinary[0]}
        pins = self.projection(self.ordinary[0]), None
        self.assertEqual(self.observe(unchanged, CI_BASELINE_COVERAGE_HASHES=pins), set())

    def test_current_only_ordinary_projection_never_admits_next_early(self):
        early = self.controls(0) | {self.baseline_path: self.ordinary[1]}
        pins = self.pins | {self.entry: (self.pins[self.entry][0], None)}
        self.assertEqual(self.observe(early, SONAR_CODE_PINS=pins), {(gate.R_WF_SPOOF, self.baseline_path)})

    def test_missing_or_wrong_mode_trusted_mirror(self):
        for entry in (None, ('100755', self.trusted[0]), ('120000', b'fixture-target')):
            with self.subTest(entry=entry):
                files = self.controls(0)
                if entry is None:
                    del files[TRUSTED]
                else:
                    files[TRUSTED] = entry
                self.assertIn((gate.R_SONAR, TRUSTED), self.observe(files))

    def test_missing_or_wrong_mode_ordinary_workflow_is_refused(self):
        for entry in (None, ('100755', self.ordinary[0]), ('120000', b'fixture-target')):
            with self.subTest(entry=entry):
                files = self.controls(0)
                if entry is None:
                    del files[self.baseline_path]
                else:
                    files[self.baseline_path] = entry
                self.assertIn((gate.R_WF_SPOOF, self.baseline_path), self.observe(files))
                report = gate.Report()
                gate.plan(gate.MemTree(self.controls(0)), gate.MemTree(files), report)
                self.assertIn((gate.R_WF_SPOOF, self.baseline_path), {finding[:2] for finding in report.findings})

    def test_coverage_mapping_ambiguity_and_independent_header_change(self):
        for invalid in (
            {'jobs': {'coverage': {}, 'Coverage': {}}},
            {'jobs': {'check': {}}},
            {'jobs': {'coverage': []}},
        ):
            with self.subTest(invalid=invalid):
                report = gate.Report()
                gate._check_ci_baseline_coverage(invalid, report, self.baseline_path)
                self.assertEqual({finding[:2] for finding in report.findings}, {(gate.R_WF_SPOOF, self.baseline_path)})
        changed = self.controls(0) | {self.baseline_path: self.ordinary[0].replace('name: oc-sandbox baselines', 'name: Test baselines')}
        self.assertEqual(self.observe(changed), {(gate.R_WF_SPOOF, self.baseline_path)})


    def test_automatic_absence_and_read_ceiling(self):
        absent = self.controls(0)
        del absent[AUTOMATIC]
        self.assertEqual(self.observe(absent), {(gate.R_SONAR, AUTOMATIC)})
        oversized = self.controls(0) | {AUTOMATIC: b'#' * (gate.EXACT_FILE_LIMIT + 1)}
        self.assertEqual(self.observe(oversized), {(gate.R_SONAR, AUTOMATIC)})
        wrong_mode = self.controls(0) | {AUTOMATIC: ('120000', b'fixture-target')}
        # agent-config's existing path judge owns this mode finding.
        self.assertNotIn((gate.R_SONAR, AUTOMATIC), self.observe(wrong_mode))

    def test_known_suffix_can_extend_test_roots_at_activation(self):
        from tools.dashboard.tests import gate_support, test_workflows

        revised = gate.SONARCLOUD_PROPERTIES.replace(
            b'sonar.tests=tests,tools/dashboard/tests\n',
            b'sonar.tests=tests,tools/dashboard/tests,fixtures/a.spec.ts\n',
        )
        self.assertNotEqual(revised, gate.SONARCLOUD_PROPERTIES)
        with patch.object(gate_support, 'live_sonar_properties', return_value=revised):
            test_workflows.Sonar().test_the_two_edited_lines()

    def test_advisory_identifies_the_ordinary_workflow_and_hash_pair(self):
        path = gate.TOOLS_GATE_PY
        name = 'CI_BASELINE_COVERAGE_HASHES'
        raw = (ROOT / path).read_text()
        original = f'{name} = {gate.CI_BASELINE_COVERAGE_HASHES!r}'
        self.assertIn(original, raw)
        base = gate.MemTree({path: raw, self.baseline_path: self.ordinary[0]})

        for successor, expected in (
            (f'{name} = {(self.projection(self.ordinary[0]), self.projection(self.ordinary[1]))!r}', 'differ from'),
            (f'{name} = []', 'cannot be read'),
            (f'{name} is None', 'cannot be read'),
        ):
            with self.subTest(expected=expected):
                head = gate.MemTree({path: raw.replace(original, successor), self.baseline_path: self.ordinary[1]})
                report = gate.Report()
                gate.toolchain_changed(base, head, report)
                facts = {path: detail for rule, path, detail in report.findings if rule == gate.R_SA_CHANGED}
                self.assertEqual(set(facts), {path, self.baseline_path})
                self.assertIn(expected, facts[path])
                self.assertIn('CI baselines workflow', facts[self.baseline_path])
                self.assertTrue(all('read the ordinary coverage change' in detail for detail in facts.values()))


    def test_advisory_handles_invalid_hash_source_and_missing_listing(self):
        self.assertIsNone(gate.read_retry_hashes('('))
        path = gate.TOOLS_GATE_PY
        old = (ROOT / path).read_text()
        new = old.replace('SONAR_CI_LISTING = {', 'ABSENT_CI_LISTING = {', 1)
        self.assertNotEqual(old, new)
        changes = gate.pinned_changes(gate.MemTree({path: old}), gate.MemTree({path: new}))
        [(reported, what, _kind, detail)] = changes
        self.assertEqual((reported, what), (path, 'the admitted listing of tools/ci'))
        self.assertIn('cannot be read', detail)


if __name__ == '__main__':
    unittest.main()
