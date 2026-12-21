"""Regression tests for S4 round 21 (operator decision on N27, "Pin the code too").

`.github/workflows/sonar-analysis.yml` runs `python3 -IB trusted/tools/ci/sonar_ci.py ...` from main's checkout, with the Sonar token in the
scan step. The code it runs is pinned like the workflow: a table in gate.py (`SONAR_CODE_PINS`, path to (current, next), each (sha256, mode))
holds the repository files of the closure of `tools/ci/sonar_ci.py`. Any other content, mode, a symlink, a deletion or a rename is `SA-CODE`;
a file reached from the entry that the table does not pin is `SA-CODE`; a change to the table alone is how a new version is admitted. The
staleness test below recomputes the closure of the real tree and fails when it and the table differ.

`gate.py sonar-pins --dir DIR` prints the table for a tree; `test_gate_sonar_pins_print.py` prints it through the RESUME container."""
import ast
import hashlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import neg  # noqa: E402

ENTRY = gate.SONAR_CODE_ENTRY
ADAPTER_FILES = frozenset({'sonar_c.py', 'sonar_go.py', 'sonar_js.py'})
ADAPTER_PATHS = frozenset(gate.TOOLS_CI_PREFIX + name for name in ADAPTER_FILES)
R5_MODULES = ADAPTER_FILES | {'sonar_r5_python_copy.py', 'sonar_r5_roles.py', 'sonar_r5_source.py', 'sonar_r5_stage.py'}
R5_MODULE_PATHS = frozenset(gate.TOOLS_CI_PREFIX + name for name in R5_MODULES)
NEXT_TEMPLATE = gate.SONAR_ANALYSIS_TEMPLATE_PATH + '.next'
JS_SOURCES = frozenset('apps/dashboard/src/lib/fixtures/generate/' + name + '.mjs' for name in (
    'commands', 'common', 'crew-parts', 'crew-views', 'crew', 'design', 'events', 'gaps', 'host', 'hostile',
    'lib', 'main', 'mergemap', 'meta', 'mini', 'negative', 'policy',
))
GO_SOURCE = 'docs/prds/spikes/e1/clients/go_tls.go'
C_SOURCE = 'oc_claude/native_namespace.c'
R5_SOURCES = JS_SOURCES | {GO_SOURCE, C_SOURCE}
R5_ASSETS = frozenset({
    'tests/coverage/c_native_namespace.py', 'tests/coverage/native_namespace_model.c',
    'tests/go-tls-coverage/go_tls_test.go', 'tests/js-generator-coverage/coverage-edges.test.mjs',
    'tests/js-generator-coverage/fixture-generation.test.mjs', 'tests/js-generator-coverage/pack.mjs',
    'tests/js-generator-coverage/expected-fixture-paths.txt',
})
# These archived files remain excluded while the rest of each reviewed frontier is walked.
R5_EXCLUDED_REFERENCES = frozenset({
    'docs/prds/spikes/e1/clients/chromium.sh', 'docs/prds/spikes/e1/clients/curl.sh',
    'docs/prds/spikes/e1/clients/node_tls.mjs', 'docs/prds/spikes/e1/clients/node_tls_probe.mjs',
    'docs/prds/spikes/e1/clients/nss_certutil.sh', 'docs/prds/spikes/e1/clients/openssl_verify.sh',
    'docs/prds/spikes/e1/clients/psql.sh', 'docs/prds/spikes/e1/clients/py_tls.py',
    'docs/prds/spikes/e1/clients/sclient.sh', 'docs/prds/spikes/e1/clients/servers.sh',
    'docs/prds/spikes/m/dashboard-design/brief/fixtures/workspace.json',
    'docs/prds/spikes/m/web-ui/fixtures/workspace.mjs',
})
# What the closure of the entry names by a string literal outside tools/ci/, and why none of it is pinned here.
EXPECTED_OTHER = {
    '.github/workflows/sonar-analysis.yml': 'the consumer workflow itself (a constant naming it): pinned byte for byte by SA-PIN',
    '.github/workflows/sonar-coverage.yml': 'the producer workflow (a constant naming the path the run must come from): it is not run by this code; '
                                            'it is not pinned (the reviewer advised against it and the operator did not ask)',
    '.sonarcloud.properties': 'named by the attended publisher only; the consumer does not read it, and agent-config holds its exact content',
    'oc_bridge_merge.py': 'a measured core of core_coverage.CORES: a file of the analysed tree, measured, not code the consumer runs',
    'oc_controller.py': 'a measured core of core_coverage.CORES: a file of the analysed tree, measured, not code the consumer runs',
    'oc-bridge-unit.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-bridge.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-launch-recovery.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-openai-session.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-openai.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-opencode-run.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-opencode-supervisor.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-opencode-update.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-orchestrate.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
    'oc-setup-lock.py': 'a measured root script of core_coverage.ROOT_SCRIPTS; the consumer measures but does not run it',
}


def real_ci(**changes):
    """Every file of the real tools/ci as {path: (mode, bytes)} with `changes` applied (a value of None removes the path)."""
    files = {'tools/ci/' + p.name: ('100644', p.read_bytes()) for p in (ROOT / 'tools/ci').iterdir() if p.is_file()}
    for path, value in changes.items():
        if value is None:
            files.pop(path, None)
        else:
            files[path] = value
    return files


def tree(files):
    return gate.MemTree(files)


def pins_of(files, nxt=None):
    table = gate.sonar_code_table(tree(files))
    return {p: (v, (nxt or {}).get(p)) for p, v in table.items()}


def code(files, pins=None):
    rep = gate.Report()
    gate.check_pinned_code(tree(files), rep, pins)
    return rep


def messages(rep, path=None):
    return [f[2] for f in rep.findings if f[0] == 'SA-CODE' and (path is None or f[1] == path)]


def mismatched_pin(rep, path):
    expected = ['differs from the versions main accepts']
    if path == ENTRY and gate.SONAR_CODE_PINS[ENTRY][1] is not None:
        expected.append('does not identify a current or successor Sonar code bundle')
    return any(reason in message for message in messages(rep, path) for reason in expected)


def plus(source, extra):
    return (source[0], source[1] + extra.encode())


REAL = real_ci()
SONAR_CI = 'tools/ci/sonar_ci.py'


STAGED_CODE_PATHS = frozenset({'tools/ci/core_coverage.py', 'tools/ci/sonar_http.py', 'tools/ci/sonar_sandbox.py'})


def require_pin_row(test, path, row, transitioning, staged_paths=()):
    test.assertIs(type(row), tuple, path)
    test.assertEqual(len(row), 2, path)
    current, nxt = row
    test.assertNotEqual(current, nxt, path)
    if not transitioning:
        test.assertIsNotNone(current, path)
        if path not in staged_paths:
            test.assertIsNone(nxt, path)
    for version in row:
        if version is not None:
            test.assertIs(type(version), tuple, path)
            test.assertEqual(len(version), 2, path)
            digest, mode = version
            test.assertIs(type(digest), str, path)
            test.assertRegex(digest, r'\A[0-9a-f]{64}\Z')
            test.assertIn(mode, ('100644', '100755'), path)
    return current


def require_closed_code_pins(test, observed, declared=None, listing=None):
    pins = gate.SONAR_CODE_PINS if declared is None else declared
    listing = gate.SONAR_CI_LISTING if listing is None else listing
    actual = gate.sonar_code_table(observed)
    transitioning = pins.get(ENTRY, (None, None))[1] is not None
    slot = gate.sonar_bundle_slot(observed, pins)
    test.assertIsNotNone(slot, 'the entry must identify a permitted code bundle')
    staged = STAGED_CODE_PATHS if declared is None else ()
    test.assertLessEqual(actual.keys(), pins.keys(), 'every reachable file needs a declared pin')
    modules = actual.keys() & R5_MODULE_PATHS
    if modules:
        test.assertEqual(modules, R5_MODULE_PATHS)
    for path, row in sorted(pins.items()):
        current = require_pin_row(test, path, row, transitioning, staged)
        if current is None:
            test.assertTrue(path.startswith(gate.TOOLS_CI_PREFIX), path)
            rel = path.removeprefix(gate.TOOLS_CI_PREFIX)
            test.assertEqual(listing.get(rel), (None, 'file'), path)
        selected = row[slot] if row[slot] is not None else current
        test.assertEqual(actual.get(path), selected, path)
        if selected is None:
            test.assertIsNone(observed.get(path), f'present pin absent from closure {path}')
    return actual


class TheRealTree(unittest.TestCase):
    def test_the_table_is_the_closure_of_the_real_tree(self):
        """The observed closure must exactly match the applicable current and next pins.

        Each file must match its current or staged next pin. Promotion retires the old current pin.
        """
        require_closed_code_pins(self, gate.DirTree(ROOT))

    def test_the_files_named_outside_tools_ci_are_the_ones_decided_here(self):
        paths, other, problems = gate.sonar_code_closure(gate.DirTree(ROOT))
        self.assertEqual(problems, [])
        expected = set(EXPECTED_OTHER)
        if paths & ADAPTER_PATHS:
            self.assertLessEqual(ADAPTER_PATHS, paths)
            expected.update((C_SOURCE, GO_SOURCE))  # measured files named by literal paths
            expected.update(R5_ASSETS)   # reviewed assets, admitted by the separate publisher capability
            expected.update(R5_EXCLUDED_REFERENCES)
        self.assertEqual(other, expected, 'decide each additional external literal explicitly')

    def test_the_closure_holds_what_the_workflow_reaches(self):
        paths, _other, _problems = gate.sonar_code_closure(gate.DirTree(ROOT))
        for name in ('sonar_ci.py', 'sonar_checkout.py', 'sonar_cloud.py', 'sonar_coverage.py', 'sonar_exec.py', 'sonar_sandbox.py', 'sonar_state.py',
                     'core_coverage.py',
                     'sonar_publish.py',                      # imported inside a function (scanner_properties)
                     'sonar_http.py',                         # started by path from sonar_cloud, never imported
                     'sonar-project.properties'):             # the settings the scan reads
            self.assertIn('tools/ci/' + name, paths, name)
        for name in ('run.py', 'toolchain.py', 'supervisor.py', 'mise.toml'):
            self.assertNotIn('tools/ci/' + name, paths, name)             # the CI runner is not code the consumer runs

    def test_the_real_tree_passes_in_the_required_judges_and_plan_keeps_it(self):
        rep = gate.Report()
        gate.check_name_spoofing(gate.DirTree(ROOT), rep)
        self.assertEqual([f for f in rep.findings if f[0] == 'SA-CODE'], [])
        rep = gate.Report()
        gate.plan(tree(REAL), tree(REAL), rep)
        self.assertEqual([f for f in rep.findings if f[0] == 'SA-CODE'], [])
        self.assertEqual(code(REAL).findings, [])

    def test_the_required_and_the_advisory_job_run_the_same_judges(self):
        for judge in ('workflow-pin', 'plan'):
            self.assertIn(judge, gate.JUDGES)
            self.assertIn(judge, gate.TRUSTED_JUDGES)

    def test_the_command_prints_the_table_of_the_tree(self):
        rep, status = gate.run(gate.build_parser().parse_args(['sonar-pins', '--dir', str(ROOT)]))
        self.assertIsNone(status)
        printed = [line[len('PLAN '):] for line in rep.lines() if line.startswith('PLAN ')]
        real = gate.DirTree(ROOT)
        self.assertEqual(printed, gate.format_sonar_pins(gate.sonar_code_table(real)) + gate.format_sonar_listing(gate.sonar_ci_listing(real)) + gate.format_retry_hashes(real))
        table = gate.read_pin_table(('\n'.join(printed) + '\n').encode())
        self.assertEqual(gate.read_pin_table(('\n'.join(printed) + '\n').encode(), 'SONAR_CI_LISTING'), {p: (k, None) for p, k in gate.sonar_ci_listing(real).items()})
        self.assertEqual({p: v[0] for p, v in table.items()}, gate.sonar_code_table(gate.DirTree(ROOT)))


class Probes(unittest.TestCase):
    @neg('SA-CODE')
    def test_a_print_of_the_token_in_the_entry_is_red_in_the_required_judge(self):
        files = real_ci(**{SONAR_CI: plus(REAL[SONAR_CI], '\nprint(token)\n')})
        rep = gate.Report()
        gate.check_name_spoofing(tree(dict(files, **{'.github/workflows/pr.yml': 'name: pr\non:\n  push:\n    branches: [main]\npermissions: {}\njobs: {}\n'})), rep)
        self.assertTrue(mismatched_pin(rep, SONAR_CI), rep.findings)
        return rep

    def test_an_edit_to_each_pinned_file_is_red(self):
        for path in sorted(gate.sonar_code_table(gate.DirTree(ROOT))):
            with self.subTest(path):
                rep = code(real_ci(**{path: plus(REAL[path], '\n')}))
                self.assertTrue(mismatched_pin(rep, path), rep.findings)

    def test_a_mode_change_a_symlink_and_a_submodule_are_red(self):
        for mode in ('100755', '120000', '160000'):
            with self.subTest(mode):
                rep = code(real_ci(**{'tools/ci/sonar_exec.py': (mode, REAL['tools/ci/sonar_exec.py'][1])}))
                self.assertTrue(messages(rep, 'tools/ci/sonar_exec.py'), rep.findings)

    def test_a_deletion_and_a_rename_are_red_by_plan(self):
        for label, head in (('deleted', real_ci(**{'tools/ci/sonar_exec.py': None})),
                            ('renamed', real_ci(**{'tools/ci/sonar_exec.py': None, 'tools/ci/sonar_exec2.py': REAL['tools/ci/sonar_exec.py']}))):
            with self.subTest(label):
                rep = gate.Report()
                gate.plan(tree(REAL), tree(head), rep)
                self.assertTrue(any('in base and missing from head' in m for m in messages(rep, 'tools/ci/sonar_exec.py')), rep.findings)

    def test_a_tree_that_never_had_the_file_is_not_a_deletion(self):
        rep = gate.Report()
        gate.plan(tree({}), tree({}), rep)
        self.assertEqual(messages(rep), [])
        if gate.SONAR_CODE_PINS[ENTRY][1] is None:
            self.assertEqual(code({}).findings, [])
        else:
            self.assertEqual(code({}).findings, [
                ('SA-CODE', ENTRY, 'does not identify a current or successor Sonar code bundle'),
            ])

    def test_a_new_import_of_an_unpinned_module_is_red(self):
        new = plus(REAL[SONAR_CI], '\nimport sonar_extra\n')
        files = real_ci(**{SONAR_CI: new, 'tools/ci/sonar_extra.py': ('100644', b'x = 1\n')})
        # the entry itself is accepted (its new hash is in the table), so only the closure rule can see the new module
        pins = pins_of(real_ci(**{SONAR_CI: new}))
        rep = code(files, pins)
        self.assertTrue(any('main\'s table does not pin it' in m for m in messages(rep, 'tools/ci/sonar_extra.py')), rep.findings)
        self.assertEqual(messages(rep, SONAR_CI), [])

    def test_each_form_of_reaching_a_file_is_followed_and_red_when_unpinned(self):
        forms = {
            'import in a function': '\ndef late():\n    import sonar_extra\n',
            'import in a try': '\ntry:\n    import sonar_extra\nexcept ImportError:\n    pass\n',
            'from import': '\nfrom sonar_extra import thing\n',
            'relative from': '\nfrom .sonar_extra import thing\n',
            'relative package': '\nfrom . import sonar_extra\n',
            'dotted package': '\nfrom tools.ci import sonar_extra\n',
            'dotted module': '\nimport tools.ci.sonar_extra\n',
            'a file name literal': '\nNAME = "sonar_extra.py"\n',
            'a path literal': '\nPATH = "tools/ci/sonar_extra.py"\n',
            'a data file literal': '\nDATA = "sonar-extra.properties"\n',
            'a MODULES tuple': '\nMODULES = ("sonar_extra",)\n',
        }
        for label, extra in forms.items():
            with self.subTest(label):
                data = b'x = 1\n'
                name = 'tools/ci/sonar-extra.properties' if 'data' in label else 'tools/ci/sonar_extra.py'
                new = plus(REAL[SONAR_CI], extra)
                files = real_ci(**{SONAR_CI: new, name: ('100644', data)})
                rep = code(files, pins_of(real_ci(**{SONAR_CI: new})))
                self.assertTrue(any('does not pin it' in m for m in messages(rep, name)), rep.findings)

    def test_what_cannot_be_analysed_is_red(self):
        rep = code(real_ci(**{SONAR_CI: ('100644', b'def (:\n')}), pins_of(REAL))
        self.assertTrue(messages(rep, SONAR_CI), rep.findings)
        broken = real_ci(**{SONAR_CI: ('100644', b'import sonar_exec\n'), 'tools/ci/sonar_exec.py': ('100644', b'def (:\n')})
        paths, other, problems = gate.sonar_code_closure(tree(broken))
        self.assertTrue(any('cannot be parsed' in p for p in problems), problems)
        rep = code(broken, {SONAR_CI: ((hashlib.sha256(b'import sonar_exec\n').hexdigest(), '100644'), None),
                            'tools/ci/sonar_exec.py': ((hashlib.sha256(b'def (:\n').hexdigest(), '100644'), None)})
        self.assertTrue(any('cannot be analysed' in m for m in messages(rep, SONAR_CI)), rep.findings)


class StagedCodePinContract(unittest.TestCase):
    LEAF = 'tools/ci/sonar_fixture.py'
    ORIGINAL = b'VALUE = 0\n'
    REVISED = b'import sonar_fixture\n'
    CONTENT = b'FIXTURE = None\n'

    def versions(self):
        return {
            ENTRY: ((hashlib.sha256(self.ORIGINAL).hexdigest(), '100644'),
                    (hashlib.sha256(self.REVISED).hexdigest(), '100644')),
            self.LEAF: (None, (hashlib.sha256(self.CONTENT).hexdigest(), '100644')),
        }

    def test_staged_missing_or_exactly_present_code_and_required_runtime_findings(self):
        current = {ENTRY: self.ORIGINAL, NEXT_TEMPLATE: b'inert fixture marker'}
        active = current | {ENTRY: self.REVISED, self.LEAF: self.CONTENT}
        pins = self.versions()
        listing = {'sonar_fixture.py': (None, 'file')}
        self.assertEqual(set(require_closed_code_pins(self, tree(current), pins, listing)), {ENTRY})
        self.assertEqual(set(require_closed_code_pins(self, tree(active), pins, listing)), {ENTRY, self.LEAF})
        self.assertEqual(code(active, pins).findings, [])

        for row in (('100755', self.CONTENT), ('120000', b'target'), ('100644', self.CONTENT + b'\n')):
            with self.subTest(mode=row[0]):
                modified = active | {self.LEAF: row}
                self.assertTrue(messages(code(modified, pins), self.LEAF))
        deleted = {name: value for name, value in active.items() if name != self.LEAF}
        report = gate.Report()
        gate.pinned_code_kept(tree(active), tree(deleted), report, pins)
        self.assertEqual([(rule, path) for rule, path, _reason in report.findings], [('SA-CODE', self.LEAF)])

    def test_staged_table_assertion_rejects_undeclared_unreachable_malformed_and_absent_current(self):
        current = {ENTRY: self.ORIGINAL, NEXT_TEMPLATE: b'inert fixture marker'}
        active = current | {ENTRY: self.REVISED, self.LEAF: self.CONTENT}
        pins = self.versions()
        listing = {'sonar_fixture.py': (None, 'file')}
        for files, declared, listed in (
            (active, {ENTRY: pins[ENTRY]}, listing),
            (current | {self.LEAF: self.CONTENT}, pins, listing),
            (current, pins | {'tools/ci/sonar_absent.py': (pins[ENTRY][0], None)}, listing),
            (current, pins | {self.LEAF: (None, None)}, listing),
            (current, pins | {self.LEAF: (None, ('F' * 64, '100644'))}, listing),
            (current, pins | {self.LEAF: (None, ('a' * 64, '120000'))}, listing),
            (current, pins | {self.LEAF: (None,)}, listing),
            (current, pins, {'sonar_fixture.py': (None, 'symlink')}),
            ({ENTRY: self.ORIGINAL}, pins | {ENTRY: (pins[ENTRY][0], None)}, listing),
            (active, pins | {self.LEAF: (pins[self.LEAF][1], ('a' * 64, '100644'))}, listing),
            (current | {ENTRY: b'VALUE = 9\n'}, pins, listing),
        ):
            with self.subTest(files=tuple(files), pin_rows=declared):
                observed = tree(files)
                with self.assertRaises(AssertionError):
                    require_closed_code_pins(self, observed, declared, listed)


class StagedEntryBundle(unittest.TestCase):
    DEPENDENCY = 'tools/ci/sonar_dependency.py'
    NEW_MODULE = 'tools/ci/sonar_fixture.py'
    STABLE_MODULE = 'tools/ci/sonar_stable.py'

    def setUp(self):
        self.current = {
            ENTRY: b'import sonar_dependency\nimport sonar_stable\n',
            self.DEPENDENCY: b'VALUE = 1\n',
            self.STABLE_MODULE: b'VALUE = 3\n',
        }
        self.successor = {
            ENTRY: b'import sonar_dependency\nimport sonar_fixture\nimport sonar_stable\n',
            self.DEPENDENCY: b'VALUE = 2\n',
            self.NEW_MODULE: b'FIXTURE = None\n',
            self.STABLE_MODULE: self.current[self.STABLE_MODULE],
        }
        current = gate.sonar_code_table(tree(self.current))
        successor = gate.sonar_code_table(tree(self.successor))
        self.pins = {path: (current.get(path), version) for path, version in successor.items()}
        self.pins[self.STABLE_MODULE] = (current[self.STABLE_MODULE], None)

    def test_complete_current_and_successor_bundles_pass(self):
        self.assertEqual(code(self.current, self.pins).findings, [])
        self.assertEqual(code(self.successor, self.pins).findings, [])

    def test_entry_outside_both_staged_versions_is_refused(self):
        unreviewed = self.successor | {ENTRY: self.successor[ENTRY] + b'VALUE = 0\n'}
        report = code(unreviewed, self.pins)
        self.assertEqual([(rule, path) for rule, path, _ in report.findings], [('SA-CODE', ENTRY)])

    def test_successor_entry_refuses_a_current_dependency(self):
        mixed = self.successor | {self.DEPENDENCY: self.current[self.DEPENDENCY]}
        self.assertTrue(messages(code(mixed, self.pins), self.DEPENDENCY))

    def test_successor_entry_requires_a_staged_import_to_exist(self):
        incomplete = {path: data for path, data in self.successor.items() if path != self.NEW_MODULE}
        self.assertTrue(messages(code(incomplete, self.pins), self.NEW_MODULE))

    def test_current_entry_refuses_successor_only_versions(self):
        mixed = self.successor | {ENTRY: self.current[ENTRY]}
        findings = code(mixed, self.pins)
        self.assertTrue(messages(findings, self.DEPENDENCY))
        self.assertTrue(messages(findings, self.NEW_MODULE))

    def test_either_entry_requires_unchanged_dependencies(self):
        for phase, files in (('current', self.current), ('successor', self.successor)):
            with self.subTest(phase=phase):
                incomplete = {path: data for path, data in files.items() if path != self.STABLE_MODULE}
                self.assertTrue(messages(code(incomplete, self.pins), self.STABLE_MODULE))


class TheTableIsTheWayIn(unittest.TestCase):
    NEW = plus(REAL['tools/ci/sonar_exec.py'], '\n# a reviewed change\n')

    def pins(self, nxt=None, current_changed=False):
        pins = pins_of(REAL)
        path = 'tools/ci/sonar_exec.py'
        new = (hashlib.sha256(self.NEW[1]).hexdigest(), '100644')
        if current_changed:
            pins[path] = (new, None)
        elif nxt:
            pins[path] = (pins[path][0], new)
        return pins

    def test_the_file_alone_cannot_take_a_new_version(self):
        rep = code(real_ci(**{'tools/ci/sonar_exec.py': self.NEW}), self.pins())
        self.assertTrue(messages(rep, 'tools/ci/sonar_exec.py'))

    def test_a_table_change_alone_adds_the_next_version_and_is_green(self):
        self.assertEqual(code(REAL, self.pins(nxt=True)).findings, [])

    def test_with_the_next_version_on_main_both_the_old_and_the_new_file_pass(self):
        pins = self.pins(nxt=True)
        self.assertEqual(code(real_ci(**{'tools/ci/sonar_exec.py': self.NEW}), pins).findings, [])
        self.assertEqual(code(REAL, pins).findings, [])
        other = plus(REAL['tools/ci/sonar_exec.py'], '\n# another\n')
        self.assertTrue(code(real_ci(**{'tools/ci/sonar_exec.py': other}), pins).findings)

    def test_after_promotion_the_old_version_is_red(self):
        pins = self.pins(current_changed=True)
        self.assertEqual(code(real_ci(**{'tools/ci/sonar_exec.py': self.NEW}), pins).findings, [])
        self.assertTrue(code(REAL, pins).findings)

    def test_the_mode_is_part_of_the_pin(self):
        pins = pins_of(REAL)
        pins['tools/ci/sonar_exec.py'] = ((pins['tools/ci/sonar_exec.py'][0][0], '100755'), None)
        self.assertTrue(code(REAL, pins).findings)
        self.assertEqual(code(real_ci(**{'tools/ci/sonar_exec.py': ('100755', REAL['tools/ci/sonar_exec.py'][1])}), pins).findings, [])

    def test_an_entry_with_no_accepted_version_is_not_a_pin(self):
        pins = pins_of(REAL)
        pins['tools/ci/sonar_exec.py'] = (None, None)
        rep = code(REAL, pins)
        self.assertTrue(any('does not pin it' in m for m in messages(rep, 'tools/ci/sonar_exec.py')), rep.findings)


GATE_SOURCE = (ROOT / 'tools/dashboard/gate.py').read_bytes()


def advisory(base_files, head_files):
    rep = gate.Report()
    gate.toolchain_changed(tree(base_files), tree(head_files), rep)
    return [(f[1], f[2]) for f in rep.findings if f[0] == 'SA-CHANGED']


class TheAdvisoryNamesThePinnedCode(unittest.TestCase):
    def test_a_changed_pinned_file_is_named_with_what_is_known(self):
        found = advisory(REAL, real_ci(**{'tools/ci/sonar_exec.py': plus(REAL['tools/ci/sonar_exec.py'], '\n')}))
        self.assertEqual([p for p, _m in found], ['tools/ci/sonar_exec.py'])
        message = found[0][1]
        self.assertTrue(message.startswith('the pinned code file changed:'), message)
        self.assertIn("the code that the Sonar consumer workflow runs from main's checkout changes after merge", message)
        self.assertIn("accepts it only if main's table already lists this version", message)

    def test_added_removed_and_mode_only_say_which(self):
        removed = advisory(REAL, real_ci(**{'tools/ci/sonar_exec.py': None}))
        self.assertTrue(removed[0][1].startswith('the pinned code file removed:'), removed)
        mode = advisory(REAL, real_ci(**{'tools/ci/sonar_exec.py': ('100755', REAL['tools/ci/sonar_exec.py'][1])}))
        self.assertTrue(mode[0][1].startswith('the pinned code file mode changed:'), mode)
        self.assertIn("its mode changed from '100644' to '100755' and its content did not", mode[0][1])
        self.assertNotIn('changes after merge', mode[0][1])

    def test_an_unpinned_file_and_an_unchanged_tree_give_nothing(self):
        self.assertEqual(advisory(REAL, REAL), [])
        self.assertEqual(advisory(REAL, real_ci(**{'tools/ci/run.py': plus(REAL['tools/ci/run.py'], '\n')})), [])

    def test_a_change_of_the_accepted_versions_in_the_table_is_named(self):
        text = GATE_SOURCE.decode()
        path = 'tools/ci/sonar_exec.py'
        old = gate.SONAR_CODE_PINS[path]
        base = dict(REAL, **{'tools/dashboard/gate.py': ('100644', GATE_SOURCE)})
        # A successor may be added or replaced without changing the current version.
        new = (old[0], ('a' * 64, '100644'))
        changed = text.replace(f'{path!r}: {old!r}', f'{path!r}: {new!r}', 1)
        self.assertNotEqual(changed, text)
        found = advisory(base, dict(REAL, **{'tools/dashboard/gate.py': ('100644', changed.encode())}))
        self.assertEqual([p for p, _m in found], ['tools/ci/sonar_exec.py'])
        self.assertTrue(found[0][1].startswith('the pin table: the pinned code file has other accepted versions:'), found)
        self.assertIn("the versions of this file that main's gate will accept change", found[0][1])
        # a file added to the table and one removed from it
        added = text.replace("SONAR_CODE_PINS = {\n", "SONAR_CODE_PINS = {\n    'tools/ci/sonar_new.py': (('%s', '100644'), None),\n" % ('b' * 64), 1)
        self.assertIn('added to the table', advisory(base, dict(REAL, **{'tools/dashboard/gate.py': ('100644', added.encode())}))[0][1])
        path = 'tools/ci/sonar_state.py'
        table, = [node.value for node in ast.parse(text).body if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == 'SONAR_CODE_PINS' for target in node.targets)]
        self.assertIsInstance(table, ast.Dict)
        rows = [(key.lineno, value.end_lineno) for key, value in zip(table.keys, table.values, strict=True)
                if isinstance(key, ast.Constant) and key.value == path]
        self.assertEqual(len(rows), 1)
        first, last = rows[0]
        lines = text.splitlines(keepends=True)
        del lines[first - 1:last]
        gone = ''.join(lines).encode()
        expected = gate.read_pin_table(GATE_SOURCE)
        self.assertIn(path, expected)
        del expected[path]
        self.assertEqual(gate.read_pin_table(gone), expected)
        found = advisory(base, dict(REAL, **{'tools/dashboard/gate.py': ('100644', gone)}))
        self.assertEqual(found, [(path, "the pin table: the pinned code file removed from the table: the versions of "
                                       "this file that main's gate will accept change; read it as a privileged workflow, "
                                       "not as a toolchain file (advisory: it does not block the required check)")])

    def test_a_table_that_cannot_be_read_is_named_and_an_unchanged_gate_is_not(self):
        base = dict(REAL, **{'tools/dashboard/gate.py': ('100644', GATE_SOURCE)})
        broken = GATE_SOURCE.decode().replace('SONAR_CODE_PINS = {', 'SONAR_CODE_PINS = dict(', 1).encode()
        found = advisory(base, dict(REAL, **{'tools/dashboard/gate.py': ('100644', broken)}))
        self.assertEqual([p for p, _m in found], ['tools/dashboard/gate.py'])
        self.assertIn('cannot be read from head', found[0][1])
        self.assertEqual(advisory(base, base), [])

    def test_the_advisory_does_not_reach_the_required_judges(self):
        rep = gate.Report()
        gate.plan(tree(REAL), tree(real_ci(**{'tools/ci/sonar_exec.py': plus(REAL['tools/ci/sonar_exec.py'], '\n')})), rep)
        self.assertEqual([f for f in rep.findings if f[0] == 'SA-CHANGED'], [])


class TheClosureRules(unittest.TestCase):
    def closure(self, files):
        return gate.sonar_code_closure(tree(files))

    def test_only_what_is_reached_is_in_the_closure(self):
        files = {ENTRY: ('100644', b'import sonar_a\n'), 'tools/ci/sonar_a.py': ('100644', b'import json\nX = "sonar-data.txt"\n'),
                 'tools/ci/sonar-data.txt': ('100644', b'd\n'), 'tools/ci/sonar_unrelated.py': ('100644', b'pass\n')}
        paths, other, problems = self.closure(files)
        self.assertEqual(sorted(paths), sorted([ENTRY, 'tools/ci/sonar-data.txt', 'tools/ci/sonar_a.py']))
        self.assertEqual((sorted(other), problems), ([], []))

    def test_a_file_elsewhere_named_by_a_literal_is_listed_not_followed(self):
        files = {ENTRY: ('100644', b'X = "settings.cfg"\nY = "no such file.cfg"\n'), 'settings.cfg': ('100644', b'a=b\n')}
        paths, other, problems = self.closure(files)
        self.assertEqual((sorted(paths), sorted(other)), ([ENTRY], ['settings.cfg']))

    def test_a_non_regular_entry_and_a_missing_entry_are_problems(self):
        self.assertTrue(self.closure({ENTRY: ('120000', b'x')})[2])
        self.assertEqual(self.closure({})[0], set())


if __name__ == '__main__':
    unittest.main()
