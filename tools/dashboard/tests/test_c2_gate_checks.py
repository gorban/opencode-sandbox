"""gate.py: the defensive branches of the content judges (parsed JSON, YAML subset, semver, package.json, the register, the plan, the
installed-tree walk, the Sonar tables) and of the parsers that read data out of files. Every test feeds a judge the shape that a
well-formed file never has and asserts what is reported (or that nothing is)."""
import contextlib
import http.server
import json
import os
import pathlib
import shutil
import sys
import threading
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, gate  # noqa: E402

OID = 'a' * 40
PRIVATE_OID = 'b' * 40


def scratch(testcase):
    path = box.make_scratch_dir('oc-box-scratch-')
    testcase.addCleanup(shutil.rmtree, path, True)
    return pathlib.Path(path)


class Markdown(unittest.TestCase):
    def test_an_at_sign_inside_a_code_span_is_not_an_import_and_one_outside_is(self):
        self.assertFalse(gate._has_import('see `@x`', [(4, 8)]))
        self.assertTrue(gate._has_import('see `@x` @y', [(4, 8)]))

    def test_a_reference_file_is_scanned_for_package_runners_only(self):
        text = '@import\n```\nunbalanced\n!`cmd`\nrun npx thing\n'
        self.assertEqual([rule for rule, _line, _message in gate.scan_markdown(text, 'reference')], [gate.R_RUNNER])
        expanded = {rule for rule, _line, _message in gate.scan_markdown(text, 'claude-md', gate.ALLOWED_AT_LINES['claude-md'])}
        self.assertTrue({gate.R_AT, gate.R_FENCE, gate.R_RUNNER} <= expanded, expanded)
        path = gate.APP + '/.claude/skills/%s/references/a.md' % gate.SKILLS[0]
        rep = gate.Report()
        gate.check_agent_file(path, 'reference', text.encode(), rep)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_RUNNER])


class StrictJson(unittest.TestCase):
    def test_json_over_the_limit_is_refused_by_its_size(self):
        with self.assertRaisesRegex(ValueError, 'over 5 bytes'):
            gate.strict_json(b'[1, 2, 3]', 5)
        self.assertEqual(gate.strict_json(b'[1]', 5), [1])


class ReadingBytesThroughATree(unittest.TestCase):
    def test_a_blob_that_the_tree_calls_too_large_is_a_finding_and_any_other_refusal_is_not_swallowed(self):
        tree = gate.MemTree({'a': 'x' * 20})
        unsized = gate.Entry('a', '100644', OID, None)
        rep = gate.Report()
        self.assertIsNone(gate._read(tree, unsized, 10, rep, gate.R_SIZE))
        self.assertEqual(rep.findings, [(gate.R_SIZE, 'a', 'over 10 bytes')])

        class Failing(gate.MemTree):
            def read(self, entry, limit=gate.MAX_BLOB):
                raise gate.CannotCheck('the object store is gone')
        with self.assertRaisesRegex(gate.CannotCheck, 'object store is gone'):
            gate._read(Failing({'a': 'x'}), unsized, 10, gate.Report(), gate.R_SIZE)

    def test_oversized_automatic_sonar_settings_are_reported_once(self):
        path = gate.FILE_SONARCLOUD
        tree = gate.MemTree({path: b'x' * (gate.EXACT_FILE_LIMIT + 1)})
        report = gate.Report()
        gate._check_sonar_properties(tree, report)
        self.assertEqual(report.findings, [(gate.R_SONAR, path, gate.MSG_OVER_BYTES % gate.EXACT_FILE_LIMIT)])

    def test_a_sonar_properties_file_that_is_a_link_is_left_to_the_path_rules(self):
        rep = gate.Report()
        gate._check_sonar_properties(gate.MemTree({gate.FILE_SONARCLOUD: ('120000', b'elsewhere')}), rep)
        self.assertEqual(rep.findings, [])
        rep = gate.Report()
        gate._check_sonar_properties(gate.MemTree({}), rep)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_SONAR])


class SnapshotFiles(unittest.TestCase):
    def test_sections_json_must_be_an_object_or_a_list(self):
        self.assertEqual(gate.sections_json_problems('text'), ['top level must be an object or a list'])
        self.assertEqual(gate.sections_json_problems(3), ['top level must be an object or a list'])
        self.assertEqual(gate.sections_json_problems([{'metadata': {'title': 'T'}, 'slug': 'docs/svelte/a-b'}]), [])

    def test_a_snapshot_entry_that_is_not_a_regular_file_is_not_read(self):
        rep = gate.Report()
        tree = gate.MemTree({gate.SVELTE_DOCS_DIR + '/manifest.json': ('120000', b'../elsewhere')})
        with mock.patch.object(gate, '_check_snapshot_file', side_effect=AssertionError('a link is never read')):
            gate.check_svelte_docs_dir(tree, rep, tree.entries())
        self.assertEqual(rep.findings, [])

    def test_a_snapshot_file_over_the_bound_or_not_utf8_is_reported_once_and_read_no_further(self):
        path = gate.SVELTE_DOCS_DIR + '/manifest.json'
        rep = gate.Report()
        tree = gate.MemTree({path: b'{"a": "' + b'x' * 20 + b'"}'})
        with mock.patch.object(gate, 'MAX_BLOB', 10), mock.patch.object(gate, '_check_snapshot_json', side_effect=AssertionError):
            gate._check_snapshot_file(tree, tree.get(path), 'manifest.json', rep)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_SIZE])
        rep = gate.Report()
        tree = gate.MemTree({path: b'\xff\xfe'})
        with mock.patch.object(gate, '_check_snapshot_json', side_effect=AssertionError):
            gate._check_snapshot_file(tree, tree.get(path), 'manifest.json', rep)
        self.assertEqual([(f[0], f[2]) for f in rep.findings], [(gate.R_HIDDEN, 'not valid UTF-8')])


class RenovateAndSettings(unittest.TestCase):
    def test_the_count_of_values_is_bounded_whatever_the_byte_limit(self):
        body = ('{"packageRules": [' + ','.join(['0'] * 100002) + ']}').encode()
        with mock.patch.object(gate, 'RENOVATE_FILE_LIMIT', len(body) + 1):
            self.assertEqual(gate.renovate_config_problems(body), [(gate.R_RENOVATE_JSON, 'too many values')])
        self.assertEqual(gate.renovate_config_problems(b'{"packageRules": [0]}'), [])

    def settings(self, data, **options):
        path = gate.APP + '/.claude/settings.json'
        tree = gate.MemTree({path: data})
        rep = gate.Report()
        with contextlib.ExitStack() as stack:
            for name, value in options.items():
                stack.enter_context(mock.patch.object(gate, name, value))
            gate._check_claude_settings(tree, tree.get(path), rep)
        return rep

    def test_claude_settings_over_the_bound_are_a_size_finding_and_nothing_else(self):
        rep = self.settings(b'{"enabledPlugins": {}}' + b' ' * 20, EXACT_FILE_LIMIT=10)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_SIZE])

    def test_claude_settings_that_are_not_json_or_name_nothing_are_not_a_settings_finding(self):
        self.assertEqual(self.settings(b'not json').findings, [])
        self.assertEqual(self.settings(b'{"theme": "dark"}').findings, [])
        rep = self.settings(b'{"enabledPlugins": {}, "theme": "dark"}')
        self.assertEqual([(f[0], f[2]) for f in rep.findings], [(gate.R_SETTINGS, 'the file sets enabledPlugins')])

    def test_gitattributes_with_a_hidden_character_is_reported_once(self):
        tree = gate.MemTree({'.gitattributes': b'# note\xe2\x80\x8b\n'})
        rep = gate.Report()
        gate._check_gitattributes(tree, tree.get('.gitattributes'), rep)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_HIDDEN])
        rep = gate.Report()
        tree = gate.MemTree({'.gitattributes': b'\xff'})
        gate._check_gitattributes(tree, tree.get('.gitattributes'), rep)
        self.assertEqual([(f[0], f[2]) for f in rep.findings], [(gate.R_HIDDEN, 'not valid UTF-8')])

    def test_a_tree_with_too_many_entries_cannot_be_checked(self):
        tree = gate.MemTree({'f%d' % i: 'x' for i in range(5)})
        with mock.patch.object(gate, 'MAX_ENTRIES', 4):
            with self.assertRaisesRegex(gate.CannotCheck, 'too many entries'):
                gate.agent_config(tree, gate.Report())


class LoadingTheToolchain(unittest.TestCase):
    def test_a_toolchain_that_cannot_be_loaded_is_named_by_its_error_type_only(self):
        broken = types.SimpleNamespace(load_module=mock.Mock(side_effect=RuntimeError('secret detail')))
        with mock.patch.object(gate, '_box', return_value=broken):
            with self.assertRaises(gate.CannotCheck) as caught:
                gate.load_toolchain()
        self.assertEqual(str(caught.exception), 'toolchain.py cannot be loaded: RuntimeError')


class Semver(unittest.TestCase):
    def test_a_number_is_below_text_and_a_release_is_above_its_prereleases(self):
        one, alpha = ('1',), ('alpha',)
        self.assertEqual(gate._cmp_identifier('1', 'alpha'), -1)
        self.assertEqual(gate._cmp_identifier('1', '-a'), -1)             # a number is below text even where the text sorts below the digit
        self.assertEqual(gate._cmp_identifier('-a', '1'), 1)
        self.assertEqual(gate._cmp_pre(one, alpha), -1)
        self.assertEqual(gate._cmp_pre(alpha, one), 1)
        self.assertEqual(gate._cmp_pre((), alpha), 1)
        self.assertEqual(gate._cmp_pre(alpha, ()), -1)

    def test_a_shorter_prerelease_that_is_a_prefix_is_the_lower(self):
        self.assertEqual(gate._cmp_pre(('rc', '1'), ('rc', '1', 'x')), -1)
        self.assertEqual(gate._cmp_pre(('rc', '1', 'x'), ('rc', '1')), 1)
        self.assertEqual(gate.compare_versions((1, 0, 0, ('rc',)), (1, 0, 0, ('rc', '1'))), -1)

    def test_an_operator_that_the_range_grammar_does_not_have_is_refused(self):
        lo, up = (1, 0, 0, ()), (2, 0, 0, ())
        self.assertEqual(gate._comparison_bounds('<=', lo, up), [('<', up)])
        self.assertEqual(gate._comparison_bounds('<=', lo, None), [('<=', lo)])
        with self.assertRaisesRegex(ValueError, 'bad operator !='):
            gate._comparison_bounds('!=', lo, up)


class PackageJson(unittest.TestCase):
    def test_the_pins_are_read_only_from_a_head_that_has_all_three_files(self):
        with self.assertRaisesRegex(gate.CannotCheck, 'head has no tools/dashboard/mise.toml'):
            gate.read_pins(gate.MemTree({gate.TOOLS_MISE_TOML: '[tools]\n'}))

    def test_without_pins_the_engines_are_not_judged(self):
        self.assertEqual(gate.package_json_problems({'name': 'x'}, None), [])
        self.assertEqual([r for r, _ in gate.package_json_problems({'name': 'x'}, {'node_manifest': 'a', 'node_lock': 'b', 'npm': '1'})],
                         [gate.R_EP_ENGINES])

    def test_a_dependency_section_that_is_not_an_object_is_a_spec_problem(self):
        problems = gate.package_json_problems({'dependencies': ['left-pad'], 'devDependencies': {'a': '1.0.0'}}, None)
        self.assertEqual(problems, [(gate.R_EP_PKG_SPEC, 'dependencies must be an object')])

    def test_overrides_that_are_not_an_object_are_a_spec_problem(self):
        self.assertEqual(gate.package_json_problems({'overrides': ['x']}, None), [(gate.R_EP_PKG_SPEC, 'overrides must be an object')])

    def test_a_package_without_scripts_has_no_script_problem(self):
        self.assertEqual(gate._pkg_scripts_problems({'name': 'x'}), [])

    def exact_pins_report(self, files, **options):
        rep = gate.Report()
        with contextlib.ExitStack() as stack:
            for name, value in options.items():
                stack.enter_context(mock.patch.object(gate, name, value))
            gate.exact_pins(gate.MemTree(files), rep)
        return rep

    def test_files_over_the_bound_are_a_size_finding_of_their_own_rule_and_no_more(self):
        big = 'x' * 20
        rep = self.exact_pins_report({gate.APP_PKG: big, gate.APP_NPMRC: gate.NPMRC_CONTENT}, MAX_BLOB=10)
        self.assertEqual([f for f in rep.findings if f[1] == gate.APP_PKG], [(gate.R_EP_PKG_PARSE, gate.APP_PKG, 'over 10 bytes')])
        rep = self.exact_pins_report({'.github/workflows/dashboard.yml': big}, MAX_BLOB=10)
        self.assertEqual([f for f in rep.findings if f[0] == gate.R_EP_WF_STRINGS], [(gate.R_EP_WF_STRINGS, '.github/workflows/dashboard.yml', 'over 10 bytes')])
        rep = self.exact_pins_report({'tools/dashboard/review-policy.json': big}, MAX_BLOB=10)
        self.assertEqual([f for f in rep.findings if f[0] == gate.R_EP_POLICY], [(gate.R_EP_POLICY, 'tools/dashboard/review-policy.json', 'over 10 bytes')])

    def test_a_policy_that_is_not_json_has_no_duplicates_to_name(self):
        rep = self.exact_pins_report({'tools/dashboard/review-policy.json': 'not json'})
        self.assertEqual([f for f in rep.findings if f[0] == gate.R_EP_POLICY], [])

    def test_policy_records_are_unique_by_name_version_and_rule(self):
        self.assertEqual(gate.policy_duplicate_problems(None), [])
        self.assertEqual(gate.policy_duplicate_problems({'exceptions': 'x'}), [])
        record = {'name': 'a', 'version': '1.0.0', 'rule': 'r'}
        self.assertEqual(gate.policy_duplicate_problems({'exceptions': ['text', record, 7]}), [])
        self.assertEqual(gate.policy_duplicate_problems({'exceptions': [record, 'text', dict(record)]}),
                         ["duplicate record for 'a'@'1.0.0' rule 'r'"])


class RegisterTable(unittest.TestCase):
    def test_cells_are_cut_at_unescaped_bars_with_or_without_the_outer_bars(self):
        self.assertEqual(gate.split_cells('a | b'), ['a', 'b'])
        self.assertEqual(gate.split_cells('| a | b |'), ['a', 'b'])
        self.assertEqual(gate.split_cells('| a \\|'), ['a |'])

    def test_a_table_that_is_not_the_register_is_skipped_until_the_register_is_found(self):
        text = '| a | b |\n| - | - |\n\n| ID | Kind | File | Committed |\n|---|---|---|---|\n| D1 | edit | `x` | abc |'
        rows, problems = gate.parse_deviations(text)
        self.assertEqual(problems, [])
        self.assertEqual([(r['ids'], r['kind'], r['file'], r['committed']) for r in rows], [(['D1'], 'edit', 'x', 'abc')])

    def test_a_row_with_too_few_cells_is_a_format_problem(self):
        text = '| ID | Kind | File | Change | Committed |\n|---|---|---|---|---|\n| D1 | edit |\n'
        self.assertEqual(gate.parse_deviations(text), (None, ['a table row has too few cells']))

    def test_the_cells_that_are_not_the_register_header_are_not_a_header(self):
        self.assertIsNone(gate._register_columns(['id', 'kind', 'file']))
        self.assertEqual(gate._register_columns(['id', 'kind', 'file', 'committed sha256']),
                         {'id': 0, 'kind': 1, 'file': 2, 'committed': 3, 'change': None})


class RegisterJudge(unittest.TestCase):
    def check_of(self, files):
        tree = gate.MemTree({gate.APP + '/' + path: data for path, data in files.items()})
        rel = {e.path[len(gate.APP) + 1:]: e for e in tree.entries()}
        rep = gate.Report()
        return gate._RegisterCheck(tree, rep, rel), rep

    def test_a_record_that_is_not_utf8_is_a_format_finding_and_ends_the_judgment(self):
        check, rep = self.check_of({gate.FILE_GENERATOR_MANIFEST: b'\xff\xfe', gate.FILE_DEVIATIONS_MD: 'x'})
        self.assertIsNone(check._read_records())
        self.assertEqual(rep.findings, [(gate.R_RG_FORMAT, gate.APP, 'a record is not valid UTF-8')])

    def test_a_row_for_a_directory_needs_a_file_below_it(self):
        check, rep = self.check_of({'static/robots.txt': 'x'})
        add = {'kind': 'add', 'committed': ''}
        check._row_against_file('static/', add)
        check._row_against_file('staticky/', add)
        self.assertEqual(rep.findings, [(gate.R_RG_ABSENT, gate.APP + '/staticky/', 'row for a directory with no files')])

    def test_package_json_that_cannot_be_judged_for_the_d8_rows_is_left_alone(self):
        row = {'ids': ['D8'], 'kind': 'edit', 'file': 'package.json', 'committed': '', 'change': 'left-pad: ^1.0.0'}
        for files in ({}, {'package.json': ('120000', b'elsewhere')}, {'package.json': b'{"broken'}, {'package.json': b'null'}):
            check, rep = self.check_of(files)
            check._package_json([row])
            self.assertEqual(rep.findings, [], files)
        check, rep = self.check_of({'package.json': b'{"devDependencies": {}}'})
        check._package_json([row])
        self.assertEqual([f[0] for f in rep.findings], [gate.R_RG_D8])


class ThePlan(unittest.TestCase):
    def lock(self, **fields):
        return json.dumps({'packages': {'': dict(fields)}})

    def trees(self, base, head):
        return gate.MemTree(base), gate.MemTree(head)

    def test_the_engines_only_change_is_told_from_every_other_change_and_every_unreadable_one(self):
        pkg = {'name': 'x', 'engines': {'node': '1'}}
        newer = dict(pkg, engines={'node': '2'})
        both = {gate.APP_PKG: json.dumps(pkg), gate.APP_LOCK: self.lock(engines={'node': '1'})}
        head = {gate.APP_PKG: json.dumps(newer), gate.APP_LOCK: self.lock(engines={'node': '2'})}
        self.assertTrue(gate.engines_only_change(*self.trees(both, head)))
        for broken in ({gate.APP_PKG: 'not json', gate.APP_LOCK: self.lock()},            # a ValueError
                       {gate.APP_PKG: json.dumps(pkg)},                                   # a file that is not there
                       {gate.APP_PKG: '[]', gate.APP_LOCK: self.lock()},                  # not an object
                       {gate.APP_PKG: json.dumps(pkg), gate.APP_LOCK: '{"packages": []}'},        # no packages table
                       {gate.APP_PKG: json.dumps(pkg), gate.APP_LOCK: '{"packages": {"x": {}}}'}):   # no root package
            self.assertFalse(gate.engines_only_change(*self.trees(both, broken)), broken)
            self.assertFalse(gate.engines_only_change(*self.trees(broken, both)), broken)

    def test_a_lock_whose_packages_are_not_a_table_has_no_mcp_version(self):
        def version(lock):
            return gate.mcp_version(gate.MemTree({gate.APP_LOCK: json.dumps(lock)}))
        self.assertIsNone(version({'packages': []}))
        self.assertIsNone(version({'packages': {}}))
        self.assertEqual(version({'packages': {gate.MCP_LOCK_KEY: {'version': '1.2.3'}}}), '1.2.3')

    def mcp_trees(self, stamp):
        def lock(version):
            return json.dumps({'packages': {gate.MCP_LOCK_KEY: {'version': version}}})
        base = {gate.APP_LOCK: lock('1.0.0')}
        if stamp is not None:
            base[gate.STAMP] = stamp
        return self.trees(base, {gate.APP_LOCK: lock('1.0.1')})

    def test_a_new_mcp_version_needs_a_baseline_in_the_stamp_of_base(self):
        for stamp, red in ((None, True), ('not json', True), ('[]', True), (json.dumps({gate.MCP_BASELINE_FIELD: 'abc'}), False)):
            rep = gate.Report()
            gate._mcp_tripwire(*self.mcp_trees(stamp), rep)
            self.assertEqual([f[0] for f in rep.findings], [gate.R_PL_MCP] if red else [], stamp)

    def test_the_summary_lists_changed_tool_files_only_when_there_are_any(self):
        result = {'t_dep': False, 't': False, 'toolchain_changed': False, 'node_bump': False, 'changed_tool_files': []}
        self.assertNotIn('Changed files', gate.plan_summary(result))
        result['changed_tool_files'] = ['tools/dashboard/gate.py']
        self.assertIn("Changed files under tools/dashboard/:\n```\n'tools/dashboard/gate.py'\n```", gate.plan_summary(result))

    def test_origin_blobs_are_read_as_data_or_not_at_all(self):
        good = 'ORIGIN_BLOBS = {"tools/ci/toolchain.py": "%s"}\n' % OID
        self.assertEqual(gate.read_origin_blobs(good), {'tools/ci/toolchain.py': OID})
        self.assertEqual(gate.read_origin_blobs(good.encode()), {'tools/ci/toolchain.py': OID})
        for bad in ('def (', 'X = 1\n', good + good, 'ORIGIN_BLOBS = {name: "%s"}\n' % OID, 'ORIGIN_BLOBS = {"a": "short"}\n', 'ORIGIN_BLOBS = []\n'):
            self.assertIsNone(gate.read_origin_blobs(bad), bad)

    def test_an_origin_that_head_does_not_have_is_a_notice_naming_it(self):
        source = 'ORIGIN_BLOBS = {"tools/ci/toolchain.py": "%s", "tools/ci/supervisor.py": "%s"}\n' % (OID, PRIVATE_OID)
        head = gate.MemTree({gate.TOOLS_TOOLCHAIN_PY: source})
        rep = gate.Report()
        gate._origin_notices(head, rep, head.get(gate.TOOLS_TOOLCHAIN_PY))
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.notices, ['tools/ci/toolchain.py is absent in head; the copied helpers name it as their origin',
                                       'tools/ci/supervisor.py is absent in head; the copied helpers name it as their origin'])


class InstalledPackages(unittest.TestCase):
    def test_a_bin_field_is_normalised_by_its_form(self):
        self.assertEqual(gate.normalize_bin(None, 'x'), {})
        self.assertEqual(gate.normalize_bin('./bin/../bin/run.js', '@scope/tool'), {'tool': 'bin/run.js'})
        self.assertEqual(gate.normalize_bin({'a': './x.js', 'b': 3}, 'x'), {'a': 'x.js'})
        self.assertEqual(gate.normalize_bin(['x'], 'x'), {'?': '?'})

    def test_an_optional_package_is_skipped_by_a_negated_platform_list_only_when_it_names_ours(self):
        self.assertFalse(gate.platform_skipped({'os': ['win32']}))                       # not optional: never skipped
        self.assertTrue(gate.platform_skipped({'optional': True, 'os': ['win32']}))
        self.assertTrue(gate.platform_skipped({'optional': True, 'os': ['!linux']}))
        self.assertFalse(gate.platform_skipped({'optional': True, 'os': ['!win32'], 'cpu': ['x64']}))
        self.assertTrue(gate.platform_skipped({'optional': True, 'os': ['!win32'], 'cpu': ['!x64']}))

    def test_a_manifest_that_is_not_a_regular_file_is_not_read(self):
        top = scratch(self)
        with self.assertRaisesRegex(ValueError, 'not a bounded regular file'):
            gate._read_json_nofollow(str(top))
        (top / 'package.json').write_text('{"name": "x"}')
        self.assertEqual(gate._read_json_nofollow(str(top / 'package.json')), {'name': 'x'})

    def test_a_node_modules_directory_that_cannot_be_listed_is_a_finding(self):
        rep = gate.Report()
        gate._walk_nm(str(scratch(self) / 'missing'), 'node_modules/a/', {}, rep)
        self.assertEqual([(f[0], f[1]) for f in rep.findings], [(gate.R_TI_EXTRA, 'node_modules/a/')])
        self.assertIn('cannot list', rep.findings[0][2])
        rep = gate.Report()
        gate._walk_nm(str(scratch(self) / 'missing'), '', {}, rep)
        self.assertEqual([f[1] for f in rep.findings], ['node_modules'])

    def tree_of_scoped_packages(self):
        top = scratch(self)
        scope = top / 'node_modules' / '@s'
        (scope / 'pkg' / 'node_modules' / 'dep').mkdir(parents=True)
        (scope / 'plain').write_text('not a directory')
        (scope / 'link').symlink_to(scope / 'pkg')
        (scope / '.hidden').mkdir()
        return top

    def test_stray_entries_of_a_scope_directory_are_findings_and_a_package_in_it_is_found(self):
        rep = gate.Report()
        found = gate.walk_installed(str(self.tree_of_scoped_packages()), rep)
        self.assertEqual(sorted(found), ['node_modules/@s/pkg', 'node_modules/@s/pkg/node_modules/dep'])
        self.assertEqual(sorted((f[0], f[1]) for f in rep.findings), sorted([
            (gate.R_TI_EXTRA, 'node_modules/@s/plain'), (gate.R_TI_SPECIAL, 'node_modules/@s/link'), (gate.R_TI_EXTRA, 'node_modules/@s/.hidden')]))

    def test_a_node_modules_inside_a_package_that_is_not_a_directory_is_a_finding(self):
        top = scratch(self)
        (top / 'node_modules' / 'file-case').mkdir(parents=True)
        (top / 'node_modules' / 'file-case' / 'node_modules').write_text('a file where a directory belongs')
        (top / 'node_modules' / 'link-case').mkdir()
        (top / 'node_modules' / 'link-case' / 'node_modules').symlink_to(top / 'node_modules' / 'file-case')
        rep = gate.Report()
        found = gate.walk_installed(str(top), rep)
        self.assertEqual(sorted(found), ['node_modules/file-case', 'node_modules/link-case'])
        self.assertEqual(sorted((f[0], f[1], f[2]) for f in rep.findings), [
            (gate.R_TI_SPECIAL, 'node_modules/file-case/node_modules', 'not a directory'),
            (gate.R_TI_SPECIAL, 'node_modules/link-case/node_modules', 'not a directory')])

    def test_a_scoped_package_with_its_own_node_modules_is_walked(self):
        top = scratch(self)
        (top / 'node_modules' / '@s' / 'pkg' / 'node_modules' / 'inner').mkdir(parents=True)
        rep = gate.Report()
        found = gate.walk_installed(str(top), rep)
        self.assertEqual(rep.findings, [])
        self.assertIn('node_modules/@s/pkg/node_modules/inner', found)

    def test_a_manifest_that_is_not_an_object_is_a_version_finding(self):
        top = scratch(self)
        (top / 'package.json').write_text('["x"]')
        rep = gate.Report()
        gate._check_installed_package(str(top), 'node_modules/x', {'version': '1.0.0'}, str(top), rep)
        self.assertEqual(rep.findings, [(gate.R_TI_VERSION, 'node_modules/x', 'package.json is not an object')])


class RestrictedYaml(unittest.TestCase):
    def parse(self, text):
        return gate._Yaml(text).parse()

    def test_a_document_start_marker_is_skipped(self):
        self.assertEqual(self.parse('---\na: 1\n'), {'a': 1})
        self.assertEqual(self.parse('a: 1\n'), {'a': 1})

    def test_a_block_is_read_only_at_the_indent_of_its_first_line(self):
        reader = gate._Yaml('a: 1\n')
        with self.assertRaisesRegex(gate.YamlError, 'bad indentation near line 1'):
            reader._block(4)

    def test_a_sequence_item_that_is_indented_deeper_than_the_dash_is_refused(self):
        with self.assertRaisesRegex(gate.YamlError, 'bad indentation at line 2'):
            self.parse('- a\n  - b\n')

    def test_a_lone_dash_holds_the_block_below_it_or_nothing(self):
        self.assertEqual(self.parse('-\n  a: 1\n- b\n'), [{'a': 1}, 'b'])
        self.assertEqual(self.parse('-\n- y\n'), [None, 'y'])
        self.assertEqual(self.parse('-\n  - x\n'), [['x']])

    def test_a_quoted_key_must_be_followed_by_a_colon_and_a_space(self):
        reader = gate._Yaml('x')
        self.assertIsNone(reader._split_key('"key":value'))
        self.assertEqual(reader._split_key('"key": value'), ('key', 'value'))
        self.assertEqual(reader._split_key('"key":'), ('key', ''))

    def test_a_sequence_after_a_mapping_at_the_same_indent_is_not_part_of_the_mapping(self):
        with self.assertRaisesRegex(gate.YamlError, 'unexpected content at line 2'):
            self.parse('a: 1\n- b\n')

    def test_a_key_without_a_value_takes_the_sequence_at_its_own_indent(self):
        self.assertEqual(self.parse('a:\n- x\n- y\nb: 1\n'), {'a': ['x', 'y'], 'b': 1})
        self.assertEqual(self.parse('a:\nb: 1\n'), {'a': None, 'b': 1})


class GithubLookups(unittest.TestCase):
    def serve(self, status):
        class Handler(http.server.BaseHTTPRequestHandler):
            seen = []

            def do_GET(self):
                Handler.seen.append(self.headers.get('Authorization'))
                body = b'{"object": {"type": "commit", "sha": "x"}}' if status == 200 else b''
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return 'http://127.0.0.1:%d/ref' % server.server_address[1], Handler.seen

    def test_a_lookup_without_a_token_sends_no_credential(self):
        url, seen = self.serve(200)
        self.assertEqual(gate.fetch_json(url), {'object': {'type': 'commit', 'sha': 'x'}})
        self.assertEqual(seen, [None])

    def test_an_answer_that_is_not_200_cannot_be_checked(self):
        url, _ = self.serve(204)
        with self.assertRaisesRegex(gate.CannotCheck, 'GitHub API answered 204'):
            gate.fetch_json(url)

    def test_a_tag_that_points_at_something_else_than_a_commit_or_a_tag_is_refused(self):
        with self.assertRaisesRegex(gate.CannotCheck, "tag resolves to an object of type 'tree'"):
            gate.tag_commit('o/r', 'v1', fetch=lambda url, token: {'object': {'type': 'tree', 'sha': OID}})

    def test_a_chain_of_tags_is_followed_five_deep_and_no_further(self):
        calls = []

        def fetch(url, token):
            calls.append(url)
            return {'object': {'type': 'tag', 'sha': OID}}
        with self.assertRaisesRegex(gate.CannotCheck, 'tag chain too long'):
            gate.tag_commit('o/r', 'v1', fetch=fetch)
        self.assertEqual(len(calls), 6)

    def test_one_tag_is_looked_up_once_however_many_pins_name_it(self):
        calls = []

        def fetch(url, token):
            calls.append(url)
            return {'object': {'type': 'commit', 'sha': OID}}
        rep = gate.Report()
        gate.check_pin_tags([('o/r', OID, 'v1'), ('o/r', OID, 'v1'), ('o/r', PRIVATE_OID, 'v1')], rep, fetch=fetch)
        self.assertEqual(len(calls), 1)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_WF_TAG])


class WorkflowShapes(unittest.TestCase):
    def test_keys_that_are_not_strings_are_not_strings_of_the_document(self):
        self.assertEqual(list(gate._strings({1: 'a', 'k': ['v', 2]})), ['a', 'k', 'v'])

    def test_a_workflow_that_is_not_a_mapping_is_a_parse_finding(self):
        rep = gate.Report()
        gate.workflow_structure(['x'], '- x\n', rep)
        self.assertEqual([(f[0], f[2]) for f in rep.findings], [(gate.R_WF_PARSE, 'top level is not a mapping')])
        rep = gate.Report()
        gate.trusted_workflow_structure(['x'], '- x\n', rep)
        self.assertEqual([(f[0], f[2]) for f in rep.findings], [(gate.R_WT_PARSE, 'top level is not a mapping')])

    def test_a_job_that_is_not_a_mapping_is_a_finding(self):
        rep = gate.Report()
        gate._job_shape_problems({'gate': 'text'}, rep, 'w.yml')
        self.assertEqual(rep.findings, [(gate.R_WF_JOBS, 'w.yml', "job 'gate' is not a mapping")])

    def test_a_scalar_job_of_another_workflow_is_ignored(self):
        def findings(jobs):
            head = gate.MemTree({'.github/workflows/other.yml': 'name: other\non: push\npermissions: {}\njobs:%s' % jobs})
            rep = gate.Report()
            gate._spoof_workflow(head, head.get('.github/workflows/other.yml'), rep)
            return rep.findings
        self.assertEqual(findings('\n  a: 5\n'), findings(' {}\n'))

    def test_docker_flags_without_an_image_leave_the_image_unset(self):
        inv = {'bool': set(), 'flags': {}, 'bad': [], 'image': None, 'command': []}
        gate._docker_run_flags(['--rm', '--memory', '4g'], inv)
        self.assertIsNone(inv['image'])
        self.assertEqual((inv['bool'], inv['flags']), ({'--rm'}, {'--memory': ['4g']}))

    def test_a_docker_line_that_cannot_be_split_is_unparsable_and_words_before_docker_are_bad(self):
        self.assertEqual(gate.parse_docker("docker run 'unterminated")['bad'], ['unparsable'])
        self.assertIn('unexpected words before docker', gate.parse_docker('sudo docker run --rm img')['bad'])
        self.assertNotIn('unexpected words before docker', gate.parse_docker('timeout --signal=KILL 600 docker run --rm img')['bad'])

    def test_a_template_that_is_not_a_bounded_regular_file_is_refused_and_a_missing_one_is_none(self):
        top = scratch(self)
        with self.assertRaisesRegex(gate.CannotCheck, 'not a bounded regular file'):
            gate.read_template(str(top))
        self.assertIsNone(gate.read_template(str(top / 'missing')))
        (top / 'big').write_text('x' * 20)
        with mock.patch.object(gate, 'MAX_BLOB', 10):
            with self.assertRaisesRegex(gate.CannotCheck, 'not a bounded regular file'):
                gate.read_template(str(top / 'big'))


class SvelteDocsRunner(unittest.TestCase):
    def tree(self):
        return gate.MemTree({gate.SVELTE_DOCS_DIR + '/manifest.json': '{}'})

    def run_with(self, module=None, error=None):
        loader = mock.Mock(side_effect=error) if error else mock.Mock(return_value=module)
        rep = gate.Report()
        with mock.patch.object(gate, 'load_svelte_docs', loader):
            gate.run_svelte_docs(self.tree(), rep, str(ROOT), 'HEAD', '2026-01-01')
        return rep

    def test_a_module_that_cannot_be_imported_cannot_be_checked(self):
        for error in (ImportError('no module'), OSError('unreadable'), SyntaxError('bad')):
            with self.assertRaisesRegex(gate.CannotCheck, 'svelte_docs is not importable'):
                self.run_with(error=error)

    def test_a_refusal_of_the_check_itself_passes_through_unchanged(self):
        def gate_check(*args, **kwargs):
            raise gate.CannotCheck('the lock is unreadable')
        with self.assertRaisesRegex(gate.CannotCheck, '^the lock is unreadable$'):
            self.run_with(types.SimpleNamespace(gate_check=gate_check))

    def test_any_other_error_of_the_check_is_named_by_type_and_a_cut_message(self):
        def gate_check(*args, **kwargs):
            raise KeyError('x' * 300)
        with self.assertRaises(gate.CannotCheck) as caught:
            self.run_with(types.SimpleNamespace(gate_check=gate_check))
        self.assertTrue(str(caught.exception).startswith('svelte_docs.gate_check failed: KeyError: '))
        self.assertLess(len(str(caught.exception)), 160)

    def test_a_check_with_no_signature_gets_no_extra_arguments(self):
        extra, reviewed = gate._svelte_gate_arguments(types.SimpleNamespace(gate_check=5), 'base')
        self.assertEqual((extra, reviewed), ({}, []))

    def test_a_check_gets_the_extra_arguments_it_declares(self):
        def gate_check(root, tree=None, rev=None, today=None, notices=None, base_rev=None, reviewed=None):
            return []
        extra, reviewed = gate._svelte_gate_arguments(types.SimpleNamespace(gate_check=gate_check), 'base')
        self.assertEqual(extra, {'base_rev': 'base', 'reviewed': reviewed})


class SonarShapes(unittest.TestCase):
    def test_a_job_that_is_not_a_mapping_is_not_judged_for_its_steps(self):
        doc = {'on': gate.SONAR_ANALYSIS_ON, 'permissions': {}, 'jobs': {'scan': 'text'}}
        self.assertEqual(gate.sonar_analysis_problems(doc), [])

    def test_a_job_without_permissions_has_no_permission_problem(self):
        self.assertEqual(gate._sonar_read_permission_problems('scan', None), [])
        self.assertEqual(gate._sonar_read_permission_problems('scan', 'read-all'), [])
        self.assertEqual(len(gate._sonar_read_permission_problems('scan', {'contents': 'write'})), 1)

    def test_a_trigger_is_named_by_any_of_the_three_forms_and_by_nothing_else(self):
        self.assertEqual(gate._triggers('push'), ['push'])
        self.assertEqual(gate._triggers(['push', 3]), ['push', '3'])
        self.assertEqual(gate._triggers({'push': None}), ['push'])
        self.assertEqual(gate._triggers(5), [])


class PinnedCodeTables(unittest.TestCase):
    def test_a_head_gate_without_the_listing_table_is_one_row_that_says_so(self):
        source = 'SONAR_CODE_PINS = {}\nSONAR_RETRY_JOB_HASHES = (None, None)\n'
        base = gate.MemTree({gate.TOOLS_GATE_PY: 'x = 1\n'})
        head = gate.MemTree({gate.TOOLS_GATE_PY: source})
        rows = gate._pinned_code_changes(base, head)
        listing = [r for r in rows if r[0] == gate.TOOLS_GATE_PY and r[1] == 'the admitted listing of tools/ci']
        self.assertEqual([r[2] for r in listing], ['table'])
        self.assertIn('cannot be read from head\'s gate.py as one dict literal', listing[0][3])

    def test_the_names_a_from_import_brings_in(self):
        def names(text):
            return gate._import_from_names(gate.ast.parse(text).body[0])
        self.assertEqual(names('from tools import a, b'), [])
        self.assertEqual(names('from tools.ci import a'), ['a'])
        self.assertEqual(names('from tools.ci.x import a'), ['x'])
        self.assertEqual(names('from . import a'), ['a'])
        self.assertEqual(names('from .x import a'), ['x'])
        self.assertEqual(names('from os.path import a'), ['os'])

    def test_a_file_that_the_listing_names_but_the_tree_cannot_find_is_skipped_without_a_problem(self):
        class Lying(gate.MemTree):
            def get(self, path):
                return None if path == gate.TOOLS_CI_PREFIX + 'b.py' else super().get(path)
        tree = Lying({gate.SONAR_CODE_ENTRY: 'import b\n', gate.TOOLS_CI_PREFIX + 'b.py': 'x = 1\n'})
        self.assertEqual(gate.sonar_code_closure(tree), ({gate.SONAR_CODE_ENTRY}, set(), []))

    def test_a_closure_that_cannot_be_analysed_cannot_be_tabled_or_formatted(self):
        with self.assertRaisesRegex(gate.CannotCheck, 'is not a regular file'):
            gate.sonar_code_table(gate.MemTree({}))
        with self.assertRaisesRegex(gate.CannotCheck, 'is not a regular file in the tree'):
            gate.format_retry_hashes(gate.MemTree({}))

    def test_a_file_of_the_closure_that_does_not_parse_names_no_imports(self):
        broken = gate.MemTree({gate.SONAR_CODE_ENTRY: 'def (\n'})
        self.assertEqual(gate.sonar_imported_names(broken), set())
        fine = gate.MemTree({gate.SONAR_CODE_ENTRY: 'import json.tool\nfrom os import path\nfrom . import x\n'})
        self.assertEqual(gate.sonar_imported_names(fine), {'json', 'os'})

    def test_tables_that_are_not_one_literal_are_not_read(self):
        for bad in (b'def (', b'X = 1\n', b'SONAR_CODE_PINS = {}\nSONAR_CODE_PINS = {}\n', b'SONAR_CODE_PINS = {k: 1}\n', b'SONAR_CODE_PINS = []\n'):
            self.assertIsNone(gate.read_pin_table(bad), bad)
        self.assertEqual(gate.read_pin_table(b'SONAR_CODE_PINS = {"a": 1}\n'), {'a': 1})
        for bad in (b'def (', b'X = 1\n', b'SONAR_RETRY_JOB_HASHES = (a, None)\n'):
            self.assertIsNone(gate.read_retry_hashes(bad), bad)
        self.assertEqual(gate.read_retry_hashes(b'SONAR_RETRY_JOB_HASHES = ("x", None)\n'), ('x', None))


class LockReviewPolicies(unittest.TestCase):
    def test_a_policy_that_is_not_an_object_widens_nothing(self):
        self.assertEqual(gate.policy_widening([], {'licences': ['MIT']}), [])
        self.assertEqual(gate.policy_widening({'licences': []}, 'text'), [])
        self.assertEqual(gate.policy_widening({'licences': []}, {'licences': ['MIT']}), [('licence', "licences added: 'MIT'")])

    def policy_trees(self, base, head):
        def tree(text):
            return gate.MemTree({gate.POLICY_PATH: text} if text is not None else {})
        return tree(base), tree(head)

    def test_a_policy_that_is_not_strict_json_is_false_and_an_absent_one_is_none(self):
        self.assertEqual(gate.policy_inputs(*self.policy_trees('{"a": 1, "a": 2}', None)), (False, None))
        self.assertEqual(gate.policy_inputs(*self.policy_trees('{}', '{"a": 1}')), ({}, {'a': 1}))

    def test_a_policy_that_is_not_strict_json_is_one_finding_of_the_widening_rule(self):
        rep = gate.Report()
        gate.policy_changed(*self.policy_trees('{}', 'not json'), rep)
        self.assertEqual(rep.findings, [(gate.R_PC_WIDEN, gate.POLICY_PATH, 'a review policy is not strict JSON')])
        rep = gate.Report()
        gate.policy_changed(*self.policy_trees('{}', None), rep)
        self.assertEqual(rep.findings, [])

    def test_a_widening_that_is_not_a_licence_is_a_finding_only_when_the_lock_changes_with_it(self):
        widening = [('licence', 'licences added'), ('key', 'a registry key is new')]
        rep = gate.Report()
        gate._widening_findings(rep, widening, True)
        self.assertEqual([f[2][:14] for f in rep.findings], ['licences added'])
        rep = gate.Report()
        gate._widening_findings(rep, widening, False)
        self.assertEqual(len(rep.findings), 2)
        self.assertTrue(rep.findings[1][2].endswith('in a PR that also changes the lock, stamp or package.json'))

    def test_a_policy_pair_that_cannot_be_read_as_json_counts_as_widening_with_the_lock(self):
        top = scratch(self)
        (top / 'base.json').write_text('{}')
        (top / 'head.json').write_text('not json')
        rep = gate.Report()
        gate._policy_widening_report(rep, str(top / 'base.json'), str(top / 'head.json'), True)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_LR_WIDEN])
        self.assertEqual(rep.notices, [])
        rep = gate.Report()
        gate._policy_widening_report(rep, str(top / 'missing.json'), str(top / 'head.json'), True)
        self.assertEqual([f[0] for f in rep.findings], [gate.R_LR_WIDEN])

    def test_main_lock_review_that_cannot_run_cannot_be_checked(self):
        top = scratch(self)
        with self.assertRaisesRegex(gate.CannotCheck, 'lock_review.py could not run'):
            gate._lock_review_program(gate.Report(), ['/usr/bin/python3', '-I', '-B', '/nonexistent/lock_review.py'], str(top / 'missing'))
