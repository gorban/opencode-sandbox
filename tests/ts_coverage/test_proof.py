"""Explicit offline regressions for the TypeScript standalone proof.

Set OC_TS_PROOF_TARBALLS to an already verified tarball directory to run the
static import fixtures with the pinned TypeScript parser as well.
"""

from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from email.message import Message
from hashlib import sha256, sha512
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import fetch
import run


LOAD = f'{run.LIB}/fixtures/load.ts'


def sample_report(inventory):
    rows = []
    for path, (lines, branches) in sorted(inventory.items()):
        first = min(lines)
        rows += ['TN:', f'SF:repo/{path}', f'FN:{first},exercise', 'FNF:1', 'FNH:1', 'FNDA:1,exercise']
        rows.extend(f'DA:{number},1' for number in sorted(lines))
        rows.extend((f'LF:{len(lines)}', f'LH:{len(lines)}'))
        rows.extend(f'BRDA:{line},{block},{branch},1' for line, block, branch in sorted(branches))
        rows.extend((f'BRF:{len(branches)}', f'BRH:{len(branches)}', 'end_of_record'))
    return ('\n'.join(rows) + '\n').encode('ascii')


def edit(raw, path, changes):
    start = raw.index(f'SF:repo/{path}\n'.encode())
    end = raw.index(b'end_of_record\n', start)
    record = raw[start:end]
    for before, after in changes:
        assert record.count(before) == 1
        record = record.replace(before, after)
    return raw[:start] + record + raw[end:]


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = run.native_inventory()
        cls.bounds = {name: len((run.ROOT / name).read_bytes().splitlines()) for name in cls.inventory}
        cls.raw = sample_report(cls.inventory)

    def parse(self, raw=None, *, declining=False):
        return run.parse_lcov(self.raw if raw is None else raw, self.inventory, self.bounds, declining=declining)

    def test_exact_native_inventory_and_frame(self):
        framed = run.FRAME + str(len(self.raw)).encode() + b'\n' + self.raw
        self.assertEqual(run.framed_report(0, framed, b''), self.raw)
        report = self.parse()
        self.assertEqual(len(report), 22)
        self.assertEqual(sum(len(record[0]) for record in self.inventory.values()), 2128)
        self.assertEqual({name for name, rows in report.items() if not any(row[2] for row in rows)}, run.BRANCHLESS)
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(run.summarize(report, False), 0)
        self.assertIn('2139/2139 lines, 1725/1725 branches', output.getvalue())

    def test_bad_framing_rejects_before_parser(self):
        good = run.FRAME + b'1\nx'
        for status, output, err in ((1, good, b''), (0, good, b'log'), (0, good + b'x', b''),
                                     (0, b'x' + good, b''), (0, run.FRAME + b'01\nx', b''),
                                     (0, run.FRAME + b'131073\nx', b''), (0, run.FRAME + b'1', b'')):
            with self.subTest(status=status, output=output, err=err), self.assertRaises(ValueError):
                run.framed_report(status, output, err)

    def test_preserve_missed_branch_only_line(self):
        for miss in (b'-', b'0'):
            with self.subTest(miss=miss):
                modified = edit(self.raw, LOAD, [(b'BRDA:18,0,0,1\n', b'BRDA:18,0,0,' + miss + b'\n'),
                                                  (b'BRH:21\n', b'BRH:20\n')])
                report = self.parse(modified)
                self.assertIn((18, False, 1, 0), report[LOAD])
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(run.summarize(report, False), 3)
                self.assertIn('2138/2139 lines, 1724/1725 branches', output.getvalue())
        self.assertEqual(run.coverage_rows({}, {(18, 0, 0): 0, (18, 0, 1): 1}), [(18, True, 2, 1)])

    def test_reject_positive_branch_with_missed_da(self):
        with self.assertRaisesRegex(ValueError, 'positive branch hits'):
            run.coverage_rows({18: 0}, {(18, 0, 0): 1})
        modified = edit(self.raw, LOAD, [(b'LF:33\n', b'DA:18,0\nLF:34\n')])
        with self.assertRaises(ValueError):
            self.parse(modified)

    def test_declining_control_requires_exact_native_edges(self):
        modified = edit(self.raw, LOAD, [(b'DA:50,1\n', b'DA:50,0\n'), (b'DA:55,1\n', b'DA:55,0\n'),
                                          (b'LH:33\n', b'LH:31\n'), (b'BRH:21\n', b'BRH:19\n'),
                                          (b'BRDA:49,3,0,1\n', b'BRDA:49,3,0,-\n'),
                                          (b'BRDA:54,4,0,1\n', b'BRDA:54,4,0,-\n')])
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(run.summarize(self.parse(modified, declining=True), True), 3)
        self.assertIn('2137/2139 lines, 1723/1725 branches', output.getvalue())
        swapped = edit(modified, LOAD, [(b'BRDA:49,3,0,-\n', b'BRDA:49,3,0,1\n'),
                                         (b'BRDA:49,3,1,1\n', b'BRDA:49,3,1,-\n')])
        with self.assertRaisesRegex(ValueError, 'exact reviewed native branch keys'):
            self.parse(swapped, declining=True)

    def test_summary_and_duplicate_fields_are_refused(self):
        changes = ((b'FNF:1\n', b'FNF:2\n'), (b'FNH:1\n', b'FNH:0\n'),
                   (b'FNDA:1,exercise\n', b'FNDA:1,missing\n'), (b'FNDA:1,exercise\n', b'FNDA:1,exercise\n' * 2),
                   (b'LF:33\n', b'LF:32\n'), (b'LH:33\n', b'LH:32\n'),
                   (b'DA:50,1\n', b'DA:50,1\n' * 2), (b'BRF:21\n', b'BRF:23\n'),
                   (b'BRH:21\n', b'BRH:22\n'), (b'BRDA:49,3,0,1\n', b'BRDA:49,3,0,1\n' * 2),
                   (b'BRDA:49,3,0,1\n', b'BRDA:49,3,0,9223372036854775808\n'),
                   (b'DA:50,1\n', b'DA:5000,1\n'))
        for before, after in changes:
            with self.subTest(after=after), self.assertRaises(ValueError):
                self.parse(edit(self.raw, LOAD, [(before, after)]))

    def test_valid_summaries_cannot_hide_changed_identities(self):
        for changes in ([(b'DA:50,1\n', b''), (b'LF:33\n', b'LF:32\n'), (b'LH:33\n', b'LH:32\n')],
                        [(b'BRDA:49,3,0,1\n', b''), (b'BRF:21\n', b'BRF:20\n'), (b'BRH:21\n', b'BRH:20\n')],
                        [(b'BRDA:49,3,0,1\n', b'BRDA:49,3,3,1\n')]):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, 'reviewed native identity'):
                self.parse(edit(self.raw, LOAD, changes))

    def test_a_branchless_source_cannot_invent_a_denominator(self):
        target = f'{run.LIB}/contract/ucs2length.ts'
        line = min(self.inventory[target][0])
        raw = edit(self.raw, target, [(b'BRF:0\nBRH:0\n', f'BRDA:{line},0,0,1\nBRF:1\nBRH:1\n'.encode())])
        with self.assertRaisesRegex(ValueError, 'reviewed native identity'):
            self.parse(raw)

    def test_path_tags_and_byte_limits(self):
        for raw in (self.raw + self.raw, self.raw + b'extra\n', self.raw[:-1],
                    self.raw.replace(b'SF:repo/', b'SF:repo/../', 1),
                    self.raw.replace(b'SF:repo/', b'SF:/work/repo/', 1),
                    self.raw.replace(b'FNDA:', b'CUST:', 1), self.raw.replace(b'TN:', b'TN:\x00', 1),
                    self.raw.replace(b'TN:', b'TN:' + b'x' * 512, 1),
                    self.raw + b'x\n' * 8192, self.raw + b'x' * run.LCOV_LIMIT + b'\n'):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                self.parse(raw)


GUARD_CONTROL = r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { checkImports } = require(process.argv[1]);
const actualCompiler = process.argv[2] ? require(process.argv[2]) : null;
const root = '/work/repo/apps/dashboard/src/lib';
const file = root + '/contract/current.ts';

function compilerFixture(source, node) {
  const predicate = (kind) => (value) => value.kind === kind;
  return {
    ScriptTarget: { Latest: 'latest' }, ScriptKind: { TS: 'ts' }, SyntaxKind: { ImportKeyword: 'import-keyword' },
    createSourceFile(name, text) {
      assert.equal(name, file);
      assert.equal(text, source);
      return { kind: 'unit', parseDiagnostics: [], children: [node] };
    },
    isImportDeclaration: predicate('import'), isExportDeclaration: predicate('export'),
    isExternalModuleReference: predicate('external'), isImportTypeNode: predicate('import-type'),
    isLiteralTypeNode: predicate('literal-type'), isCallExpression: predicate('call'),
    isIdentifier: predicate('identifier'), isStringLiteralLike: predicate('string'),
    isMetaProperty: predicate('meta'), isPropertyAccessExpression: predicate('dot'),
    skipOuterExpressions(node) {
      while (node.kind === 'wrapper') node = node.expression;
      return node;
    },
    forEachChild(node, visit) { for (const item of node.children || []) visit(item); }
  };
}

function metaAccess(kind, name) {
  const meta = { kind: 'meta', keywordToken: 'import-keyword' };
  meta.parent = { kind, name: { text: name }, children: [meta] };
  return meta.parent;
}

function fixture(form, name) {
  const literal = { kind: 'string', text: name };
  const variable = { kind: 'identifier', text: 'target' };
  const value = JSON.stringify(name);
  const requireName = { kind: 'identifier', text: 'require' };
  const wrappedRequire = { kind: 'wrapper', expression: { kind: 'wrapper', expression: requireName } };
  switch (form) {
    case 'import': return [`import ${value};`, { kind: 'import', moduleSpecifier: literal }];
    case 'escaped-import': return [`import ${value.replace('.spec', '\\u002espec')};`,
      { kind: 'import', moduleSpecifier: literal }];
    case 'export': return [`export * from ${value};`, { kind: 'export', moduleSpecifier: literal }];
    case 'equals': return [`import fixture = require(${value});`, { kind: 'external', expression: literal }];
    case 'type': return [`type Shape = import(${value}).Shape;`,
      { kind: 'import-type', argument: { kind: 'literal-type', literal } }];
    case 'import-literal': return [`void import(${value});`,
      { kind: 'call', expression: { kind: 'import-keyword' }, arguments: [literal] }];
    case 'import-dynamic': return ['void import(target);',
      { kind: 'call', expression: { kind: 'import-keyword' }, arguments: [variable] }];
    case 'require-dynamic': return ['void require(target);',
      { kind: 'call', expression: requireName, arguments: [variable] }];
    case 'wrapped-require': return [`void ((require))(${value});`,
      { kind: 'call', expression: wrappedRequire, arguments: [literal] }];
    case 'wrapped-dynamic-require': return ['void ((require as Function))(target);',
      { kind: 'call', expression: wrappedRequire, arguments: [variable] }];
    case 'meta-dot': return [`void import.meta.${name};`, metaAccess('dot', name)];
    case 'meta-call': {
      const access = metaAccess('dot', name);
      return [`void import.meta.${name}('./synthetic/*.ts');`,
        { kind: 'call', expression: access, children: [access] }];
    }
    case 'meta-bracket': return [`void import.meta[${value}];`, metaAccess('bracket', name)];
    case 'meta-bare': return ['const metadata = import.meta;', metaAccess('initializer', name)];
    default: throw Error('Unknown AST fixture');
  }
}

const rejected = /imports a test or excluded generator/;
const specifier = /Unsupported or ambiguous TypeScript module reference/;
const meta = /Only import.meta.url is supported/;
const dynamic = /Dynamic module reference/;
const cases = [
  ...['', '.ts', '.js', '.mts', '.mjs', '.cts', '.cjs', '.tsx', '.jsx', '.d.ts', '.fixture.ts']
    .map((suffix) => ['import', './load.spec' + suffix, rejected]),
  ['import', './load.SpEc.TsX', rejected],
  ['escaped-import', './load.spec.jsx', rejected],
  ['import', 'synthetic-spec-alias', rejected, root + '/fixtures/load.SPEC.jsx'],
  ...['?v=1', '?raw', '#frag'].map((suffix) => ['import', './load.spec.ts' + suffix, specifier]),
  ['import', 'file://' + root + '/fixtures/generate/tasks.mjs', specifier],
  ['import', 'https://example.invalid/synthetic.ts', specifier],
  ['import', 'data:text/plain,synthetic', specifier],
  ['import', 'node:fs?synthetic', specifier],
  ['import', root + '/fixtures/sub/../generate/tasks.mjs', specifier],
  ...['./unit.%73pec.ts', './unit%20test.mjs', './neutral/%67enerated.ts', './neutral\\file.ts',
    '/repo/synthetic.ts', '/@fs/work/repo/synthetic.ts', '/@id/synthetic', '', ' ./neutral.ts',
    './neutral.ts\n', './neu\u0000tral.ts', './neutral//file.ts'].map((name) => ['import', name, specifier]),
  ['import', '../fixtures/sub/../generate/tasks.mjs', rejected],
  ['import', 'synthetic-fixture-alias', rejected, root + '/fixtures/sub/../generate/main.ts'],
  ['equals', './load.spec', rejected],
  ['export', '../fixtures/generate/exported', rejected],
  ['type', './load.spec.ts', rejected],
  ['import-literal', './load.spec.mts', rejected],
  ['import-dynamic', null, dynamic],
  ['require-dynamic', null, dynamic],
  ['wrapped-require', './load.spec.ts', rejected],
  ['wrapped-dynamic-require', null, dynamic],
  ['wrapped-require', './generated/frozen'],
  ['meta-call', 'glob', meta],
  ['meta-call', 'globEager', meta],
  ['meta-bracket', 'glob', meta],
  ['meta-bare', null, meta],
  ['meta-dot', 'url'],
  ['import', 'node:fs'],
  ['import', 'node:fs/promises'],
  ['import', 'ajv/dist/2020.js'],
  ['import', '@scope/pkg/subpath'],
  ['import', './generated/frozen'],
  ['import', '../fixtures/load'],
  ['import', './load.specimen.ts'],
  ['import', './directory.spec/load.ts'],
  ['export', './generated/frozen'],
];

for (const [form, name, error, resolved] of cases) {
  const [source, ast] = fixture(form, name);
  const compiler = actualCompiler || compilerFixture(source, ast);
  const check = () => checkImports(compiler, file, source, () => resolved);
  const label = `${form} ${name}`;
  if (error) assert.throws(check, error, label);
  else assert.doesNotThrow(check, label);
}
process.stdout.write(String(cases.length));
'''


class StaticGuardTests(unittest.TestCase):
    def test_import_forms_are_checked_without_executing_source(self):
        node = shutil.which('node', path='/usr/bin:/usr/local/bin') or shutil.which('node')
        self.assertIsNotNone(node, 'The static guard unit test requires an installed Node executable')
        script = str(run.TOOLING / 'guard.cjs')
        command = [node, '-e', GUARD_CONTROL, script]
        result = subprocess.run(command, capture_output=True, check=True, timeout=15)
        self.assertEqual(result.stdout, b'59')
        self.assertFalse(result.stderr)
        provided = os.environ.get('OC_TS_PROOF_TARBALLS')
        if provided:
            # Exercise the same fixture strings with the native pinned parser when pre-staged
            # tarballs are supplied. Load only the reviewed compiler and never resolve a fixture import.
            pins = run.package_pins(run.lock_data())
            digest = pins[f'{run.ORIGIN}/typescript/-/typescript-5.9.3.tgz']
            tarball = run.bytes_at(Path(provided) / (digest.hex() + '.tgz'), run.TARBALL_LIMIT)
            self.assertEqual(sha512(tarball).digest(), digest)
            with tempfile.TemporaryDirectory() as temporary, tarfile.open(fileobj=BytesIO(tarball), mode='r:gz') as tar:
                compiler = Path(temporary) / 'typescript.js'
                with tar.extractfile('package/lib/typescript.js') as member:
                    module = member.read(run.TARBALL_LIMIT + 1)
                self.assertLessEqual(len(module), run.TARBALL_LIMIT)
                compiler.write_bytes(module)
                result = subprocess.run([*command, str(compiler)], capture_output=True, check=True, timeout=15)
                self.assertEqual(result.stdout, b'59')
                self.assertFalse(result.stderr)


class InputTests(unittest.TestCase):
    def test_trusted_lock_and_real_podman_required(self):
        self.assertEqual(len(run.package_pins(run.lock_data())), 58)
        with patch.dict(os.environ, {'OC_TEST_NO_PODMAN': '1'}), patch.object(run, 'measure') as measure, \
                redirect_stderr(StringIO()) as error:
            self.assertEqual(run.main(['--tree', 'x', '--tarballs', '/x', '--image-archive', '/x']), 2)
        self.assertIn('Real Podman is required', error.getvalue())
        measure.assert_not_called()

    def test_staging_refuses_symlinks_hardlinks_shadow_paths_and_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'original').write_bytes(b'test')
            (root / 'linked').symlink_to('original')
            with self.assertRaises(OSError):
                run.bytes_at(root / 'linked', 10)
            os.link(root / 'original', root / 'hardlink')
            with self.assertRaisesRegex(ValueError, 'single-link'):
                run.bytes_at(root / 'original', 10)
            (root / 'parent-link').symlink_to(root, target_is_directory=True)
            with self.assertRaises(OSError):
                run.bytes_at(root / 'parent-link/original', 10)
            with self.assertRaisesRegex(ValueError, 'Unexpected directory'):
                run.verify_stage(root, {})
        for path in ('repo/.npmrc', 'repo/../source.ts', 'repo/package.json', 'repo/vitest.config.ts',
                     'repo/tsconfig.build.json', 'repo/node_modules/hidden.ts'):
            self.assertFalse(run.safe_source_path(path))
        for pragma in ('// V8 IgNoRe Next', '/* c8\nignore */', '// istanbul ignore file', '// node:coverage ignore'):
            self.assertIsNotNone(run.PRAGMA.search(pragma))

    def test_spec_filename_marker_excludes_coverage_sources(self):
        root = f'{run.LIB}/contract'
        for filename in ('load.spec', 'load.spec.ts', 'load.spec.tsx', 'load.SPEC.jsx', 'load.SpEc.fixture.ts'):
            with self.subTest(filename=filename):
                self.assertFalse(run.measured_path(f'{root}/{filename}'))
        for filename in ('load.specimen.ts', 'directory.spec/load.ts'):
            with self.subTest(filename=filename):
                self.assertTrue(run.measured_path(f'{root}/{filename}'))

    def test_multiline_coverage_ignore_pragmas(self):
        for pragma in ('/* v8\n * ignore next */', '/* C8\r\n** IGNORE start */',
                       '/* istanbul\n * ignore file */'):
            with self.subTest(pragma=pragma):
                self.assertIsNotNone(run.PRAGMA.search(pragma))
        self.assertIsNone(run.PRAGMA.search('/* v8 instrumentation */'))

    def test_tree_requires_exact_commit_id_before_git(self):
        for value in ('HEAD', 'refs/heads/main', 'a' * 40 + '^', 'a' * 39, 'A' * 40, '--help'):
            with self.subTest(value=value), patch.object(run, 'capture') as invoke:
                with self.assertRaisesRegex(ValueError, 'exact full Git commit'):
                    run.source_entries(run.ROOT, value)
                invoke.assert_not_called()

    def test_git_uses_clean_environment_and_refuses_a_tree_object(self):
        injected = dict.fromkeys(('GIT_DIR', 'GIT_WORK_TREE', 'GIT_OBJECT_DIRECTORY',
                                  'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT'),
                                 '/ambient')
        with patch.dict(os.environ, injected), patch.object(run, 'capture', return_value=(0, b'tree\n', b'')) as invoke:
            with self.assertRaisesRegex(ValueError, 'exact full Git commit'):
                run.source_entries(run.ROOT, 'a' * 40)
        arguments, = invoke.call_args.args
        self.assertEqual(arguments, ['/usr/bin/git', '--literal-pathspecs', '-c', 'core.hooksPath=/dev/null',
                                     '-c', 'core.fsmonitor=false', 'cat-file', '-t', 'a' * 40])
        environment = invoke.call_args.kwargs['env']
        self.assertFalse(injected.keys() & environment.keys())
        self.assertEqual({key: environment[key] for key in ('GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL',
                         'GIT_NO_REPLACE_OBJECTS', 'GIT_TERMINAL_PROMPT')},
                         {'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                          'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0'})

    def test_source_entries_limit_and_admission(self):
        good = [('100644', 'blob', root if root.endswith('.md') else root + '/fixture.dat', 0)
                for root in run.SOURCE_ROOTS]
        prefix = run.SOURCE_ROOTS[0]
        cases = [
            (good + [('100644', 'blob', f'{prefix}/file-{i}.ts', 0) for i in range(315)], 'exceeded'),
            (good + [('100644', 'blob', f'{prefix}/large.ts', run.SOURCE_LIMIT + 1)], 'exceeded'),
            (good + [('100644', 'blob', f'{prefix}/large-{i}.ts', run.SOURCE_LIMIT) for i in range(7)], 'exceeded'),
            (good + [('100755', 'blob', f'{prefix}/executable.ts', 1)], 'Unexpected path or mode'),
            (good + [('120000', 'blob', f'{prefix}/symlink.ts', 1)], 'Unexpected path or mode'),
            (good + [('160000', 'commit', f'{prefix}/submodule', '-')], 'Unexpected path or mode'),
            (good + [good[0]], 'Unexpected path or mode'),
            (good + [('100644', 'blob', 'outside.ts', 1)], 'Unexpected path or mode'),
            (good[:-1], 'source root is missing'),
        ]
        for records, error in cases:
            with self.subTest(error=error, last=records[-1]):
                listing = ''.join(f'{mode} {kind} {"a" * 40} {size}\t{path}\0'
                                  for mode, kind, path, size in records).encode('ascii')
                with patch.object(run, 'git', side_effect=[b'commit\n', listing]), self.assertRaisesRegex(ValueError, error):
                    run.source_entries(run.ROOT, 'a' * 40)

    def test_stage_source_changes_only_exact_declining_spec(self):
        target = f'{run.LIB}/contract/synthetic.ts'
        spec = (run.ROOT / run.SKIP_SPEC).read_bytes()
        source = b'export const line = 1;\n'
        fixture = {target: ('a' * 40, len(source)), run.SKIP_SPEC: (run.SKIP_BLOB, len(spec))}
        fixture.update({f'{run.LIB}/fixtures/synthetic-{i}.spec.ts': ('b' * 40, 0) for i in range(25)})
        blobs = {'a' * 40: source, 'b' * 40: b'', run.SKIP_BLOB: spec}
        identities = {path: (size, sha256(blobs[blob]).hexdigest()) for path, (blob, size) in fixture.items()}
        decline_identity = (len(spec) + 5, run.SKIP_AFTER)
        positive = run.manifest_digest(identities)
        negative = run.manifest_digest(identities | {run.SKIP_SPEC: decline_identity})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inventory = {target: ({1}, set())}
            with (patch.object(run, 'git', side_effect=lambda *args, **_: blobs[args[-1]]),
                  patch.object(run, 'reviewed_source_digests', return_value={positive: negative})):
                with patch.object(run, 'source_entries', return_value=fixture):
                    pos_bytes, before = run.admit_source(run.ROOT, 'a' * 40, inventory, False)
                    neg_bytes, after = run.admit_source(run.ROOT, 'a' * 40, inventory, True)
                run.stage_source(root / 'positive', pos_bytes, before)
                run.stage_source(root / 'declining', neg_bytes, after)
                self.assertEqual(before[target]['lines'], 1)
                self.assertEqual({name for name in before if before[name] != after[name]}, {run.SKIP_SPEC})
                self.assertEqual(after[run.SKIP_SPEC]['sha256'], run.SKIP_AFTER)
                self.assertEqual(sha256((root / 'declining' / run.SKIP_SPEC).read_bytes()).hexdigest(), run.SKIP_AFTER)
                changed_blob = {**fixture, run.SKIP_SPEC: ('c' * 40, len(spec))}
                blobs['c' * 40] = spec
                with (patch.object(run, 'source_entries', return_value=changed_blob),
                      self.assertRaisesRegex(ValueError, 'reviewed TypeScript declining control')):
                    run.admit_source(run.ROOT, 'a' * 40, inventory, True)
                changed_specs = {name: fields for name, fields in fixture.items() if name != run.SKIP_SPEC}
                with (patch.object(run, 'source_entries', return_value=changed_specs),
                      self.assertRaisesRegex(ValueError, 'specification inventory')):
                    run.admit_source(run.ROOT, 'a' * 40, inventory, True)

    @staticmethod
    def source_fixture(contents):
        blobs = {sha256(path.encode()).hexdigest()[:40]: data for path, data in contents.items()}
        entries = {path: (sha256(path.encode()).hexdigest()[:40], len(data)) for path, data in contents.items()}
        identities = {path: (len(data), sha256(data).hexdigest()) for path, data in contents.items()}
        return entries, blobs, run.manifest_digest(identities)

    def test_unknown_source_snapshot_refuses_before_writes_or_container(self):
        prefix = f'{run.LIB}/fixtures'
        measured = f'{run.LIB}/contract/synthetic.ts'
        data = prefix + '/data.json'
        benign = {measured: b'export const mark = 1;\n', data: b'{"number":1}\n'}
        benign.update({f'{prefix}/case-{i}.spec.ts': b'' for i in range(25)})
        benign[run.SKIP_SPEC] = (run.ROOT / run.SKIP_SPEC).read_bytes()
        overlay = {path: b'// reviewed test identity\n' for path in run.JS_OVERLAY}
        baseline = benign | {path: b'// original test identity\n' for path in overlay}
        composed = baseline | overlay
        admitted = {self.source_fixture(baseline)[2]: 'baseline-decline',
                    self.source_fixture(composed)[2]: 'composed-decline'}
        fourth_change = {**composed, data: b'{"number":2}\n'}
        already_declined = {**baseline, run.SKIP_SPEC: baseline[run.SKIP_SPEC].replace(run.SKIP_TITLE, run.SKIP_REPLACEMENT)}
        missing = {path: blob for path, blob in baseline.items() if path != data}
        cases = {'added inert script': baseline | {prefix + '/new-helper.mjs': b'// inert\n'},
                 'same-length bytes': baseline | {data: b'{"number":2}\n'},
                 'renamed support': missing | {prefix + '/renamed.json': baseline[data]},
                 'removed support': missing, 'fourth changed path': fourth_change,
                 'already declined': already_declined}
        inventory = {measured: ({1}, set())}
        for label, contents in cases.items():
            entries, blobs, _ = self.source_fixture(contents)
            for declining in (False, True):
                with self.subTest(label=label, declining=declining), ExitStack() as stack:
                    stack.enter_context(patch.object(run, 'source_entries', return_value=entries))
                    stack.enter_context(patch.object(run, 'native_inventory', return_value=inventory))
                    stack.enter_context(patch.object(run, 'git', side_effect=lambda *args, **_: blobs[args[-1]]))
                    stack.enter_context(patch.object(run, 'reviewed_source_digests', return_value=admitted))
                    scratch = stack.enter_context(patch.object(run.tempfile, 'TemporaryDirectory'))
                    side_effects = [stack.enter_context(patch.object(run, name)) for name in
                                    ('write_file', 'stage_source', 'stage_inputs', 'stage_tarballs', 'stage_archive', 'run_container')]
                    with self.assertRaisesRegex(ValueError, 'does not match a reviewed TypeScript source snapshot'):
                        run.measure('a' * 40, Path('/not-read/tarballs'), Path('/not-read/image'), declining)
                    for action in (scratch, *side_effects):
                        action.assert_not_called()

    def test_decline_digest_is_bound_to_its_positive_projection(self):
        prefix = f'{run.LIB}/fixtures'
        measured = f'{run.LIB}/contract/synthetic.ts'
        source = {measured: b'export const mark = 1;\n', f'{prefix}/data.json': b'{}\n'}
        source.update({f'{prefix}/case-{i}.spec.ts': b'' for i in range(25)})
        source[run.SKIP_SPEC] = (run.ROOT / run.SKIP_SPEC).read_bytes()
        entries, blobs, positive = self.source_fixture(source)
        switched = source[run.SKIP_SPEC].replace(run.SKIP_TITLE, run.SKIP_REPLACEMENT)
        real_decline = self.source_fixture(source | {run.SKIP_SPEC: switched})[2]
        blobs[run.SKIP_BLOB] = blobs[entries[run.SKIP_SPEC][0]]
        entries[run.SKIP_SPEC] = run.SKIP_BLOB, len(source[run.SKIP_SPEC])
        inventory = {measured: ({1}, set())}
        with (patch.object(run, 'source_entries', return_value=entries),
              patch.object(run, 'git', side_effect=lambda *args, **_: blobs[args[-1]]),
              patch.object(run, 'reviewed_source_digests',
                           return_value={positive: run.JS_SNAPSHOT[1], run.JS_SNAPSHOT[0]: real_decline})):
            before, _ = run.admit_source(run.ROOT, 'a' * 40, inventory, False)
            identical, _ = run.admit_source(run.ROOT, 'b' * 40, inventory, False)
            self.assertEqual(before, identical)
            with self.assertRaisesRegex(ValueError, 'Declining source does not match its reviewed snapshot'):
                run.admit_source(run.ROOT, 'a' * 40, inventory, True)

    def test_reviewed_manifest_rejects_file_tampering_and_invalid_overlay(self):
        self.assertEqual(run.reviewed_source_digests(), dict((run.MAIN_SNAPSHOT, run.JS_SNAPSHOT)))
        raw = (run.TOOLING / 'reviewed-sources.json').read_bytes()
        with patch.object(run, 'bytes_at', return_value=raw + b'\n'):
            with self.assertRaisesRegex(ValueError, 'Unexpected reviewed TypeScript source manifest'):
                run.reviewed_source_digests()
        invalid_paths = (f'{run.LIB}/fixtures/other.mjs', run.SKIP_SPEC, f'{run.LIB}/contract/arming.ts')
        for path in invalid_paths:
            with self.subTest(path=path):
                document = json.loads(raw)
                document['js_overlay'][0][0] = path
                document['js_overlay'].sort()
                modified = json.dumps(document).encode()
                with (patch.object(run, 'bytes_at', return_value=modified),
                      patch.object(run, 'REVIEWED_SOURCES_SHA', sha256(modified).hexdigest()),
                      self.assertRaisesRegex(ValueError, 'Unexpected reviewed JavaScript overlay')):
                    run.reviewed_source_digests()

    def test_staging_checks_exact_hashes_names_optional_manifest_and_size(self):
        data = b'pin'
        digest = sha512(data).digest()
        pins = {run.ORIGIN + '/demo/-/demo-1.0.0.tgz': digest}
        name = digest.hex() + '.tgz'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            src = root / 'in'
            src.mkdir()
            (src / 'selected.json').write_text(json.dumps(run.pin_manifest(pins)))
            with self.assertRaisesRegex(ValueError, 'Missing reviewed'):
                run.stage_tarballs(src, root / 'missing', pins)
            (src / name).write_bytes(data)
            run.stage_tarballs(src, root / 'good', pins)
            self.assertEqual((root / 'good' / name).read_bytes(), data)
            (src / 'other.tgz').write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'Unexpected staged'):
                run.stage_tarballs(src, root / 'extra', pins)
            (src / 'other.tgz').unlink()
            (src / name).write_bytes(b'pi')
            with self.assertRaisesRegex(ValueError, 'integrity mismatch'):
                run.stage_tarballs(src, root / 'altered', pins)
            with (src / name).open('wb') as oversized:
                oversized.truncate(run.TARBALL_LIMIT + 1)
            with self.assertRaisesRegex(ValueError, 'bounded'):
                run.stage_tarballs(src, root / 'oversized', pins)


class ContainerTests(unittest.TestCase):
    def test_log_byte_limit_refuses_successful_child_at_exact_overflow(self):
        child = ('import os, pathlib, sys; '
                 'sys.stdout.buffer.write(b"x" * int(sys.argv[1])); sys.stdout.buffer.flush(); '
                 'pathlib.Path(sys.argv[2]).write_text("exit 0"); os._exit(0)')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for size, expected in ((8_388_608, 0), (8_388_609, 1)):
                with self.subTest(size=size):
                    log, completed = root / f'log-{size}', root / f'child-{size}'
                    script = run.LOG_CAPTURE + '\ncapture_measurement "$@"\n'
                    status = subprocess.run(['/usr/bin/bash', '-c', script, 'proof-log', str(log),
                                             sys.executable, '-IB', '-c', child, str(size), str(completed)],
                                            capture_output=True, timeout=10, check=False)
                    self.assertEqual(completed.read_text(), 'exit 0')
                    self.assertEqual(log.stat().st_size, size)
                    self.assertEqual((status.returncode, status.stdout, status.stderr), (expected, b'', b''))

    def test_archive_image_refusals_stop_before_source_execution(self):
        pin = run.IMAGE_ID
        expected = {'Id': pin, 'Architecture': 'amd64', 'Os': 'linux', 'RepoTags': []}
        good_inventory = f'sha256:{pin}\n'.encode('ascii')
        cases = ((good_inventory, {**expected, 'Id': 'a' * 64}, 'reviewed Linux amd64 pin'),
                 (good_inventory, {**expected, 'RepoTags': ['localhost/fake:latest']}, 'repository tag'),
                 (good_inventory + b'a' * 64 + b'\n', expected, 'Unexpected image'),
                 (good_inventory + good_inventory, expected, 'Unexpected image'))
        for inventory, inspection, reason in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                store = Mock(env={'HOME': str(root / 'home'), 'XDG_CONFIG_HOME': str(root / 'config')})
                store.require.side_effect = [b'', inventory, json.dumps([inspection]).encode('ascii')]
                with (patch('sonar_sandbox.private_store', return_value=nullcontext(store)),
                      self.assertRaisesRegex(ValueError, reason)):
                    run.run_container(root, root / 'archive', root / 'inputs', root / 'tarballs', root / 'source', False)
                store.run.assert_not_called()


class TransportTests(unittest.TestCase):
    def test_fixed_https_origin_and_reject_redirects_without_followup(self):
        pins = run.package_pins(run.lock_data())
        url, digest = next(iter(pins.items()))
        for status, location in ((301, url), (302, 'https://elsewhere.invalid/download'), (307, url)):
            response = self.response(b'pin', status=status, extras=[('Location', location)])
            with self.subTest(status=status), patch.object(fetch, 'HTTPSConnection') as https:
                conn = https.return_value
                conn.getresponse.return_value.__enter__.return_value = response
                with self.assertRaisesRegex(ValueError, 'redirected'):
                    fetch.fetch_pin(url, digest)
                https.assert_called_once_with(run.HOST, port=443, timeout=12)
                conn.request.assert_called_once()
                conn.close.assert_called_once()
        for wrong in (url + '?query=yes', url.replace('://', '://user@'), url.replace(run.HOST, 'elsewhere.invalid'),
                      url.replace(run.HOST, run.HOST + ':443'), url.replace('/-/', '/%2e%2e/')):
            with self.subTest(url=wrong), patch.object(fetch, 'HTTPSConnection') as https:
                with self.assertRaises(ValueError):
                    fetch.fetch_pin(wrong, digest)
                https.assert_not_called()

    @staticmethod
    def response(data, *, status=200, length='3', kind='application/octet-stream', extras=()):
        headers = Message()
        for field, value in [('Content-Length', length), ('Content-Type', kind), *extras]:
            headers[field] = value
        return SimpleNamespace(status=status, headers=headers, fp=BytesIO(data))

    def test_http_shape_and_bounds(self):
        digest = sha512(b'pin').digest()
        self.assertEqual(fetch.checked_body(self.response(b'pin'), digest), b'pin')
        for response in (self.response(b'pi'), self.response(b'pin!'), self.response(b'bad'),
                         self.response(b'pin', kind='text/html'), self.response(b'pin', length='03'),
                         self.response(b'pin', length=str(run.TARBALL_LIMIT + 1)),
                         self.response(b'pin', extras=[('Content-Length', '3')]),
                         self.response(b'pin', extras=[('Transfer-Encoding', 'chunked')]),
                         self.response(b'pin', extras=[('Content-Encoding', 'gzip')])):
            with self.subTest(headers=response.headers), self.assertRaises(ValueError):
                fetch.checked_body(response, digest)

    def test_acquisition_worker_environment_and_cleanup(self):
        pins = {run.ORIGIN + '/demo/-/demo-1.0.0.tgz': sha512(b'known').digest()}
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'new'
            for result in ((2, b'', b''), (0, b'unexpected output', b'')):
                with (self.subTest(status=result[0]), patch.object(fetch, 'capture', return_value=result) as transport,
                      self.assertRaisesRegex(ValueError, 'Isolated npm tarball acquisition failed')):
                    fetch.acquire(output, pins)
                command, = transport.call_args.args
                self.assertEqual(command[:3], ['/usr/bin/python3', '-IB', str(Path(fetch.__file__).resolve())])
                self.assertEqual(transport.call_args.kwargs['env'], fetch.CLEAN_ENV)
                self.assertEqual(transport.call_args.kwargs['timeout'], 260)
                self.assertFalse(output.exists())
                self.assertFalse(Path(command[-1]).parent.exists())

    def test_acquisition_aggregate_limit_and_refusal_of_ambient_authority(self):
        pins = {'example-1': sha512(b'first').digest(), 'example-2': sha512(b'second').digest()}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (patch.dict(os.environ, {**fetch.CLEAN_ENV, 'NPM_TOKEN': 'local-sentinel'}, clear=True),
                  patch.object(fetch, 'fetch_pin') as remote, self.assertRaisesRegex(ValueError, 'token-free')):
                fetch.download_pins(root, pins)
            remote.assert_not_called()
            with (patch.dict(os.environ, fetch.CLEAN_ENV, clear=True),
                  patch.object(fetch, 'fetch_pin', side_effect=[b'first', b'second']),
                  patch.object(fetch, 'TARBALL_TOTAL', 10), self.assertRaisesRegex(ValueError, 'aggregate')):
                fetch.download_pins(root, pins)
            self.assertFalse((root / 'selected.json').exists())

    def test_publish_output_preserves_existing_path_and_rolls_back_new_partial_output(self):
        pins = {'first': sha512(b'first').digest(), 'second': sha512(b'second').digest()}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original, existing, new = (root / name for name in ('incoming', 'existing', 'new'))
            original.mkdir(mode=0o700)
            existing.mkdir(mode=0o700)
            (existing / 'keep').write_bytes(b'unchanged')
            for value, digest in pins.items():
                (original / (digest.hex() + '.tgz')).write_bytes(value.encode())
            (original / 'selected.json').write_text(json.dumps(run.pin_manifest(pins)))
            with self.assertRaises(FileExistsError):
                fetch.publish_output(original, existing, pins)
            self.assertEqual({path.name for path in existing.iterdir()}, {'keep'})
            self.assertEqual((existing / 'keep').read_bytes(), b'unchanged')
            actual_write = fetch.write_at
            second = pins['second'].hex() + '.tgz'

            def fail_second(directory, name, content):
                if name == second:
                    self.assertEqual(os.listdir(directory), [pins['first'].hex() + '.tgz'])
                    raise OSError('induced second write failure')
                actual_write(directory, name, content)

            original_contents = {path.name: path.read_bytes() for path in original.iterdir()}
            with (patch.object(fetch, 'write_at', side_effect=fail_second),
                  self.assertRaisesRegex(OSError, 'induced second write failure')):
                fetch.publish_output(original, new, pins)
            self.assertFalse(new.exists())
            self.assertEqual({path.name: path.read_bytes() for path in original.iterdir()}, original_contents)
            fetch.publish_output(original, new, pins)
            self.assertEqual({path.name: path.read_bytes() for path in new.iterdir()}, original_contents)

    def test_wrong_lock_fails_before_transport(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / run.HARNESS).mkdir(parents=True)
            for name, data in run.lock_data().items():
                (root / run.HARNESS / name).write_bytes(data + b'\n')
            with patch.object(fetch, 'lock_data', side_effect=lambda: run.lock_data(root)), \
                    patch.object(fetch, 'capture') as transport, redirect_stderr(StringIO()):
                self.assertEqual(fetch.main(['--output', str(root / 'output')]), 2)
            transport.assert_not_called()


if __name__ == '__main__':
    unittest.main()
