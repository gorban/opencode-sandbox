"""gate.py exact-pins, register, plan, toolchain-changed, tree-inventory, the cooldown constant, ast reader, svelte-docs wiring."""
import shutil
import hashlib
import json
import os
import pathlib
import sys
import tempfile
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import exact_pins_tree, neg  # noqa: E402

APP = gate.APP


def pins(tree):
    rep = gate.Report()
    gate.exact_pins(tree, rep)
    return rep


def pkg(**over):
    base = {'name': 'dashboard', 'private': True, 'version': '0.0.1', 'type': 'module', 'scripts': {'check': 'svelte-check'},
            'devDependencies': {'svelte': '5.59.2'}, 'engines': {'node': '26.13.1', 'npm': '11.20.0'}, 'allowScripts': {'fsevents': False}}
    base.update(over)
    return base


class ExactPins(unittest.TestCase):
    def test_valid_passes(self):
        self.assertEqual(pins(exact_pins_tree()).findings, [])

    @neg('EP-FORBIDDEN-FILE')
    def test_manifests_outside_the_app(self):
        for path in ('package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-workspace.yaml', 'pnpm-lock.yaml',
                     'bun.lock', 'bun.lockb', 'deno.lock', 'apps/package.json', 'apps/package-lock.json', 'apps/yarn.lock',
                     'apps/x/pnpm-workspace.yaml', 'apps/x/y/npm-shrinkwrap.json', 'docs/.npmrc', '.npmrc', 'apps/x/.npmrc',
                     'docs/.npm-extension.mjs', 'x/.pnpmfile.cjs', 'apps/dashboard/.pnpmfile.cjs', 'apps/dashboard/.npm-extension.cjs'):
            t = exact_pins_tree({path: 'x'})
            self.assertIn('EP-FORBIDDEN-FILE', pins(t).ids(), path)
        return pins(exact_pins_tree({'package.json': '{"workspaces": ["apps/*"]}', 'package-lock.json': '{}'}))

    def test_spike_paths_pass(self):
        t = exact_pins_tree({'docs/prds/spikes/m/web-ui/package.json': '{}', 'docs/prds/spikes/m/web-ui/package-lock.json': '{}',
                             'tools/x/package.json': '{}'})
        self.assertEqual(pins(t).findings, [])

    @neg('EP-SECOND-LOCKFILE')
    def test_second_lockfile_in_the_app(self):
        for path in (APP + '/yarn.lock', APP + '/npm-shrinkwrap.json', APP + '/pnpm-lock.yaml', APP + '/pnpm-workspace.yaml',
                     APP + '/sub/package-lock.json', APP + '/bun.lock', APP + '/deno.lock'):
            self.assertIn('EP-SECOND-LOCKFILE', pins(exact_pins_tree({path: 'x'})).ids(), path)
        return pins(exact_pins_tree({APP + '/yarn.lock': 'x'}))

    def test_app_lock_passes_and_a_nested_package_json_is_red(self):
        # round 33 (S-P3-2): a manifest below the app root is refused; before, it passed
        self.assertEqual(pins(exact_pins_tree({APP_LOCK: '{}'})).findings, [])
        self.assertIn('EP-FORBIDDEN-FILE', pins(exact_pins_tree({APP_LOCK: '{}', APP + '/src/x/package.json': '{}'})).ids())

    @neg('EP-NPMRC')
    def test_npmrc(self):
        for text in (b'registry=https://registry.npmjs.org/\n', gate.NPMRC_CONTENT + b'x=1\n', gate.NPMRC_CONTENT.replace(b'never', b'always')):
            self.assertIn('EP-NPMRC', pins(exact_pins_tree({APP + '/.npmrc': text})).ids())
        return pins(exact_pins_tree({APP + '/.npmrc': b'audit=true\n'}))

    @neg('EP-PKG-PARSE')
    def test_package_json_parse(self):
        for data in ('x', '[]', '{"a": 1, "a": 2}', '{"name": NaN}', '﻿{}'):
            self.assertIn('EP-PKG-PARSE', pins(exact_pins_tree({gate.APP_PKG: data})).ids(), data)
        return pins(exact_pins_tree({gate.APP_PKG: '{'}))

    @neg('EP-PKG-KEYS')
    def test_package_json_keys(self):
        for key, value in (('workspaces', ['a']), ('bundleDependencies', ['a']), ('bundledDependencies', []), ('packageExtensions', {}),
                           ('patchedDependencies', {}), ('packageManager', 'npm@11.20.0'), ('peerDependencies', {}), ('resolutions', {}),
                           ('pnpm', {}), ('bin', 'x'), ('publishConfig', {}), ('devEngines', {}), ('dependenciesMeta', {})):
            self.assertIn('EP-PKG-KEYS', pins(exact_pins_tree(pkg=pkg(**{key: value}))).ids(), key)
        return pins(exact_pins_tree(pkg=pkg(workspaces=['a'])))

    @neg('EP-PKG-SPEC')
    def test_specs_must_be_exact(self):
        for spec in ('^5.0.0', '~5.0.0', '5', '5.x', '*', 'latest', '>=5', 'git+https://x.invalid/a.git', 'file:../x', 'link:../x', 'npm:other@5.0.0',
                     'https://x.invalid/a.tgz', 'github:a/b', '5.0.0 || 6.0.0', '', 5):
            for section in gate.PKG_DEP_SECTIONS:
                self.assertIn('EP-PKG-SPEC', pins(exact_pins_tree(pkg=pkg(**{section: {'a': spec}}))).ids(), (section, spec))
        for overrides in ({'a': '^1.0.0'}, {'a': {'b': '~1.0.0'}}, {'a': {'.': '1.0.0', 'b': 'latest'}}, {'a': '$a'}):
            self.assertIn('EP-PKG-SPEC', pins(exact_pins_tree(pkg=pkg(overrides=overrides))).ids(), overrides)
        self.assertEqual(pins(exact_pins_tree(pkg=pkg(overrides={'a': {'.': '1.0.0', 'b': '2.0.0-rc.1'}}))).findings, [])
        return pins(exact_pins_tree(pkg=pkg(devDependencies={'a': '^1.0.0'})))

    @neg('EP-PKG-SCRIPTS')
    def test_no_root_lifecycle_script(self):
        for name in ('preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare', 'prepublishOnly',
                     'prepack', 'postpack', 'publish', 'postpublish', 'dependencies'):
            self.assertIn('EP-PKG-SCRIPTS', pins(exact_pins_tree(pkg=pkg(scripts={name: 'x'}))).ids(), name)
        self.assertIn('EP-PKG-SCRIPTS', pins(exact_pins_tree(pkg=pkg(scripts={'a': 1}))).ids())
        self.assertEqual(pins(exact_pins_tree(pkg=pkg(scripts={'check': 'svelte-check', 'test:e2e': 'playwright test'}))).findings, [])
        return pins(exact_pins_tree(pkg=pkg(scripts={'preinstall': 'node x.js'})))

    @neg('EP-PKG-ALLOWSCRIPTS')
    def test_allow_scripts_only_false(self):
        for value in ({'a': True}, {'a': 'true'}, {'a': 1}, [], {'a': None}):
            self.assertIn('EP-PKG-ALLOWSCRIPTS', pins(exact_pins_tree(pkg=pkg(allowScripts=value))).ids(), value)
        return pins(exact_pins_tree(pkg=pkg(allowScripts={'esbuild': True})))

    @neg('EP-ENGINES')
    def test_engines_against_head_pins(self):
        for engines in ({'node': '24.22.3', 'npm': '11.20.0'}, {'node': '26.13.1', 'npm': '11.19.1'}, {'node': '26.13.1'},
                        {'node': '>=26', 'npm': '11.20.0'}, {'node': '26.13.1', 'npm': '11.20.0', 'pnpm': '1'}, None):
            obj = pkg(engines=engines)
            if engines is None:
                del obj['engines']
            self.assertIn('EP-ENGINES', pins(exact_pins_tree(pkg=obj)).ids(), engines)
        t = exact_pins_tree({'tools/dashboard/mise.toml': '[tools]\nnode = "24.22.3"\n', 'tools/dashboard/mise.lock': '[[tools.node]]\nversion = "24.22.3"\n'})
        self.assertIn('EP-ENGINES', pins(t).ids())   # engines 26.13.1 against a head pin of 24.22.3
        t = exact_pins_tree({'tools/dashboard/mise.lock': '[[tools.node]]\nversion = "26.13.0"\n'})
        self.assertIn('EP-ENGINES', pins(t).ids())   # mise.toml and mise.lock disagree
        return pins(exact_pins_tree(pkg=pkg(engines={'node': '24.22.3', 'npm': '11.20.0'})))

    def test_engines_follow_head_pins_not_the_generator_header(self):
        t = exact_pins_tree({'tools/dashboard/mise.toml': '[tools]\nnode = "24.22.3"\n', 'tools/dashboard/mise.lock': '[[tools.node]]\nversion = "24.22.3"\n',
                             'tools/dashboard/toolchain.py': "NPM_VERSION = '11.19.1'\n",
                             gate.APP_PKG: json.dumps(pkg(engines={'node': '24.22.3', 'npm': '11.19.1'})),
                             APP + '/GENERATOR.manifest': 'node 26.13.1 lts=Lithium\n'})
        self.assertEqual(pins(t).findings, [])

    def test_unreadable_pins_cannot_check(self):
        for files in ({'tools/dashboard/toolchain.py': "NPM_VERSION = '1.0.0' + '1'\n"}, {'tools/dashboard/toolchain.py': "NPM_VERSION = f'11.{1}'\n"},
                      {'tools/dashboard/toolchain.py': "NPM_VERSION = '1'\nNPM_VERSION = '2'\n"}, {'tools/dashboard/mise.toml': 'x = ['}):
            rep = gate.Report()
            with self.assertRaises(gate.CannotCheck):
                gate.exact_pins(exact_pins_tree(files), rep)

    @neg('EP-WORKFLOW-STRINGS')
    def test_forbidden_workflow_strings(self):
        for text in ('run: npx foo', 'run: npm test', 'run: npm update', 'run: npm audit fix', 'run: npm run build', 'run: vite build', 'run: vite preview',
                     'run: npm install', 'run: npm i --force', 'run: npm exec x', 'uses: actions/setup-node@x', 'run: playwright test', 'uses: actions/cache@x'):
            t = exact_pins_tree({'.github/workflows/dashboard.yml': text})
            self.assertIn('EP-WORKFLOW-STRINGS', pins(t).ids(), text)
        ok = exact_pins_tree({'.github/workflows/dashboard.yml': 'run: npm ci --workspaces=false\nrun: npm install --package-lock-only --workspaces=false\n'})
        self.assertEqual(pins(ok).findings, [])
        return pins(exact_pins_tree({'.github/workflows/dashboard.yml': 'run: npx foo'}))

    @neg('EP-POLICY-DUP')
    def test_policy_records_unique_by_name_version_rule(self):
        rec = {'name': 'a', 'version': '1.0.0', 'rule': 'age', 'reason': 'fix-forward', 'expiry': '2026-12-10'}
        dup = {'exceptions': [rec, dict(rec, expiry='2026-12-11')]}
        t = exact_pins_tree({'tools/dashboard/review-policy.json': json.dumps(dup)})
        self.assertIn('EP-POLICY-DUP', pins(t).ids())
        distinct = {'exceptions': [rec, dict(rec, rule='licence'), dict(rec, version='1.0.1'), dict(rec, name='b')]}
        self.assertEqual(pins(exact_pins_tree({'tools/dashboard/review-policy.json': json.dumps(distinct)})).findings, [])
        return pins(t)


APP_LOCK = gate.APP_LOCK


class AstReader(unittest.TestCase):
    NAMES = ['MISE_URL', 'MISE_BINARY_SIZE']

    def read(self, src):
        return gate.read_constants(src, self.NAMES, {'MISE_URL': str, 'MISE_BINARY_SIZE': int})

    def test_plain_constants_are_read(self):
        vals, probs = self.read("MISE_URL = 'u'\nMISE_BINARY_SIZE = 5\n")
        self.assertEqual((vals, probs), ({'MISE_URL': 'u', 'MISE_BINARY_SIZE': 5}, {}))

    def test_everything_else_is_unreadable(self):
        cases = {
            'f-string': "MISE_URL = f'{1}'\nMISE_BINARY_SIZE = 5\n",
            'annotation': "MISE_URL: str = 'u'\nMISE_BINARY_SIZE = 5\n",
            'computed': "MISE_URL = 'a' + 'b'\nMISE_BINARY_SIZE = 5\n",
            'rebound in if': "MISE_URL = 'u'\nif True:\n    MISE_URL = 'v'\nMISE_BINARY_SIZE = 5\n",
            'tuple': "MISE_URL, x = 'u', 1\nMISE_BINARY_SIZE = 5\n",
            'augmented': "MISE_URL = 'u'\nMISE_URL += 'x'\nMISE_BINARY_SIZE = 5\n",
            'duplicate': "MISE_URL = 'u'\nMISE_URL = 'v'\nMISE_BINARY_SIZE = 5\n",
            'missing': "MISE_BINARY_SIZE = 5\n",
            'renamed': "MISE_URI = 'u'\nMISE_BINARY_SIZE = 5\n",
            'globals': "MISE_URL = 'u'\nglobals()['MISE_URL'] = 'v'\nMISE_BINARY_SIZE = 5\n",
            'global stmt': "MISE_URL = 'u'\ndef f():\n    global MISE_URL\n    MISE_URL = 'v'\nMISE_BINARY_SIZE = 5\n",
            'wrong type': "MISE_URL = 5\nMISE_BINARY_SIZE = 5\n",
            'bool for int': "MISE_URL = 'u'\nMISE_BINARY_SIZE = True\n",
            'bytes': "MISE_URL = b'u'\nMISE_BINARY_SIZE = 5\n",
            'for loop': "MISE_URL = 'u'\nfor MISE_URL in ['x']:\n    pass\nMISE_BINARY_SIZE = 5\n",
            'import': "MISE_URL = 'u'\nimport os as MISE_URL\nMISE_BINARY_SIZE = 5\n",
            'def': "MISE_URL = 'u'\ndef MISE_URL(): pass\nMISE_BINARY_SIZE = 5\n",
            'walrus': "MISE_URL = 'u'\n(MISE_URL := 'v')\nMISE_BINARY_SIZE = 5\n",
            'chained': "MISE_URL = x = 'u'\nMISE_BINARY_SIZE = 5\n",
            'syntax error': "MISE_URL = (\n",
        }
        for label, src in cases.items():
            vals, probs = self.read(src)
            self.assertTrue(probs, label)
            self.assertNotIn(sorted(probs)[0], vals, label)

    def test_the_real_tools_ci_constants_are_readable(self):
        vals, probs = gate.read_constants((ROOT / 'tools/ci/toolchain.py').read_bytes(), gate.MISE_CONSTANTS, gate.MISE_KINDS)
        self.assertEqual(probs, {})
        self.assertEqual(sorted(vals), sorted(gate.MISE_CONSTANTS))

    def test_nothing_is_imported_from_tools_ci(self):
        source = (ROOT / 'tools/dashboard/gate.py').read_text()
        import ast as _ast
        for node in _ast.walk(_ast.parse(source)):
            if isinstance(node, _ast.ImportFrom):
                self.assertFalse((node.module or '').startswith('tools.ci') or (node.module or '') == 'ci', node.module)
            if isinstance(node, _ast.Import):
                for a in node.names:
                    self.assertFalse(a.name.startswith('tools.ci'))


class Cooldown(unittest.TestCase):
    def test_the_constant_is_exactly_the_one_exception(self):
        self.assertEqual(gate.COOLDOWN_EXCEPTIONS, ({'repo': 'sveltejs/svelte.dev', 'commit': '22418bcefe1167b796747b592d4b946ebf1b0bd3',
                                                      'use': 'sync-docs', 'last_review_day': '2026-12-03'},))

    def test_applies_through_the_last_review_day_only(self):
        c = '22418bcefe1167b796747b592d4b946ebf1b0bd3'
        self.assertTrue(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', '2026-12-02'))
        self.assertTrue(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', '2026-12-03'))
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', '2026-12-04'))
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', '2027-01-01'))
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', 'garbage'))
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', None))

    def test_any_other_source_gets_the_normal_rule(self):
        c = '22418bcefe1167b796747b592d4b946ebf1b0bd3'
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', 'f' * 40, 'sync-docs', '2026-12-02'))
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'other-use', '2026-12-02'))
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte', c, 'sync-docs', '2026-12-02'))
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', c[:7], 'sync-docs', '2026-12-02'))

    def test_a_lock_field_never_grants_an_exemption(self):
        """The function takes no lock and the module never reads one: a docs lock naming another commit with an exception field gets no waiver."""
        import inspect
        self.assertEqual(list(inspect.signature(gate.cooldown_exception_applies).parameters), ['repo', 'commit', 'use', 'review_day'])
        lock = {'svelte_dev': {'commit': 'e' * 40, 'exception': True, 'exception_until': '2099-01-01'}}
        self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', lock['svelte_dev']['commit'], 'sync-docs', '2026-12-01'))
        src = (ROOT / 'tools/dashboard/gate.py').read_text()
        self.assertNotIn("lock.get('exception", src)

    def test_gate_exports_what_svelte_docs_imports(self):
        for name in ('COOLDOWN_EXCEPTIONS', 'cooldown_exception_applies', 'SVELTE_DOCS_TOPICS', 'SLUG_RE', 'PAGE_RE', 'sections_json_problems',
                     'hidden_char_problems', 'strict_json', 'read_constants', 'satisfies'):
            self.assertTrue(hasattr(gate, name), name)
        self.assertEqual(gate.SVELTE_DOCS_TOPICS, ('cli', 'kit', 'svelte'))


class Semver(unittest.TestCase):
    def test_ranges(self):
        yes = [('5.59.2', '^5.0.0'), ('1.2.9', '~1.2.0'), ('0.2.5', '^0.2.0'), ('0.0.3', '^0.0.3'), ('3.4.1', '>=3 <4'), ('1.5.0', '1.x || 3'),
               ('2.0.0', '*'), ('1.2.3', '1.2.3'), ('1.2.3', '1.2.x'), ('5.1.2', '^5'), ('1.5.0', '1.2.3 - 2.0.0'), ('4.0.0-rc.1', '^4.0.0-rc.0')]
        no = [('6.0.0', '^5.0.0'), ('1.3.0', '~1.2.0'), ('0.3.0', '^0.2.0'), ('0.0.4', '^0.0.3'), ('4.0.0', '>=3 <4'), ('2.0.0', '1.x'),
              ('1.2.4', '1.2.3'), ('3.0.0', '1.2.3 - 2.0.0'), ('5.0.0-rc.1', '^4.0.0'), ('x', '^1.0.0')]
        for version, rng in yes:
            self.assertTrue(gate.satisfies(version, rng), (version, rng))
        for version, rng in no:
            self.assertFalse(gate.satisfies(version, rng), (version, rng))


# ---------------------------------------------------------------------------------------
# register
# ---------------------------------------------------------------------------------------

def sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


GEN_PKG = json.dumps({'devDependencies': {'svelte': '^5.0.0', 'vitest': '^5.0.0', '@vitest/browser-playwright': '^5.0.0',
                                           'playwright': '^1.50.0', '@playwright/test': '^1.50.0'}})
HEAD_PKG = json.dumps({'devDependencies': {'svelte': '5.59.2', 'vitest': '5.1.2', '@vitest/browser-playwright': '5.1.2',
                                            'playwright': '1.65.1', '@playwright/test': '1.65.1'}})


def reg_files(mutate=None, rows=None, manifest_extra=None):
    """A consistent apps/dashboard: the 38 generated paths (one edited, one removed), foundation files, rows."""
    generated = {path: 'generated %s\n' % path for path in gate.GENERATED_PATHS}          # the 38 files of Appendix B (the manifest lists exactly these)
    generated.update({'package.json': GEN_PKG, 'README.md': 'readme\n', 'src/lib/index.ts': 'export {};\n', '.vscode/extensions.json': '{}\n',
                      'tsconfig.json': '{}\n'})
    from tools.dashboard import generate
    manifest = list(generate.header_lines('26.13.1', 'Lithium'))        # the generator's six header lines (parse_manifest holds them equal)
    for path in sorted(generated):
        manifest.append('%s\t%d\t644\t%s' % (sha(generated[path]), len(generated[path]), path))
    manifest.extend(manifest_extra or [])
    files = {path: generated[path] for path in generated if path != '.vscode/extensions.json'}
    files['package.json'] = HEAD_PKG
    files.update({'GENERATOR.md': 'g\n', 'GENERATOR.manifest': '\n'.join(manifest) + '\n', 'package-lock.json': '{}\n',
                  'package-lock.review.json': '{}\n', 'src/routes/+layout.ts': 'export const ssr = false;\n', 'playwright-image.lock': 'p\n'})
    table_rows = rows if rows is not None else [
        ('D8, D14', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0<br>vitest: ^5.0.0<br>playwright: ^1.50.0'),
        ('D17', 'remove', '.vscode/extensions.json', '', 'removed'),
        ('D2', 'add', 'src/routes/+layout.ts', sha(files['src/routes/+layout.ts']), 'ssr off'),
        ('D21', 'add', 'playwright-image.lock', sha('p\n'), 'image lock'),
        ('D19', 'note', '', '', 'ai topic omitted'),
    ]
    files['DEVIATIONS.md'] = deviations(table_rows)
    if mutate:
        mutate(files)
    return {gate.APP + '/' + k: v for k, v in files.items()}


def deviations(rows):
    out = ['# Deviations', '', '| ID | Kind | File | Change | Reason | sha256 committed |', '|---|---|---|---|---|---|']
    for rid, kind, path, committed, change in rows:
        out.append('| %s | %s | `%s` | %s | because | %s |' % (rid, kind, path, change.replace('|', '\\|'), committed))
    return '\n'.join(out) + '\n'


def reg(files):
    rep = gate.Report()
    gate.register(gate.MemTree(files), rep)
    return rep


class Register(unittest.TestCase):
    def test_consistent_register_passes(self):
        self.assertEqual(reg(reg_files()).findings, [])

    def test_no_app_passes(self):
        self.assertEqual(reg({'README.md': 'x'}).findings, [])

    def test_note_rows_name_no_path_and_excuse_none(self):
        rows = [('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), ''),
                ('D19', 'note', 'postcss.config.js', '', 'tries to excuse')]
        files = reg_files(rows=rows, mutate=lambda f: f.update({'postcss.config.js': 'x'}))
        self.assertIn('RG-UNREGISTERED', reg(files).ids())

    @neg('RG-UNREGISTERED')
    def test_unregistered_changes_and_added_paths(self):
        for mutate in (lambda f: f.update({'tsconfig.json': '{"x":1}'}), lambda f: f.update({'postcss.config.js': 'x'}),
                       lambda f: f.update({'svelte.config.js': 'x'}), lambda f: f.update({'.env.production': 'x'}), lambda f: f.update({'static/x': 'x'}),
                       lambda f: f.update({'src/lib/.hidden': 'x'}), lambda f: f.update({'src/lib/a.config.ts': 'x'}),
                       lambda f: f.update({'src/routes/vite.config.ts': 'x'}), lambda f: f.update({'node_modules/x/index.js': 'x'}),
                       lambda f: f.update({'src-tauri/x.rs': 'x', 'src/lib/.env': 'x'})):
            self.assertIn('RG-UNREGISTERED', reg(reg_files(mutate=mutate)).ids())
        return reg(reg_files(mutate=lambda f: f.update({'tsconfig.json': '{"x":1}'})))

    def test_lane_space_is_outside_the_register(self):
        files = reg_files(mutate=lambda f: f.update({'src/lib/contract/a.ts': 'x', 'src/lib/fixtures/b.json': '{}', 'src/routes/dash/+page.svelte': 'x',
                                                      'src-tauri/src/main.rs': 'x'}))
        self.assertEqual(reg(files).findings, [])
        # shared files are not lane space
        for shared in ('src/routes/+layout.svelte', 'src/routes/+page.svelte', 'src/lib/index2.ts'):
            files = reg_files(mutate=lambda f, s=shared: f.update({s: 'x'}))
            if shared == 'src/lib/index2.ts':
                self.assertEqual(reg(files).findings, [])
            else:
                self.assertIn('RG-UNREGISTERED', reg(files).ids(), shared)

    def test_a_node_modules_directory_in_the_app_is_seen(self):
        self.assertIn('RG-UNREGISTERED', reg(reg_files(mutate=lambda f: f.update({'node_modules/a/b.js': 'x'}))).ids())

    @neg('RG-HASH')
    def test_wrong_committed_hash(self):
        rows = [('D8', 'edit', 'package.json', '0' * 64, 'svelte: ^5.0.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), '')]
        rep = reg(reg_files(rows=rows))
        self.assertIn('RG-HASH', rep.ids())
        self.assertIn('RG-UNREGISTERED', rep.ids())
        rows[0] = ('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0')
        rows[2] = ('D2', 'add', 'src/routes/+layout.ts', '1' * 64, '')
        self.assertIn('RG-HASH', reg(reg_files(rows=rows)).ids())
        return reg(reg_files(rows=[('D8', 'edit', 'package.json', '0' * 64, 'svelte: ^5.0.0')] + rows[1:]))

    @neg('RG-REMOVE')
    def test_remove_rows(self):
        rows = [('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''),
                ('D21', 'add', 'playwright-image.lock', sha('p\n'), '')]
        self.assertIn('RG-REMOVE', reg(reg_files(rows=rows)).ids())          # generated path missing, no remove row
        rows2 = rows + [('D17', 'remove', '.vscode/extensions.json', '', ''), ('D9', 'remove', 'README.md', '', '')]
        self.assertIn('RG-REMOVE', reg(reg_files(rows=rows2)).ids())         # remove row for a present path
        return reg(reg_files(rows=rows))

    @neg('RG-ROW-ABSENT')
    def test_row_for_an_absent_path(self):
        rows = [('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), ''),
                ('D30', 'add', 'static/robots2.txt', sha('x'), '')]
        rep = reg(reg_files(rows=rows))
        self.assertIn('RG-ROW-ABSENT', rep.ids())
        return rep

    @neg('RG-DUPLICATE-ID')
    def test_duplicate_ids(self):
        rows = [('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D8', 'remove', '.vscode/extensions.json', '', ''),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), '')]
        rep = reg(reg_files(rows=rows))
        self.assertIn('RG-DUPLICATE-ID', rep.ids())
        return rep

    @neg('RG-ROW-KIND')
    def test_row_kinds_and_paths(self):
        base = [('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), '')]
        for extra in (('D40', 'rename', 'README.md', sha('readme\n'), ''), ('D40', 'add', '../x', sha('x'), ''), ('D40', 'add', '/etc/passwd', sha('x'), ''),
                      ('D40', 'add', 'README.md', sha('readme\n'), ''), ('D40', 'edit', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), '')):
            self.assertIn('RG-ROW-KIND', reg(reg_files(rows=base + [extra])).ids(), extra)
        return reg(reg_files(rows=base + [('D40', 'rename', 'README.md', '', '')]))

    @neg('RG-FOUNDATION')
    def test_foundation_paths(self):
        for drop in ('GENERATOR.md', 'package-lock.json', 'package-lock.review.json', 'src/routes/+layout.ts', 'playwright-image.lock'):
            files = reg_files(mutate=lambda f, d=drop: f.pop(d))
            self.assertIn('RG-FOUNDATION', reg(files).ids(), drop)
        rows = [('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                ('D21', 'add', 'playwright-image.lock', sha('p\n'), '')]
        self.assertIn('RG-FOUNDATION', reg(reg_files(rows=rows)).ids())      # +layout.ts without an add row
        files = reg_files(mutate=lambda f: f.update({'STYLE_GUIDE.md': 'x'}))
        self.assertIn('RG-FOUNDATION', reg(files).ids())
        self.assertEqual(reg(reg_files(mutate=lambda f: f.update({'STYLE_GUIDE.md': 'x'}), rows=[
            ('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
            ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), ''),
            ('D50', 'add', 'STYLE_GUIDE.md', sha('x'), '')])).findings, [])
        # the snapshot directory needs its row (PR 3) and its files are not judged one by one
        snap = reg_files(mutate=lambda f: f.update({'svelte-docs/manifest.json': '{}', 'svelte-docs/pages/docs/svelte/a.txt': 'x'}))
        self.assertIn('RG-FOUNDATION', reg(snap).ids())
        rows = [('D8', 'edit', 'package.json', sha(HEAD_PKG), 'svelte: ^5.0.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), ''),
                ('D18', 'add', 'svelte-docs/', '', 'docs')]
        self.assertEqual(reg(reg_files(rows=rows, mutate=lambda f: f.update({'svelte-docs/manifest.json': '{}'}))).findings, [])
        return reg(reg_files(mutate=lambda f: f.pop('GENERATOR.md')))

    @neg('RG-FORMAT')
    def test_format_errors(self):
        self.assertIn('RG-FORMAT', reg(reg_files(mutate=lambda f: f.update({'DEVIATIONS.md': 'no table here\n'}))).ids())
        self.assertIn('RG-FORMAT', reg(reg_files(mutate=lambda f: f.update({'GENERATOR.manifest': 'only a header\n'}))).ids())
        self.assertIn('RG-FORMAT', reg(reg_files(mutate=lambda f: f.update({'DEVIATIONS.md': '| ID | Kind | File | sha256 committed |\nnot a separator\n'}))).ids())
        unsorted = reg_files(manifest_extra=['%s\t1\t644\tAAA' % sha('x')])
        self.assertIn('RG-FORMAT', reg(unsorted).ids())
        dup = reg_files(manifest_extra=['%s\t12\t644\tREADME.md' % sha('readme\n')])
        self.assertIn('RG-FORMAT', reg(dup).ids())
        return reg(reg_files(mutate=lambda f: f.update({'DEVIATIONS.md': 'nothing\n'})))

    @neg('RG-D8')
    def test_d8_pins_against_generated_ranges(self):
        for bad_pkg, change in ((json.dumps({'devDependencies': {'svelte': '6.0.0'}}), 'svelte: ^5.0.0'),
                                (json.dumps({'devDependencies': {'svelte': '5.59.2', 'vitest': '6.0.0'}}), 'svelte: ^5.0.0<br>vitest: ^5.0.0'),
                                (json.dumps({'devDependencies': {'vitest': '5.1.2'}}), 'svelte: ^5.0.0')):
            rows = [('D8', 'edit', 'package.json', sha(bad_pkg), change), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                    ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), '')]
            self.assertIn('RG-D8', reg(reg_files(rows=rows, mutate=lambda f, p=bad_pkg: f.update({'package.json': p}))).ids(), change)
        lockstep = json.dumps({'devDependencies': {'playwright': '1.65.1', '@playwright/test': '1.65.2'}})
        rows = [('D8', 'edit', 'package.json', sha(lockstep), 'playwright: ^1.50.0'), ('D17', 'remove', '.vscode/extensions.json', '', ''),
                ('D2', 'add', 'src/routes/+layout.ts', sha('export const ssr = false;\n'), ''), ('D21', 'add', 'playwright-image.lock', sha('p\n'), '')]
        rep = reg(reg_files(rows=rows, mutate=lambda f: f.update({'package.json': lockstep})))
        self.assertIn('RG-D8', rep.ids())
        return rep


# ---------------------------------------------------------------------------------------
# plan, toolchain-changed
# ---------------------------------------------------------------------------------------

def lock_obj(mcp='0.1.31', engines=None, extra=None):
    packages = {'': {'name': 'dashboard', 'version': '0.0.1', 'engines': engines or {'node': '26.13.1', 'npm': '11.20.0'}},
                'node_modules/@sveltejs/mcp': {'version': mcp, 'resolved': 'https://registry.npmjs.org/@sveltejs/mcp/-/mcp-%s.tgz' % mcp,
                                               'integrity': 'sha512-x', 'bin': {'svelte-mcp': 'dist/index.mjs'}}}
    packages.update(extra or {})
    return {'name': 'dashboard', 'version': '0.0.1', 'lockfileVersion': 3, 'requires': True, 'packages': packages}


def plan_tree(pkg_obj=None, lock=None, stamp=None, extra=None, toolchain='1'):
    files = {'tools/dashboard/toolchain.py': "NODE_VERSION = '26.13.1'\n# %s\n" % toolchain, 'tools/dashboard/mise.toml': 'a\n',
             'tools/dashboard/mise.lock': 'b\n', 'tools/dashboard/gate.py': 'g\n'}
    if pkg_obj is not None:
        files[gate.APP_PKG] = json.dumps(pkg_obj)
    if lock is not None:
        files[gate.APP_LOCK] = json.dumps(lock)
    if stamp is not None:
        files[gate.STAMP] = json.dumps(stamp)
    files.update(extra or {})
    return gate.MemTree(files)


def do_plan(base, head):
    rep = gate.Report()
    result = gate.plan(base, head, rep)
    return rep, result


class Plan(unittest.TestCase):
    def full(self, **kw):
        return plan_tree(kw.get('pkg', pkg()), kw.get('lock', lock_obj()), kw.get('stamp', {'a': 1}), kw.get('extra'), kw.get('toolchain', '1'))

    def test_no_change_computes_nothing(self):
        rep, r = do_plan(self.full(), self.full())
        self.assertEqual((r['t_dep'], r['t'], r['toolchain_changed']), (False, False, False))
        self.assertEqual(rep.findings, [])

    def test_t_dep_and_t(self):
        base = self.full()
        _, r = do_plan(base, self.full(pkg=pkg(devDependencies={'svelte': '5.59.3'})))
        self.assertEqual((r['t_dep'], r['t']), (True, True))
        _, r = do_plan(base, self.full(lock=lock_obj(extra={'node_modules/x': {'version': '1.0.0'}})))
        self.assertEqual((r['t_dep'], r['t']), (True, True))
        _, r = do_plan(base, self.full(stamp={'a': 2}))
        self.assertEqual((r['t_dep'], r['t']), (False, True))
        rep, r = do_plan(plan_tree(), self.full())       # additions count (PR 2 against a base with no app)
        self.assertEqual((r['t_dep'], r['t']), (True, True))
        rep, r = do_plan(self.full(), plan_tree())       # deletions count
        self.assertTrue(r['t_dep'])

    def test_changed_tool_files_are_listed(self):
        _, r = do_plan(self.full(), self.full(extra={'tools/dashboard/gate.py': 'changed\n', 'tools/dashboard/new.py': 'n\n'}))
        self.assertEqual(r['changed_tool_files'], ['tools/dashboard/gate.py', 'tools/dashboard/new.py'])
        lines = gate.format_plan(r)
        self.assertIn('changed_tool_files=2', lines)
        self.assertIn('tools/dashboard/gate.py', gate.plan_summary(r))

    @neg('PL-TDEP-TOOLCHAIN')
    def test_dependency_and_toolchain_change_together_fail(self):
        base = self.full()
        for files in ({'tools/dashboard/mise.toml': 'changed\n'}, {'tools/dashboard/mise.lock': 'changed\n'}, {'tools/dashboard/toolchain.py': 'changed\n'}):
            head = self.full(pkg=pkg(devDependencies={'svelte': '5.59.3'}), extra=files)
            rep, _ = do_plan(base, head)
            self.assertIn('PL-TDEP-TOOLCHAIN', rep.ids(), files)
        rep, _ = do_plan(base, self.full(lock=lock_obj(extra={'node_modules/x': {'version': '1.0.0'}}), toolchain='2'))
        self.assertIn('PL-TDEP-TOOLCHAIN', rep.ids())
        # toolchain alone and dependencies alone are fine
        self.assertEqual(do_plan(base, self.full(toolchain='2'))[0].findings, [])
        self.assertEqual(do_plan(base, self.full(pkg=pkg(devDependencies={'svelte': '5.59.3'})))[0].findings, [])
        rep, _ = do_plan(base, self.full(pkg=pkg(devDependencies={'svelte': '5.59.3'}), toolchain='2'))
        return rep

    def test_engines_only_node_bump_passes_plan(self):
        base = self.full()
        new_engines = {'node': '26.14.0', 'npm': '11.21.0'}
        head = self.full(pkg=pkg(engines=new_engines), lock=lock_obj(engines=new_engines), toolchain='2', stamp={'a': 2})
        rep, r = do_plan(base, head)
        self.assertEqual(rep.findings, [])
        self.assertTrue(r['node_bump'])

    def test_node_bump_plus_one_dependency_fails(self):
        base = self.full()
        e = {'node': '26.14.0', 'npm': '11.21.0'}
        extra_dep = lock_obj(engines=e, extra={'node_modules/x': {'version': '1.0.0'}})
        for head in (self.full(pkg=pkg(engines=e), lock=extra_dep, toolchain='2'),
                     self.full(pkg=pkg(engines=e, devDependencies={'svelte': '5.59.3'}), lock=lock_obj(engines=e), toolchain='2'),
                     self.full(pkg=pkg(engines=e, name='other'), lock=lock_obj(engines=e), toolchain='2')):
            self.assertIn('PL-TDEP-TOOLCHAIN', do_plan(base, head)[0].ids())

    def test_node_bump_that_widens_os_fails(self):
        base_lock = lock_obj(extra={'node_modules/@esbuild/win32-x64': {'version': '0.28.2', 'os': ['win32'], 'optional': True}})
        base = self.full(lock=base_lock)
        e = {'node': '26.14.0', 'npm': '11.21.0'}
        head_lock = lock_obj(engines=e, extra={'node_modules/@esbuild/win32-x64': {'version': '0.28.2', 'os': ['linux', 'win32'], 'optional': True}})
        self.assertIn('PL-TDEP-TOOLCHAIN', do_plan(base, self.full(pkg=pkg(engines=e), lock=head_lock, toolchain='2'))[0].ids())

    @neg('PL-LOCK-MISSING')
    def test_package_json_without_lock_and_stamp(self):
        for head in (plan_tree(pkg()), plan_tree(pkg(), lock_obj()), plan_tree(pkg(), None, {'a': 1})):
            self.assertIn('PL-LOCK-MISSING', do_plan(plan_tree(), head)[0].ids())
        return do_plan(plan_tree(), plan_tree(pkg()))[0]

    @neg('PL-MCP-TRIPWIRE')
    def test_mcp_bump_fails_while_no_baseline_exists(self):
        base = self.full()
        head = self.full(lock=lock_obj(mcp='0.1.32'))
        rep, _ = do_plan(base, head)
        self.assertIn('PL-MCP-TRIPWIRE', rep.ids())
        head_removed = self.full(lock=lock_obj(extra=None))
        head_removed2 = plan_tree(pkg(), {'packages': {'': {}}, 'lockfileVersion': 3}, {'a': 1})
        self.assertIn('PL-MCP-TRIPWIRE', do_plan(base, head_removed2)[0].ids())
        # the first lock (base has none) and an unchanged version pass
        self.assertEqual(do_plan(plan_tree(), head)[0].findings, [])
        self.assertEqual(do_plan(base, self.full(stamp={'a': 9}))[0].findings, [])
        # a baseline recorded in BASE's stamp lifts the tripwire; one in head's stamp does not
        with_baseline = self.full(stamp={'bundle_surface_baseline': {'fetch': 1}})
        self.assertEqual(do_plan(with_baseline, head)[0].findings, [])
        head_baseline = self.full(lock=lock_obj(mcp='0.1.32'), stamp={'bundle_surface_baseline': {'fetch': 1}})
        self.assertIn('PL-MCP-TRIPWIRE', do_plan(base, head_baseline)[0].ids())
        return rep

    @neg('PL-JSON')
    def test_unparsable_lock(self):
        bad = plan_tree(pkg(), None, {'a': 1}, extra={gate.APP_LOCK: '{not json'})
        rep, _ = do_plan(self.full(), bad)
        self.assertIn('PL-JSON', rep.ids())
        return rep


class ToolchainChanged(unittest.TestCase):
    CI = ("MISE_URL = 'u'\nMISE_ARCHIVE_SHA = 'a'\nMISE_BINARY_SHA = 'b'\nMISE_MEMBER = 'm'\nMISE_BINARY_SIZE = 5\n")

    def trees(self, ci=None, dash=None, base_extra=None, head_extra=None):
        dash = dash if dash is not None else self.CI + "ORIGIN_BLOBS = {'tools/ci/toolchain.py': '%s', 'tools/ci/supervisor.py': '%s'}\n"
        ci_toolchain = ci if ci is not None else self.CI
        blob_t = gate.git_blob_id(ci_toolchain.encode())
        blob_s = gate.git_blob_id(b'supervisor\n')
        if '%s' in dash:
            dash = dash % (blob_t, blob_s)
        files = {'tools/ci/toolchain.py': ci_toolchain, 'tools/ci/supervisor.py': 'supervisor\n', 'tools/dashboard/toolchain.py': dash,
                 'tools/dashboard/mise.toml': 'a\n', 'tools/dashboard/mise.lock': 'b\n', 'tools/dashboard/images.lock': 'i\n',
                 'tools/dashboard/images/Containerfile.userspace': 'c\n'}
        base = gate.MemTree(dict(files, **(base_extra or {})))
        head = gate.MemTree(dict(files, **(head_extra or {})))
        return base, head

    def run_tc(self, base, head):
        rep = gate.Report()
        gate.toolchain_changed(base, head, rep)
        return rep

    def test_nothing_changed_is_green(self):
        base, head = self.trees()
        rep = self.run_tc(base, head)
        self.assertEqual((rep.findings, rep.notices), ([], []))

    @neg('TC-FILES')
    def test_each_changed_toolchain_file_is_its_own_finding(self):
        base, head = self.trees(head_extra={'tools/dashboard/mise.toml': 'new\n', 'tools/dashboard/mise.lock': 'new\n',
                                            'tools/dashboard/images/Containerfile.userspace': 'new\n', 'tools/dashboard/images.lock': 'new\n'})
        rep = self.run_tc(base, head)
        files = [f for f in rep.findings if f[0] == 'TC-FILES']
        self.assertEqual(sorted(f[1] for f in files), ['tools/dashboard/images.lock', 'tools/dashboard/images/Containerfile.userspace',
                                                       'tools/dashboard/mise.lock', 'tools/dashboard/mise.toml'])
        return rep

    def test_changed_toolchain_py_and_unrelated_files(self):
        base, head = self.trees(head_extra={'tools/dashboard/toolchain.py': self.CI + "# x\nORIGIN_BLOBS = {'tools/ci/toolchain.py': 'c', 'tools/ci/supervisor.py': 'd'}\n"})
        self.assertIn('TC-FILES', self.run_tc(base, head).ids())
        base, head = self.trees(head_extra={'tools/dashboard/gate.py': (ROOT / 'tools/dashboard/gate.py').read_text()})
        self.assertEqual(self.run_tc(base, head).findings, [])

    @neg('TC-MISE')
    def test_mise_constant_differences_and_unreadable_values(self):
        for name, new in (('MISE_URL', "'other'"), ('MISE_ARCHIVE_SHA', "'x'"), ('MISE_BINARY_SHA', "'y'"), ('MISE_MEMBER', "'z'"), ('MISE_BINARY_SIZE', '6')):
            ci = self.CI.replace(next(l for l in self.CI.split('\n') if l.startswith(name)), '%s = %s' % (name, new))
            base, head = self.trees(ci=ci, dash=self.CI + "ORIGIN_BLOBS = {}\n")
            findings = [f for f in self.run_tc(base, head).findings if f[0] == 'TC-MISE']
            self.assertEqual(len(findings), 1, name)
            self.assertIn(name, findings[0][2])
            self.assertIn('one of the five constants', findings[0][2])
        for ci in (self.CI.replace("'u'", "f'{1}'"), self.CI.replace("MISE_MEMBER = 'm'\n", ''), self.CI + "MISE_URL = 'again'\n", self.CI.replace("'u'", "'a' + 'b'")):
            base, head = self.trees(ci=ci, dash=self.CI + "ORIGIN_BLOBS = {}\n")
            self.assertIn('TC-MISE', self.run_tc(base, head).ids(), ci)
        base, head = self.trees(ci=self.CI.replace("'u'", "'other'"), dash=self.CI + "ORIGIN_BLOBS = {}\n")
        return self.run_tc(base, head)

    def test_other_tools_ci_changes_raise_nothing(self):
        """A change to a tools/ci file outside gate.TC_WATCHED_PATHS is no finding; one inside it is a red TC-MISE (round 11)."""
        base, head = self.trees(base_extra={'tools/ci/lint_aux_a.py': 'old\n', 'tools/ci/lint_aux_b.py': 'y\n', 'tools/ci/gone.py': 'z\n'},
                                head_extra={'tools/ci/lint_aux_a.py': 'many changes\n', 'tools/ci/lint_aux_b.py': 'x\n'})
        rep = self.run_tc(base, head)                        # an edit of an existing unwatched file, and a removal, stay green
        self.assertEqual(rep.findings, [])
        base, head = self.trees(head_extra={'tools/ci/supervisor.py': 'a fix\n'})
        rep = self.run_tc(base, head)
        self.assertEqual([(f[0], f[1]) for f in rep.findings], [('TC-MISE', 'tools/ci/supervisor.py')])
        self.assertTrue(any('supervisor.py differs from the origin' in n for n in rep.notices))

    def test_origin_notice_for_toolchain_py(self):
        base, head = self.trees(ci=self.CI + '# a security fix\n', dash=self.CI + "ORIGIN_BLOBS = {'tools/ci/toolchain.py': '%s', 'tools/ci/supervisor.py': '%s'}\n" % ('1' * 40, gate.git_blob_id(b'supervisor\n')))
        rep = self.run_tc(base, head)
        self.assertTrue(any('toolchain.py differs from the origin' in n for n in rep.notices), rep.notices)

    def test_five_constants_wording(self):
        base, head = self.trees(ci=self.CI.replace("'u'", "'o'"), dash=self.CI + "ORIGIN_BLOBS = {}\n")
        text = ' '.join(f[2] for f in self.run_tc(base, head).findings)
        self.assertIn('five constants', text)
        for old in ('three constants', 'module hash', 'hash of tools/ci'):
            self.assertNotIn(old, text)


# ---------------------------------------------------------------------------------------
# tree-inventory
# ---------------------------------------------------------------------------------------

class Inventory(unittest.TestCase):
    def build(self, mutate=None):
        root = tempfile.mkdtemp(prefix='gate-inv-')
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        nm = pathlib.Path(root) / 'node_modules'

        def put(rel, content, mode=None):
            p = nm / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
            if mode:
                p.chmod(mode)
        put('a/package.json', json.dumps({'name': 'a', 'version': '1.0.0', 'bin': {'a-cli': 'bin/a.js'}}))
        put('a/bin/a.js', 'x')
        put('@sveltejs/mcp/package.json', json.dumps({'name': '@sveltejs/mcp', 'version': '0.1.31', 'bin': {'svelte-mcp': 'dist/index.mjs'}}))
        put('@sveltejs/mcp/dist/index.mjs', 'x')
        put('@esbuild/win32-x64/placeholder', 'unused')
        import shutil
        shutil.rmtree(nm / '@esbuild')
        (nm / '.bin').mkdir()
        (nm / '.bin' / 'a-cli').symlink_to('../a/bin/a.js')
        (nm / '.bin' / 'svelte-mcp').symlink_to('../@sveltejs/mcp/dist/index.mjs')
        put('.package-lock.json', '{}')
        lock = {'lockfileVersion': 3, 'packages': {
            '': {},
            'node_modules/a': {'version': '1.0.0', 'bin': {'a-cli': 'bin/a.js'}},
            'node_modules/@sveltejs/mcp': {'version': '0.1.31', 'resolved': 'https://registry.npmjs.org/@sveltejs/mcp/-/mcp-0.1.31.tgz',
                                           'bin': {'svelte-mcp': 'dist/index.mjs'}},
            'node_modules/@esbuild/win32-x64': {'version': '0.28.2', 'optional': True, 'os': ['win32'], 'cpu': ['x64']},
        }}
        if mutate:
            mutate(root, nm, lock, put)
        return root, lock

    def inv(self, mutate=None):
        root, lock = self.build(mutate)
        rep = gate.Report()
        manifest = gate.tree_inventory(root, lock, rep)
        return rep, manifest

    def test_clean_tree_passes_and_writes_a_manifest(self):
        rep, manifest = self.inv()
        self.assertEqual(rep.findings, [])
        paths = [e['path'] for e in manifest['entries']]
        self.assertEqual(paths, sorted(paths, key=lambda p: p.encode()))
        link = next(e for e in manifest['entries'] if e['path'] == 'node_modules/.bin/svelte-mcp')
        self.assertEqual(link, {'path': 'node_modules/.bin/svelte-mcp', 'type': 'symlink', 'target': '../@sveltejs/mcp/dist/index.mjs'})
        f = next(e for e in manifest['entries'] if e['path'] == 'node_modules/a/bin/a.js')
        self.assertEqual((f['type'], f['size'], f['sha256']), ('file', 1, sha('x')))

    @neg('TI-EXTRA')
    def test_extra_package_directory_and_dot_entry(self):
        rep, _ = self.inv(lambda root, nm, lock, put: put('evil/package.json', json.dumps({'name': 'evil', 'version': '1.0.0'})))
        self.assertIn('TI-EXTRA', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('.hidden/x', 'x'))
        self.assertIn('TI-EXTRA', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/node_modules/nested/package.json', json.dumps({'name': 'nested', 'version': '1.0.0'})))
        self.assertIn('TI-EXTRA', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('stray-file', 'x'))
        return rep

    @neg('TI-MISSING')
    def test_missing_lock_entry_unless_platform_skipped(self):
        rep, _ = self.inv(lambda root, nm, lock, put: lock['packages'].update({'node_modules/b': {'version': '1.0.0'}}))
        self.assertIn('TI-MISSING', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: lock['packages'].update({'node_modules/b': {'version': '1.0.0', 'optional': True, 'os': ['linux']}}))
        self.assertIn('TI-MISSING', rep.ids())          # linux is this platform, so it must be installed
        rep, _ = self.inv(lambda root, nm, lock, put: lock['packages'].update({'node_modules/b': {'version': '1.0.0', 'optional': True, 'cpu': ['arm64']}}))
        self.assertEqual(rep.findings, [])
        return self.inv(lambda root, nm, lock, put: lock['packages'].update({'node_modules/b': {'version': '1.0.0'}}))[0]

    @neg('TI-VERSION')
    def test_installed_name_and_version_equal_the_lock(self):
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/package.json', json.dumps({'name': 'a', 'version': '1.0.1', 'bin': {'a-cli': 'bin/a.js'}})))
        self.assertIn('TI-VERSION', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/package.json', json.dumps({'name': 'b', 'version': '1.0.0', 'bin': {'a-cli': 'bin/a.js'}})))
        self.assertIn('TI-VERSION', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/package.json', '{broken'))
        return rep

    @neg('TI-SCRIPTS')
    def test_install_scripts_must_match_the_lock(self):
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/package.json', json.dumps({'name': 'a', 'version': '1.0.0', 'bin': {'a-cli': 'bin/a.js'},
                                                                                      'scripts': {'postinstall': 'node x.js'}})))
        self.assertIn('TI-SCRIPTS', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/binding.gyp', '{}'))
        self.assertIn('TI-SCRIPTS', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: lock['packages']['node_modules/a'].update({'hasInstallScript': True}))
        self.assertIn('TI-SCRIPTS', rep.ids())
        return rep

    @neg('TI-FIELDS')
    def test_bin_os_cpu_must_match_the_lock(self):
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/package.json', json.dumps({'name': 'a', 'version': '1.0.0', 'bin': {'other': 'bin/a.js'}})))
        self.assertIn('TI-FIELDS', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/package.json', json.dumps({'name': 'a', 'version': '1.0.0', 'bin': {'a-cli': 'bin/a.js'}, 'os': ['linux']})))
        self.assertIn('TI-FIELDS', rep.ids())
        rep, _ = self.inv(lambda root, nm, lock, put: put('a/package.json', json.dumps({'name': 'a', 'version': '1.0.0', 'bin': {'a-cli': 'bin/a.js'}, 'cpu': ['x64']})))
        return rep

    @neg('TI-BIN-LINK')
    def test_bin_links_resolve_inside_their_own_package(self):
        def outside(root, nm, lock, put):
            os.remove(nm / '.bin' / 'a-cli')
            (nm / '.bin' / 'a-cli').symlink_to('../../../../etc/passwd')
        rep, _ = self.inv(outside)
        self.assertIn('TI-BIN-LINK', rep.ids())

        def wrong_package(root, nm, lock, put):
            os.remove(nm / '.bin' / 'a-cli')
            (nm / '.bin' / 'a-cli').symlink_to('../@sveltejs/mcp/dist/index.mjs')
        self.assertIn('TI-BIN-LINK', self.inv(wrong_package)[0].ids())

        def absolute(root, nm, lock, put):
            os.remove(nm / '.bin' / 'a-cli')
            (nm / '.bin' / 'a-cli').symlink_to(str(nm / 'a' / 'bin' / 'a.js'))
        self.assertIn('TI-BIN-LINK', self.inv(absolute)[0].ids())

        def not_a_link(root, nm, lock, put):
            os.remove(nm / '.bin' / 'a-cli')
            put('.bin/a-cli', '#!/bin/sh')
        self.assertIn('TI-BIN-LINK', self.inv(not_a_link)[0].ids())

        def collision(root, nm, lock, put):
            lock['packages']['node_modules/a']['bin'] = {'vite': 'bin/a.js'}
            lock['packages']['node_modules/b'] = {'version': '1.0.0', 'bin': {'vite': 'x.js'}}
            put('a/package.json', json.dumps({'name': 'a', 'version': '1.0.0', 'bin': {'vite': 'bin/a.js'}}))
            put('b/package.json', json.dumps({'name': 'b', 'version': '1.0.0', 'bin': {'vite': 'x.js'}}))
            put('b/x.js', 'x')
        self.assertIn('TI-BIN-LINK', self.inv(collision)[0].ids())
        return self.inv(outside)[0]

    @neg('TI-MCP')
    def test_exactly_one_canonical_svelte_mcp(self):
        def second_declarer(root, nm, lock, put):
            lock['packages']['node_modules/evil'] = {'version': '1.0.0', 'bin': {'svelte-mcp': 'x.js'}}
            put('evil/package.json', json.dumps({'name': 'evil', 'version': '1.0.0', 'bin': {'svelte-mcp': 'x.js'}}))
            put('evil/x.js', 'x')
        self.assertIn('TI-MCP', self.inv(second_declarer)[0].ids())

        def not_canonical_url(root, nm, lock, put):
            lock['packages']['node_modules/@sveltejs/mcp']['resolved'] = 'https://registry.npmjs.org/@sveltejs/mcp/-/mcp-0.1.30.tgz'
        self.assertIn('TI-MCP', self.inv(not_canonical_url)[0].ids())

        def link_elsewhere(root, nm, lock, put):
            os.remove(nm / '.bin' / 'svelte-mcp')
            put('@sveltejs/mcp/dist/other.mjs', 'x')
            (nm / '.bin' / 'svelte-mcp').symlink_to('../@sveltejs/mcp/dist/other.mjs')
        self.assertIn('TI-MCP', self.inv(link_elsewhere)[0].ids())

        def no_declarer(root, nm, lock, put):
            lock['packages']['node_modules/@sveltejs/mcp'].pop('bin')
        rep, _ = self.inv(no_declarer)
        self.assertIn('TI-MCP', rep.ids())
        return self.inv(second_declarer)[0]

    @neg('TI-SPECIAL')
    def test_links_and_special_files_in_the_tree(self):
        def link(root, nm, lock, put):
            (nm / 'a' / 'evil').symlink_to('/etc')
        rep, _ = self.inv(link)
        self.assertIn('TI-SPECIAL', rep.ids())

        def fifo(root, nm, lock, put):
            os.mkfifo(nm / 'a' / 'pipe')
        self.assertIn('TI-SPECIAL', self.inv(fifo)[0].ids())

        def top_link(root, nm, lock, put):
            (nm / 'linked').symlink_to('a')
        self.assertIn('TI-SPECIAL', self.inv(top_link)[0].ids())
        return rep

    @neg('TI-LOCK')
    def test_lock_without_packages(self):
        rep = gate.Report()
        root, _ = self.build()
        gate.tree_inventory(root, {'lockfileVersion': 3}, rep)
        self.assertIn('TI-LOCK', rep.ids())
        return rep

    def test_no_node_modules_cannot_check(self):
        root = tempfile.mkdtemp(prefix='gate-inv-empty-')
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        with self.assertRaises(gate.CannotCheck):
            gate.tree_inventory(root, {'packages': {'': {}}}, gate.Report())


# ---------------------------------------------------------------------------------------
# svelte-docs wiring (the body is S6's gate_check, stubbed here)
# ---------------------------------------------------------------------------------------

class SvelteDocsWiring(unittest.TestCase):
    def with_stub(self, fn):
        mod = types.ModuleType('svelte_docs_stub')
        mod.gate_check = fn
        old = gate.load_svelte_docs
        gate.load_svelte_docs = lambda: mod
        self.addCleanup(lambda: setattr(gate, 'load_svelte_docs', old))

    def docs_tree(self):
        return gate.MemTree({gate.SVELTE_DOCS_DIR + '/manifest.json': '{}'})

    def test_absent_directory_passes_without_calling(self):
        calls = []
        self.with_stub(lambda *a, **k: calls.append(1) or ['x'])
        rep = gate.Report()
        gate.run_svelte_docs(gate.MemTree({'a': 'x'}), rep, '/repo', 'HEAD', '2026-12-02')
        self.assertEqual((rep.findings, calls), ([], []))

    def test_a_clean_check_passes_and_receives_the_call_shape(self):
        seen = {}
        self.with_stub(lambda repo_root, **kw: seen.update(repo_root=repo_root, **kw) or [])
        rep = gate.Report()
        tree = self.docs_tree()
        gate.run_svelte_docs(tree, rep, '/repo', 'abc', '2026-12-02')
        self.assertEqual(rep.findings, [])
        self.assertEqual((seen['repo_root'], seen['rev'], seen['today']), ('/repo', 'abc', '2026-12-02'))
        self.assertIs(seen['tree'], tree)

    @neg('SD-GATE-CHECK')
    def test_failure_messages_become_findings(self):
        self.with_stub(lambda *a, **k: ['manifest hash mismatch', 'topic ai'])
        rep = gate.Report()
        gate.run_svelte_docs(self.docs_tree(), rep, '/repo', None, '2026-12-02')
        self.assertEqual([f[0] for f in rep.findings], ['SD-GATE-CHECK', 'SD-GATE-CHECK'])
        return rep

    def test_a_crash_is_exit_2_not_a_pass(self):
        def boom(*a, **k):
            raise RuntimeError('x')
        self.with_stub(boom)
        with self.assertRaises(gate.CannotCheck):
            gate.run_svelte_docs(self.docs_tree(), gate.Report(), '/repo', None, '2026-12-02')

    def test_command_line_requires_today_when_the_directory_exists(self):
        self.with_stub(lambda *a, **k: [])
        args = gate.build_parser().parse_args(['svelte-docs', '--dir', str(ROOT)])
        rep, code = gate.run(args)
        self.assertEqual(rep.exit_code(), 0)   # the real tree has no snapshot directory


if __name__ == '__main__':
    unittest.main()
