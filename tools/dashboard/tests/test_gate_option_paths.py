"""Gate path options: file reads do not follow the last link, outputs replace through a private file, and every path argument is refused
when it resolves under the sandbox directory."""
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests import gate_support  # noqa: E402

MCP = {'version': '0.1.31', 'resolved': 'https://registry.npmjs.org/@sveltejs/mcp/-/mcp-0.1.31.tgz', 'bin': {'svelte-mcp': 'dist/index.mjs'}}
LOCK = json.dumps({'packages': {'': {'name': 'x'}, 'node_modules/@sveltejs/mcp': MCP}}) + '\n'


def cli(*argv):
    rep, code = gate.run(gate.build_parser().parse_args(list(argv)))
    return rep, code


class Scratch(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix='gate-options-'))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.workflow = gate_support.good_dashboard_yml()
        self.source = self.dir / 'dashboard.yml'
        self.source.write_text(self.workflow)
        self.lock = self.dir / 'lock.json'
        self.lock.write_text(LOCK)
        self.tree = self.dir / 'inst'
        package = self.tree / 'node_modules' / '@sveltejs' / 'mcp'
        (package / 'dist').mkdir(parents=True)
        (package / 'package.json').write_text(json.dumps({'name': '@sveltejs/mcp', 'version': MCP['version'], 'bin': MCP['bin']}))
        (package / 'dist' / 'index.mjs').write_text('export {};\n')
        (self.tree / 'node_modules' / '.bin').mkdir()
        (self.tree / 'node_modules' / '.bin' / 'svelte-mcp').symlink_to('../@sveltejs/mcp/dist/index.mjs')


class TheLastComponentIsNotFollowed(Scratch):
    def test_a_linked_source_is_refused(self):
        link = self.dir / 'link.yml'
        link.symlink_to(self.source)
        rep, code = cli('workflow-template', '--source', str(link))
        self.assertTrue([m for m in rep.unchecked if 'cannot open' in m], rep.unchecked)
        self.assertNotEqual(code, 0 if rep.unchecked else None)

    def test_a_linked_lock_is_refused(self):
        link = self.dir / 'link.json'
        link.symlink_to(self.lock)
        rep, _code = cli('tree-inventory', '--root', str(self.tree), '--lock', str(link))
        self.assertTrue([m for m in rep.unchecked if 'cannot open' in m], rep.unchecked)

    def test_a_source_or_lock_that_is_not_a_regular_file_is_refused(self):
        rep, _ = cli('workflow-template', '--source', str(self.dir))
        self.assertTrue(rep.unchecked, rep.findings)
        rep, _ = cli('tree-inventory', '--root', str(self.tree), '--lock', str(self.dir))
        self.assertTrue(rep.unchecked)

    def test_a_linked_out_is_replaced_and_its_target_is_left_alone(self):
        target = self.dir / 'target.txt'
        target.write_text('keep\n')
        link = self.dir / 'out.template'
        link.symlink_to(target)
        _rep, _ = cli('workflow-template', '--source', str(self.source), '--out', str(link))
        self.assertEqual(target.read_text(), 'keep\n')
        self.assertFalse(link.is_symlink())
        self.assertEqual(link.read_text(), gate.mask_workflow(self.workflow)[0])

    def test_a_linked_manifest_out_is_replaced_and_its_target_is_left_alone(self):
        target = self.dir / 'target.json'
        target.write_text('keep\n')
        link = self.dir / 'inventory.json'
        link.symlink_to(target)
        rep, _ = cli('tree-inventory', '--root', str(self.tree), '--lock', str(self.lock), '--manifest-out', str(link))
        self.assertEqual((rep.findings, rep.unchecked), ([], []))
        self.assertEqual(target.read_text(), 'keep\n')
        self.assertFalse(link.is_symlink())
        self.assertIn('"entries"', link.read_text())

    def test_an_existing_output_is_replaced_and_no_temporary_file_is_left(self):
        out = self.dir / 'out.template'
        out.write_text('old content\n')
        for _ in range(2):
            cli('workflow-template', '--source', str(self.source), '--out', str(out))
        self.assertEqual(out.read_text(), gate.mask_workflow(self.workflow)[0])
        self.assertEqual(sorted(p.name for p in self.dir.iterdir() if p.name.startswith('.gate-output-')), [])

    def test_the_output_in_a_missing_directory_is_a_cannot_check_and_leaves_nothing(self):
        rep, _ = cli('workflow-template', '--source', str(self.source), '--out', str(self.dir / 'missing' / 'x'))
        self.assertTrue([m for m in rep.unchecked if 'cannot write' in m], rep.unchecked)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ['dashboard.yml', 'inst', 'lock.json'])

    def test_the_manifest_is_the_same_text_as_before(self):
        out = self.dir / 'inventory.json'
        cli('tree-inventory', '--root', str(self.tree), '--lock', str(self.lock), '--manifest-out', str(out))
        manifest = json.loads(out.read_text())
        self.assertEqual(out.read_text(), json.dumps(manifest, sort_keys=True, indent=0) + '\n')
        self.assertEqual(manifest['root'], 'node_modules')
        self.assertTrue(manifest['entries'])


class ThePathOptionsAreHeldToTheSandboxRefusal(Scratch):
    def setUp(self):
        super().setUp()
        self.home = self.dir / 'home'
        self.inside = self.home / 'opencode-sandbox' / 'x'
        self.inside.mkdir(parents=True)
        (self.inside / 'dashboard.yml').write_text(self.workflow)
        (self.inside / 'lock.json').write_text(LOCK)
        old = os.environ.get('HOME')
        os.environ['HOME'] = str(self.home)
        self.addCleanup(lambda: os.environ.__setitem__('HOME', old) if old is not None else os.environ.pop('HOME', None))

    def refused(self, rep):
        return [m for m in rep.unchecked if 'sandbox' in m]

    def test_source(self):
        self.assertTrue(self.refused(cli('workflow-template', '--source', str(self.inside / 'dashboard.yml'))[0]))

    def test_out(self):
        rep, _ = cli('workflow-template', '--source', str(self.source), '--out', str(self.inside / 'out.template'))
        self.assertTrue(self.refused(rep))
        self.assertFalse((self.inside / 'out.template').exists())

    def test_lock(self):
        self.assertTrue(self.refused(cli('tree-inventory', '--root', str(self.tree), '--lock', str(self.inside / 'lock.json'))[0]))

    def test_manifest_out(self):
        rep, _ = cli('tree-inventory', '--root', str(self.tree), '--lock', str(self.lock), '--manifest-out', str(self.inside / 'inventory.json'))
        self.assertTrue(self.refused(rep))
        self.assertFalse((self.inside / 'inventory.json').exists())

    def test_every_other_file_argument_is_guarded_before_dispatch(self):
        for flag in ('--base-dir', '--summary', '--output', '--template', '--template-next',
                     '--trusted-template', '--trusted-template-next'):
            with self.subTest(flag=flag):
                rep, _ = cli('workflow-template', '--source', str(self.source), '--out', str(self.dir / 'masked'),
                             flag, str(self.inside / 'candidate'))
                self.assertTrue(self.refused(rep), rep.unchecked)

    def test_a_link_out_of_the_sandbox_into_it_is_refused_too(self):
        link = self.dir / 'link.template'
        link.symlink_to(self.inside / 'out.template')
        self.assertTrue(self.refused(cli('workflow-template', '--source', str(self.source), '--out', str(link))[0]))

    def test_a_path_outside_the_sandbox_still_works(self):
        rep, _ = cli('workflow-template', '--source', str(self.source), '--out', str(self.dir / 'ok.template'))
        self.assertEqual(rep.unchecked, [])
        self.assertTrue((self.dir / 'ok.template').exists())


if __name__ == '__main__':
    unittest.main()
