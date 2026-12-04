"""gate.py: the command line run in this process (argument handling, the output of each command, its exit status) and the two file
helpers that the commands write and read through. The children of the other gate suites run the same code in another interpreter; this
suite calls `main` with captured output."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import stat
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, gate  # noqa: E402
from tools.dashboard.tests import gate_support  # noqa: E402


def scratch(testcase):
    """A fresh directory below a scratch directory of this process (which holds its own owner marker beside it)."""
    path = box.make_scratch_dir('oc-box-scratch-')
    testcase.addCleanup(shutil.rmtree, path, True)
    work = pathlib.Path(path) / 'w'
    work.mkdir()
    return work


def run_main(*argv):
    """(status, standard output) of gate.main(argv) in this process."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        status = gate.main(list(argv))
    return status, out.getvalue()


class ReadingAFileWithoutFollowingIt(unittest.TestCase):
    def test_a_file_that_grows_past_the_limit_while_it_is_read_is_refused(self):
        top = scratch(self)
        (top / 'f').write_bytes(b'x' * 20)
        reported_empty = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=0)
        with mock.patch.object(gate.os, 'fstat', return_value=reported_empty):
            with self.assertRaisesRegex(gate.CannotCheck, r"'.*/f' grew past 10 bytes while it was read"):
                gate.read_file_nofollow(str(top / 'f'), 10)
        self.assertEqual(gate.read_file_nofollow(str(top / 'f'), 20), b'x' * 20)


class WritingAFileByReplacingIt(unittest.TestCase):
    def test_a_directory_that_cannot_hold_the_temporary_file_cannot_be_written(self):
        top = scratch(self)
        with self.assertRaisesRegex(gate.CannotCheck, 'cannot write'):
            gate.write_file_replacing(str(top / 'missing' / 'out'), b'data')

    def test_a_target_that_cannot_be_replaced_leaves_no_temporary_file_behind(self):
        top = scratch(self)
        (top / 'target').mkdir()
        with self.assertRaisesRegex(gate.CannotCheck, 'cannot write'):
            gate.write_file_replacing(str(top / 'target'), b'data')
        self.assertEqual(sorted(p.name for p in top.iterdir()), ['target'])

    def test_a_temporary_file_that_cannot_be_removed_does_not_hide_the_write_error(self):
        top = scratch(self)
        (top / 'target').mkdir()
        with mock.patch.object(gate.os, 'unlink', side_effect=PermissionError(1, 'not allowed')):
            with self.assertRaisesRegex(gate.CannotCheck, 'cannot write'):
                gate.write_file_replacing(str(top / 'target'), b'data')
        self.assertEqual(len([p for p in top.iterdir() if p.name.startswith('.gate-output-')]), 1)

    def test_a_symbolic_link_at_the_target_is_replaced_and_never_written_through(self):
        top = scratch(self)
        (top / 'elsewhere').write_text('kept')
        (top / 'out').symlink_to(top / 'elsewhere')
        gate.write_file_replacing(str(top / 'out'), b'new')
        self.assertEqual((top / 'elsewhere').read_text(), 'kept')
        self.assertFalse((top / 'out').is_symlink())
        self.assertEqual((top / 'out').read_bytes(), b'new')


class TheWorkflowTemplateCommand(unittest.TestCase):
    def source(self):
        top = scratch(self)
        (top / 'dashboard.yml').write_text(gate_support.good_dashboard_yml())
        return top

    def test_it_needs_a_source(self):
        status, out = run_main('workflow-template')
        self.assertEqual((status, out), (2, 'CANNOT-CHECK --source is required\n'))

    def test_it_prints_the_masked_workflow_when_no_output_file_is_named(self):
        top = self.source()
        masked, _pins = gate.mask_workflow(gate_support.good_dashboard_yml())
        status, out = run_main('workflow-template', '--source', str(top / 'dashboard.yml'))
        self.assertEqual((status, out), (0, masked))
        self.assertIn(gate.SHA_MASK, out)
        self.assertNotIn(gate_support.SHA, out)

    def test_it_writes_the_masked_workflow_to_the_output_file_and_prints_nothing(self):
        top = self.source()
        masked, _pins = gate.mask_workflow(gate_support.good_dashboard_yml())
        status, out = run_main('workflow-template', '--source', str(top / 'dashboard.yml'), '--out', str(top / 'template'))
        self.assertEqual((status, out), (0, ''))
        self.assertEqual((top / 'template').read_text(), masked)


class TheTreeInventoryCommand(unittest.TestCase):
    def installed(self, lock_packages):
        top = scratch(self)
        mcp_bin = {'svelte-mcp': 'dist/index.mjs'}
        (top / 'node_modules' / '@sveltejs' / 'mcp').mkdir(parents=True)
        (top / 'node_modules' / '@sveltejs' / 'mcp' / 'package.json').write_text(json.dumps({'name': '@sveltejs/mcp', 'version': '1.0.0', 'bin': mcp_bin}))
        (top / 'node_modules' / 'pkg').mkdir()
        (top / 'node_modules' / 'pkg' / 'package.json').write_text(json.dumps({'name': 'pkg', 'version': '1.0.0'}))
        mcp = {'version': '1.0.0', 'bin': mcp_bin, 'resolved': 'https://registry.npmjs.org/@sveltejs/mcp/-/mcp-1.0.0.tgz'}
        packages = {'': {}, 'node_modules/@sveltejs/mcp': mcp}
        packages.update(lock_packages)
        (top / 'lock.json').write_text(json.dumps({'packages': packages}))
        return top

    def test_it_needs_a_root_and_a_lock(self):
        for argv in (('tree-inventory',), ('tree-inventory', '--root', '/tmp'), ('tree-inventory', '--lock', '/tmp/x.json')):
            self.assertEqual(run_main(*argv), (2, 'CANNOT-CHECK --root and --lock are required\n'), argv)

    def test_a_clean_inventory_writes_the_manifest_of_the_tree(self):
        top = self.installed({'node_modules/pkg': {'version': '1.0.0'}})
        status, out = run_main('tree-inventory', '--root', str(top), '--lock', str(top / 'lock.json'), '--manifest-out', str(top / 'manifest.json'))
        self.assertEqual((status, out), (0, 'OK tree-inventory\n'))
        manifest = json.loads((top / 'manifest.json').read_text())
        self.assertEqual([e['path'] for e in manifest['entries']],
                         ['node_modules/@sveltejs', 'node_modules/@sveltejs/mcp', 'node_modules/@sveltejs/mcp/package.json', 'node_modules/pkg',
                          'node_modules/pkg/package.json'])

    def test_a_clean_inventory_without_an_output_path_writes_nothing(self):
        top = self.installed({'node_modules/pkg': {'version': '1.0.0'}})
        status, out = run_main('tree-inventory', '--root', str(top), '--lock', str(top / 'lock.json'))
        self.assertEqual((status, out), (0, 'OK tree-inventory\n'))
        self.assertEqual(sorted(p.name for p in top.iterdir()), ['lock.json', 'node_modules'])

    def test_an_inventory_with_a_finding_writes_no_manifest(self):
        top = self.installed({})
        status, out = run_main('tree-inventory', '--root', str(top), '--lock', str(top / 'lock.json'), '--manifest-out', str(top / 'manifest.json'))
        self.assertEqual(status, 1)
        self.assertEqual(out, "FAIL TI-EXTRA 'node_modules/pkg': package directory has no lock entry\n")
        self.assertFalse((top / 'manifest.json').exists())


class ThePlanCommand(unittest.TestCase):
    def trees(self):
        top = scratch(self)
        for name in ('base', 'head'):
            (top / name).mkdir()
        return top

    def test_it_prints_the_plan_and_appends_it_to_the_summary_and_output_files(self):
        top = self.trees()
        (top / 'summary.md').write_text('earlier\n')
        status, out = run_main('plan', '--dir', str(top / 'head'), '--base-dir', str(top / 'base'),
                               '--summary', str(top / 'summary.md'), '--output', str(top / 'plan.txt'))
        lines = ['t_dep=false', 't=false', 'toolchain_changed=false', 'node_bump=false', 'changed_tool_files=0']
        self.assertEqual(status, 0)
        self.assertEqual(out, ''.join('PLAN %s\n' % line for line in lines) + 'OK plan\n')
        self.assertEqual((top / 'plan.txt').read_text(), '\n'.join(lines) + '\n')
        self.assertEqual((top / 'summary.md').read_text(), 'earlier\n### dashboard plan\n\n' + ''.join('- %s\n' % line for line in lines))

    def test_it_writes_no_file_that_it_was_not_asked_for(self):
        top = self.trees()
        status, _out = run_main('plan', '--dir', str(top / 'head'), '--base-dir', str(top / 'base'))
        self.assertEqual(status, 0)
        self.assertEqual(sorted(p.name for p in top.iterdir()), ['base', 'head'])

    def test_the_toolchain_report_prints_no_plan_and_changes_no_file(self):
        top = self.trees()
        status, out = run_main('plan', '--toolchain-changed', '--dir', str(top / 'head'), '--base-dir', str(top / 'base'),
                               '--summary', str(top / 'summary.md'))
        self.assertEqual((status, out), (0, 'OK plan\n'))
        self.assertFalse((top / 'summary.md').exists())


class TheExitStatusAndOutputOfMain(unittest.TestCase):
    def agent_tree(self, extra=None):
        top = scratch(self)
        files = {'.sonarcloud.properties': gate.SONARCLOUD_PROPERTIES, 'AGENTS.md': 'Plain text.\n', '.gitignore': 'x\n'}
        files.update(extra or {})
        for path, text in files.items():
            (top / path).parent.mkdir(parents=True, exist_ok=True)
            (top / path).write_bytes(text if isinstance(text, bytes) else text.encode())
        return top

    def test_a_clean_tree_prints_ok_and_exits_zero(self):
        self.assertEqual(run_main('agent-config', '--dir', str(self.agent_tree())), (0, 'OK agent-config\n'))

    def test_a_finding_is_printed_with_its_prefix_and_exits_one_without_an_ok_line(self):
        status, out = run_main('agent-config', '--dir', str(self.agent_tree({'apps/CLAUDE.md': 'x'})))
        self.assertEqual(status, 1)
        self.assertTrue(out.startswith("FAIL AC-INSTR-MD 'apps/CLAUDE.md'"), out)
        self.assertNotIn('OK agent-config', out)

    def test_a_tree_that_cannot_be_read_exits_two(self):
        status, out = run_main('agent-config', '--dir', str(scratch(self) / 'missing'))
        self.assertEqual(status, 2)
        self.assertTrue(out.startswith('CANNOT-CHECK cannot list directory: [Errno 2] No such file or directory'), out)
        self.assertEqual(out.count('\n'), 1)

    def test_an_error_that_is_no_refusal_of_the_judge_exits_two_and_is_named_by_its_type_only(self):
        def broken(args, head, base, rep):
            raise KeyError('private detail')
        with mock.patch.dict(gate.HEAD_COMMANDS, {'agent-config': broken}):
            status, out = run_main('agent-config', '--dir', str(self.agent_tree()))
        self.assertEqual((status, out), (2, 'CANNOT-CHECK internal error KeyError\n'))

    def test_a_date_that_is_not_a_calendar_day_and_a_flag_of_another_command_are_refused(self):
        tree = str(self.agent_tree())
        self.assertEqual(run_main('agent-config', '--dir', tree, '--today', '2026-13-01'),
                         (2, 'CANNOT-CHECK --today must be a calendar day YYYY-MM-DD\n'))
        self.assertEqual(run_main('agent-config', '--dir', tree, '--no-tag-lookup'),
                         (2, 'CANNOT-CHECK --no-tag-lookup belongs to workflow-pin only\n'))
