"""The `if __name__ == '__main__'` blocks and the `sys.path` blocks of the lane's files, run in this process.

Each file is run by path with `runpy.run_path(..., run_name='__main__')`, so the block that a script start runs is the very code a script start runs: with argv and the
standard streams replaced, `os._exit` turned into an exception (a start of `box.py` or `mcp_filter.py` ends with it), and the entry of `sys.path` that the file's own block
adds taken out first (a copy of the list: `sys.path` is not written). The latch is the process's own (`tests/__init__.py` set it before box.py was imported), so a run of box.py
as `__main__` cannot start anything: it is a second copy of the module with a registry of its own and the audit hook captured instead of installed, and every command used
here is one that stops before a host command.

This is the only test file that may import runpy (the safety scan names it, allows `runpy.run_path` and one shape of `sys.path` patch, and refuses both anywhere else)."""

import contextlib
import io
import os
import pathlib
import runpy
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

from tools.dashboard import box, generate, images, mcp_filter, toolchain, treehash

DASHBOARD = pathlib.Path(box.__file__).resolve().parent
REPO = str(DASHBOARD.parents[1])
# the files whose `__main__` block this file runs: the scan holds this table to the lane's own files and every `runpy.run_path` here to a row of it
ENTRY_PATHS = {
    'box.py': str(DASHBOARD / 'box.py'), 'gate.py': str(DASHBOARD / 'gate.py'), 'generate.py': str(DASHBOARD / 'generate.py'), 'images.py': str(DASHBOARD / 'images.py'),
    'lock_review.py': str(DASHBOARD / 'lock_review.py'), 'mcp_filter.py': str(DASHBOARD / 'mcp_filter.py'), 'svelte_docs.py': str(DASHBOARD / 'svelte_docs.py'),
    'toolchain.py': str(DASHBOARD / 'toolchain.py'), 'treehash.py': str(DASHBOARD / 'treehash.py')}


class Exited(BaseException):
    """What `os._exit` raises here: the process does not end, and the status is kept."""

    def __init__(self, status):
        super().__init__(status)
        self.status = status


class BrokenStream(io.StringIO):
    """A standard stream that cannot be flushed (closed, or a broken pipe)."""

    def __init__(self, error, flushes_first=0):
        super().__init__()
        self.error = error
        self.flushes_first = flushes_first          # how many flushes work before it breaks

    def flush(self):
        if self.flushes_first <= 0:
            raise self.error
        self.flushes_first -= 1


def not_exiting(status):
    raise Exited(status)


class Run:
    def __init__(self):
        self.status = None
        self.stdout = ''
        self.stderr = ''
        self.path = None


class EntryPoints(unittest.TestCase):

    def run_file(self, name, argv, *, stdin=b'', hide_root=True, streams=None, environ=None, modules=(),
                 _join=os.path.join, _dirname=os.path.dirname, _realpath=os.path.realpath,
                 _run=runpy.run_path, _paths=types.MappingProxyType(dict(ENTRY_PATHS))):
        """The file's `__main__` block with `argv`: the status it ends with (an exit, a SystemExit or the return of os._exit), what it wrote, and the `sys.path` it left."""
        path = ENTRY_PATHS[name]
        out, err = streams if streams is not None else (io.StringIO(), io.StringIO())
        result = Run()
        stdin_stream = io.TextIOWrapper(io.BytesIO(stdin))
        with contextlib.ExitStack() as stack:
            if hide_root:
                stack.enter_context(mock.patch.object(sys, 'path', [p for p in sys.path if p != REPO]))
            stack.enter_context(mock.patch.object(sys, 'argv', [path, *argv]))
            stack.enter_context(mock.patch.object(sys, 'stdout', out))
            stack.enter_context(mock.patch.object(sys, 'stderr', err))
            stack.enter_context(mock.patch.object(sys, 'stdin', stdin_stream))
            stack.enter_context(mock.patch.object(os, '_exit', not_exiting))
            stack.enter_context(mock.patch.dict(os.environ, environ or {}))
            if modules:
                stack.enter_context(mock.patch.dict(sys.modules))
                for module in modules:
                    sys.modules.pop(f'tools.dashboard.{module}')
            if name == 'box.py':
                stack.enter_context(mock.patch.object(sys, 'addaudithook', lambda hook: None))       # the copy is a second module: it must not add a hook of its own
            try:
                if name not in ('box.py', 'gate.py', 'generate.py', 'images.py', 'lock_review.py', 'mcp_filter.py', 'svelte_docs.py', 'toolchain.py', 'treehash.py') or path != _paths[name] \
                        or path != _join(_dirname(_dirname(_realpath(EntryPoints.run_file.__code__.co_filename))), name) \
                        or not _realpath(path).endswith('/tools/dashboard/' + name) or runpy.run_path is not _run:
                    raise AssertionError(f"{name} is not one of the lane's own files in the directory above this one")          # asked of os and of the file name in this method's own code object now (a module attribute can be patched, a code object's file name cannot), not of anything this module holds
                runpy.run_path(ENTRY_PATHS[name], run_name='__main__')
            except SystemExit as exc:
                result.status = exc.code
            except Exited as exc:
                result.status = exc.status
            result.path = list(sys.path)
        result.stdout, result.stderr = out.getvalue(), err.getvalue()
        return result

    # -- the sys.path block: every file adds its repository root when it is missing, where it always has (the end, or the front for gate.py)
    def test_every_file_with_a_block_puts_its_repository_root_on_sys_path_when_it_is_missing(self):
        for name, at_front in (('box.py', False), ('gate.py', True), ('generate.py', False), ('images.py', False), ('lock_review.py', False), ('svelte_docs.py', False),
                               ('toolchain.py', False)):
            with self.subTest(name):
                run = self.run_file(name, ['--no-such-flag'] if name != 'box.py' else ['bogus'], modules=('box',) if name == 'box.py' else ())
                self.assertNotIn(run.status, (None, 0))
                self.assertEqual(run.path.count(REPO), 1, name)
                self.assertEqual(run.path.index(REPO), 0 if at_front else len(run.path) - 1, name)

    def test_a_root_that_is_already_on_sys_path_is_not_added_twice(self):
        run = self.run_file('generate.py', ['--no-such-flag'], hide_root=False)
        self.assertEqual(run.status, 2)
        self.assertEqual(run.path.count(REPO), 1)

    # -- box.py
    def test_box_py_as_a_script_runs_main_and_ends_with_its_status(self):
        run = self.run_file('box.py', [], modules=('box',))
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn("box.py: usage: box.py mcp | mcp-cli", run.stderr)
        run = self.run_file('box.py', ['bogus'], modules=('box',))
        self.assertEqual((run.status, run.stdout), (2, ""))
        self.assertIn("box.py: unknown command 'bogus'\n", run.stderr)

    def test_box_py_as_a_script_flushes_what_it_wrote_and_ends_even_when_a_stream_is_broken(self):
        for error in (OSError('broken pipe'), ValueError('I/O operation on closed file')):
            out, err = BrokenStream(error), BrokenStream(error, flushes_first=1)          # main flushes the message itself, the end of the file flushes again
            run = self.run_file('box.py', ['bogus'], streams=(out, err), modules=('box',))
            self.assertEqual(run.status, 2)
            self.assertIn("box.py: unknown command 'bogus'\n", err.getvalue())

    def test_a_copy_of_box_py_under_the_sandbox_home_stops_before_main_runs(self):
        home = tempfile.mkdtemp(prefix='oc-entry-home-')
        self.addCleanup(shutil.rmtree, home, True)
        os.symlink(REPO, os.path.join(home, box.SANDBOX_NAME))              # the sandbox directory of this HOME is the checkout the file is run from
        out, err = io.StringIO(), io.StringIO()
        run = self.run_file('box.py', ['bogus'], streams=(out, err), environ={'HOME': home}, modules=('box',))
        self.assertEqual(run.status, 1)
        self.assertIn("box.py: refused: this launcher must not run from inside the sandbox directory\n", run.stderr)
        self.assertNotIn("unknown command", run.stderr)       # and `bogus` was never looked at
        self.assertEqual(run.stdout, '')

    # -- mcp_filter.py
    def test_mcp_filter_as_a_script_refuses_a_missing_command_and_a_launch_form_that_is_not_the_one(self):
        run = self.run_file('mcp_filter.py', [])
        self.assertEqual((run.status, run.stdout), (2, ""))
        self.assertIn("usage: mcp_filter.py -- <command> [args...]\n", run.stderr)
        run = self.run_file('mcp_filter.py', ['--', '/usr/bin/podman', 'ps'])
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn('refused: only `/usr/bin/python3 -I -B -c CODE`', run.stderr)

    def test_mcp_filter_as_a_script_ends_even_when_a_stream_cannot_be_flushed(self):
        for error in (OSError('broken pipe'), ValueError('I/O operation on closed file')):
            err = BrokenStream(error)
            run = self.run_file('mcp_filter.py', [], streams=(BrokenStream(error), err))
            self.assertEqual(run.status, 2)
            self.assertIn('usage: mcp_filter.py -- <command> [args...]\n', err.getvalue())

    def test_mcp_filter_finds_box_py_of_its_own_repository(self):
        with mock.patch.object(sys, 'path', [p for p in sys.path if p != REPO]):
            found = mcp_filter._box()
            self.assertEqual(sys.path[-1], REPO)
        self.assertIs(found, box)

    # -- the files that end with sys.exit(main())
    def test_generate_as_a_script_writes_the_generator_record_and_exits_zero(self):
        run = self.run_file('generate.py', ['record'])
        self.assertEqual(run.status, 0)
        self.assertEqual(run.stdout, generate.generator_md(toolchain.NODE_VERSION))

    def test_generate_as_a_script_exits_with_the_usage_status_of_its_parser(self):
        run = self.run_file('generate.py', ['bogus'])
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn('invalid choice', run.stderr)

    def test_svelte_docs_as_a_script_exits_with_the_usage_status_of_its_parser(self):
        run = self.run_file('svelte_docs.py', ['bogus'])
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn("invalid choice: 'bogus'", run.stderr)

    def test_gate_as_a_script_exits_with_the_usage_status_of_its_parser(self):
        run = self.run_file('gate.py', ['bogus'])
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn("invalid choice: 'bogus'", run.stderr)

    def test_images_as_a_script_prints_the_build_arguments_of_a_kind(self):
        run = self.run_file('images.py', ['build-args', 'userspace'])
        self.assertEqual(run.status, 0)
        self.assertEqual(run.stdout, ' '.join(images.build_args('userspace')) + '\n')
        run = self.run_file('images.py', ['build-args', 'nothing'])
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn('invalid choice', run.stderr)

    def test_lock_review_as_a_script_refuses_a_date_that_is_not_one(self):
        run = self.run_file('lock_review.py', ['--today', 'bogus'])
        self.assertNotEqual(run.status, 0)
        self.assertEqual(run.stdout, '')
        self.assertTrue(run.stderr, 'a refusal is said on the standard error stream')

    def test_toolchain_as_a_script_exits_with_the_usage_status_of_its_parser(self):
        run = self.run_file('toolchain.py', ['bogus'])
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn("invalid choice: 'bogus'", run.stderr)

    def test_treehash_as_a_script_prints_the_listing_of_a_tree(self):
        root = tempfile.mkdtemp(prefix='oc-entry-tree-')
        self.addCleanup(shutil.rmtree, root, True)
        pathlib.Path(root, 'a.txt').write_text('one')
        pathlib.Path(root, 'b.txt').write_text('two')
        run = self.run_file('treehash.py', ['--entries', root], hide_root=False)
        self.assertEqual(run.status, 0)
        self.assertEqual(run.stdout, '\n'.join(treehash.entries(root, None)) + '\n')
        run = self.run_file('treehash.py', [], hide_root=False)
        self.assertEqual((run.status, run.stdout), (2, ''))
        self.assertIn(treehash.USAGE + "\n", run.stderr)
