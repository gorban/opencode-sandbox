"""CLI path guards reject agent-writable sandbox inputs before any command action runs."""

import ast
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tools.dashboard import box, gate, generate, images, svelte_docs, toolchain
from tools.dashboard.supervisor import CheckError


class SandboxPaths(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='dashboard-cli-paths-')
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.sandbox = self.home / 'opencode-sandbox'
        self.sandbox.mkdir()
        self.bad = str(self.sandbox / 'input')
        self.safe = str(self.home / 'safe')

    def test_svelte_docs_guards_every_subcommand_path(self):
        base = {
            'resolve': ['resolve', '--app-lock', self.safe, '--svelte-dev-commit', 'a' * 40, '--pnpm-version', '1.2.3'],
            'refresh': ['refresh', '--inputs', self.safe, '--app-lock', self.safe, '--out', self.safe],
            'rederive': ['rederive', '--repo', self.safe, '--head', 'a' * 40, '--verdict-out', self.safe],
            'check': ['check'],
            'compare': ['compare', '--repo', self.safe, '--head', 'a' * 40, '--verdict', self.safe],
        }
        path_flags = {
            'resolve': ('--app-lock',),
            'refresh': ('--lock', '--inputs', '--app-lock', '--out', '--scratch'),
            'rederive': ('--repo', '--verdict-out', '--scratch'),
            'check': ('--repo', '--dir', '--app-lock', '--refresh-report', '--lock'),
            'compare': ('--repo', '--verdict'),
        }
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(svelte_docs, 'cmd_resolve', return_value=0), \
                mock.patch.object(svelte_docs, 'cmd_refresh', return_value=0), \
                mock.patch.object(svelte_docs, 'cmd_rederive', return_value=0), \
                mock.patch.object(svelte_docs, 'cmd_check', return_value=0), \
                mock.patch.object(svelte_docs, 'cmd_compare', return_value=0):
            for command, flags in path_flags.items():
                for flag in flags:
                    with self.subTest(command=command, flag=flag), \
                            contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                        code = svelte_docs.main(base[command] + [flag, self.bad])
                        self.assertEqual(code, 1)
                        self.assertIn('sandbox', err.getvalue())

    def test_svelte_docs_guards_working_directory_before_dispatch(self):
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(svelte_docs.os, 'getcwd', return_value=str(self.sandbox)), \
                mock.patch.object(svelte_docs, 'cmd_check', return_value=0), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code = svelte_docs.main(['check'])
        self.assertEqual(code, 1)
        self.assertIn('sandbox', err.getvalue())

    def test_svelte_docs_default_scratch_uses_account_home(self):
        with mock.patch.dict(os.environ, {'HOME': str(self.sandbox)}), \
                mock.patch.object(svelte_docs.gate, 'account_home', return_value=str(self.home)):
            self.assertEqual(svelte_docs.default_scratch_root(), str(self.home / '.cache' / 'oc-dashboard-docs'))

    def linked_sandbox_path(self):
        target = self.home / 'outside'
        target.mkdir()
        link = self.sandbox / 'outside'
        link.symlink_to(target, target_is_directory=True)
        return link / 'input'

    def test_box_guard_refuses_a_link_spelled_inside_sandbox(self):
        path = self.linked_sandbox_path()
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(box, 'account_home', return_value=str(self.home)), \
                self.assertRaisesRegex(box.BoxError, 'sandbox'):
            box.refuse_in_sandbox(path)

    def test_gate_guard_refuses_a_link_spelled_inside_sandbox(self):
        path = self.linked_sandbox_path()
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                self.assertRaisesRegex(gate.CannotCheck, 'sandbox'):
            gate.refuse_under_sandbox([path], home_lookup=lambda: str(self.home))

    def symlinked_home_path(self):
        real_home = self.home / 'real'
        real_home.mkdir()
        alias_home = self.home / 'alias'
        alias_home.symlink_to(real_home, target_is_directory=True)
        sandbox = alias_home / 'opencode-sandbox'
        sandbox.mkdir()
        outside = self.home / 'outside'
        outside.mkdir()
        link = sandbox / 'outside'
        link.symlink_to(outside, target_is_directory=True)
        return alias_home, link / 'input'

    def test_box_guard_refuses_a_link_under_a_symlinked_home(self):
        alias_home, path = self.symlinked_home_path()
        with mock.patch.dict(os.environ, {'HOME': str(alias_home)}), \
                mock.patch.object(box, 'account_home', return_value=str(alias_home)), \
                self.assertRaisesRegex(box.BoxError, 'sandbox'):
            box.refuse_in_sandbox(path)

    def test_gate_guard_refuses_a_link_under_a_symlinked_home(self):
        alias_home, path = self.symlinked_home_path()
        with mock.patch.dict(os.environ, {'HOME': str(alias_home)}), \
                self.assertRaisesRegex(gate.CannotCheck, 'sandbox'):
            gate.refuse_under_sandbox([path], home_lookup=lambda: str(alias_home))

    def test_toolchain_guards_repository_and_keyring_before_actions(self):
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(toolchain, 'account_home', return_value=self.home), \
                mock.patch.object(toolchain, 'run_plain', return_value=0), \
                mock.patch.object(toolchain, 'run_supervised', return_value=0):
            for argv in (['--repo-root', self.bad, 'validate'],
                         ['relock-check', '--keyring', self.bad],
                         ['provision', 'node', '--into', self.bad]):
                with self.subTest(argv=argv), contextlib.redirect_stdout(io.StringIO()) as out:
                    code = toolchain.main(argv)
                self.assertEqual(code, 2)
                self.assertIn('sandbox', out.getvalue().lower())
            with mock.patch.object(toolchain.os, 'getcwd', return_value=str(self.sandbox)), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                code = toolchain.main(['validate'])
            self.assertEqual(code, 2)
            self.assertIn('sandbox', out.getvalue().lower())

    def test_toolchain_keyring_helper_refuses_sandbox_file(self):
        keyring = self.sandbox / 'keyring'
        keyring.write_bytes(b'keyring')
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(toolchain, 'account_home', return_value=self.home), \
                self.assertRaisesRegex(CheckError, 'sandbox'):
            toolchain.resolve_keyring(keyring)

    def test_toolchain_guard_uses_the_account_home_without_home_env(self):
        with mock.patch.dict(os.environ, {'HOME': ''}), \
                mock.patch.object(toolchain, 'account_home', return_value=self.home), \
                self.assertRaisesRegex(CheckError, 'sandbox'):
            toolchain.refuse_sandbox_paths(self.sandbox)

    def test_toolchain_guard_refuses_a_link_inside_sandbox(self):
        target = self.home / 'outside'
        target.write_text('keyring')
        link = self.sandbox / 'keyring'
        link.symlink_to(target)
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(toolchain, 'account_home', return_value=self.home), \
                self.assertRaisesRegex(CheckError, 'sandbox'):
            toolchain.refuse_sandbox_paths(link)

    def test_toolchain_guard_refuses_a_link_under_a_symlinked_home(self):
        alias_home, path = self.symlinked_home_path()
        with mock.patch.dict(os.environ, {'HOME': str(alias_home)}), \
                mock.patch.object(toolchain, 'account_home', return_value=alias_home), \
                self.assertRaisesRegex(CheckError, 'sandbox'):
            toolchain.refuse_sandbox_paths(path)

    def test_toolchain_uses_one_https_protocol_literal_for_curl(self):
        source = Path(toolchain.__file__).read_text(encoding='utf-8')
        protocol_literals = [node for node in ast.walk(ast.parse(source))
                             if isinstance(node, ast.Constant) and node.value == '=https']
        self.assertEqual(len(protocol_literals), 1)
        self.assertEqual(toolchain.CURL_HTTPS_ONLY,
                         ('--proto', '=https', '--proto-redir', '=https'))

    def test_images_guards_file_and_working_directory_before_actions(self):
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(toolchain, 'account_home', return_value=self.home), \
                mock.patch.object(images, 'read_images_lock', side_effect=CheckError('downstream', status=2)):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = images.main(['check-record', 'userspace', self.bad])
            self.assertEqual(code, 2)
            self.assertIn('sandbox', out.getvalue().lower())
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch.object(toolchain, 'account_home', return_value=self.home), \
                mock.patch.object(images.os, 'getcwd', return_value=str(self.sandbox)), \
                mock.patch.object(images, 'build_args', return_value=[]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            code = images.main(['build-args', 'userspace'])
        self.assertEqual(code, 2)
        self.assertIn('sandbox', out.getvalue().lower())

    def test_generate_guards_all_command_paths_before_actions(self):
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}), \
                mock.patch('tools.dashboard.box.sandbox_roots', return_value=[str(self.sandbox)]), \
                mock.patch.object(generate, 'default_context', return_value=object()), \
                mock.patch.object(generate, 'run_generator', return_value=0), \
                mock.patch.object(generate, 'register_skeleton', return_value='skeleton'), \
                mock.patch.object(generate, 'generator_md', return_value='record'):
            for argv in (['run', '--repo', self.safe, '--cache', self.bad],
                         ['register', '--app', self.bad]):
                with self.subTest(argv=argv):
                    out = io.StringIO()
                    code = generate.main(argv, stdout=out)
                    self.assertEqual(code, 2)
                    self.assertIn('sandbox', out.getvalue())
            with mock.patch.object(generate.os, 'getcwd', return_value=str(self.sandbox)):
                out = io.StringIO()
                code = generate.main(['record'], stdout=out)
            self.assertEqual(code, 2)
            self.assertIn('sandbox', out.getvalue())

    def test_cached_tarball_is_read_with_a_size_bound(self):
        spec = generate.TARBALLS[0]
        (self.home / spec['file']).write_bytes(b'cached')
        with mock.patch.object(Path, 'read_bytes', side_effect=AssertionError('unbounded read')):
            self.assertEqual(generate._cached_tarball(self.home, spec), b'cached')

    def test_cached_tarball_rechecks_file_type_and_limit(self):
        spec = generate.TARBALLS[0]
        path = self.home / spec['file']
        self.assertIsNone(generate._cached_tarball(self.home, spec))
        path.symlink_to(self.home / 'target')
        self.assertIsNone(generate._cached_tarball(self.home, spec))
        path.unlink()
        path.write_bytes(b'cached')
        with mock.patch.object(generate.os, 'fstat', return_value=mock.Mock(st_mode=generate.stat.S_IFDIR)):
            self.assertIsNone(generate._cached_tarball(self.home, spec))
        with path.open('wb') as fh:
            fh.truncate(generate.TARBALL_CAP + 1)
        with self.assertRaisesRegex(generate.GenError, 'too large'):
            generate._cached_tarball(self.home, spec)

    def test_cached_tarball_handles_a_directory_swapped_after_precheck(self):
        spec = generate.TARBALLS[0]
        path = self.home / spec['file']
        path.mkdir()
        with mock.patch.object(Path, 'is_file', return_value=True):
            self.assertIsNone(generate._cached_tarball(self.home, spec))

    def test_cached_tarball_closes_descriptor_if_file_wrapper_fails(self):
        spec = generate.TARBALLS[0]
        (self.home / spec['file']).write_bytes(b'cached')
        opened = []
        original_open = os.open

        def capture(*args, **kwargs):
            fd = original_open(*args, **kwargs)
            opened.append(fd)
            return fd

        with mock.patch.object(generate.os, 'open', side_effect=capture), \
                mock.patch.object(generate.os, 'fdopen', side_effect=OSError('wrapper failed')), \
                self.assertRaisesRegex(OSError, 'wrapper failed'):
            generate._cached_tarball(self.home, spec)
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            os.fstat(opened[0])

    def test_register_refuses_a_linked_package_file(self):
        app = self.home / 'app'
        app.mkdir()
        target = self.home / 'outside-package.json'
        target.write_text('{"devDependencies": {}}')
        (app / generate.PACKAGE_JSON).symlink_to(target)
        with self.assertRaisesRegex(generate.GenError, 'link'):
            generate.register_skeleton(str(app))

    def test_register_refuses_a_linked_parent_directory(self):
        app = self.home / 'app'
        app.mkdir()
        outside = self.home / 'outside'
        (outside / 'routes').mkdir(parents=True)
        (outside / 'routes' / '+layout.ts').write_text('external content')
        (app / 'src').symlink_to(outside)
        with self.assertRaisesRegex(generate.GenError, 'link'):
            generate.register_skeleton(str(app))

    def test_register_refuses_an_oversized_package_file(self):
        app = self.home / 'app'
        app.mkdir()
        with (app / generate.PACKAGE_JSON).open('wb') as fh:
            fh.truncate(generate.MAX_FILE + 1)
        with self.assertRaisesRegex(generate.GenError, 'too large'):
            generate.register_skeleton(str(app))

    def test_register_treats_a_directory_as_no_package_file(self):
        app = self.home / 'app'
        (app / generate.PACKAGE_JSON).mkdir(parents=True)
        self.assertIn('# Deviations', generate.register_skeleton(str(app)))

    def test_register_treats_a_missing_app_as_empty_and_refuses_linked_root(self):
        missing = self.home / 'missing'
        self.assertIn('# Deviations', generate.register_skeleton(str(missing)))
        target = self.home / 'target'
        target.mkdir()
        missing.symlink_to(target)
        with self.assertRaisesRegex(generate.GenError, 'link'):
            generate.register_skeleton(str(missing))

    def test_register_closes_descriptors_if_file_wrapper_fails(self):
        app = self.home / 'app'
        app.mkdir()
        (app / generate.PACKAGE_JSON).write_text('{}')
        opened = []
        original_open = os.open

        def capture(*args, **kwargs):
            fd = original_open(*args, **kwargs)
            opened.append(fd)
            return fd

        with mock.patch.object(generate.os, 'open', side_effect=capture), \
                mock.patch.object(generate.os, 'fdopen', side_effect=OSError('wrapper failed')), \
                self.assertRaisesRegex(OSError, 'wrapper failed'):
            generate.register_skeleton(str(app))
        self.assertTrue(opened)
        for fd in opened:
            with self.subTest(fd=fd), self.assertRaises(OSError):
                os.fstat(fd)


if __name__ == '__main__':
    unittest.main()
