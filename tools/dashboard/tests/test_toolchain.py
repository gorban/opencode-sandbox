"""Offline checks for the dashboard Node pin, the persistent Node directory and the tools/ci coupling.

Nothing here downloads, runs mise or runs Node. Provisioning is exercised with a fake runner; the
real run (a throwaway rootless Podman box) is a probe recorded in the stream report.
"""

import ast
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile
import textwrap
import unittest
from unittest import mock

from tools.dashboard import box, toolchain as tc
from tools.dashboard.supervisor import CheckError, Supervisor

ROOT = Path(__file__).resolve().parents[3]
INTERPRETER = ('/usr/bin/python3', '-I', '-B')
CI_SOURCE = (ROOT / 'tools/ci/toolchain.py').read_bytes()


def ci_variant(old, new, count=1):
    text = CI_SOURCE.decode()
    assert old in text, old
    return text.replace(old, new, count).encode()


class Scratch(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='oc-dashboard-tc-')
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def make_repo(self, *, toolchain=None, supervisor=None, lock=None, manifest=None):
        repo = self.tmp / 'repo'
        shutil.rmtree(repo, ignore_errors=True)
        (repo / 'tools/dashboard').mkdir(parents=True)
        (repo / 'tools/ci').mkdir(parents=True)
        (repo / 'tools/dashboard/mise.toml').write_bytes(manifest if manifest is not None else (ROOT / 'tools/dashboard/mise.toml').read_bytes())
        (repo / 'tools/dashboard/mise.lock').write_bytes(lock if lock is not None else (ROOT / 'tools/dashboard/mise.lock').read_bytes())
        (repo / 'tools/ci/toolchain.py').write_bytes(toolchain if toolchain is not None else CI_SOURCE)
        (repo / 'tools/ci/supervisor.py').write_bytes(supervisor if supervisor is not None else (ROOT / 'tools/ci/supervisor.py').read_bytes())
        (repo / 'tools/ci/run.py').write_bytes((ROOT / 'tools/ci/run.py').read_bytes())
        return repo


class ConstantReaderTests(unittest.TestCase):
    def read(self, source, name='X', kind=str):
        return tc.read_constant(textwrap.dedent(source).encode(), name, kind)

    def test_accepts_one_plain_module_level_literal(self):
        self.assertEqual(self.read("X = 'a'\n"), 'a')
        self.assertEqual(self.read('X = 5\nY = 6\n', kind=int), 5)
        self.assertEqual(self.read("# comment\nimport os\n\ndef f():\n    X2 = 1\n\nX = 'z'\n"), 'z')

    def test_every_unreadable_shape_is_refused(self):
        shapes = {
            'f-string': "X = f'{1}a'\n",
            'annotation': "X: str = 'a'\n",
            'annotation without value': "X: str\nX = 'a'\n",
            'computed': "X = 'a' + 'b'\n",
            'call': "X = str('a')\n",
            'name': "Y = 'a'\nX = Y\n",
            'rebinding in if': "X = 'a'\nif True:\n    X = 'b'\n",
            'only in if': "if True:\n    X = 'b'\n",
            'tuple assignment': "X, Y = 'a', 'b'\n",
            'chained': "X = Y = 'a'\n",
            'augmented': "X = 'a'\nX += 'b'\n",
            'duplicate': "X = 'a'\nX = 'b'\n",
            'missing': "Y = 'a'\n",
            'renamed': "X_ = 'a'\n",
            'wrong type': "X = 5\n",
            'bytes': "X = b'a'\n",
            'bool for int': "X = True\n",
            'negative number': "X = -1\n",
            'globals': "X = 'a'\nglobals()['X'] = 'b'\n",
            'vars': "X = 'a'\nvars()['X'] = 'b'\n",
            'setattr': "import sys\nX = 'a'\nsetattr(sys.modules[__name__], 'X', 'b')\n",
            'exec': "X = 'a'\nexec('X = 1')\n",
            'eval': "X = 'a'\neval('1')\n",
            'dunder dict': "import sys\nX = 'a'\nsys.modules[__name__].__dict__['X'] = 'b'\n",
            'attribute store': "import m\nX = 'a'\nm.X = 'b'\n",
            'for target': "X = 'a'\nfor X in ():\n    pass\n",
            'with target': "X = 'a'\nwith open('f') as X:\n    pass\n",
            'import as': "X = 'a'\nimport os as X\n",
            'from import': "X = 'a'\nfrom os import path as X\n",
            'star import': "X = 'a'\nfrom os import *\n",
            'function': "X = 'a'\ndef X():\n    pass\n",
            'class': "X = 'a'\nclass X:\n    pass\n",
            'global statement': "X = 'a'\ndef f():\n    global X\n    X = 'b'\n",
            'walrus': "X = 'a'\n(X := 'b')\n",
            'except name': "X = 'a'\ntry:\n    pass\nexcept Exception as X:\n    pass\n",
            'match capture': "X = 'a'\nmatch 1:\n    case X:\n        pass\n",
            'delete': "X = 'a'\ndel X\n",
            'syntax error': "X = \n",
            'null byte': "X = 'a'\x00\n",
        }
        for label, source in shapes.items():
            with self.subTest(label), self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                tc.read_constant(source.encode(), 'X', int if label == 'bool for int' else str)

    def test_non_utf8_and_oversize_sources_are_refused(self):
        for source in (b"X = 'a'\n\xff", b'#' * (tc.SOURCE_LIMIT + 1), 'str'):
            with self.subTest(type(source)), self.assertRaises(CheckError):
                tc.read_constant(source, 'X', str)

    def test_the_real_tools_ci_file_is_readable_and_equal(self):
        self.assertEqual(tc.read_mise_constants(CI_SOURCE), tc.own_mise_constants())
        self.assertEqual(tc.ci_pin_differences(CI_SOURCE), [])

    def test_the_dashboard_file_can_be_read_by_the_same_reader(self):
        source = (ROOT / 'tools/dashboard/toolchain.py').read_bytes()
        self.assertEqual(tc.read_constant(source, 'NODE_VERSION', str), tc.NODE_VERSION)
        self.assertEqual(tc.read_constant(source, 'NPM_VERSION', str), tc.NPM_VERSION)
        self.assertEqual((tc.NODE_VERSION, tc.NPM_VERSION), ('26.13.1', '11.20.0'))
        self.assertEqual(tc.read_mise_constants(source), tc.own_mise_constants())

    def test_nothing_is_executed_while_reading(self):
        marker = Path(tempfile.gettempdir()) / f'oc-dashboard-ran-{os.getpid()}'
        source = f"import os\nos.system('touch {marker}')\nX = 'a'\n".encode()
        self.assertEqual(tc.read_constant(source, 'X', str), 'a')
        self.assertFalse(marker.exists())


class PinTests(Scratch):
    def test_each_differing_constant_is_its_own_reason(self):
        variants = {
            'MISE_URL': ci_variant('v2026.10.21/mise-v2026.10.21', 'v2026.10.22/mise-v2026.10.22', 1),
            'MISE_ARCHIVE_SHA': ci_variant("MISE_ARCHIVE_SHA = 'e1", "MISE_ARCHIVE_SHA = 'f1"),
            'MISE_BINARY_SHA': ci_variant("MISE_BINARY_SHA = 'cc", "MISE_BINARY_SHA = 'dd"),
            'MISE_MEMBER': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'mise/bin/mise2'"),
            'MISE_BINARY_SIZE': ci_variant('MISE_BINARY_SIZE = 175698560', 'MISE_BINARY_SIZE = 175698561'),
        }
        for name, source in variants.items():
            with self.subTest(name):
                reasons = tc.ci_pin_differences(source)
                self.assertEqual(len(reasons), 1, reasons)
                self.assertTrue(reasons[0].startswith(f'{name} differs'))
        both = ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'x'")
        both = both.replace(b'MISE_BINARY_SIZE = 175698560', b'MISE_BINARY_SIZE = 1')
        self.assertEqual(len(tc.ci_pin_differences(both)), 2)

    def test_int_pin_must_be_an_exact_int(self):
        with self.assertRaises(CheckError):
            tc.ci_pin_differences(ci_variant('MISE_BINARY_SIZE = 175698560', 'MISE_BINARY_SIZE = 175698560.0'))

    def test_validate_fails_on_a_dashboard_domain_pr_and_notices_elsewhere(self):
        source = ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'mise/bin/other'")
        repo = self.make_repo(toolchain=source)
        with self.assertRaisesRegex(CheckError, 'mise pin moved'):
            tc.validate(repo)
        notices = tc.validate(repo, ci_pin_notice=True)
        self.assertEqual(len(notices), 1)
        self.assertIn('MISE_MEMBER', notices[0])

    def test_unreadable_constants_fail_like_a_difference(self):
        unreadable = {
            'missing': ci_variant("MISE_MEMBER = 'mise/bin/mise'\n", ''),
            'renamed': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER_X = 'mise/bin/mise'"),
            'duplicated': ci_variant("MISE_MEMBER = 'mise/bin/mise'\n", "MISE_MEMBER = 'mise/bin/mise'\nMISE_MEMBER = 'mise/bin/mise'\n"),
            'computed': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'mise/' + 'bin/mise'"),
            'f-string': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = f'mise/bin/{\"mise\"}'"),
            'in if': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'mise/bin/mise'\nif True:\n    MISE_MEMBER = 'x'"),
            'tuple': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER, OTHER = 'mise/bin/mise', 1"),
            'augmented': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'mise/bin/mise'\nMISE_MEMBER += ''"),
            'annotated': ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER: str = 'mise/bin/mise'"),
            'globals': CI_SOURCE + b"\nglobals()['MISE_MEMBER'] = 'x'\n",
            'syntax': CI_SOURCE + b"\nX = (\n",
        }
        for label, source in unreadable.items():
            with self.subTest(label):
                repo = self.make_repo(toolchain=source)
                with self.assertRaises(CheckError):
                    tc.validate(repo)
                self.assertEqual(len(tc.validate(repo, ci_pin_notice=True)), 1)
                self.assertTrue(tc.ci_notices(repo)[0].startswith('mise pin:'))

    def test_a_missing_tools_ci_file_is_unreadable(self):
        repo = self.make_repo()
        (repo / 'tools/ci/toolchain.py').unlink()
        with self.assertRaises(CheckError):
            tc.validate(repo)
        self.assertEqual(len(tc.validate(repo, ci_pin_notice=True)), 1)

    def test_a_symlinked_or_oversize_tools_ci_file_is_unreadable(self):
        repo = self.make_repo()
        (repo / 'tools/ci/toolchain.py').unlink()
        (repo / 'tools/ci/toolchain.py').symlink_to(ROOT / 'tools/ci/toolchain.py')
        with self.assertRaises(CheckError):
            tc.validate(repo)
        (repo / 'tools/ci/toolchain.py').unlink()
        (repo / 'tools/ci/toolchain.py').write_bytes(b'#' * (tc.SOURCE_LIMIT + 1))
        with self.assertRaises(CheckError):
            tc.validate(repo)

    def test_a_change_to_run_py_or_other_tools_ci_files_raises_nothing(self):
        repo = self.make_repo()
        (repo / 'tools/ci/run.py').write_text((repo / 'tools/ci/run.py').read_text() + '\n# changed\n')
        (repo / 'tools/ci/sonar_http.py').write_text('print(1)\n')
        self.assertEqual(tc.validate(repo), [])
        self.assertEqual(tc.ci_notices(repo), [])

    def test_no_module_of_tools_ci_is_imported_or_executed(self):
        repo = self.make_repo()
        helper = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'no_tools_ci_import.py'
        result = box.run_program([*INTERPRETER, str(helper), str(repo)], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, 'ok'), result.stderr)


class OriginNoticeTests(Scratch):
    def test_pristine_originals_raise_nothing(self):
        self.assertEqual(tc.ci_notices(self.make_repo()), [])
        self.assertEqual(tc.origin_notices(CI_SOURCE, (ROOT / 'tools/ci/supervisor.py').read_bytes()), [])

    def test_the_recorded_blobs_are_the_git_blob_ids_of_the_originals(self):
        self.assertEqual(tc.blob_id(CI_SOURCE), tc.ORIGIN_BLOBS['tools/ci/toolchain.py'])
        self.assertEqual(tc.blob_id((ROOT / 'tools/ci/supervisor.py').read_bytes()), tc.ORIGIN_BLOBS['tools/ci/supervisor.py'])
        self.assertEqual(tc.blob_id(b''), 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391')

    def test_each_reason_is_printed_separately(self):
        changed_supervisor = (ROOT / 'tools/ci/supervisor.py').read_bytes() + b'\n# fix\n'
        changed_toolchain = CI_SOURCE + b'\n# fix\n'
        repo = self.make_repo(toolchain=changed_toolchain, supervisor=changed_supervisor)
        notices = tc.ci_notices(repo)
        self.assertEqual(len(notices), 2)
        self.assertIn('tools/ci/toolchain.py', notices[0])
        self.assertIn('tools/ci/supervisor.py', notices[1])
        self.assertTrue(all(tc.ORIGIN_COMMIT[:12] in notice for notice in notices))
        both = self.make_repo(toolchain=ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'x'"),
                              supervisor=changed_supervisor)
        reasons = tc.ci_notices(both)
        self.assertEqual([r.split(':')[0] for r in reasons], ['mise pin', 'origin', 'origin'])
        self.assertEqual(len(reasons), 3)

    def test_a_missing_original_is_a_notice(self):
        notices = tc.origin_notices(None, None)
        self.assertEqual(len(notices), 2)

    def test_command_line_prints_one_notice_per_line(self):
        repo = self.make_repo(toolchain=CI_SOURCE + b'\n# fix\n')
        result = box.run_program([*INTERPRETER, str(ROOT / 'tools/dashboard/toolchain.py'), '--repo-root', str(repo),
                                 'ci-notices'], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('NOTICE origin: tools/ci/toolchain.py'))

    @unittest.skipUnless(shutil.which('git'), 'git is needed for the one-time comparison with the origin commit')
    def test_copied_helpers_equal_the_origin_commit_apart_from_the_allowed_differences(self):
        argv, env = box.git_argv(ROOT, ['cat-file', 'blob', f"{tc.ORIGIN_COMMIT}:tools/ci/toolchain.py"])
        shown = box.run_program(argv, capture_output=True, check=False, env=env)
        if shown.returncode != 0:
            self.skipTest('the origin commit is not available in this checkout')
        original = ast.parse(shown.stdout.decode())
        mine = ast.parse((ROOT / 'tools/dashboard/toolchain.py').read_text())

        def normalised(node):
            text = ast.dump(node)
            return text.replace("value=Name(id='ci', ctx=Load()), attr='CheckError'", "value=None, attr='CheckError'")

        class Strip(ast.NodeTransformer):
            def visit_Attribute(self, node):
                self.generic_visit(node)
                if isinstance(node.value, ast.Name) and node.value.id == 'ci' and node.attr in ('CheckError', 'run'):
                    return ast.Name(id=node.attr, ctx=node.ctx)
                return node

        def functions(tree):
            return {node.name: ast.dump(Strip().visit(node)) for node in tree.body if isinstance(node, ast.FunctionDef)}

        def assignments(tree):
            return {node.targets[0].id: ast.dump(node.value) for node in tree.body
                    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}

        left, right = assignments(original), assignments(mine)
        protocol = ast.dump(ast.Constant(value='=https'))
        self.assertEqual(right['HTTPS_PROTOCOL'], protocol)
        self.assertEqual(tc.HTTPS_PROTOCOL, '=https')

        # Model only the documented substitutions in the origin's bootstrap curl command.
        bootstrap = next(node for node in original.body
                         if isinstance(node, ast.FunctionDef) and node.name == 'bootstrap_mise')
        command = next(node.value for node in bootstrap.body if isinstance(node, ast.Assign)
                       and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'command')
        for option in ('--proto', '--proto-redir'):
            arguments = [index + 1 for index, node in enumerate(command.elts)
                         if isinstance(node, ast.Constant) and node.value == option]
            self.assertEqual(len(arguments), 1, option)
            index = arguments[0]
            self.assertEqual(ast.dump(command.elts[index]), protocol, option)
            command.elts[index] = ast.Name(id='HTTPS_PROTOCOL', ctx=ast.Load())

        theirs, ours = functions(original), functions(mine)
        for name in ('bounded_regular', 'extract_mise', 'bootstrap_mise', 'mise_environment', 'unique_json_object'):
            with self.subTest(name):
                self.assertEqual(theirs[name], ours[name])
        for name in ('MISE_DIRS', 'FILE_LIMITED_EXEC', *tc.CI_MISE_NAMES, 'ARCHIVE_LIMIT', 'SYSTEM_PYTHON'):
            with self.subTest(name):
                self.assertEqual(left[name], right[name])


class ValidateTests(Scratch):
    def test_the_committed_files_validate(self):
        self.assertEqual(tc.validate(ROOT), [])
        files = tc.validated_inputs(ROOT)
        self.assertEqual(set(files), {'mise.toml', 'mise.lock'})

    def lock_text(self):
        return (ROOT / 'tools/dashboard/mise.lock').read_text()

    def manifest_text(self):
        return (ROOT / 'tools/dashboard/mise.toml').read_text()

    def rejects(self, *, lock=None, manifest=None, pattern=None):
        repo = self.make_repo(lock=lock.encode() if isinstance(lock, str) else lock,
                              manifest=manifest.encode() if isinstance(manifest, str) else manifest)
        with self.assertRaisesRegex(CheckError, pattern or 'Invalid dashboard|template|not UTF-8|Invalid mise|regular file|Overlong'):
            tc.validate(repo)

    def test_lock_content_negative_tests(self):
        lock = self.lock_text()
        checksum = [line for line in lock.splitlines() if line.startswith('checksum')][0]
        url = [line for line in lock.splitlines() if line.startswith('url')][0]
        cases = {
            'checksum deleted': lock.replace(checksum + '\n', ''),
            'checksum changed': lock.replace('518674de', '518674df'),
            'url differs from the manifest version': lock.replace('v26.13.1/node-v26.13.1', 'v26.13.0/node-v26.13.0'),
            'url mirror': lock.replace('https://nodejs.org', 'https://example.invalid'),
            'url deleted': lock.replace(url + '\n', ''),
            'extra option': lock.replace('backend = "core:node"', 'backend = "core:node"\ncompile = true'),
            'extra url_api': lock.replace(url, url + '\nurl_api = "https://api.github.com/x"'),
            'extra provenance': lock + 'provenance = "github-attestations"\n',
            'added platform': lock + '\n[tools.node."platforms.linux-arm64"]\nchecksum = "sha256:00"\nurl = "https://x"\n',
            'lockfile_version 4': lock.replace('lockfile_version = 3', 'lockfile_version = 4'),
            'lockfile_version string': lock.replace('lockfile_version = 3', 'lockfile_version = "3"'),
            'lockfile_version bool-ish': lock.replace('lockfile_version = 3', 'lockfile_version = true'),
            'another tool': lock + '\n[[tools.rust]]\nversion = "1"\nbackend = "core:rust"\n',
            'backend swapped': lock.replace('core:node', 'aqua:nodejs/node'),
            'version bumped without the manifest': lock.replace('26.13.1', '26.13.2'),
            'template syntax in a string': lock.replace('specifiers = ["26.13.1"]', 'specifiers = ["{{ env.X }}"]'),
            'template statement': lock.replace('# @generated', '# {% if x %}'),
            'template comment': lock.replace('# @generated', '# {# x #}'),
            'duplicate key': lock.replace('backend = "core:node"', 'backend = "core:node"\nbackend = "core:node"'),
            'not toml': 'lockfile_version =\n',
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.rejects(lock=text)

    def test_manifest_content_negative_tests(self):
        manifest = self.manifest_text()
        cases = {
            'node bumped without the lock': manifest.replace('"26.13.1"', '"26.13.2"'),
            'checksum added to the manifest': manifest.replace('node = "26.13.1"', 'node = { version = "26.13.1", checksum = "sha256:00" }'),
            'extra option': manifest.replace('node = "26.13.1"', 'node = { version = "26.13.1", compile = true }'),
            'extra tool': manifest + 'rust = "1.100.1"\n',
            'extra platform': manifest.replace('["linux-x64"]', '["linux-x64", "linux-arm64"]'),
            'npm_shim on': manifest.replace('npm_shim = false', 'npm_shim = true'),
            'locked off': manifest.replace('locked = true', 'locked = false'),
            'lockfile off': manifest.replace('lockfile = true', 'lockfile = false'),
            'env section': manifest + '[env]\nA = "1"\n',
            'hooks section': manifest + '[hooks]\nenter = "x"\n',
            'tasks section': manifest + '[tasks.x]\nrun = "x"\n',
            'include': 'include = ["x"]\n' + manifest,
            'template': manifest.replace('"26.13.1"', '"{{ vars.v }}"'),
            'mirror setting': manifest.replace('node.npm_shim = false', 'node.npm_shim = false\nnode.mirror_url = "https://x"'),
            'min_version changed': manifest.replace('2026.10.21', '2026.10.22'),
            'integer flag': manifest.replace('lockfile = true', 'lockfile = 1'),
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.rejects(manifest=text)

    def test_unsafe_inputs(self):
        repo = self.make_repo()
        lock = repo / 'tools/dashboard/mise.lock'
        data = lock.read_bytes()
        lock.unlink()
        lock.symlink_to(ROOT / 'tools/dashboard/mise.lock')
        with self.assertRaisesRegex(CheckError, 'Cannot read'):
            tc.validate(repo)
        lock.unlink()
        os.mkfifo(lock)
        with self.assertRaisesRegex(CheckError, 'Cannot read|regular file'):
            tc.validate(repo)
        lock.unlink()
        lock.write_bytes(data + b'#' * tc.CONFIG_LIMIT)
        with self.assertRaisesRegex(CheckError, 'regular file|Overlong'):
            tc.validate(repo)
        lock.write_bytes(data + b'\xff')
        with self.assertRaisesRegex(CheckError, 'not UTF-8'):
            tc.validate(repo)
        lock.unlink()
        with self.assertRaisesRegex(CheckError, 'Cannot read'):
            tc.validate(repo)

    def test_strict_equality_distinguishes_types(self):
        self.assertFalse(tc.exact_equal({'a': True}, {'a': 1}))
        self.assertFalse(tc.exact_equal([3], [3.0]))
        self.assertTrue(tc.exact_equal({'a': [1, 'x']}, {'a': [1, 'x']}))
        self.assertFalse(tc.exact_equal({'a': 1}, {'b': 1}))

    def test_linux_x86_64_only(self):
        with mock.patch.object(tc.platform, 'machine', return_value='aarch64'), self.assertRaisesRegex(CheckError, 'x86-64'):
            tc.validate(ROOT)
        with mock.patch.object(tc.platform, 'system', return_value='Darwin'), self.assertRaises(CheckError):
            tc.validate(ROOT)

    def test_command_line_exit_codes_and_the_fixed_prefix(self):
        command = [*INTERPRETER, str(ROOT / 'tools/dashboard/toolchain.py')]
        ok = box.run_program([*command, 'validate'], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual((ok.returncode, ok.stdout.strip()), (0, 'OK toolchain validate'))
        repo = self.make_repo(toolchain=ci_variant("MISE_MEMBER = 'mise/bin/mise'", "MISE_MEMBER = 'x'"))
        bad = box.run_program([*command, '--repo-root', str(repo), 'validate'], capture_output=True, text=True,
                             timeout=60, check=False)
        self.assertEqual(bad.returncode, 1)
        self.assertTrue(all(line.startswith(('FAIL ', 'NOTICE ', 'OK ')) for line in bad.stdout.splitlines()))
        note = box.run_program([*command, '--repo-root', str(repo), 'validate', '--ci-pin-notice'],
                              capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(note.returncode, 0)
        self.assertIn('NOTICE mise pin: MISE_MEMBER differs', note.stdout)

    def test_a_hostile_path_cannot_inject_a_workflow_command(self):
        hostile = self.tmp / 'x\n::error::injected\n%0A'
        hostile.mkdir()
        result = box.run_program([*INTERPRETER, str(ROOT / 'tools/dashboard/toolchain.py'), '--repo-root', str(hostile),
                                 'validate'], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 1)
        for line in result.stdout.splitlines():
            self.assertTrue(line.startswith('FAIL '), line)
        self.assertNotIn('\n::error::', result.stdout)


class SafeTextTests(unittest.TestCase):
    def test_only_printable_ascii_survives(self):
        self.assertEqual(tc.safe_text('a\nb::error::x\r\x1b[0m\u00e9\u202e'), 'a\\nb::error::x\\r\\x1b[0m\\xe9\\u202e')
        self.assertEqual(tc.safe_text('plain text: 100%'), 'plain text: 100%')

    def test_emit_keeps_one_prefix_per_line(self):
        import contextlib
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            tc.emit('FAIL', 'x\n::error::y')
        self.assertEqual(buffer.getvalue(), 'FAIL x\\n::error::y\n')


def mise_archive(*, payload=b'mise-binary', name=tc.MISE_MEMBER, kind=tarfile.REGTYPE, extra=()):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:xz') as archive:
        for member_name in (name, *extra):
            info = tarfile.TarInfo(member_name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            else:
                info.linkname = '/etc/passwd'
                archive.addfile(info)
    return buffer.getvalue()


class CopiedHelperTests(Scratch):
    def extract(self, data, *, archive_sha=None, binary_sha=None, size=None, payload=b'mise-binary'):
        archive = self.tmp / 'mise.tar.xz'
        archive.write_bytes(data)
        executable = self.tmp / 'mise'
        executable.unlink(missing_ok=True)
        with mock.patch.object(tc, 'MISE_ARCHIVE_SHA', archive_sha or hashlib.sha256(data).hexdigest()), \
                mock.patch.object(tc, 'MISE_BINARY_SHA', binary_sha or hashlib.sha256(payload).hexdigest()), \
                mock.patch.object(tc, 'MISE_BINARY_SIZE', size if size is not None else len(payload)):
            tc.extract_mise(archive, executable, Supervisor())
        return executable

    def test_a_good_archive_extracts_a_private_executable(self):
        executable = self.extract(mise_archive())
        self.assertEqual(executable.read_bytes(), b'mise-binary')
        self.assertEqual(stat.S_IMODE(executable.stat().st_mode), 0o700)

    def test_archive_sha256_mismatch(self):
        with self.assertRaisesRegex(CheckError, 'archive SHA-256'):
            self.extract(mise_archive(), archive_sha='0' * 64)

    def test_binary_sha256_mismatch(self):
        with self.assertRaisesRegex(CheckError, 'executable SHA-256'):
            self.extract(mise_archive(), binary_sha='0' * 64)

    def test_a_member_that_is_not_a_regular_file(self):
        with self.assertRaisesRegex(CheckError, 'Invalid or duplicate'):
            self.extract(mise_archive(kind=tarfile.SYMTYPE))

    def test_a_member_with_the_wrong_size(self):
        with self.assertRaisesRegex(CheckError, 'Invalid or duplicate'):
            self.extract(mise_archive(), size=3)

    def test_a_duplicate_member(self):
        with self.assertRaisesRegex(CheckError, 'Invalid or duplicate'):
            self.extract(mise_archive(extra=(tc.MISE_MEMBER,)))

    def test_a_missing_member(self):
        with self.assertRaisesRegex(CheckError, 'executable SHA-256'):
            self.extract(mise_archive(name='mise/other'))

    def test_a_corrupt_archive(self):
        data = mise_archive()
        with self.assertRaises(CheckError):
            self.extract(data[:40] + b'\0' * 40 + data[80:], archive_sha=hashlib.sha256(data[:40] + b'\0' * 40 + data[80:]).hexdigest())

    def test_an_interrupt_stops_extraction(self):
        archive = self.tmp / 'mise.tar.xz'
        data = mise_archive()
        archive.write_bytes(data)
        supervisor = Supervisor()
        supervisor.pending = tc.sv.signal.SIGTERM
        with mock.patch.object(tc, 'MISE_ARCHIVE_SHA', hashlib.sha256(data).hexdigest()), \
                self.assertRaisesRegex(CheckError, 'Interrupted by SIGTERM'):
            tc.extract_mise(archive, self.tmp / 'x', supervisor)

    def test_bounded_regular_refuses_links_fifos_and_oversize(self):
        target = self.tmp / 'file'
        target.write_bytes(b'x' * 10)
        link = self.tmp / 'link'
        link.symlink_to(target)
        fifo = self.tmp / 'fifo'
        os.mkfifo(fifo)
        for path, limit in ((link, 100), (fifo, 100), (target, 5)):
            with self.subTest(path.name), self.assertRaises((CheckError, OSError)):
                with tc.bounded_regular(path, limit):
                    pass

    def test_mise_environment_directory_set(self):
        scratch = self.tmp / 'd'
        scratch.mkdir()
        empty = scratch / 'empty.toml'
        empty.touch()
        env = tc.mise_environment(scratch, {'TMPDIR': str(scratch / 'tmp'), 'PATH': '/usr/bin:/bin'}, empty)
        dirs = {key: Path(env[key]) for key in tc.MISE_DIRS}
        self.assertEqual(set(tc.MISE_DIRS), {'MISE_CONFIG_DIR', 'MISE_DATA_DIR', 'MISE_CACHE_DIR', 'MISE_STATE_DIR',
                                             'MISE_SYSTEM_CONFIG_DIR', 'MISE_SYSTEM_DATA_DIR', 'MISE_SYSTEM_INSTALLS_DIR',
                                             'MISE_INSTALLS_DIR', 'MISE_SHARED_INSTALL_DIRS'})
        self.assertEqual(len({str(path) for path in dirs.values()}), len(dirs))
        for path in dirs.values():
            self.assertTrue(path.is_dir() and path.parent == scratch)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        for key, value in (('MISE_PARANOID', '1'), ('MISE_LOCKED', '1'), ('MISE_NO_ENV', '1'), ('MISE_NO_HOOKS', '1'),
                           ('MISE_AUTO_INSTALL', '0'), ('MISE_CEILING_PATHS', str(scratch)),
                           ('MISE_OVERRIDE_CONFIG_FILENAMES', 'mise.toml'),
                           ('MISE_GLOBAL_CONFIG_FILE', str(empty)), ('MISE_SYSTEM_CONFIG_FILE', str(empty))):
            self.assertEqual(env[key], value)

    def test_duplicate_json_keys_are_refused(self):
        with self.assertRaisesRegex(CheckError, 'Duplicate key'):
            json.loads('{"a": 1, "a": 2}', object_pairs_hook=tc.unique_json_object)
        self.assertEqual(json.loads('{"a": 1}', object_pairs_hook=tc.unique_json_object), {'a': 1})

    def test_effective_config_checks(self):
        project, empty = self.tmp / 'project/mise.toml', self.tmp / 'empty.toml'
        good = [{'path': str(project), 'tools': ['node'], 'override': False},
                {'path': str(empty), 'tools': [], 'override': False}]
        tc.verify_effective_config(json.dumps(good), project, empty)
        bad = (
            [good[0], good[0]],
            [*good, dict(good[0], path='/x/mise.toml')],
            [dict(good[0], path=str(project.parent / '.tool-versions')), good[1]],
            [dict(good[0], tools=['other']), good[1]],
            [dict(good[0], tools=['node', 'node']), good[1]],
            [dict(good[0], override=0), good[1]],
            [dict(good[0], extra=1), good[1]],
            good[:1],
            {'not': 'a list'},
        )
        for configs in bad:
            with self.subTest(configs), self.assertRaises(CheckError):
                tc.verify_effective_config(json.dumps(configs), project, empty)
        with self.assertRaises(CheckError):
            tc.verify_effective_config(json.dumps(good).replace('"override": false', '"override": true,"override": false', 1),
                                       project, empty)
        with self.assertRaises(ValueError):
            tc.verify_effective_config('not json', project, empty)


class FakeRun:
    """Stands in for the bounded runner: a fake mise and fake node/npm probes."""

    def __init__(self, *, bad_config=None, changed_input=False, wrong_bin=None, node_output=None, npm_output=None,
                 symlinks=('npm', 'npx'), hard_link=False):
        self.bad_config, self.changed_input, self.wrong_bin = bad_config, changed_input, wrong_bin
        self.node_output, self.npm_output = node_output, npm_output
        self.symlinks, self.hard_link = symlinks, hard_link
        self.calls, self.env, self.mise = [], None, None

    def __call__(self, command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
        assert timeout > 0
        executable = Path(command[0])
        if executable.name in ('node', 'npm'):
            self.calls.append((executable.name, *command[1:]))
            assert env['PATH'].endswith(':/usr/bin:/bin')
            return (self.node_output if executable.name == 'node' else self.npm_output) or (
                f'v{tc.NODE_VERSION}\n' if executable.name == 'node' else f'{tc.NPM_VERSION}\n')
        mise, cd, project, *args = command
        assert (mise, cd) == (str(self.mise), '--cd') and project == str(scratch / 'project')
        if self.env is None:
            self.env = dict(env)
        self.calls.append(tuple(args))
        project = Path(project)
        if args == ['config', 'ls', '--json']:
            if self.changed_input and (project / 'mise.lock').read_text() != 'changed':
                (project / 'mise.lock').write_text('changed')
            configs = [{'path': str(project / 'mise.toml'), 'tools': ['node'], 'override': False},
                       {'path': env['MISE_GLOBAL_CONFIG_FILE'], 'tools': [], 'override': False}]
            return self.bad_config(project, configs) if self.bad_config else json.dumps(configs)
        if args == ['install', '--locked', 'node']:
            root = Path(env['MISE_INSTALLS_DIR']) / 'node' / tc.NODE_VERSION
            (root / 'bin').mkdir(parents=True)
            (root / 'lib/node_modules/npm/bin').mkdir(parents=True)
            (root / 'bin/node').write_bytes(b'node-binary')
            (root / 'lib/node_modules/npm/bin/npm-cli.js').write_text('npm')
            (root / 'lib/node_modules/npm/bin/npx-cli.js').write_text('npx')
            for name in self.symlinks:
                (root / 'bin' / name).symlink_to(f'../lib/node_modules/npm/bin/{name}-cli.js')
            if self.hard_link:
                os.link(root / 'bin/node', root / 'bin/node2')
        if args == ['bin-paths', 'node']:
            root = Path(env['MISE_INSTALLS_DIR']) / 'node' / tc.NODE_VERSION / 'bin'
            return str(self.wrong_bin(root, scratch) if self.wrong_bin else root) + '\n'
        return ''


class Home(Scratch):
    """A fake account home outside /tmp's sticky directory rules, with the ancestor floor moved to it."""

    def setUp(self):
        super().setUp()
        self.home = self.tmp / 'home'
        self.home.mkdir(mode=0o755)
        self.patches = [mock.patch.object(tc, 'account_home', return_value=self.home),
                        mock.patch.object(tc, 'ANCESTOR_FLOOR', self.tmp)]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)
        self.persistent = self.home / tc.PERSISTENT_NAME

    def provision(self, fake, **options):
        fake.mise = None

        def bootstrap(scratch, env, supervisor):
            assert not any(key.startswith(('MISE_', 'NODE_', 'npm_config_')) for key in env), env
            assert env['PATH'] == '/usr/bin:/bin'
            fake.mise = scratch / 'mise'
            return fake.mise

        inherited = dict.fromkeys(('MISE_DATA_DIR', 'MISE_ENV', 'MISE_LOCKED', 'MISE_NODE_MIRROR_URL', 'NODE_OPTIONS',
                                   'NODE_PATH', 'npm_config_registry', 'npm_config_ignore_scripts', 'HOME', 'XDG_DATA_HOME',
                                   'GITHUB_TOKEN', 'LD_PRELOAD', 'PYTHONPATH', 'https_proxy'), '/inherited/authority')
        with mock.patch.object(tc, 'bootstrap_mise', side_effect=bootstrap), mock.patch.object(tc, 'run', side_effect=fake), \
                mock.patch.object(tc, 'tmp_base', return_value=self.tmp), mock.patch.dict(os.environ, inherited, clear=False), \
                mock.patch.object(box, 'verify_node_root'):               # the fake mise installs no real Node root (test_probe_asks_the_executor... does)
            tc.provision_node(Supervisor(), root=ROOT, **options)

    def make_persistent_node(self):
        directory = tc.persistent_dir(create=True)
        root = tc.node_root(directory)
        (root / 'bin').mkdir(parents=True)
        (root / 'lib/node_modules/npm/bin').mkdir(parents=True)
        (root / 'share/doc').mkdir(parents=True)
        (root / 'bin/node').write_bytes(b'node-binary' * 100)
        os.chmod(root / 'bin/node', 0o755)
        (root / 'lib/node_modules/npm/bin/npm-cli.js').write_text('npm')
        (root / 'lib/node_modules/npm/bin/npx-cli.js').write_text('npx')
        (root / 'share/doc/README').write_text('doc')
        for name in ('npm', 'npx'):
            (root / 'bin' / name).symlink_to(f'../lib/node_modules/npm/bin/{name}-cli.js')
        tc.write_persistent_records(directory)
        return directory, root


class ProvisionTests(Home):
    def real_node_root(self):
        """A tree of the shape toolchain.py's strict walk accepts: bin/node, the archive's two links, npm's own files."""
        root = self.tmp / 'probe/installs/node' / tc.NODE_VERSION
        (root / 'bin').mkdir(parents=True)
        (root / 'lib/node_modules/npm/bin').mkdir(parents=True)
        for name in ('bin/node', 'lib/node_modules/npm/bin/npm-cli.js', 'lib/node_modules/npm/bin/npx-cli.js'):
            (root / name).write_text('#!/bin/sh\n')
        (root / 'bin/node').chmod(0o755)
        (root / 'bin/npm').symlink_to('../lib/node_modules/npm/bin/npm-cli.js')
        (root / 'bin/npx').symlink_to('../lib/node_modules/npm/bin/npx-cli.js')
        return root

    def test_the_probe_asks_the_executor_to_verify_the_node_root_before_node_is_run(self):
        """probe_versions is the one caller of box.verify_node_root: node and npm are run (through tc.run, which judges them) only from a root the executor verified."""
        root = self.real_node_root()
        ran = []

        def run(command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
            ran.append(command)
            box.check_program(command, env, caller='toolchain')           # what tc.run does before the supervisor (as toolchain.py's code: a judgement only)
            return f'v{tc.NODE_VERSION}\n' if command[0].endswith('/node') else tc.NPM_VERSION + '\n'
        with mock.patch.object(tc, 'run', side_effect=run):
            tc.probe_versions([root / 'bin'], Supervisor(), self.tmp, {'HOME': '/x'})
        self.assertEqual(ran, [(str(root / 'bin/node'), '--version'), (str(root / 'bin/npm'), '--version')])
        # a root that is not what the walk expects stops the probe before anything runs
        (root / 'bin/extra').symlink_to('node')
        with mock.patch.object(tc, 'run', side_effect=run) as again, self.assertRaisesRegex(CheckError, 'could not be verified'):
            tc.probe_versions([root / 'bin'], Supervisor(), self.tmp, {'HOME': '/x'})
        again.assert_not_called()

    def test_exact_call_sequence_and_private_environment(self):
        fake = FakeRun()
        into = self.tmp / 'out/installs/node' / tc.NODE_VERSION
        self.provision(fake, into=into)
        scratch = Path(fake.env['MISE_CEILING_PATHS'])
        config = ('config', 'ls', '--json')
        self.assertEqual(fake.calls, [
            ('trust', str(scratch / 'project/mise.toml')), config, ('install', '--locked', 'node'), config,
            ('bin-paths', 'node'), config, ('node', '--version'), ('npm', '--version')])
        env = fake.env
        self.assertEqual(env['MISE_PARANOID'], '1')
        self.assertEqual(env['MISE_LOCKED'], '1')
        self.assertEqual(env['MISE_INSTALLS_DIR'], str(into.parents[1]))
        self.assertEqual(env['MISE_NODE_DEFAULT_PACKAGES_FILE'], str(scratch / 'empty.toml'))
        self.assertFalse(any('inherited' in value for value in env.values()), env)
        self.assertTrue(all(Path(env[key]).is_relative_to(scratch) for key in tc.MISE_DIRS if key != 'MISE_INSTALLS_DIR'))
        self.assertFalse(scratch.exists())
        self.assertTrue((into / 'bin/node').is_file())

    def test_default_install_lives_in_the_private_directory(self):
        fake = FakeRun()
        self.provision(fake)
        self.assertTrue(Path(fake.env['MISE_INSTALLS_DIR']).is_relative_to(Path(fake.env['MISE_CEILING_PATHS'])))

    def test_an_unexpected_effective_config_stops_before_install(self):
        bad_configs = (
            lambda project, configs: json.dumps([configs[0], configs[0]]),
            lambda project, configs: json.dumps([*configs, dict(configs[0], path=str(project.parent / 'mise.toml'))]),
            lambda project, configs: json.dumps([dict(configs[0], path=str(project / '.tool-versions')), configs[1]]),
            lambda project, configs: json.dumps([dict(configs[0], tools=['rust']), configs[1]]),
            lambda project, configs: json.dumps([dict(configs[0], override=0), configs[1]]),
            lambda project, configs: 'not JSON',
        )
        for bad in bad_configs:
            with self.subTest(bad=bad):
                fake = FakeRun(bad_config=bad)
                with self.assertRaises((CheckError, ValueError)):
                    self.provision(fake)
                self.assertEqual([call[0] for call in fake.calls], ['trust', 'config'])

    def test_a_mutated_staged_copy_is_detected(self):
        with self.assertRaisesRegex(CheckError, 'Private mise input changed'):
            self.provision(FakeRun(changed_input=True))

    def test_a_bin_path_outside_the_install_root_is_refused(self):
        for label, wrong in {
            'elsewhere': lambda root, scratch: scratch / 'elsewhere',
            'relative': lambda root, scratch: Path('bin'),
            'dotdot': lambda root, scratch: root / '..' / '..' / '..' / '..',
        }.items():
            with self.subTest(label), self.assertRaises(CheckError):
                (self.tmp / 'elsewhere').mkdir(exist_ok=True)
                self.provision(FakeRun(wrong_bin=wrong))

    def test_a_symlinked_bin_directory_leaving_the_root_is_refused(self):
        outside = self.tmp / 'outside-bin'
        outside.mkdir()

        def wrong(root, scratch):
            link = Path(os.environ.get('X', str(root.parent))) / 'link-bin'
            link.symlink_to(outside)
            return link

        with self.assertRaises(CheckError):
            self.provision(FakeRun(wrong_bin=wrong))

    def test_wrong_versions_are_refused(self):
        with self.assertRaisesRegex(CheckError, 'node --version expected v26.13.1'):
            self.provision(FakeRun(node_output='v26.13.0\n'))
        with self.assertRaisesRegex(CheckError, 'npm --version expected 11.20.0'):
            self.provision(FakeRun(npm_output='11.19.1\n'))
        with self.assertRaisesRegex(CheckError, 'expected'):
            self.provision(FakeRun(node_output='v26.13.1\nextra\n'))

    def test_into_validation(self):
        good = self.tmp / 'ok/installs/node' / tc.NODE_VERSION
        bad_names = (Path('relative/installs/node') / tc.NODE_VERSION,
                     self.tmp / 'x/installs/node/26.13.0', self.tmp / 'x/other/node' / tc.NODE_VERSION,
                     self.tmp / 'x/installs/node/../node' / tc.NODE_VERSION)
        for bad in bad_names:
            with self.subTest(bad), self.assertRaises(CheckError):
                tc.check_into(bad, False)
        self.assertEqual(tc.check_into(good, False), good.parents[1])
        non_empty = self.tmp / 'full/installs/node' / tc.NODE_VERSION
        non_empty.mkdir(parents=True)
        (non_empty / 'f').touch()
        with self.assertRaisesRegex(CheckError, 'absent or an empty'):
            tc.check_into(non_empty, False)
        empty = self.tmp / 'empty/installs/node' / tc.NODE_VERSION
        empty.mkdir(parents=True)
        empty.chmod(0o700)
        self.assertEqual(tc.check_into(empty, False), empty.parents[1])
        plain = self.tmp / 'plain'
        plain.mkdir()
        link_top = self.tmp / 'link-top'
        link_top.symlink_to(plain)
        with self.assertRaisesRegex(CheckError, 'symlink'):
            tc.check_into(link_top / 'installs/node' / tc.NODE_VERSION, False)
        sandbox = self.home / tc.SANDBOX_NAME
        sandbox.mkdir()
        with self.assertRaisesRegex(CheckError, 'sandbox'):
            tc.check_into(sandbox / 'x/installs/node' / tc.NODE_VERSION, False)
        reach = self.tmp / 'reach'
        reach.symlink_to(sandbox)
        with self.assertRaisesRegex(CheckError, 'sandbox|symlink'):
            tc.check_into(reach / 'installs/node' / tc.NODE_VERSION, False)
        group_writable = self.tmp / 'gw'
        group_writable.mkdir(mode=0o775)
        group_writable.chmod(0o775)
        with self.assertRaisesRegex(CheckError, 'Unsafe mode'):
            tc.check_into(group_writable / 'installs/node' / tc.NODE_VERSION, False)

    def test_github_path_must_be_a_file_under_runner_temp(self):
        runner = self.tmp / 'runner'
        runner.mkdir()
        target = runner / 'github_path'
        target.touch()
        elsewhere = self.tmp / 'elsewhere_path'
        elsewhere.touch()
        for environment in ({'GITHUB_PATH': str(elsewhere), 'RUNNER_TEMP': str(runner)},
                            {'GITHUB_PATH': str(target)}, {'RUNNER_TEMP': str(runner)}):
            with self.subTest(environment), mock.patch.dict(os.environ, {'GITHUB_PATH': '', 'RUNNER_TEMP': '', **environment}), \
                    self.assertRaisesRegex(CheckError, 'GITHUB_PATH'):
                self.provision(FakeRun(), github_path=True)
        into = self.tmp / 'gh/installs/node' / tc.NODE_VERSION
        with mock.patch.dict(os.environ, {'GITHUB_PATH': str(target), 'RUNNER_TEMP': str(runner)}):
            fake = FakeRun()
            with mock.patch.object(tc, 'bootstrap_mise', side_effect=lambda s, e, sv: setattr(fake, 'mise', s / 'mise') or fake.mise), \
                    mock.patch.object(tc, 'run', side_effect=fake), mock.patch.object(tc, 'tmp_base', return_value=self.tmp), \
                    mock.patch.object(box, 'verify_node_root'):
                tc.provision_node(Supervisor(), root=ROOT, into=into, github_path=True)
        self.assertEqual(target.read_text(), f'{into}/bin\n')

    def test_hard_links_and_unexpected_symlinks_fail_the_persistent_manifest(self):
        with self.assertRaisesRegex(CheckError, 'Hard-linked'):
            self.provision(FakeRun(hard_link=True), persistent=True)
        self.tearDown_persistent()
        with self.assertRaisesRegex(CheckError, 'exactly the symlinks'):
            self.provision(FakeRun(symlinks=('npm', 'npx', 'corepack')), persistent=True)

    def tearDown_persistent(self):
        shutil.rmtree(self.persistent, ignore_errors=True)

    def test_persistent_provisioning_writes_the_marker_and_manifest(self):
        self.provision(FakeRun(), persistent=True)
        self.assertEqual(stat.S_IMODE(self.persistent.stat().st_mode), 0o700)
        self.assertTrue((self.persistent / tc.PERSISTENT_MARKER).is_file())
        manifest = json.loads(tc.node_manifest_path(self.persistent).read_text())
        self.assertEqual(manifest['node'], tc.NODE_VERSION)
        kinds = {entry['path']: entry['type'] for entry in manifest['entries']}
        self.assertEqual(kinds['bin/npm'], 'symlink')
        self.assertEqual(kinds['bin/node'], 'file')
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_the_persistent_manifest_has_a_stable_shape(self):
        directory, _root = self.make_persistent_node()
        manifest = json.loads(tc.node_manifest_path(directory).read_text())
        self.assertEqual(set(manifest), {'schema', 'node', 'entries'})
        paths = [entry['path'] for entry in manifest['entries']]
        self.assertEqual(paths, sorted(paths))
        links = [entry for entry in manifest['entries'] if entry['type'] == 'symlink']
        self.assertEqual([entry['path'] for entry in links], ['bin/npm', 'bin/npx'])


class PersistentDirectoryTests(Home):
    def test_path_is_fixed_and_ignores_xdg_data_home(self):
        for value in ('/etc', 'relative/dir', str(self.tmp / 'elsewhere')):
            with self.subTest(value), mock.patch.dict(os.environ, {'XDG_DATA_HOME': value}):
                self.assertEqual(tc.persistent_path(), self.persistent)
                self.assertEqual(tc.persistent_dir(create=True), self.persistent)
        self.assertFalse((self.tmp / 'elsewhere').exists())
        self.assertFalse(Path('relative/dir').exists())

    def test_absent_directory_names_the_provision_command(self):
        with self.assertRaisesRegex(CheckError, 'provision node --persistent'):
            tc.persistent_dir()
        with self.assertRaisesRegex(CheckError, 'provision node --persistent'):
            tc.node_dir()

    def test_directory_must_be_owner_only_and_not_a_symlink(self):
        tc.persistent_dir(create=True)
        self.persistent.chmod(0o755)
        with self.assertRaisesRegex(CheckError, 'Unsafe mode'):
            tc.persistent_dir()
        self.persistent.chmod(0o770)
        with self.assertRaises(CheckError):
            tc.persistent_dir()
        self.persistent.chmod(0o700)
        self.assertEqual(tc.persistent_dir(), self.persistent)
        real = self.tmp / 'real'
        self.persistent.rmdir()
        real.mkdir(mode=0o700)
        self.persistent.symlink_to(real)
        with self.assertRaisesRegex(CheckError, 'Not a directory'):
            tc.persistent_dir()

    def test_a_directory_reached_through_the_sandbox_is_refused(self):
        sandbox = self.home / tc.SANDBOX_NAME
        (sandbox / 'share').mkdir(parents=True, mode=0o700)
        local = self.home / '.local'
        local.symlink_to(sandbox)
        with self.assertRaises(CheckError):
            tc.persistent_dir()
        local.unlink()
        (self.home / '.local').mkdir(mode=0o755)
        (self.home / '.local/share').symlink_to(sandbox / 'share')
        with self.assertRaises(CheckError):
            tc.persistent_dir(create=True)

    def test_the_sandbox_inside_the_directory_is_refused(self):
        directory = tc.persistent_dir(create=True)
        with mock.patch.object(tc, 'sandbox_dir', return_value=directory / tc.SANDBOX_NAME):
            (directory / tc.SANDBOX_NAME).mkdir()
            with self.assertRaisesRegex(CheckError, 'sandbox'):
                tc.persistent_dir()

    def test_a_group_writable_ancestor_is_refused(self):
        tc.persistent_dir(create=True)
        for ancestor in (self.home / '.local', self.home / '.local/share', self.home):
            with self.subTest(ancestor=ancestor.name):
                original = stat.S_IMODE(ancestor.stat().st_mode)
                ancestor.chmod(0o775)
                try:
                    with self.assertRaises(CheckError):
                        tc.persistent_dir()
                finally:
                    ancestor.chmod(original)
        self.assertEqual(tc.persistent_dir(), self.persistent)

    def test_the_ancestor_walk_covers_the_whole_path_in_production(self):
        self.assertEqual(Path('/'), mock.sentinel.x if False else Path('/'))
        for item in self.patches:
            item.stop()
        try:
            self.assertEqual(tc.ANCESTOR_FLOOR, Path('/'))
            with self.assertRaisesRegex(CheckError, 'Unsafe ancestor'):
                tc._check_ancestors(Path('/tmp/definitely/not/here'))
        finally:
            for item in self.patches:
                item.start()

    def test_the_directory_is_a_sibling_of_the_oc_sandbox_state_and_survives_its_teardown(self):
        directory, _root = self.make_persistent_node()
        state = self.home / '.local/share/oc-sandbox'
        (state / 'volumes').mkdir(parents=True)
        (state / 'setup.lock').touch()
        self.assertFalse(tc._inside(directory, state))
        self.assertEqual(directory.parent, state.parent)
        for child in state.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        self.assertEqual(tc.node_dir(), tc.node_root(directory))

    def test_the_repository_is_never_a_valid_location(self):
        with mock.patch.object(tc, 'account_home', return_value=ROOT):
            with self.assertRaises(CheckError):
                tc.persistent_dir(create=False)


class MarkerTests(Home):
    def test_ensure_marker_writes_once_and_never_overwrites(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        marker = directory / tc.PERSISTENT_MARKER
        self.assertEqual(marker.read_text(), tc._marker_text())
        marker.write_text('custom')
        tc.ensure_marker(directory)
        self.assertEqual(marker.read_text(), 'custom')

    def test_a_directory_made_by_an_image_build_can_be_cleaned_with_the_marker(self):
        directory = tc.persistent_dir(create=True)
        with self.assertRaises(CheckError):
            tc.clean_persistent()
        tc.ensure_marker(directory)
        self.assertEqual(tc.clean_persistent(), directory)


class NodeDirectoryTests(Home):
    def setUp(self):
        super().setUp()
        self.directory, self.root = self.make_persistent_node()

    def refuses(self, pattern='manifest|Device|Unsafe|symlink|Symlink|Hard|Cannot|marker'):
        for verify in ('full', 'quick'):
            with self.subTest(verify=verify), self.assertRaisesRegex(CheckError, pattern):
                tc.node_dir(verify)

    def test_pristine_directory_passes_in_every_mode_and_returns_the_walked_path(self):
        for verify in ('full', 'quick', 'none'):
            self.assertEqual(tc.node_dir(verify), self.root)
        with self.assertRaises(ValueError):
            tc.node_dir('weak')

    def test_one_changed_byte(self):
        data = (self.root / 'bin/node').read_bytes()
        (self.root / 'bin/node').write_bytes(data[:-1] + b'X')
        with self.assertRaisesRegex(CheckError, 'sha256 differs'):
            tc.node_dir('full')
        (self.root / 'bin/node').write_bytes(data + b'X')
        self.refuses('size differs')

    def test_one_extra_file_and_one_missing_file(self):
        (self.root / 'bin/extra').write_text('x')
        self.refuses('extra path')
        (self.root / 'bin/extra').unlink()
        (self.root / 'share/doc/README').unlink()
        self.refuses('missing path')

    def test_an_extra_empty_directory(self):
        (self.root / 'empty').mkdir()
        self.refuses('extra path')

    def test_a_changed_mode_is_detected(self):
        (self.root / 'share/doc/README').chmod(0o666)
        self.refuses('mode differs')

    def test_a_fifo_is_refused(self):
        os.mkfifo(self.root / 'bin/pipe')
        self.refuses('FIFO|Device')

    def test_a_device_file_is_refused_by_type(self):
        real = os.stat

        def device(name, *args, **kwargs):
            info = real(name, *args, **kwargs)
            if name == 'README' and kwargs.get('dir_fd') is not None:
                values = list(info)
                values[0] = (info.st_mode & 0o7777) | 0o020000
                return os.stat_result(values)
            return info

        with mock.patch.object(tc.os, 'stat', device):
            self.refuses('Device|FIFO')

    def test_a_socket_is_refused(self):
        import socket
        # a socket path is limited to about 100 bytes (AF_UNIX): bind a relative name from inside the directory, so a long TMPDIR does not matter
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        previous = os.getcwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.root / 'bin')
        sock.bind('sock')
        os.chdir(previous)
        self.refuses('FIFO|Device')

    def test_a_hard_link_is_refused(self):
        os.link(self.root / 'bin/node', self.root / 'bin/node-again')
        self.refuses('Hard-linked')

    def test_symlinks_must_stay_inside_the_root(self):
        cases = {'/etc/passwd': 'Symlink leaves the root', '../../../../etc/passwd': 'Symlink leaves the root',
                 '../../..': 'Symlink leaves the root', '.': 'target differs'}
        for target, pattern in cases.items():
            with self.subTest(target):
                (self.root / 'bin/npx').unlink()
                (self.root / 'bin/npx').symlink_to(target)
                try:
                    self.refuses(pattern)
                finally:
                    (self.root / 'bin/npx').unlink()
                    (self.root / 'bin/npx').symlink_to('../lib/node_modules/npm/bin/npx-cli.js')
        self.assertEqual(tc.node_dir(), self.root)

    def test_a_changed_symlink_target_inside_the_root(self):
        (self.root / 'bin/npm').unlink()
        (self.root / 'bin/npm').symlink_to('../lib/node_modules/npm/bin/npx-cli.js')
        self.refuses('target differs')

    def test_the_two_pristine_symlink_names_are_what_the_manifest_records(self):
        self.assertEqual(tc.NODE_SYMLINKS, ('bin/npm', 'bin/npx'))
        self.assertEqual(tc.node_dir(), self.root)

    def test_a_symlinked_component_is_refused_before_anything_else(self):
        target = self.tmp / 'scratch-target'
        for component in ('installs', 'installs/node', f'installs/node/{tc.NODE_VERSION}'):
            with self.subTest(component):
                moved = self.directory / component
                parked = self.tmp / 'parked'
                shutil.rmtree(target, ignore_errors=True)
                target.mkdir()
                os.replace(moved, parked)
                moved.symlink_to(target)
                try:
                    for verify in ('full', 'quick', 'none'):
                        with self.assertRaisesRegex(CheckError, 'Unsafe component|Cannot walk'):
                            tc.node_dir(verify)
                finally:
                    moved.unlink()
                    os.replace(parked, moved)
        self.assertEqual(tc.node_dir(), self.root)

    def test_a_group_writable_component_is_refused(self):
        (self.directory / 'installs').chmod(0o770)
        with self.assertRaisesRegex(CheckError, 'Unsafe component'):
            tc.node_dir('none')

    def test_marker_is_required_and_exact(self):
        (self.directory / tc.PERSISTENT_MARKER).write_text('x')
        with self.assertRaisesRegex(CheckError, 'marker'):
            tc.node_dir()
        (self.directory / tc.PERSISTENT_MARKER).unlink()
        with self.assertRaisesRegex(CheckError, 'Cannot read'):
            tc.node_dir()

    def test_manifest_problems(self):
        path = tc.node_manifest_path(self.directory)
        good = path.read_text()
        cases = {
            'missing': None,
            'not json': 'x',
            'duplicate key': good.replace('"node":"26.13.1"', '"node":"26.13.1","node":"26.13.1"'),
            'wrong node': good.replace('"node":"26.13.1"', '"node":"26.13.0"'),
            'wrong schema': good.replace('"schema":1', '"schema":2'),
            'extra key': good.replace('"schema":1', '"schema":1,"extra":1'),
            'entries not a list': '{"schema":1,"node":"26.13.1","entries":{}}',
            'duplicate path': good.replace('"entries":[', '"entries":[{"path":"bin","type":"dir","mode":493},', 1),
            'entry not an object': '{"schema":1,"node":"26.13.1","entries":[1]}',
        }
        for label, text in cases.items():
            with self.subTest(label):
                path.unlink(missing_ok=True)
                if text is not None:
                    path.write_text(text)
                with self.assertRaises(CheckError):
                    tc.node_dir()
        path.unlink(missing_ok=True)
        path.symlink_to(self.tmp / 'x')
        with self.assertRaises(CheckError):
            tc.node_dir()

    def test_an_oversize_manifest_is_refused(self):
        path = tc.node_manifest_path(self.directory)
        path.unlink()
        path.write_bytes(b' ' * (tc.MANIFEST_LIMIT + 1))
        with self.assertRaises(CheckError):
            tc.node_dir()

    def test_quick_mode_checks_size_and_mtime_but_not_content(self):
        data = (self.root / 'bin/node').read_bytes()
        stat_before = (self.root / 'bin/node').stat()
        (self.root / 'bin/node').write_bytes(b'Y' * len(data))
        os.utime(self.root / 'bin/node', ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
        self.assertEqual(tc.node_dir('quick'), self.root)
        with self.assertRaisesRegex(CheckError, 'sha256 differs'):
            tc.node_dir('full')
        os.utime(self.root / 'bin/node', ns=(1, 2))
        with self.assertRaisesRegex(CheckError, 'mtime_ns differs'):
            tc.node_dir('quick')

    def test_clean_persistent_refuses_a_directory_without_the_marker(self):
        (self.directory / tc.PERSISTENT_MARKER).unlink()
        with self.assertRaisesRegex(CheckError, 'Cannot read'):
            tc.clean_persistent()
        self.assertTrue(self.root.is_dir())
        (self.directory / tc.PERSISTENT_MARKER).write_text('{"schema": 1}\n')
        with self.assertRaisesRegex(CheckError, 'marker'):
            tc.clean_persistent()
        self.assertTrue(self.root.is_dir())

    def test_clean_persistent_removes_a_marked_directory_only(self):
        self.assertEqual(tc.clean_persistent(), self.directory)
        self.assertFalse(self.directory.exists())
        self.assertTrue(self.home.is_dir())


class CleanTests(Scratch):
    def test_only_marked_owned_private_dashboard_directories_are_removed(self):
        marked = tc.make_scratch(self.tmp)
        unmarked = Path(tempfile.mkdtemp(prefix=tc.SCRATCH_PREFIX, dir=self.tmp))
        foreign = self.tmp / 'something-else'
        foreign.mkdir(mode=0o700)
        (foreign / tc.SCRATCH_MARKER).touch()
        loose = Path(tempfile.mkdtemp(prefix=tc.SCRATCH_PREFIX, dir=self.tmp))
        (loose / tc.SCRATCH_MARKER).touch()
        loose.chmod(0o755)
        target = self.tmp / 'target'
        target.mkdir(mode=0o700)
        (target / tc.SCRATCH_MARKER).touch()
        link = self.tmp / f'{tc.SCRATCH_PREFIX}link'
        link.symlink_to(target)
        removed = tc.clean_scratch(self.tmp)
        self.assertEqual(removed, [marked])
        for path in (unmarked, foreign, loose, target):
            self.assertTrue(path.exists(), path)
        self.assertTrue(link.is_symlink())
        self.assertTrue((target / tc.SCRATCH_MARKER).exists())

    def test_scratch_removal_requires_proof_that_children_exited(self):
        directory = tc.make_scratch(self.tmp)
        identity = tc.scratch_identity(directory)
        supervisor = Supervisor()
        supervisor.drained = False
        with self.assertRaisesRegex(CheckError, 'Retained scratch'):
            tc.remove_scratch(directory, identity, supervisor)
        self.assertTrue(directory.exists())
        supervisor.drained = True
        os.rename(directory, self.tmp / 'moved')
        (self.tmp / 'moved').rename(directory)
        directory.chmod(0o755)
        with self.assertRaisesRegex(CheckError, 'unsafe ownership'):
            tc.remove_scratch(directory, identity, supervisor)


class LockTests(Scratch):
    def run_lock(self, generated, repo):
        def fake(command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
            executable, cd, project, *args = command
            if args[:1] == ['lock']:
                assert env['MISE_LOCKED'] == '0'
                (Path(project) / 'mise.lock').write_bytes(generated)
            else:
                assert env['MISE_LOCKED'] == '1', args
            return ''

        with mock.patch.object(tc, 'bootstrap_mise', side_effect=lambda s, e, sv: s / 'mise'), \
                mock.patch.object(tc, 'run', side_effect=fake), mock.patch.object(tc, 'tmp_base', return_value=self.tmp):
            return tc.lock_command(Supervisor(), repo)

    def test_lock_writes_only_the_expected_content(self):
        repo = self.make_repo(lock=b'')
        good = (ROOT / 'tools/dashboard/mise.lock').read_bytes()
        self.run_lock(good, repo)
        self.assertEqual((repo / 'tools/dashboard/mise.lock').read_bytes(), good)

    def test_lock_refuses_anything_else_and_writes_nothing(self):
        repo = self.make_repo(lock=b'keep')
        for label, text in {'checksum removed': b'lockfile_version = 3\n', 'other checksum': (
                ROOT / 'tools/dashboard/mise.lock').read_bytes().replace(b'518674de', b'518674df'),
                'garbage': b'\xff'}.items():
            with self.subTest(label), self.assertRaises(CheckError):
                self.run_lock(text, repo)
            self.assertEqual((repo / 'tools/dashboard/mise.lock').read_bytes(), b'keep')

    def test_lock_refuses_a_manifest_that_is_not_the_expected_one(self):
        repo = self.make_repo(manifest=b'[tools]\nnode = "26.13.2"\n')
        with self.assertRaises(CheckError):
            self.run_lock((ROOT / 'tools/dashboard/mise.lock').read_bytes(), repo)

    def test_relock_check_byte_compares_then_needs_gpg(self):
        repo = self.make_repo()
        good = (ROOT / 'tools/dashboard/mise.lock').read_bytes()

        def run_check(generated, keyring=None):
            with mock.patch.object(tc, 'bootstrap_mise', side_effect=lambda s, e, sv: s / 'mise'), \
                    mock.patch.object(tc, 'run', side_effect=lambda command, env, *a, **k: (
                        (Path(command[2]) / 'mise.lock').write_bytes(generated) if command[3:4] == ('lock',) else None) or ''), \
                    mock.patch.object(tc, 'tmp_base', return_value=self.tmp):
                tc.relock_check(Supervisor(), repo, keyring)

        with self.assertRaisesRegex(CheckError, 'differs from the committed'):
            run_check(good + b'#\n')
        with self.assertRaisesRegex(CheckError, 'needs gpg') as caught:
            run_check(good)
        self.assertEqual(caught.exception.status, 2)

    def valid_status(self, fingerprint=tc.NODE_SIGNER, primary=tc.NODE_SIGNER):
        return (f'[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG ABCD Some Signer\n[GNUPG:] VALIDSIG {fingerprint} 2026-11-11 1 0 4 0 1 10 00 {primary}\n')

    def test_signature_status_parser(self):
        tc.parse_signature_status(self.valid_status(), tc.NODE_SIGNER)
        tc.parse_signature_status(self.valid_status('A' * 40, tc.NODE_SIGNER), tc.NODE_SIGNER)
        other = 'B' * 40
        for label, text in {
            'other signer': self.valid_status(other, other),
            'none': '[GNUPG:] NEWSIG\n',
            'two signatures': self.valid_status() + self.valid_status(),
            'bad signature': '[GNUPG:] BADSIG X y\n' + self.valid_status(),
            'error': '[GNUPG:] ERRSIG X\n',
            'expired key': '[GNUPG:] EXPKEYSIG X y\n' + self.valid_status(),
            'revoked key': '[GNUPG:] REVKEYSIG X y\n' + self.valid_status(),
        }.items():
            with self.subTest(label), self.assertRaises(CheckError):
                tc.parse_signature_status(text, tc.NODE_SIGNER)

    def test_shasums_line(self):
        name = f'node-v{tc.NODE_VERSION}-linux-x64.tar.gz'
        tc.shasums_line(f'{tc.NODE_ARCHIVE_SHA}  {name}\n{"0" * 64}  other.tar.gz\n', name, tc.NODE_ARCHIVE_SHA)
        for text in ('', f'{"0" * 64}  {name}\n', f'{tc.NODE_ARCHIVE_SHA}  {name}\n{tc.NODE_ARCHIVE_SHA}  {name}\n',
                     f'{tc.NODE_ARCHIVE_SHA}  x{name}\n'):
            with self.subTest(text), self.assertRaises(CheckError):
                tc.shasums_line(text, name, tc.NODE_ARCHIVE_SHA)

    def make_repo(self, **kwargs):
        return Scratch.make_repo(self, **kwargs)


class CommandLineTests(Home):
    def test_help_and_unknown_commands(self):
        for args, code in (([], 2), (['bogus'], 2), (['provision', 'rust'], 2), (['provision', 'node', '--into', '/x', '--persistent'], 2)):
            with self.subTest(args):
                result = box.run_program([*INTERPRETER, str(ROOT / 'tools/dashboard/toolchain.py'), *args],
                                        capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual(result.returncode, code)

    def test_clean_never_touches_other_directories(self):
        result = box.run_program([*INTERPRETER, str(ROOT / 'tools/dashboard/toolchain.py'), 'clean'],
                                capture_output=True, text=True, timeout=60, check=False,
                                env={'PATH': '/usr/bin:/bin', 'RUNNER_TEMP': str(self.tmp)})
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, '')


class NodeDirectoryLongTemporaryPathTests(NodeDirectoryTests):
    """The socket test again with a temporary directory whose path is longer than the limit of an AF_UNIX path (about 100 bytes): binding by
    the absolute path fails there ("AF_UNIX path too long"), binding by a relative name from inside the directory does not."""

    def setUp(self):
        long_base = Path(tempfile.mkdtemp(prefix='oc-dashboard-long-'))
        self.addCleanup(shutil.rmtree, long_base, ignore_errors=True)
        long_dir = long_base / ('d' * 40) / ('e' * 40) / ('f' * 40)
        long_dir.mkdir(parents=True)
        patch = mock.patch.object(tempfile, 'tempdir', str(long_dir))
        patch.start()
        self.addCleanup(patch.stop)
        super().setUp()
        self.assertGreater(len(str(self.root / 'bin/sock').encode()), 108)


for _name in [n for n in dir(NodeDirectoryLongTemporaryPathTests) if n.startswith('test_') and n != 'test_a_socket_is_refused']:
    setattr(NodeDirectoryLongTemporaryPathTests, _name, None)         # only the socket test is repeated here


if __name__ == '__main__':
    unittest.main()
