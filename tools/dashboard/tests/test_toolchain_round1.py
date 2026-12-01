"""Fix round 1 for toolchain.py: the reader, relock-check, provisioning, scratch and persistent directory rules.

Every test here reaches the rule it is named for (the review found tests that passed with the rule deleted).
"""

import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import textwrap
import unittest
from unittest import mock

from tools.dashboard import box, toolchain as tc
from tools.dashboard.supervisor import CheckError, Supervisor
from tools.dashboard.tests.test_toolchain import CI_SOURCE, FakeRun, Home, ROOT, Scratch

GOOD = tc.MISE_URL
EVIL = 'https://evil.example/m.tar.xz'


def with_uid(info, uid):
    values = list(info)
    values[4] = uid
    return os.stat_result(values)


class ReaderRound1Tests(unittest.TestCase):
    """P2-1: the reader reads the source Python would run, and refuses every way to rebind a name."""

    DIVERGENT = {
        'coding unicode_escape': f"# -*- coding: unicode_escape -*-\nMISE_URL = {GOOD!r} #\\u000aMISE_URL = {EVIL!r}\n",
        'coding utf-7': f"# coding: utf-7\nMISE_URL = {GOOD!r} #+AAo-MISE_URL = {EVIL!r}\n",
        'coding on the second line': f"#!/usr/bin/python3\n# coding: unicode_escape\nMISE_URL = {GOOD!r} #\\u000aMISE_URL = {EVIL!r}\n",
        'builtins.exec': f"import builtins\nMISE_URL = {GOOD!r}\nbuiltins.exec(\"MISE_URL = {EVIL!r}\")\n",
        'builtins.globals': f"import builtins\nMISE_URL = {GOOD!r}\nbuiltins.globals()['MISE_URL'] = {EVIL!r}\n",
        'sys._getframe().f_globals': f"import sys\nMISE_URL = {GOOD!r}\nsys._getframe().f_globals['MISE_URL'] = {EVIL!r}\n",
        'getattr of __dict__': f"import sys\nMISE_URL = {GOOD!r}\ngetattr(sys.modules[__name__], '__di' + 'ct__').update(MISE_URL={EVIL!r})\n",
        'sys.modules attribute': f"import sys\nMISE_URL = {GOOD!r}\nsys.modules[__name__].MISE_URL = {EVIL!r}\n",
        'importlib': f"import importlib\nMISE_URL = {GOOD!r}\nimportlib.import_module('x')\n",
        '__import__': f"MISE_URL = {GOOD!r}\n__import__('os')\n",
        'compile and exec': f"MISE_URL = {GOOD!r}\ncode = compile('MISE_URL = 1', 'x', 'exec')\n",
        'eval': f"MISE_URL = {GOOD!r}\neval('1')\n",
        'locals at module level': f"MISE_URL = {GOOD!r}\nlocals()['MISE_URL'] = {EVIL!r}\n",
        'vars': f"MISE_URL = {GOOD!r}\nvars()['MISE_URL'] = {EVIL!r}\n",
        'setattr': f"import sys\nMISE_URL = {GOOD!r}\nsetattr(sys.modules[__name__], 'MISE_URL', {EVIL!r})\n",
        '__setattr__': f"import sys\nMISE_URL = {GOOD!r}\nsys.modules[__name__].__setattr__('MISE_URL', {EVIL!r})\n",
        '__delattr__': f"import x\nMISE_URL = {GOOD!r}\nx.__delattr__('MISE_URL')\n",
        '__builtins__': f"MISE_URL = {GOOD!r}\n__builtins__.exec('MISE_URL = 1')\n",
        'from builtins import exec': f"from builtins import exec\nMISE_URL = {GOOD!r}\n",
        'import ctypes': f"import ctypes\nMISE_URL = {GOOD!r}\n",
        'import inspect': f"import inspect\nMISE_URL = {GOOD!r}\n",
        'import gc': f"import gc\nMISE_URL = {GOOD!r}\n",
        'import runpy': f"import runpy\nMISE_URL = {GOOD!r}\n",
        'attribute exec on any object': f"import x\nMISE_URL = {GOOD!r}\nx.exec('1')\n",
        '__class__': f"MISE_URL = {GOOD!r}\nobject().__class__\n",
        '__globals__': f"def f():\n    pass\nMISE_URL = {GOOD!r}\nf.__globals__['MISE_URL'] = {EVIL!r}\n",
        'f_back': f"import x\nMISE_URL = {GOOD!r}\nx.f_back\n",
        'match star capture': f"MISE_URL = {GOOD!r}\nmatch [1]:\n    case [*MISE_URL]:\n        pass\n",
        'match mapping rest': f"MISE_URL = {GOOD!r}\nmatch {{}}:\n    case {{**MISE_URL}}:\n        pass\n",
        'function argument': f"MISE_URL = {GOOD!r}\ndef f(MISE_URL):\n    pass\n",
        'type alias': f"MISE_URL = {GOOD!r}\ntype MISE_URL = int\n",
        'delete': f"MISE_URL = {GOOD!r}\ndel MISE_URL\n",
    }

    def test_every_divergent_source_is_unreadable(self):
        for label, source in self.DIVERGENT.items():
            with self.subTest(label), self.assertRaisesRegex(CheckError, 'Unreadable constant MISE_URL'):
                tc.read_constant(source.encode('ascii'), 'MISE_URL', str)

    def test_python_really_binds_the_other_value_for_the_encoding_and_exec_probes(self):
        """The control: where the reader refuses, the interpreter would have bound the evil value. The interpreter runs box.BIND_PROBE_CODE (a pinned code
        object: `print(runpy.run_path(FILE)["MISE_URL"])`), its one argument a file of a scratch directory of this process."""
        scratch = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, scratch, True)
        for label in ('coding unicode_escape', 'coding utf-7', 'builtins.exec', 'builtins.globals',
                      'sys._getframe().f_globals', 'getattr of __dict__', 'locals at module level', 'vars'):
            with self.subTest(label):
                path = Path(scratch) / 'module.py'
                path.write_bytes(self.DIVERGENT[label].encode('ascii'))
                ran = box.run_program(['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE, str(path)],
                                      capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(ran.stdout.strip(), EVIL, (label, ran.stderr))

    def test_the_bind_probe_runs_only_on_a_file_of_a_scratch_directory_of_this_process(self):
        for argv in (['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE], ['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE, '/etc/hostname'],
                     ['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE, '/tmp/x.py'], ['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE, 'a', 'b'],
                     ['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE + ' ', '/tmp/x.py']):
            with self.subTest(argv=argv[4:]), self.assertRaises(box.PodmanRefused):
                box.check_program(argv)

    def test_only_utf8_is_read_and_decoded_strictly(self):
        body = f"MISE_URL = {GOOD!r}\n"
        for cookie in ('# coding: utf-8', '# -*- coding: utf-8 -*-', '# vim: set fileencoding=utf8 :', '# coding=UTF-8'):
            with self.subTest(cookie):
                self.assertEqual(tc.read_constant(f'{cookie}\n{body}'.encode(), 'MISE_URL', str), GOOD)
        self.assertEqual(tc.read_constant(b'\xef\xbb\xbf' + body.encode(), 'MISE_URL', str), GOOD)
        for label, source in {'latin-1': f'# coding: latin-1\n{body}'.encode(), 'ascii cookie': f'# coding: ascii\n{body}'.encode(),
                              'cp1252': f'# coding: cp1252\n{body}'.encode(), 'unknown cookie': f'# coding: nonsense-7\n{body}'.encode(),
                              'invalid utf-8': body.encode() + b'\xff\xfe\n', 'bom with another cookie': b'\xef\xbb\xbf# coding: latin-1\n' + body.encode(),
                              'utf-16': body.encode('utf-16')}.items():
            with self.subTest(label), self.assertRaises(CheckError):
                tc.read_constant(source, 'MISE_URL', str)

    def test_real_tools_ci_file_reads_and_returns_the_five_pinned_values(self):
        pinned = {'MISE_URL': 'https://github.com/jdx/mise/releases/download/v2026.10.21/mise-v2026.10.21-linux-x64.tar.xz',
                  'MISE_ARCHIVE_SHA': 'e1743bb7628927f93d4ffb2c4e2c4f71186307612f59ebc7f85d52e3a7f42461',
                  'MISE_BINARY_SHA': 'ccfe12d7a62c6fb9def2a20db1f210f13a51de881f21fd8c85db4b6312405d07',
                  'MISE_MEMBER': 'mise/bin/mise', 'MISE_BINARY_SIZE': 175698560}
        self.assertEqual(tc.read_mise_constants(CI_SOURCE), pinned)
        argv, env = box.git_argv(ROOT, ['cat-file', 'blob', f'{tc.ORIGIN_COMMIT}:tools/ci/toolchain.py'])
        shown = box.run_program(argv, capture_output=True, check=False, env=env)
        if shown.returncode == 0:
            self.assertEqual(tc.blob_id(shown.stdout), tc.ORIGIN_BLOBS['tools/ci/toolchain.py'])
            self.assertEqual(tc.read_mise_constants(shown.stdout), pinned)
        else:
            self.skipTest('the origin commit is not in this checkout; the worktree copy was read above')

    def test_the_real_file_has_a_relative_import_and_is_still_read(self):
        self.assertIn(b'from . import run as ci', CI_SOURCE)
        self.assertEqual(tc.read_constant(CI_SOURCE, 'MISE_MEMBER', str), 'mise/bin/mise')
        self.assertEqual(tc.read_constant(b'from . import run as ci\nX = "a"\n', 'X', str), 'a')
        # the allowlist is exact (round 2): the one relative import the file has is readable, other relative imports are not
        for source in ('from .. import run\nX = "a"\n', 'from .run import thing\nX = "a"\n'):
            with self.subTest(source), self.assertRaises(CheckError):
                tc.read_constant(source.encode(), 'X', str)

    def test_a_relative_import_is_checked_like_an_absolute_one(self):
        for source in ('from . import builtins\nX = "a"\n', 'from .builtins import x\nX = "a"\n', 'from . import X\nX = "a"\n',
                       'from . import run as X\nX = "a"\n', 'from . import *\nX = "a"\n', 'from .. import importlib\nX = "a"\n',
                       'from . import exec\nX = "a"\n'):
            with self.subTest(source), self.assertRaises(CheckError):
                tc.read_constant(source.encode(), 'X', str)

    def test_the_dashboard_file_and_its_own_readers_are_readable_by_the_strict_reader(self):
        source = (ROOT / 'tools/dashboard/toolchain.py').read_bytes()
        for name in ('NODE_VERSION', 'NPM_VERSION'):
            self.assertIsInstance(tc.read_constant(source, name, str), str)
        self.assertEqual(tc.read_mise_constants(source), tc.own_mise_constants())

    def test_unreadable_still_means_differs_for_the_validator(self):
        variants = {
            'a coding cookie other than utf-8': b'# coding: latin-1\n' + CI_SOURCE,
            'a unicode_escape cookie': b'# coding: unicode_escape\n' + CI_SOURCE,
            'builtins.exec appended': CI_SOURCE + b'\nimport builtins\nbuiltins.exec("MISE_MEMBER = 1")\n',
            'sys._getframe appended': CI_SOURCE + b'\nsys._getframe().f_globals["MISE_MEMBER"] = "x"\n',
        }
        for label, source in variants.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                repo = Path(directory) / 'repo'
                (repo / 'tools/dashboard').mkdir(parents=True)
                (repo / 'tools/ci').mkdir(parents=True)
                for name in ('mise.toml', 'mise.lock'):
                    shutil.copy(ROOT / 'tools/dashboard' / name, repo / 'tools/dashboard' / name)
                (repo / 'tools/ci/toolchain.py').write_bytes(source)
                with self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                    tc.validate(repo)
                notices = tc.validate(repo, ci_pin_notice=True)
                self.assertTrue(notices and all(item.startswith('mise pin: ') for item in notices))

    def test_there_is_one_public_reader_and_the_cli_helpers_use_it(self):
        self.assertTrue(callable(tc.read_constant))
        names = [name for name in dir(tc) if name.startswith('read_') and not name.startswith('read_manifest')]
        self.assertEqual(sorted(names), ['read_constant', 'read_mise_constants'])


class NotesRegressionTests(unittest.TestCase):
    def test_notes_of_reads_add_note_without_a_dynamic_name(self):
        error = CheckError('x')
        self.assertEqual(tc.notes_of(error), ())
        error.add_note('first')
        error.add_note('second')
        self.assertEqual(tc.notes_of(error), ('first', 'second'))
        self.assertEqual(tc.notes_of(ValueError('plain')), ())


class RelockRound1Tests(Scratch):
    """P2-4: relock-check drives the whole path and fails when the lock, the signer or the SHASUMS line is wrong."""

    def setUp(self):
        super().setUp()
        self.good = (ROOT / 'tools/dashboard/mise.lock').read_bytes()
        self.sums = f'{tc.NODE_ARCHIVE_SHA}  node-v{tc.NODE_VERSION}-linux-x64.tar.gz\n{"0" * 64}  other.tar.gz\n'
        self.status = f'[GNUPG:] NEWSIG\n[GNUPG:] VALIDSIG {tc.NODE_SIGNER} 2026-11-11 1 0 4 0 1 10 00 {tc.NODE_SIGNER}\n'

    def relock(self, *, committed=None, generated=None, sums=None, status=None, keyring=True, gpg='/usr/bin/gpg'):
        committed = self.good if committed is None else committed
        generated = committed if generated is None else generated
        repo = self.make_repo(lock=committed)
        calls = []

        def fake(command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
            calls.append(command)
            if command[3:4] == ('lock',):
                (Path(command[2]) / 'mise.lock').write_bytes(generated)
            elif '/usr/bin/curl' in command:
                out = Path(command[command.index('--output') + 1])
                out.write_text(self.sums if sums is None else sums) if out.name == 'SHASUMS256.txt' else out.write_text('signature')
            elif command[0] == gpg:
                return self.status if status is None else status
            return ''

        with mock.patch.object(tc, 'bootstrap_mise', side_effect=lambda s, e, sv: s / 'mise'), \
                mock.patch.object(tc, 'run', side_effect=fake), mock.patch.object(tc.shutil, 'which', return_value=gpg), \
                mock.patch.object(tc, 'tmp_base', return_value=self.tmp), mock.patch.object(tc, 'make_scratch', wraps=tc.make_scratch):
            (self.tmp / 'pubring.kbx').write_bytes(b'keyring')           # relock-check resolves the keyring: it must be a file
            tc.relock_check(Supervisor(), repo, self.tmp / 'pubring.kbx' if keyring else None)
        return calls

    def test_a_good_run_passes_and_runs_the_signature_check(self):
        calls = self.relock()
        self.assertTrue(any(command[0] == '/usr/bin/gpg' for command in calls))

    def test_another_signer_fails(self):
        other = 'B' * 40
        with self.assertRaisesRegex(CheckError, 'signer is not'):
            self.relock(status=f'[GNUPG:] VALIDSIG {other} 2026-11-11 1 0 4 0 1 10 00 {other}\n')

    def test_the_signer_must_be_the_signing_key_or_the_primary_key_not_any_field(self):
        other = 'B' * 40
        elsewhere = f'[GNUPG:] VALIDSIG {other} 2026-11-11 {tc.NODE_SIGNER} 0 4 0 1 10 00 {other}\n'
        with self.assertRaisesRegex(CheckError, 'signer is not'):
            self.relock(status=elsewhere)
        self.relock(status=f'[GNUPG:] VALIDSIG {other} 2026-11-11 1 0 4 0 1 10 00 {tc.NODE_SIGNER}\n')
        self.relock(status=f'[GNUPG:] VALIDSIG {tc.NODE_SIGNER} 2026-11-11 1 0 4 0 1 10 00 {other}\n')

    def test_two_signatures_and_a_bad_signature_fail(self):
        with self.assertRaisesRegex(CheckError, 'exactly one valid signature'):
            self.relock(status=self.status + self.status)
        with self.assertRaisesRegex(CheckError, 'BADSIG'):
            self.relock(status='[GNUPG:] BADSIG X y\n' + self.status)
        with self.assertRaisesRegex(CheckError, 'exactly one valid signature'):
            self.relock(status='[GNUPG:] NEWSIG\n')

    def test_a_shasums_line_that_differs_from_the_lock_fails(self):
        with self.assertRaisesRegex(CheckError, 'does not list'):
            self.relock(sums=f'{"1" * 64}  node-v{tc.NODE_VERSION}-linux-x64.tar.gz\n')
        with self.assertRaisesRegex(CheckError, 'does not list'):
            self.relock(sums='')

    def test_a_committed_lock_whose_checksum_is_not_the_signed_one_fails_before_any_signature_is_read(self):
        changed = self.good.replace(tc.NODE_ARCHIVE_SHA.encode(), b'f' * 64)
        self.assertNotEqual(changed, self.good)
        with self.assertRaisesRegex(CheckError, 'not EXPECTED_LOCK'):
            self.relock(committed=changed)

    def test_the_checksum_compared_with_the_signed_line_is_the_locks_own(self):
        self.assertEqual(tc.locked_checksum(self.good), tc.NODE_ARCHIVE_SHA)
        for broken in (b'not = [toml', self.good.replace(b'lockfile_version = 3', b'lockfile_version = 4'), b'\xff'):
            with self.assertRaises(CheckError):
                tc.locked_checksum(broken)

    def test_a_fresh_lock_that_differs_from_the_committed_one_fails(self):
        with self.assertRaisesRegex(CheckError, 'differs from the committed'):
            self.relock(generated=self.good + b'# changed\n')

    def test_without_gpg_or_a_keyring_the_status_is_2(self):
        for options in ({'keyring': False}, {'gpg': None}):
            with self.subTest(options), self.assertRaises(CheckError) as caught:
                self.relock(**options)
            self.assertEqual(caught.exception.status, 2)


class PersistentRound1Tests(Home):
    """P2-6 and P3-8: the repository and sandbox rules are reached, and the middle components are walked."""

    def fake_repo_home(self):
        repo = self.tmp / 'repo'
        repo.mkdir(mode=0o755)
        return repo

    def test_a_persistent_directory_inside_the_repository_is_refused_by_that_rule(self):
        repo = self.fake_repo_home()
        directory = repo / tc.PERSISTENT_NAME
        directory.parent.mkdir(parents=True, mode=0o700)
        directory.mkdir(mode=0o700)
        with mock.patch.object(tc, 'account_home', return_value=repo), mock.patch.object(tc, '_REPO', repo):
            with self.assertRaisesRegex(CheckError, 'inside the repository or the app'):
                tc.persistent_dir()

    def test_a_persistent_directory_inside_the_app_is_refused_by_that_rule(self):
        repo = self.fake_repo_home()
        app = repo / 'apps/dashboard'
        app.mkdir(parents=True)
        directory = app / tc.PERSISTENT_NAME
        directory.parent.mkdir(parents=True, mode=0o700)
        directory.mkdir(mode=0o700)
        with mock.patch.object(tc, 'account_home', return_value=app), mock.patch.object(tc, '_REPO', repo):
            with self.assertRaisesRegex(CheckError, 'inside the repository or the app'):
                tc.persistent_dir()

    def test_outside_the_repository_the_same_directory_is_accepted(self):
        repo = self.fake_repo_home()
        directory = tc.persistent_dir(create=True)
        with mock.patch.object(tc, '_REPO', repo):
            self.assertEqual(tc.persistent_dir(), directory)

    def test_a_persistent_directory_inside_the_sandbox_is_refused_by_the_sandbox_rule(self):
        directory = tc.persistent_dir(create=True)
        with mock.patch.object(tc, 'sandbox_dir', return_value=self.home / '.local'):
            with self.assertRaisesRegex(CheckError, 'inside the sandbox'):
                tc.persistent_dir()
        with mock.patch.object(tc, 'sandbox_dir', return_value=directory / 'opencode-sandbox'):
            with self.assertRaisesRegex(CheckError, 'inside the sandbox|sandbox must not be inside'):
                tc.persistent_dir()
        self.assertEqual(tc.persistent_dir(), directory)

    def test_a_symlinked_middle_component_pointing_outside_is_refused(self):
        elsewhere = self.tmp / 'elsewhere'
        (elsewhere / 'oc-sandbox-dashboard').mkdir(parents=True, mode=0o700)
        (self.home / '.local').mkdir(mode=0o755)
        (self.home / '.local/share').symlink_to(elsewhere)
        with self.assertRaisesRegex(CheckError, 'Not a directory'):
            tc.persistent_dir()
        (self.home / '.local/share').unlink()
        (self.home / '.local').rmdir()
        (self.home / '.local').symlink_to(self.tmp / 'elsewhere2')
        (self.tmp / 'elsewhere2/share/oc-sandbox-dashboard').mkdir(parents=True, mode=0o700)
        with self.assertRaisesRegex(CheckError, 'Not a directory'):
            tc.persistent_dir()

    def test_the_resolved_path_must_equal_the_expected_path_even_without_the_component_walk(self):
        elsewhere = self.tmp / 'elsewhere3'
        (elsewhere / 'oc-sandbox-dashboard').mkdir(parents=True, mode=0o700)
        (self.home / '.local').mkdir(mode=0o755)
        (self.home / '.local/share').symlink_to(elsewhere)
        with mock.patch.object(tc, '_owned_private', side_effect=lambda path, exact_mode=None: os.stat(path)):
            with self.assertRaisesRegex(CheckError, 'resolves elsewhere'):
                tc.persistent_dir()

    def test_owner_checks_see_the_owner_of_each_directory(self):
        directory = tc.persistent_dir(create=True)
        real_lstat = os.lstat
        for target in (directory, directory.parent, directory.parent.parent):
            def other(path, *args, _target=target, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                return with_uid(info, info.st_uid + 1) if Path(path) == _target else info
            with self.subTest(target.name), mock.patch.object(tc.os, 'lstat', side_effect=other):
                with self.assertRaisesRegex(CheckError, 'Not owned by the current user'):
                    tc.persistent_dir()

    def test_owner_check_of_the_walked_components(self):
        directory, _root = self.make_persistent_node()
        real_stat = os.stat

        def other(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            return with_uid(info, info.st_uid + 1) if path == 'installs' else info

        with mock.patch.object(tc.os, 'stat', side_effect=other), self.assertRaisesRegex(CheckError, 'Unsafe component'):
            tc.node_dir('none')


class ProvisioningLinkTests(Home):
    """P2-7: a link that leaves the root is refused when the manifest is written, and nothing is written."""

    def build_root(self, target):
        directory = tc.persistent_dir(create=True)
        root = tc.node_root(directory)
        (root / 'bin').mkdir(parents=True)
        (root / 'lib/node_modules/npm/bin').mkdir(parents=True)
        (root / 'bin/node').write_bytes(b'node')
        (root / 'lib/node_modules/npm/bin/npm-cli.js').write_text('x')
        (root / 'bin/npm').symlink_to('../lib/node_modules/npm/bin/npm-cli.js')
        (root / 'bin/npx').symlink_to(target)
        return directory

    def test_links_leaving_the_root_are_refused_and_no_manifest_is_written(self):
        for target in ('../../../../etc/passwd', '/etc/passwd', '../../..', '../../../.ssh/id_ed25519'):
            with self.subTest(target):
                directory = self.build_root(target)
                with self.assertRaisesRegex(CheckError, 'Symlink leaves the root'):
                    tc.write_persistent_records(directory)
                self.assertFalse(tc.node_manifest_path(directory).exists())
                self.assertFalse((directory / tc.PERSISTENT_MARKER).exists())
                shutil.rmtree(directory)

    def test_a_link_inside_the_root_is_recorded(self):
        directory = self.build_root('../lib/node_modules/npm/bin/npm-cli.js')
        tc.write_persistent_records(directory)
        self.assertTrue(tc.node_manifest_path(directory).exists())

    def test_provisioning_with_a_bad_link_stops_before_the_manifest(self):
        fake = FakeRun(symlinks=('npm', 'npx'))
        real_install = fake.__call__

        def poisoned(command, env, timeout, supervisor, **kwargs):
            output = real_install(command, env, timeout, supervisor, **kwargs)
            root = Path(env.get('MISE_INSTALLS_DIR', '/nonexistent')) / 'node' / tc.NODE_VERSION / 'bin' / 'npx'
            if root.is_symlink():
                root.unlink()
                root.symlink_to('../../../../etc/passwd')
            return output

        fake.mise = None
        with mock.patch.object(tc, 'run', side_effect=poisoned), \
                mock.patch.object(tc, 'bootstrap_mise', side_effect=lambda s, e, sv: setattr(fake, 'mise', s / 'mise') or fake.mise), \
                mock.patch.object(tc, 'tmp_base', return_value=self.tmp), mock.patch.object(box, 'verify_node_root'):
            with self.assertRaises(CheckError):
                tc.provision_node(Supervisor(), root=ROOT, persistent=True)
        self.assertFalse(tc.node_manifest_path(self.persistent).exists())


class ScratchBaseTests(Home):
    """P3-2: a scratch base is checked like --into: no symlink, not in the sandbox or the repository, not writable by others."""

    def refuses(self, base, pattern, explicit=True):
        with self.assertRaisesRegex(CheckError, pattern):
            tc.check_scratch_base(base, explicit=explicit)

    def test_a_base_inside_or_around_the_sandbox_is_refused(self):
        sandbox = self.home / tc.SANDBOX_NAME
        sandbox.mkdir(mode=0o755)
        (sandbox / 'work').mkdir(mode=0o700)
        self.refuses(sandbox, 'inside the sandbox')
        self.refuses(sandbox / 'work', 'inside the sandbox')
        self.refuses(self.home, 'inside the sandbox')
        with mock.patch.dict(os.environ, {'RUNNER_TEMP': str(sandbox)}), self.assertRaisesRegex(CheckError, 'inside the sandbox'):
            tc.tmp_base()
        with self.assertRaisesRegex(CheckError, 'inside the sandbox'):
            tc.make_scratch(sandbox)
        self.assertEqual(list(sandbox.glob('dashboard-*')), [])

    def test_a_base_inside_the_repository_is_refused(self):
        repo = self.tmp / 'repo'
        (repo / '_temp').mkdir(parents=True, mode=0o700)
        with mock.patch.object(tc, '_REPO', repo):
            self.refuses(repo / '_temp', 'inside the repository')

    def test_a_symlinked_base_is_refused_when_it_comes_from_the_environment(self):
        real = self.tmp / 'real-temp'
        real.mkdir(mode=0o700)
        link = self.tmp / 'link-temp'
        link.symlink_to(real)
        self.refuses(link, 'symlink')
        with mock.patch.dict(os.environ, {'RUNNER_TEMP': str(link)}), self.assertRaisesRegex(CheckError, 'symlink'):
            tc.tmp_base()

    def test_unsafe_modes_owners_and_kinds_are_refused(self):
        loose = self.tmp / 'loose'
        loose.mkdir(mode=0o700)
        loose.chmod(0o777)
        self.refuses(loose, 'sticky')
        loose.chmod(0o1777)
        tc.check_scratch_base(loose)
        grouped = self.tmp / 'grouped'
        grouped.mkdir(mode=0o700)
        grouped.chmod(0o770)
        self.refuses(grouped, 'sticky')
        plain = self.tmp / 'plain-file'
        plain.write_text('x')
        self.refuses(plain, 'not a directory')
        shared_foreign = self.tmp / 'shared-foreign'
        shared_foreign.mkdir(mode=0o700)
        shared_foreign.chmod(0o1777)
        real_stat_shared = os.stat
        with mock.patch.object(tc.os, 'stat', side_effect=lambda p, *a, **k: with_uid(real_stat_shared(p, *a, **k), 65534) if Path(p) == shared_foreign else real_stat_shared(p, *a, **k)):
            tc.check_scratch_base(shared_foreign)
        self.refuses(self.tmp / 'missing', 'Cannot use')
        self.refuses(Path('relative/temp'), 'absolute')
        real_stat = os.stat
        private = self.tmp / 'private'
        private.mkdir(mode=0o700)

        def foreign(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            return with_uid(info, 4242) if Path(path) == private else info

        with mock.patch.object(tc.os, 'stat', side_effect=foreign):
            self.refuses(private, 'not owned by the user or root')

    def test_the_default_base_is_accepted_and_scratch_is_made_there(self):
        outside = Path('/nonexistent-sandbox-for-the-test')
        with mock.patch.object(tc, 'sandbox_dir', return_value=outside):
            tc.check_scratch_base(Path('/tmp'), explicit=False)
            scratch = tc.make_scratch(self.tmp)
        self.assertEqual(scratch.parent, self.tmp)
        self.assertEqual(stat.S_IMODE(scratch.stat().st_mode), 0o700)


class IntoRound1Tests(Home):
    """P3-3: --into and its parents must be owned by the user and not group or world writable; an existing --into is 0700."""

    def into(self, name='top'):
        return self.tmp / name / 'installs/node' / tc.NODE_VERSION

    def test_an_existing_world_writable_into_is_refused(self):
        into = self.into()
        into.mkdir(parents=True)
        into.chmod(0o777)
        with self.assertRaisesRegex(CheckError, 'mode 0700'):
            tc.check_into(into, False)
        into.chmod(0o755)
        with self.assertRaisesRegex(CheckError, 'mode 0700'):
            tc.check_into(into, False)
        into.chmod(0o700)
        self.assertEqual(tc.check_into(into, False), into.parents[1])

    def test_a_world_or_group_writable_parent_is_refused(self):
        for level in ('top', 'installs', 'node'):
            for mode in (0o777, 0o770, 0o707):
                with self.subTest(level=level, mode=oct(mode)):
                    shutil.rmtree(self.tmp / 'top', ignore_errors=True)
                    into = self.into()
                    into.parent.mkdir(parents=True)
                    target = {'top': into.parents[2], 'installs': into.parents[1], 'node': into.parent}[level]
                    target.chmod(mode)
                    with self.assertRaisesRegex(CheckError, 'Unsafe mode'):
                        tc.check_into(into, False)

    def test_a_parent_or_into_not_owned_by_the_user_is_refused(self):
        into = self.into()
        into.parent.mkdir(parents=True)
        into.mkdir(mode=0o700)
        real_lstat = os.lstat
        for target, pattern in ((into.parents[2], 'Not owned'), (into.parents[1], 'Not owned'), (into.parent, 'Not owned'),
                                (into, 'owned by the user')):
            def other(path, *args, _target=target, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                return with_uid(info, info.st_uid + 1) if Path(path) == _target else info
            with self.subTest(target.name), mock.patch.object(tc.os, 'lstat', side_effect=other):
                with self.assertRaisesRegex(CheckError, pattern):
                    tc.check_into(into, False)

    def test_the_persistent_directory_itself_must_be_exactly_0700(self):
        directory = tc.persistent_dir(create=True)
        into = tc.node_root(directory)
        self.assertEqual(tc.check_into(into, True), into.parents[1])
        with mock.patch.object(tc, '_owned_private', wraps=tc._owned_private) as checked:
            tc.check_into(into, True)
        self.assertIn(mock.call(directory, exact_mode=0o700), checked.call_args_list)


class WalkRound1Tests(Home):
    """P3-4 and P3-8: components and files are re-checked after they are opened, and the root identity is exposed."""

    def setUp(self):
        super().setUp()
        self.directory, self.root = self.make_persistent_node()

    def test_a_component_replaced_between_stat_and_open_is_refused(self):
        real_fstat = os.fstat
        seen = []

        def swapped(fd):
            info = real_fstat(fd)
            if stat.S_ISDIR(info.st_mode) and not seen:
                seen.append(fd)
                values = list(info)
                values[1] += 1
                return os.stat_result(values)
            return info

        with mock.patch.object(tc.os, 'fstat', side_effect=swapped), self.assertRaisesRegex(CheckError, 'changed while'):
            tc.node_dir('none')

    def test_a_directory_replaced_while_the_root_is_read_is_refused(self):
        real_fstat = os.fstat

        def swapped(fd):
            info = real_fstat(fd)
            if stat.S_ISDIR(info.st_mode) and getattr_dir_name(fd) == 'share':
                values = list(info)
                values[1] += 1
                return os.stat_result(values)
            return info

        def getattr_dir_name(fd):
            return os.path.basename(os.readlink(f'/proc/self/fd/{fd}'))

        with mock.patch.object(tc.os, 'fstat', side_effect=swapped), self.assertRaisesRegex(CheckError, 'replaced while the root was read'):
            tc.node_dir('full')

    def test_a_file_that_is_not_the_one_that_was_listed_is_refused(self):
        real_fstat = os.fstat

        def swapped(fd):
            info = real_fstat(fd)
            if stat.S_ISREG(info.st_mode):
                values = list(info)
                values[1] += 1
                return os.stat_result(values)
            return info

        with mock.patch.object(tc.os, 'fstat', side_effect=swapped), self.assertRaisesRegex(CheckError, 'changed while the root was read'):
            tc.node_dir('full')

    def test_a_file_that_shrinks_while_it_is_hashed_is_refused(self):
        with mock.patch.object(tc.os, 'read', return_value=b''), self.assertRaisesRegex(CheckError, 'changed while it was hashed'):
            tc.node_dir('full')

    def test_a_non_regular_file_is_refused_by_the_type_not_by_the_manifest(self):
        os.mkfifo(self.root / 'bin/pipe')
        with self.assertRaisesRegex(CheckError, 'Device, FIFO or socket'):
            tc.node_dir('quick')
        os.unlink(self.root / 'bin/pipe')

    def test_the_root_identity_is_the_lstat_of_the_walked_root(self):
        info = os.lstat(self.root)
        self.assertEqual(tc.node_identity(self.root), (info.st_dev, info.st_ino))
        link = self.tmp / 'link-root'
        link.symlink_to(self.root)
        with self.assertRaisesRegex(CheckError, 'not a directory'):
            tc.node_identity(link)

    def test_a_manifest_with_schema_true_is_not_schema_one(self):
        path = tc.node_manifest_path(self.directory)
        document = json.loads(path.read_text())
        for value in (True, 1.0, '1', 2):
            document['schema'] = value
            path.write_text(json.dumps(document))
            with self.subTest(value), self.assertRaisesRegex(CheckError, 'unexpected shape'):
                tc.read_manifest(self.directory)
        document['schema'] = 1
        path.write_text(json.dumps(document))
        self.assertTrue(tc.read_manifest(self.directory))


if __name__ == '__main__':
    unittest.main()
