"""The tree hasher: stable, exact, and it never follows a link or opens a non-regular file."""

import ast
import hashlib
import json
import os
from pathlib import Path
import socket
import shutil
import tempfile
import unittest
from unittest import mock

from tools.dashboard import box, treehash

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / 'tools' / 'dashboard' / 'treehash.py'
INTERPRETER = ('/usr/bin/python3', '-I', '-B')


# The control the real hasher must differ from: a hasher that follows links and opens every path (tests/helpers/naive_hasher.py).
HELPERS = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers'


class TreeFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(box.make_scratch_dir('oc-box-scratch-'))           # a scratch directory of this process: the pinned hasher is run only on those
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'root'
        self.root.mkdir(mode=0o755)
        (self.root / 'etc').mkdir(mode=0o755)
        (self.root / 'usr/lib').mkdir(parents=True, mode=0o755)
        (self.root / 'etc/hostname').write_text('box\n')
        (self.root / 'usr/lib/libx.so.1').write_bytes(b'\x7fELF' + b'x' * 5000)
        (self.root / 'usr/lib/libx.so').symlink_to('libx.so.1')

    def run_cli(self, *args, stdin=None, script_args=None):
        if stdin is None:
            command = [*INTERPRETER, str(SCRIPT), *args]
        else:
            command = [*INTERPRETER, '-c', stdin.decode('utf-8'), *args]
            stdin = None
        return box.run_program(command, input=stdin, capture_output=True, timeout=30, check=False)


class HashTests(TreeFixture):
    def test_stable_and_hex(self):
        first = treehash.tree_hash(str(self.root))
        self.assertRegex(first, r'\A[0-9a-f]{64}\Z')
        self.assertEqual(first, treehash.tree_hash(str(self.root)))

    def test_lines_are_canonical_and_sorted_by_path_bytes(self):
        (self.root / 'a').mkdir()
        (self.root / 'a/x').write_text('1')
        (self.root / 'a-b').write_text('2')
        lines = treehash.entries(str(self.root))
        paths = [json.loads(line)[0] for line in lines]
        self.assertEqual(paths, sorted(paths, key=os.fsencode))
        self.assertEqual(paths[0], '.')
        self.assertLess(paths.index('a-b'), paths.index('a/x'))
        self.assertEqual(treehash.tree_hash(str(self.root)),
                         hashlib.sha256(('\n'.join(lines) + '\n').encode()).hexdigest())

    def test_each_field_is_hashed(self):
        base = treehash.tree_hash(str(self.root))
        library = self.root / 'usr/lib/libx.so.1'
        changes = {
            'content': lambda: library.write_bytes(b'\x7fELF' + b'y' * 5000),
            'size': lambda: library.write_bytes(b'\x7fELF'),
            'mode': lambda: library.chmod(0o700),
            'link target': lambda: ((self.root / 'usr/lib/libx.so').unlink(),
                                    (self.root / 'usr/lib/libx.so').symlink_to('libx.so.2')),
            'directory mode': lambda: (self.root / 'etc').chmod(0o700),
            'root mode': lambda: self.root.chmod(0o700),
            'extra empty file': lambda: (self.root / 'etc/ld.so.preload').touch(),
            'removed file': lambda: (self.root / 'etc/hostname').unlink(),
            'file to link': lambda: ((self.root / 'etc/hostname').unlink(),
                                     (self.root / 'etc/hostname').symlink_to('/etc/hostname')),
        }
        for name, change in changes.items():
            with self.subTest(name):
                change()
                self.assertNotEqual(treehash.tree_hash(str(self.root)), base)
                self.setUp()
                base = treehash.tree_hash(str(self.root))
                library = self.root / 'usr/lib/libx.so.1'

    def test_mtime_is_not_hashed(self):
        base = treehash.tree_hash(str(self.root))
        os.utime(self.root / 'etc/hostname', (1, 1))
        self.assertEqual(treehash.tree_hash(str(self.root)), base)

    def test_listing_names_the_extra_file(self):
        before = treehash.entries(str(self.root))
        (self.root / 'etc/ld.so.preload').touch()
        after = treehash.entries(str(self.root))
        added = [json.loads(line)[0] for line in set(after) - set(before)]
        self.assertEqual(added, ['etc/ld.so.preload'])

    def test_non_utf8_names_are_hashed(self):
        raw = os.fsencode(str(self.root)) + b'/odd\xff'
        with open(raw, 'wb') as stream:
            stream.write(b'x')
        lines = treehash.entries(str(self.root))
        self.assertTrue(any('\\udcff' in line for line in lines))
        self.assertEqual(treehash.tree_hash(str(self.root)), treehash.tree_hash(str(self.root)))

    def test_large_file_is_hashed_in_blocks(self):
        (self.root / 'big').write_bytes(b'z' * (treehash.BLOCK * 2 + 17))
        line = [json.loads(item) for item in treehash.entries(str(self.root))
                if json.loads(item)[0] == 'big'][0]
        self.assertEqual(line[5], treehash.BLOCK * 2 + 17)
        self.assertEqual(line[6], hashlib.sha256(b'z' * (treehash.BLOCK * 2 + 17)).hexdigest())

    def test_depth_limit(self):
        path = self.root
        for _ in range(10):
            path = path / 'd'
            path.mkdir()
        with mock.patch.object(treehash, 'MAX_DEPTH', 3), self.assertRaisesRegex(treehash.TreeHashError, 'deeper'):
            treehash.tree_hash(str(self.root))

    def test_entry_limit(self):
        with mock.patch.object(treehash, 'MAX_ENTRIES', 2), self.assertRaisesRegex(treehash.TreeHashError, 'entries'):
            treehash.tree_hash(str(self.root))


class NeverFollowsLinksTests(TreeFixture):
    def make_hostile_tree(self):
        outside = self.tmp / 'outside'
        outside.mkdir()
        (outside / 'secret').write_text('host secret')
        fifo = self.tmp / 'fifo'
        os.mkfifo(fifo)
        hostile = self.tmp / 'hostile'
        hostile.mkdir()
        (hostile / 'to-fifo').symlink_to(fifo)
        (hostile / 'to-host-file').symlink_to(outside / 'secret')
        (hostile / 'to-host-dir').symlink_to(outside)
        (hostile / 'dangling').symlink_to(self.tmp / 'missing')
        (hostile / 'loop').symlink_to('loop')
        return hostile, outside, fifo

    def test_links_are_recorded_not_opened_and_do_not_hang(self):
        hostile, outside, _fifo = self.make_hostile_tree()
        result = self.run_cli(str(hostile))
        self.assertEqual(result.returncode, 0, result.stderr)
        first = result.stdout.decode().strip()
        (outside / 'secret').write_text('changed host secret')
        (outside / 'new').write_text('new')
        second = self.run_cli(str(hostile)).stdout.decode().strip()
        self.assertEqual(first, second)
        lines = [json.loads(line) for line in treehash.entries(str(hostile))]
        self.assertEqual({line[0]: line[1] for line in lines if line[0] != '.'},
                         dict.fromkeys(('to-fifo', 'to-host-file', 'to-host-dir', 'dangling', 'loop'), 'symlink'))

    def test_control_a_hasher_that_follows_links_hangs_on_the_fifo(self):
        hostile, _outside, _fifo = self.make_hostile_tree()
        with self.assertRaises(box.TimeoutExpired):
            box.run_program([*INTERPRETER, str(HELPERS / 'naive_hasher.py'), str(hostile)], timeout=3, capture_output=True, check=False)

    def test_root_symlink_is_refused(self):
        link = self.tmp / 'link-root'
        link.symlink_to(self.root)
        with self.assertRaises(treehash.TreeHashError):
            treehash.tree_hash(str(link))

    def test_under_refuses_a_symlinked_component(self):
        (self.root / 'sub').mkdir()
        (self.root / 'sub/ms-playwright').mkdir()
        (self.root / 'sub/ms-playwright/f').write_text('1')
        self.assertEqual(treehash.tree_hash(str(self.root), 'sub/ms-playwright'),
                         treehash.tree_hash(str(self.root / 'sub/ms-playwright')))
        (self.root / 'redirect').symlink_to(self.tmp)
        for rel in ('redirect', 'redirect/x', 'sub/../etc', '/etc', '', 'sub//x'):
            with self.subTest(rel), self.assertRaises(treehash.TreeHashError):
                treehash.tree_hash(str(self.root), rel) if rel else treehash._components(rel)

    def test_a_directory_replaced_by_a_link_during_the_walk_is_refused(self):
        (self.root / 'swap').mkdir()
        real = treehash.os.stat

        def swapping(name, *args, **kwargs):
            info = real(name, *args, **kwargs)
            if name == 'swap':
                (self.root / 'swap').rmdir()
                (self.root / 'swap').symlink_to(self.tmp)
            return info

        with mock.patch.object(treehash.os, 'stat', swapping), self.assertRaises(treehash.TreeHashError):
            treehash.tree_hash(str(self.root))

    def test_a_file_replaced_by_a_link_after_lstat_is_refused(self):
        (self.root / 'swap').write_text('1')
        real = treehash.os.stat

        def swapping(name, *args, **kwargs):
            info = real(name, *args, **kwargs)
            if name == 'swap':
                (self.root / 'swap').unlink()
                (self.root / 'swap').symlink_to(self.root / 'etc/hostname')
            return info

        with mock.patch.object(treehash.os, 'stat', swapping), self.assertRaises(treehash.TreeHashError):
            treehash.tree_hash(str(self.root))

    def test_a_file_replaced_by_a_fifo_after_lstat_is_refused_without_blocking(self):
        (self.root / 'swap').write_text('1')
        real = treehash.os.stat

        def swapping(name, *args, **kwargs):
            info = real(name, *args, **kwargs)
            if name == 'swap':
                (self.root / 'swap').unlink()
                os.mkfifo(self.root / 'swap')
            return info

        with mock.patch.object(treehash.os, 'stat', swapping), self.assertRaisesRegex(
                treehash.TreeHashError, 'stopped being a regular file'):
            treehash.tree_hash(str(self.root))

    def test_files_are_opened_nofollow_and_nonblocking(self):
        flags = []
        real = treehash.os.open

        def spy(path, flag, *args, **kwargs):
            flags.append((path, flag))
            return real(path, flag, *args, **kwargs)

        with mock.patch.object(treehash.os, 'open', spy):
            treehash.tree_hash(str(self.root))
        regular = [flag for path, flag in flags if path in ('hostname', 'libx.so.1')]
        self.assertEqual(len(regular), 2)
        for flag in regular:
            self.assertTrue(flag & os.O_NOFOLLOW and flag & os.O_NONBLOCK, flag)
        for _path, flag in flags:
            self.assertTrue(flag & os.O_NOFOLLOW)


class NonRegularTests(TreeFixture):
    def test_fifo_is_refused(self):
        os.mkfifo(self.root / 'pipe')
        result = self.run_cli(str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'FAIL refusing a non-regular file', result.stderr)

    def test_socket_is_refused(self):
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(str(self.root / 's'))
        with self.assertRaisesRegex(treehash.TreeHashError, 'non-regular'):
            treehash.tree_hash(str(self.root))

    def test_character_device_is_refused_by_type(self):
        real = treehash.os.stat

        def device(name, *args, **kwargs):
            info = real(name, *args, **kwargs)
            if name == 'hostname':
                values = list(info)
                values[0] = (info.st_mode & 0o7777) | 0o020000
                return os.stat_result(values)
            return info

        with mock.patch.object(treehash.os, 'stat', device), self.assertRaisesRegex(
                treehash.TreeHashError, 'non-regular'):
            treehash.tree_hash(str(self.root))


class CatTests(TreeFixture):
    def test_reads_a_regular_file(self):
        self.assertEqual(treehash.read_file(str(self.root), 'etc/hostname'), b'box\n')
        result = self.run_cli('--cat', str(self.root), 'etc/hostname')
        self.assertEqual((result.returncode, result.stdout), (0, b'box\n'))

    def test_refuses_links_traversal_and_oversize(self):
        (self.root / 'etc/evil').symlink_to('hostname')
        (self.root / 'redirect').symlink_to(self.tmp)
        for rel in ('etc/evil', 'redirect/root/etc/hostname', '../x', '/etc/hostname', 'etc/..', 'etc/', 'etc'):
            with self.subTest(rel), self.assertRaises(treehash.TreeHashError):
                treehash.read_file(str(self.root), rel)
        with self.assertRaisesRegex(treehash.TreeHashError, 'at most'):
            treehash.read_file(str(self.root), 'usr/lib/libx.so.1', limit=10)

    def test_refuses_a_fifo_without_blocking(self):
        os.mkfifo(self.root / 'pipe')
        with self.assertRaises(treehash.TreeHashError):
            treehash.read_file(str(self.root), 'pipe')


class CommandLineTests(TreeFixture):
    def test_hash_entries_under_and_usage(self):
        expected = treehash.tree_hash(str(self.root))
        self.assertEqual(self.run_cli(str(self.root)).stdout.decode().strip(), expected)
        listing = self.run_cli('--entries', str(self.root)).stdout.decode().splitlines()
        self.assertEqual(listing, treehash.entries(str(self.root)))
        under = self.run_cli('--under', 'etc', str(self.root)).stdout.decode().strip()
        self.assertEqual(under, treehash.tree_hash(str(self.root / 'etc')))
        for bad in ([], ['--bogus', 'x'], ['--under'], ['a', 'b'], ['--cat', 'x']):
            with self.subTest(bad):
                self.assertEqual(self.run_cli(*bad).returncode, 2)

    def test_missing_root_fails(self):
        result = self.run_cli(str(self.tmp / 'nope'))
        self.assertEqual(result.returncode, 1)
        self.assertTrue(result.stderr.startswith(b'FAIL '))

    def test_runs_from_standard_input_without_a_path(self):
        script = SCRIPT.read_bytes()
        result = self.run_cli(str(self.root), stdin=script)
        self.assertEqual((result.returncode, result.stdout.decode().strip()),
                         (0, treehash.tree_hash(str(self.root))))
        names = {node.id for node in ast.walk(ast.parse(script)) if isinstance(node, ast.Name)}
        self.assertNotIn('__file__', names)

    def test_imports_nothing_from_the_package(self):
        modules = set()
        for node in ast.walk(ast.parse(SCRIPT.read_text())):
            if isinstance(node, ast.Import):
                modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.add(node.module)
        self.assertEqual(modules, {'errno', 'hashlib', 'json', 'os', 'stat', 'sys'})


if __name__ == '__main__':
    unittest.main()
