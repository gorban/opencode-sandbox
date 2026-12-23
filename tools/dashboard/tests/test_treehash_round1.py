"""Fix round 1 for treehash.py: owner and group, extended attributes, and the re-checks after open."""

import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from tools.dashboard import treehash

ACL_ACCESS = (b'\x02\x00\x00\x00' + b'\x01\x00\x06\x00\xff\xff\xff\xff' + b'\x02\x00\x07\x00\x39\x30\x00\x00' +
              b'\x04\x00\x04\x00\xff\xff\xff\xff' + b'\x10\x00\x07\x00\xff\xff\xff\xff' + b'\x20\x00\x04\x00\xff\xff\xff\xff')


def with_owner(info, uid=None, gid=None):
    values = list(info)
    if uid is not None:
        values[4] = uid
    if gid is not None:
        values[5] = gid
    return os.stat_result(values)


class Tree(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='oc-treehash-r1-')
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / 'root'
        (self.root / 'usr/bin').mkdir(parents=True)
        (self.root / 'usr/bin/tool').write_bytes(b'\x7fELF')
        (self.root / 'usr/bin/link').symlink_to('tool')
        (self.root / 'etc').mkdir()

    def entry(self, path, **patch):
        return [json.loads(line) for line in treehash.entries(str(self.root), **patch) if json.loads(line)[0] == path][0]


class OwnerTests(Tree):
    """P2-5: a changed owner (uid or gid) of a file, a directory, a link or the root changes the hash."""

    def hash_with(self, name, uid=None, gid=None):
        real_stat, real_fstat = os.stat, os.fstat
        target = self.root / name if name != '.' else self.root

        def stat_(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            full = Path(os.readlink(f'/proc/self/fd/{kwargs["dir_fd"]}')) / path if kwargs.get('dir_fd') is not None else Path(path)
            return with_owner(info, uid, gid) if full == target else info

        def fstat_(fd):
            info = real_fstat(fd)
            try:
                return with_owner(info, uid, gid) if Path(os.readlink(f'/proc/self/fd/{fd}')) == target else info
            except OSError:
                return info

        with mock.patch.object(treehash.os, 'stat', side_effect=stat_), mock.patch.object(treehash.os, 'fstat', side_effect=fstat_):
            return treehash.tree_hash(str(self.root))

    def test_uid_and_gid_of_every_kind_of_entry_are_hashed(self):
        base = treehash.tree_hash(str(self.root))
        for name in ('usr/bin/tool', 'usr/bin/link', 'usr', 'etc', '.'):
            for field in ('uid', 'gid'):
                with self.subTest(name=name, field=field):
                    changed = self.hash_with(name, **{field: 4321})
                    self.assertNotEqual(changed, base)
        self.assertEqual(self.hash_with('usr/bin/tool'), base)

    def test_the_line_names_the_owner(self):
        line = self.entry('usr/bin/tool')
        self.assertEqual(line[3:5], [os.getuid(), os.getgid()])


class XattrTests(Tree):
    """P3-1: file capabilities, ACLs and other security or system attributes are part of the hash."""

    def test_a_file_capability_changes_the_hash_and_is_listed(self):
        base = treehash.tree_hash(str(self.root))
        real_list, real_get = os.listxattr, os.getxattr

        def listxattr(target, *args, **kwargs):
            names = list(real_list(target, *args, **kwargs))
            return names + ['security.capability'] if target == self.file_fd else names

        def getxattr(target, name, *args, **kwargs):
            return b'\x01\x00\x00\x02\xff\xff\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' if name == 'security.capability' \
                else real_get(target, name, *args, **kwargs)

        original_open = os.open

        def opening(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            if path == 'tool':
                self.file_fd = fd
            return fd

        self.file_fd = None
        with mock.patch.object(treehash.os, 'open', side_effect=opening), \
                mock.patch.object(treehash.os, 'listxattr', side_effect=listxattr), \
                mock.patch.object(treehash.os, 'getxattr', side_effect=getxattr):
            changed = treehash.tree_hash(str(self.root))
            line = [json.loads(item) for item in treehash.entries(str(self.root)) if json.loads(item)[0] == 'usr/bin/tool'][0]
        self.assertNotEqual(changed, base)
        self.assertEqual(line[7][0][0], 'security.capability')
        self.assertTrue(line[7][0][1].startswith('01000002'))

    def test_a_real_acl_changes_the_hash_when_the_filesystem_keeps_it(self):
        base = treehash.tree_hash(str(self.root))
        try:
            os.setxattr(self.root / 'usr/bin/tool', 'system.posix_acl_access', ACL_ACCESS)
        except OSError as exc:
            self.skipTest(f'this filesystem keeps no POSIX ACL here: {exc.strerror}')
        self.assertNotEqual(treehash.tree_hash(str(self.root)), base)
        self.assertEqual(self.entry('usr/bin/tool')[7][0][0], 'system.posix_acl_access')

    def test_a_default_acl_on_a_directory_is_listed(self):
        base = treehash.tree_hash(str(self.root))
        try:
            os.setxattr(self.root / 'etc', 'system.posix_acl_default', ACL_ACCESS)
        except OSError as exc:
            self.skipTest(f'this filesystem keeps no default POSIX ACL here: {exc.strerror}')
        self.assertNotEqual(treehash.tree_hash(str(self.root)), base)

    def test_selinux_labels_and_user_attributes_are_not_hashed(self):
        real_list = os.listxattr
        with mock.patch.object(treehash.os, 'listxattr', side_effect=lambda t, *a, **k: [*real_list(t, *a, **k), 'security.selinux', 'user.x', 'trusted.y']), \
                mock.patch.object(treehash.os, 'getxattr', return_value=b'x'):
            line = [json.loads(item) for item in treehash.entries(str(self.root)) if json.loads(item)[0] == 'etc'][0]
        self.assertEqual(line[7], [])

    def test_an_attribute_that_cannot_be_read_stops_the_hash(self):
        with mock.patch.object(treehash.os, 'listxattr', return_value=['security.capability']), \
                mock.patch.object(treehash.os, 'getxattr', side_effect=OSError(errno.EACCES, 'denied')), \
                self.assertRaisesRegex(treehash.TreeHashError, 'cannot read extended attribute'):
            treehash.tree_hash(str(self.root))

    def test_a_listing_that_fails_for_another_reason_than_no_support_stops_the_hash(self):
        with mock.patch.object(treehash.os, 'listxattr', side_effect=OSError(errno.EIO, 'input/output error')), \
                self.assertRaisesRegex(treehash.TreeHashError, 'cannot list extended attributes'):
            treehash.tree_hash(str(self.root))
        with mock.patch.object(treehash.os, 'listxattr', side_effect=OSError(errno.ENOTSUP, 'unsupported')):
            self.assertTrue(treehash.tree_hash(str(self.root)))

    def test_a_link_is_listed_by_its_proc_path_without_following_it(self):
        seen = []
        real_list = os.listxattr

        def listxattr(target, *args, **kwargs):
            seen.append((target, kwargs))
            return real_list(target, *args, **kwargs)

        with mock.patch.object(treehash.os, 'listxattr', side_effect=listxattr):
            treehash.tree_hash(str(self.root))
        links = [item for item in seen if isinstance(item[0], str) and item[0].endswith('/link')]
        self.assertEqual(len(links), 1)
        self.assertIs(links[0][1].get('follow_symlinks'), False)


class RecheckTests(Tree):
    """P3-8: the inode checks after open and the size check after reading are reached."""

    def test_a_file_that_is_a_different_inode_after_open_is_refused(self):
        real_fstat = os.fstat

        def swapped(fd):
            info = real_fstat(fd)
            if stat.S_ISREG(info.st_mode):
                values = list(info)
                values[1] += 1
                return os.stat_result(values)
            return info

        with mock.patch.object(treehash.os, 'fstat', side_effect=swapped), \
                self.assertRaisesRegex(treehash.TreeHashError, 'stopped being a regular file'):
            treehash.tree_hash(str(self.root))

    def test_a_file_that_changes_size_while_it_is_read_is_refused(self):
        with mock.patch.object(treehash.os, 'read', side_effect=[b'ab', b'']), \
                self.assertRaisesRegex(treehash.TreeHashError, 'changed while it was read'):
            treehash.tree_hash(str(self.root))

    def test_a_directory_replaced_after_open_is_refused(self):
        real_fstat = os.fstat

        def swapped(fd):
            info = real_fstat(fd)
            if stat.S_ISDIR(info.st_mode) and os.path.basename(os.readlink(f'/proc/self/fd/{fd}')) == 'etc':
                values = list(info)
                values[1] += 1
                return os.stat_result(values)
            return info

        with mock.patch.object(treehash.os, 'fstat', side_effect=swapped), \
                self.assertRaisesRegex(treehash.TreeHashError, 'replaced during the walk'):
            treehash.tree_hash(str(self.root))

    def test_the_hash_of_an_unchanged_tree_survives_all_of_the_above_mocks_being_removed(self):
        first = treehash.tree_hash(str(self.root))
        self.assertEqual(first, treehash.tree_hash(str(self.root)))
        self.assertEqual(first, hashlib.sha256(('\n'.join(treehash.entries(str(self.root))) + '\n').encode()).hexdigest())


if __name__ == '__main__':
    unittest.main()
