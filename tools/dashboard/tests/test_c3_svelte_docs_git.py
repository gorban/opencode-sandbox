"""svelte_docs.py: reading a commit's tree and blobs, the refusals of the svelte.dev checkout, writing and verifying a
checkout, and the pnpm tarball. Git's answers are scripted where the real one cannot be made to fail; the writers and
verifiers run over real scratch trees."""

import contextlib
import io
import json
import os
import stat
import tarfile
import unittest
from unittest import mock

from tools.dashboard import svelte_docs as sd
from tools.dashboard.tests.svelte_docs_support import FakeNet, Scratch

OID = 'a' * 40


def record(mode='100644', kind='blob', oid=OID, path=b'a.md'):
    return mode.encode() + b' ' + kind.encode() + b' ' + oid.encode() + b'\t' + path + b'\0'


class FakeReader:
    """Stands in for a BlobReader: `blobs` maps an object id to its bytes."""

    def __init__(self, blobs):
        self.blobs = blobs
        self.asked = []

    def read(self, oid, limit=sd.MAX_BLOB_READ):
        self.asked.append(oid)
        return self.blobs[oid]


def fake_blob_reader(blobs):
    reader = FakeReader(blobs)

    @contextlib.contextmanager
    def opener(bare):
        yield reader
    return mock.patch.object(sd, 'blob_reader', opener), reader


class ListTree(unittest.TestCase):
    def listing(self, raw):
        with mock.patch.object(sd, 'git_run', lambda *a, **k: raw):
            return sd.list_tree('/bare', OID)

    def test_a_listing_is_read_into_mode_object_and_path(self):
        raw = record(path=b'a.md') + record('100755', path=b'dir/b.sh') + record('160000', 'commit', path=b'sub')
        self.assertEqual(self.listing(raw), [('100644', OID, 'a.md'), ('100755', OID, 'dir/b.sh'), ('160000', OID, 'sub')])
        self.assertEqual(self.listing(b''), [])

    def test_a_listing_cut_off_before_its_last_terminator_is_refused(self):
        with self.assertRaisesRegex(sd.CannotCheck, 'truncated tree listing'):
            self.listing(record()[:-1])

    def test_a_record_without_a_tab_or_with_the_wrong_number_of_fields_is_malformed(self):
        for raw in (b'100644 blob ' + OID.encode() + b' a.md\0', b'100644 blob\ta.md\0', b'\t\0'):
            with self.assertRaisesRegex(sd.CannotCheck, 'malformed tree record'):
                self.listing(raw)

    def test_a_kind_other_than_blob_or_commit_or_an_object_id_that_is_not_hex_is_unexpected(self):
        for raw in (record(kind='tree'), record(oid='z' * 40), record(oid='A' * 40), record(oid='a' * 39)):
            with self.assertRaisesRegex(sd.CannotCheck, 'unexpected tree entry'):
                self.listing(raw)

    def test_a_path_that_is_not_utf_8_is_refused(self):
        with self.assertRaisesRegex(sd.DocsError, 'not valid UTF-8'):
            self.listing(record(path=b'caf\xe9.md'))

    def test_a_tree_with_more_entries_than_the_bound_is_refused(self):
        raw = b''.join(record(path=b'f%d' % n) for n in range(3))
        with mock.patch.object(sd, 'MAX_TREE_ENTRIES', 2):
            with self.assertRaisesRegex(sd.DocsError, 'more than 2 entries'):
                self.listing(raw)
            self.assertEqual(len(self.listing(raw[:raw.rfind(record(path=b'f2'))])), 2)


class FakeProcess:
    def __init__(self, answer=b'', fail_write=None):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(answer)
        self.fail_write = fail_write


def reader_over(answer):
    reader = sd.BlobReader.__new__(sd.BlobReader)
    reader.proc = FakeProcess(answer)
    return reader


class BlobReading(unittest.TestCase):
    def test_a_blob_comes_back_with_its_bytes_and_the_request_names_its_object(self):
        reader = reader_over(('%s blob 5\n' % OID).encode() + b'hello\n')
        self.assertEqual(reader.read(OID), b'hello')
        self.assertEqual(reader.proc.stdin.getvalue(), (OID + '\n').encode())

    def test_an_answer_that_is_missing_another_object_or_not_a_blob_is_refused(self):
        for answer in (('%s missing\n' % OID).encode(), ('%s tree 5\n' % OID).encode(), ('%s blob 5\n' % ('b' * 40)).encode(), b'',
                       ('%s blob\n' % OID).encode()):
            with self.assertRaisesRegex(sd.CannotCheck, 'is missing or not a blob'):
                reader_over(answer).read(OID)

    def test_a_blob_over_the_limit_is_refused_before_it_is_read(self):
        reader = reader_over(('%s blob 5\n' % OID).encode() + b'hello\n')
        with self.assertRaisesRegex(sd.DocsError, 'is larger than 4 bytes'):
            reader.read(OID, 4)

    def test_a_size_that_is_not_a_number_is_a_failure_of_cat_file(self):
        with self.assertRaisesRegex(sd.CannotCheck, 'cat-file failed'):
            reader_over(('%s blob many\n' % OID).encode()).read(OID)

    def test_a_pipe_that_fails_is_a_failure_of_cat_file(self):
        class Broken(FakeProcess):
            def __init__(self):
                super().__init__()
                self.stdin = self

            def write(self, data):
                raise BrokenPipeError('gone')

        reader = sd.BlobReader.__new__(sd.BlobReader)
        reader.proc = Broken()
        with self.assertRaisesRegex(sd.CannotCheck, 'cat-file failed: gone'):
            reader.read(OID)

    def test_a_blob_shorter_than_its_header_says_is_refused(self):
        with self.assertRaisesRegex(sd.CannotCheck, 'short blob read'):
            reader_over(('%s blob 10\n' % OID).encode() + b'hello').read(OID)

    def test_a_reader_that_cannot_start_git_is_could_not_check(self):
        with Scratch() as s:
            real = s.path / 'real'
            real.mkdir()
            link = s.path / 'link'
            os.symlink(str(real), str(link))
            with self.assertRaisesRegex(sd.CannotCheck, 'git could not run'):
                sd.BlobReader(str(link))


class PristineFiles(unittest.TestCase):
    def test_only_files_with_the_suffix_below_the_path_are_read(self):
        entries = [('100644', 'a' * 40, 'documentation/docs/a.md'), ('100644', 'b' * 40, 'documentation/docs/b.txt'),
                   ('100644', 'c' * 40, 'other/c.md'), ('100755', 'd' * 40, 'documentation/docs/sub/d.md')]
        patch, reader = fake_blob_reader({'a' * 40: b'A', 'b' * 40: b'B', 'd' * 40: b'D'})
        with patch:
            self.assertEqual(sd.pristine_files('/bare', OID, 'documentation/docs', entries=entries),
                             {'a.md': b'A', 'sub/d.md': b'D'})
            self.assertEqual(reader.asked, ['a' * 40, 'd' * 40])
            self.assertEqual(sd.pristine_files('/bare', OID, 'documentation/docs', suffix='', entries=entries),
                             {'a.md': b'A', 'b.txt': b'B', 'sub/d.md': b'D'})

    def test_too_many_documents_or_too_many_bytes_are_refused(self):
        many = [('100644', ('%040x' % n), 'documentation/docs/f%d.md' % n) for n in range(5001)]
        patch, _ = fake_blob_reader({oid: b'x' for _m, oid, _p in many})
        with patch, self.assertRaisesRegex(sd.DocsError, 'too many or too large documents under documentation/docs'):
            sd.pristine_files('/bare', OID, 'documentation/docs', entries=many)
        big = b'x' * (4 * 1024 * 1024)
        heavy = [('100644', ('%040x' % n), 'documentation/docs/f%d.md' % n) for n in range(17)]
        patch, _ = fake_blob_reader({oid: big for _m, oid, _p in heavy})
        with patch, self.assertRaisesRegex(sd.DocsError, 'too many or too large documents'):
            sd.pristine_files('/bare', OID, 'documentation/docs', entries=heavy)
        patch, _ = fake_blob_reader({oid: big for _m, oid, _p in heavy[:16]})
        with patch:
            self.assertEqual(len(sd.pristine_files('/bare', OID, 'documentation/docs', entries=heavy[:16])), 16)

    def test_a_mode_that_is_neither_a_file_nor_an_executable_file_is_refused(self):
        entries = [('100664', 'a' * 40, 'documentation/docs/a.md')]
        patch, _ = fake_blob_reader({})
        with patch, self.assertRaisesRegex(sd.DocsError, 'unexpected mode 100664 under documentation/docs'):
            sd.pristine_files('/bare', OID, 'documentation/docs', entries=entries)


def dev_entries():
    return [('100644', '1' * 40, 'package.json'), ('100644', '2' * 40, 'pnpm-workspace.yaml'), ('100644', '3' * 40, 'pnpm-lock.yaml')]


def package(**over):
    out = {'name': 'svelte.dev', 'packageManager': 'pnpm@11.5.3'}
    out.update(over)
    return json.dumps(out).encode()


class SvelteDevRefusals(unittest.TestCase):
    def refuse(self, entries, blobs):
        patch, _ = fake_blob_reader(blobs)
        with patch:
            sd.refuse_svelte_dev_tree('/bare', OID, '11.5.3', entries=entries)

    def test_a_commit_without_a_workspace_file_is_judged_by_its_package_json_alone(self):
        self.refuse([('100644', '1' * 40, 'package.json')], {'1' * 40: package()})

    def test_a_commit_without_a_root_package_json_is_refused(self):
        with self.assertRaisesRegex(sd.DocsError, 'has no root package.json'):
            self.refuse([('100644', '2' * 40, 'pnpm-workspace.yaml')], {'2' * 40: b'packages:\n  - apps/*\n'})

    def test_a_package_json_that_is_not_strict_json_is_refused_with_the_name_of_the_commit(self):
        with self.assertRaisesRegex(sd.DocsError, r'^svelte\.dev .*package\.json'):
            self.refuse([('100644', '1' * 40, 'package.json')], {'1' * 40: b'{"a": 1, "a": 2}'})

    def test_a_workspace_file_that_sets_a_hook_is_refused_and_a_plain_one_is_not(self):
        blobs = {'1' * 40: package(), '3': b''}
        entries = dev_entries()[:2]
        self.refuse(entries, dict(blobs, **{'2' * 40: b'packages:\n  - apps/*\n# pnpmfile: ignored comment\n'}))
        with self.assertRaisesRegex(sd.DocsError, 'pnpm-workspace.yaml sets pnpmfile'):
            self.refuse(entries, dict(blobs, **{'2' * 40: b'packages:\n  - apps/*\npnpmfile: x.cjs\n'}))

    def test_an_npmrc_or_a_pnpmfile_anywhere_is_refused(self):
        for name in ('.npmrc', 'sub/.pnpmfile.cjs', 'pnpmfile.mjs'):
            with self.assertRaisesRegex(sd.DocsError, 'an .npmrc or pnpmfile is refused'):
                self.refuse([('100644', '1' * 40, 'package.json'), ('100644', '4' * 40, name)], {'1' * 40: package()})

    def test_the_dev_engines_package_manager_must_be_the_pin_in_every_form(self):
        pin = {'name': 'pnpm', 'version': '11.5.3'}
        sd._refuse_dev_engines_drift({'packageManager': pin}, '11.5.3')
        sd._refuse_dev_engines_drift({'packageManager': [pin, dict(pin)]}, '11.5.3')
        sd._refuse_dev_engines_drift({'packageManager': []}, '11.5.3')
        for bad in ({'packageManager': {'name': 'pnpm', 'version': '11.5.4'}}, {'packageManager': {'name': 'npm', 'version': '11.5.3'}},
                    {'packageManager': [pin, {'name': 'pnpm', 'version': '1.0.0'}]}, {'packageManager': 'pnpm@11.5.3'}, {}, 'text', None):
            with self.assertRaisesRegex(sd.DocsError, 'devEngines.packageManager differs from the pnpm pin'):
                sd._refuse_dev_engines_drift(bad, '11.5.3')

    def test_a_package_json_that_is_valid_json_but_not_an_object_is_a_refusal_not_a_crash(self):
        for text in (b'[]', b'[{"packageManager": "pnpm@11.5.3"}]', b'"pnpm@11.5.3"', b'42', b'null', b'true'):
            with self.assertRaisesRegex(sd.DocsError, r'package.json is not an object \(the pin is pnpm@11.5.3\)', msg=text):
                self.refuse([('100644', '1' * 40, 'package.json')], {'1' * 40: text})
            with self.assertRaises(sd.DocsError):
                sd._refuse_package_manager_drift(json.loads(text), '11.5.3')

    def test_the_package_manager_and_the_dev_engines_and_the_pnpm_object_are_judged_together(self):
        self.refuse([('100644', '1' * 40, 'package.json')],
                    {'1' * 40: package(devEngines={'packageManager': {'name': 'pnpm', 'version': '11.5.3'}},
                                       pnpm={'overrides': {'a': '1.0.0'}, 'onlyBuiltDependencies': []})})
        self.refuse([('100644', '1' * 40, 'package.json')], {'1' * 40: package(pnpm={})})
        with self.assertRaisesRegex(sd.DocsError, 'packageManager is pnpm@11.5.2, the pin is pnpm@11.5.3'):
            self.refuse([('100644', '1' * 40, 'package.json')], {'1' * 40: package(packageManager='pnpm@11.5.2')})
        with self.assertRaisesRegex(sd.DocsError, 'devEngines.packageManager differs'):
            self.refuse([('100644', '1' * 40, 'package.json')],
                        {'1' * 40: package(devEngines={'packageManager': {'name': 'pnpm', 'version': '1.0.0'}})})
        for key in ('pnpmfile', 'configDependencies', 'hooks', 'Hooks-Path'):
            with self.assertRaisesRegex(sd.DocsError, r'package.json pnpm\.%s is refused' % key):
                self.refuse([('100644', '1' * 40, 'package.json')], {'1' * 40: package(pnpm={key: 1})})


class Materialising(unittest.TestCase):
    def test_a_submodule_is_counted_and_never_written(self):
        entries = [('160000', 'a' * 40, 'sub'), ('100644', 'b' * 40, 'a.txt'), ('120000', 'c' * 40, 'l')]
        patch, _ = fake_blob_reader({'b' * 40: b'A', 'c' * 40: b'a.txt'})
        with Scratch() as s, patch:
            self.assertEqual(sd.materialize('/bare', OID, s.path / 'out', entries=entries), (2, 1, 1))
            self.assertEqual(sorted(p.name for p in (s.path / 'out').iterdir()), ['a.txt', 'l'])
            self.assertFalse((s.path / 'out' / 'l').is_symlink())

    def test_a_mode_that_is_not_a_file_a_link_or_a_submodule_is_refused_and_nothing_is_written(self):
        patch, _ = fake_blob_reader({})
        with Scratch() as s, patch:
            with self.assertRaisesRegex(sd.DocsError, 'unexpected mode 040000 for'):
                sd.materialize('/bare', OID, s.path / 'out', entries=[('040000', 'a' * 40, 'dir')])
            self.assertEqual(list((s.path / 'out').iterdir()), [])

    def test_a_checkout_over_the_byte_bound_is_refused(self):
        entries = [('100644', 'a' * 40, 'a'), ('100644', 'b' * 40, 'b')]
        patch, _ = fake_blob_reader({'a' * 40: b'123', 'b' * 40: b'45'})
        with Scratch() as s, patch, mock.patch.object(sd, 'MAX_CHECKOUT_BYTES', 4):
            with self.assertRaisesRegex(sd.DocsError, 'the checkout is larger than 4 bytes'):
                sd.materialize('/bare', OID, s.path / 'out', entries=entries)
        with Scratch() as s, patch, mock.patch.object(sd, 'MAX_CHECKOUT_BYTES', 5):
            self.assertEqual(sd.materialize('/bare', OID, s.path / 'out', entries=entries), (2, 0, 0))


class BlobHash(unittest.TestCase):
    def test_the_hash_is_git_s_and_a_directory_or_a_link_is_not_hashed(self):
        with Scratch() as s:
            f = s.path / 'f'
            f.write_bytes(b'hello\n')
            self.assertEqual(sd.git_blob_hash_file(f), 'ce013625030ba8dba906f756967f9e9ca394464a')
            with self.assertRaisesRegex(sd.DocsError, 'not a regular file'):
                sd.git_blob_hash_file(s.path)
            link = s.path / 'l'
            os.symlink(str(f), str(link))
            with self.assertRaises(OSError):
                sd.git_blob_hash_file(link)

    def test_a_file_that_ends_before_its_measured_size_is_a_short_read(self):
        with Scratch() as s:
            f = s.path / 'f'
            f.write_bytes(b'hello\n')
            real = os.fstat

            def longer(fd):
                info = real(fd)
                return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, info.st_uid, info.st_gid,
                                       info.st_size + 10, info.st_atime, info.st_mtime, info.st_ctime))
            with mock.patch.object(sd.os, 'fstat', longer):
                with self.assertRaisesRegex(sd.DocsError, 'short read'):
                    sd.git_blob_hash_file(f)


class VerifyCheckout(unittest.TestCase):
    def test_a_submodule_entry_has_nothing_on_disk_to_verify(self):
        with Scratch() as s:
            (s.path / 'a.txt').write_bytes(b'hello\n')
            entries = [('160000', 'a' * 40, 'sub'), ('100644', 'ce013625030ba8dba906f756967f9e9ca394464a', 'a.txt')]
            self.assertEqual(sd.verify_checkout(s.path, entries, exact=True), [])
            (s.path / 'sub').write_bytes(b'x')           # a file where the submodule is: not a tracked path of the commit
            self.assertEqual(sd.verify_checkout(s.path, entries, exact=True), ["extra file not in the commit tree: 'sub'"])

    def test_the_list_of_problems_is_cut_at_twenty_and_says_so(self):
        with Scratch() as s:
            entries = [('100644', ('%040x' % n), 'f%02d' % n) for n in range(30)]
            problems = sd.verify_checkout(s.path, entries, exact=True)
            self.assertEqual(len(problems), 21)
            self.assertEqual(problems[-1], '(more)')
            self.assertTrue(all(p.startswith('missing or not a regular file') for p in problems[:20]))

    def test_the_search_for_extra_files_stops_when_the_list_is_full(self):
        with Scratch() as s:
            entries = [('100644', ('%040x' % n), 'f%02d' % n) for n in range(19)]
            for n in range(5):
                (s.path / ('extra%d' % n)).write_bytes(b'x')
            problems = sd.verify_checkout(s.path, entries, exact=True)
            self.assertEqual(len(problems), 20)
            self.assertEqual(len([p for p in problems if p.startswith('extra file')]), 1)


def tarball(members, mode='w:gz'):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as tar:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            if kind == 'dir':
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
                continue
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def pnpm_members(bin_value, version='11.5.3'):
    manifest = {'name': 'pnpm', 'version': version}
    if bin_value is not None:
        manifest['bin'] = bin_value
    return [('package/package.json', 'file', json.dumps(manifest).encode()), ('package/bin/pnpm.mjs', 'file', b'// pnpm\n')]


class PnpmTarball(unittest.TestCase):
    def test_a_registry_that_does_not_answer_200_cannot_be_checked(self):
        url = sd.pnpm_tarball_url('11.5.3')
        net = FakeNet({url: (404, b'not found')})
        with Scratch() as s, self.assertRaisesRegex(sd.CannotCheck, 'answered 404 for the pnpm tarball'):
            sd.fetch_pnpm(net, '11.5.3', '0' * 128, s.path / 'p')
        self.assertEqual([c[1] for c in net.calls], [url])

    def test_a_directory_member_is_made_and_the_files_are_written_below_it(self):
        data = tarball([('package/bin/', 'dir', b'')] + pnpm_members({'pnpm': 'bin/pnpm.mjs'}))
        with Scratch() as s:
            self.assertEqual(sd.extract_pnpm(data, '11.5.3', s.path / 'p'), 'bin/pnpm.mjs')
            self.assertTrue((s.path / 'p' / 'bin').is_dir())
            self.assertEqual((s.path / 'p' / 'bin' / 'pnpm.mjs').read_bytes(), b'// pnpm\n')
            self.assertTrue(os.stat(str(s.path / 'p' / 'bin' / 'pnpm.mjs')).st_mode & stat.S_IXUSR)

    def test_the_entry_point_may_be_given_as_a_string_but_never_as_another_path_or_another_form(self):
        with Scratch() as s:
            self.assertEqual(sd.extract_pnpm(tarball(pnpm_members('bin/pnpm.mjs')), '11.5.3', s.path / 'p'), 'bin/pnpm.mjs')
        for bin_value in ('bin/other.mjs', {'pnpm': 'bin/other.mjs'}, {'other': 'bin/pnpm.mjs'}, ['bin/pnpm.mjs'], None, 5):
            with Scratch() as s:
                with self.assertRaisesRegex(sd.DocsError, 'bin.pnpm is not bin/pnpm.mjs'):
                    sd.extract_pnpm(tarball(pnpm_members(bin_value)), '11.5.3', s.path / 'p')

    def test_a_tarball_of_another_version_or_that_is_not_a_tarball_is_refused(self):
        with Scratch() as s:
            with self.assertRaisesRegex(sd.DocsError, 'is not pnpm@11.5.4'):
                sd.extract_pnpm(tarball(pnpm_members({'pnpm': 'bin/pnpm.mjs'})), '11.5.4', s.path / 'p')
        with Scratch() as s:
            with self.assertRaisesRegex(sd.DocsError, 'the pnpm tarball is not readable'):
                sd.extract_pnpm(b'not a tarball', '11.5.3', s.path / 'p')

    def test_a_member_that_is_not_a_regular_file_or_is_outside_the_package_is_refused(self):
        link = io.BytesIO()
        with tarfile.open(fileobj=link, mode='w:gz') as tar:
            info = tarfile.TarInfo('package/l')
            info.type = tarfile.SYMTYPE
            info.linkname = '/etc/passwd'
            tar.addfile(info)
        with Scratch() as s:
            with self.assertRaisesRegex(sd.DocsError, 'not a regular file'):
                sd.extract_pnpm(link.getvalue(), '11.5.3', s.path / 'p')
        with Scratch() as s:
            with self.assertRaisesRegex(sd.DocsError, 'outside package/'):
                sd.extract_pnpm(tarball([('other/x', 'file', b'x')]), '11.5.3', s.path / 'p')


if __name__ == '__main__':
    unittest.main()
