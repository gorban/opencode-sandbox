"""generate.py: the fetch (through a real opener that is given canned answers, no network), the cached and the unpacked tarballs, the
tree walk, the copy of the generated files, the committed manifest, the index readers and the command line run in this process."""
import email.message
import io
import os
import pathlib
import shutil
import stat
import sys
import types
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, generate as gen, images, toolchain  # noqa: E402
from tools.dashboard.tests.test_generate import Env, FakeBox, make_tgz  # noqa: E402


def scratch(testcase):
    """A fresh directory below a scratch directory of this process (which holds its own owner marker beside it)."""
    path = box.make_scratch_dir('oc-box-scratch-')
    testcase.addCleanup(shutil.rmtree, path, True)
    work = pathlib.Path(path) / 'w'
    work.mkdir()
    return work


def inode(info):
    return info.st_dev, info.st_ino


class CannedHttps(urllib.request.BaseHandler):
    """The https handler of an opener that answers from a function and never opens a socket (it is asked before the opener's own)."""

    handler_order = 100

    def __init__(self, respond):
        self.respond = respond

    def https_open(self, request):
        return self.respond(request)


def reply(code, headers=None, body=b''):
    message = email.message.Message()
    for name, value in (headers or {}).items():
        message[name] = value
    response = urllib.response.addinfourl(io.BytesIO(body), message, gen.SV_URL, code)
    response.msg = 'canned'
    return response


class TheFetch(unittest.TestCase):
    def fetch_with(self, respond, url=gen.SV_URL):
        real = urllib.request.build_opener

        def build(*handlers):
            return real(*handlers, CannedHttps(respond))
        with mock.patch.object(gen.urllib.request, 'build_opener', build):
            return gen.http_fetch(url)

    def test_the_answer_of_the_registry_is_returned(self):
        seen = []

        def respond(request):
            seen.append((request.full_url, request.get_header('User-agent')))
            return reply(200, body=b'tarball bytes')
        self.assertEqual(self.fetch_with(respond), b'tarball bytes')
        self.assertEqual(seen, [(gen.SV_URL, gen.USER_AGENT)])

    def test_a_redirect_is_not_followed_and_cannot_be_checked(self):
        seen = []

        def respond(request):
            seen.append(request.full_url)
            return reply(302, {'Location': 'https://registry.npmjs.org/elsewhere'})
        with self.assertRaisesRegex(gen.CannotCheck, r'cannot fetch https://registry.npmjs.org/sv/-/sv-1.7.1.tgz: HTTPError'):
            self.fetch_with(respond)
        self.assertEqual(seen, [gen.SV_URL])

    def test_the_error_that_is_dropped_is_closed_first(self):
        def respond(request):
            return reply(302, {'Location': 'https://registry.npmjs.org/elsewhere'})
        with self.assertRaises(gen.CannotCheck) as caught:
            self.fetch_with(respond)
        dropped = caught.exception.__context__
        self.assertIsInstance(dropped, urllib.error.HTTPError)
        self.assertTrue(dropped.closed, "the HTTPError holds the response and is released before only its type is kept")
        self.assertTrue(dropped.fp.closed)

    def test_the_handler_refuses_to_build_the_follow_up_request(self):
        handler = gen._NoRedirect()
        request = urllib.request.Request(gen.SV_URL)
        self.assertIsNone(handler.redirect_request(request, None, 302, 'Found', {}, 'https://registry.npmjs.org/elsewhere'))

    def test_a_network_error_and_a_malformed_answer_cannot_be_checked_and_are_named_by_type_only(self):
        for error, kind in ((urllib.error.URLError('connection refused to 10.0.0.1'), 'URLError'), (ValueError('private detail'), 'ValueError'),
                            (TimeoutError('slow'), 'TimeoutError')):
            def respond(request, error=error):
                raise error
            with self.assertRaises(gen.CannotCheck) as caught:
                self.fetch_with(respond)
            self.assertEqual(str(caught.exception), 'cannot fetch %s: %s' % (gen.SV_URL, kind))


class TheCachedTarballs(Env):
    SPEC = {'file': 'sv-1.7.1.tgz'}

    def cache(self):
        directory = self.tmp / 'cache'
        directory.mkdir()
        return directory

    def test_a_cache_that_is_not_given_or_has_no_regular_file_holds_nothing(self):
        directory = self.cache()
        self.assertIsNone(gen._cached_tarball(None, self.SPEC))
        self.assertIsNone(gen._cached_tarball(str(directory), self.SPEC))
        (directory / 'real').write_bytes(b'data')
        (directory / self.SPEC['file']).symlink_to(directory / 'real')
        self.assertIsNone(gen._cached_tarball(str(directory), self.SPEC))

    def test_a_cached_file_is_read_and_one_over_the_cap_is_refused(self):
        directory = self.cache()
        (directory / self.SPEC['file']).write_bytes(b'0123456789')
        self.assertEqual(gen._cached_tarball(str(directory), self.SPEC), b'0123456789')
        with mock.patch.object(gen, 'TARBALL_CAP', 5):
            with self.assertRaisesRegex(gen.GenError, 'cached tarball too large: sv-1.7.1.tgz'):
                gen._cached_tarball(str(directory), self.SPEC)

    def test_a_linked_cache_entry_falls_back_to_the_fetch(self):
        directory = self.cache()
        (directory / 'real').write_bytes(b'not the tarball')
        for spec, _data in self.specs:
            (directory / spec['file']).symlink_to(directory / 'real')
        asked = []

        def fetch(url, cap=0):
            asked.append(url)
            return self.data[url]
        got = gen.verified_tarballs(fetch, str(directory))
        self.assertEqual(asked, [spec['url'] for spec, _ in self.specs])
        self.assertEqual([data for _spec, data in got], [data for _spec, data in self.specs])


class TheUnpackedTarballs(unittest.TestCase):
    def test_a_tarball_that_stops_in_the_middle_of_a_member_is_unreadable(self):
        whole = make_tgz([('package/a', os.urandom(20000)), ('package/b', b'x')])
        with self.assertRaisesRegex(gen.GenError, 'unreadable tarball'):
            gen.safe_members(whole[:1000])
        self.assertEqual([m[0] for m in gen.safe_members(whole)], [('a',), ('b',)])

    def test_a_member_shorter_than_its_header_says_is_truncated(self):
        short = types.SimpleNamespace(extractfile=lambda info: io.BytesIO(b'abc'))
        with self.assertRaisesRegex(gen.GenError, "member 'package/x' is truncated"):
            gen._read_member(short, types.SimpleNamespace(name='package/x', size=5))
        self.assertEqual(gen._read_member(short, types.SimpleNamespace(name='package/x', size=3)), b'abc')

    def test_a_member_without_a_file_object_reads_as_empty_and_is_truncated_if_it_has_a_size(self):
        nothing = types.SimpleNamespace(extractfile=lambda info: None)
        self.assertEqual(gen._read_member(nothing, types.SimpleNamespace(name='package/x', size=0)), b'')
        with self.assertRaisesRegex(gen.GenError, 'is truncated'):
            gen._read_member(nothing, types.SimpleNamespace(name='package/x', size=1))

    def test_a_directory_that_already_exists_is_kept_when_it_is_listed_again(self):
        destination = scratch(self) / 'gen'
        gen.extract_to([(('a',), True, None), (('a',), True, None), (('a', 'f'), False, b'body')], str(destination))
        self.assertEqual((destination / 'a' / 'f').read_bytes(), b'body')
        self.assertEqual(sorted(p.name for p in destination.iterdir()), ['a'])


class TheTreeWalk(unittest.TestCase):
    def test_a_root_that_cannot_be_listed_is_a_problem_and_has_no_entries(self):
        entries, problems = gen.collect_tree(str(scratch(self) / 'missing'))
        self.assertEqual(entries, [])
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith("cannot list '.': "), problems)

    def test_more_entries_than_the_limit_are_a_problem(self):
        top = scratch(self)
        for name in ('a', 'b', 'c'):
            (top / name).write_text(name)
        with mock.patch.object(gen, 'MAX_ENTRIES', 2):
            entries, problems = gen.collect_tree(str(top))
        self.assertIn('too many entries', problems)
        self.assertEqual(len(entries), 3)
        self.assertEqual(gen.collect_tree(str(top))[1], [])

    def test_a_file_over_the_size_limit_is_a_problem_and_is_not_read(self):
        top = scratch(self)
        (top / 'big').write_bytes(b'12345')
        (top / 'small').write_bytes(b'1')
        with mock.patch.object(gen, 'MAX_FILE', 3):
            entries, problems = gen.collect_tree(str(top))
        self.assertEqual(problems, ["file too large 'big'"])
        self.assertEqual([e[0] for e in entries], ['small'])


class TheCopyOfTheGeneratedFiles(unittest.TestCase):
    def source(self):
        top = scratch(self)
        (top / 'src').mkdir()
        (top / 'src' / 'f').write_bytes(b'content')
        entries = [('f', gen.sha256_hex(b'content'), 7, '644')]
        return top, entries

    def test_a_target_that_exists_is_never_written_into(self):
        top, entries = self.source()
        (top / 'dest').mkdir()
        with self.assertRaisesRegex(gen.GenError, 'target exists'):
            gen.copy_generated(str(top / 'src'), entries, str(top / 'dest'))
        self.assertEqual(list((top / 'dest').iterdir()), [])

    def test_a_target_below_a_link_is_refused_at_either_level(self):
        top, entries = self.source()
        (top / 'real').mkdir()
        (top / 'link').symlink_to(top / 'real')
        with self.assertRaisesRegex(gen.GenError, 'a parent of the target is a link'):
            gen.copy_generated(str(top / 'src'), entries, str(top / 'link' / 'dest'))
        with self.assertRaisesRegex(gen.GenError, 'a parent of the target is a link'):
            gen.copy_generated(str(top / 'src'), entries, str(top / 'link' / 'apps' / 'dest'))
        self.assertEqual(list((top / 'real').iterdir()), [])

    def test_a_file_that_changed_since_it_was_hashed_is_refused_before_it_is_written(self):
        top, entries = self.source()
        (top / 'src' / 'f').write_bytes(b'changed')
        with self.assertRaisesRegex(gen.GenError, "a generated file changed while it was copied: 'f'"):
            gen.copy_generated(str(top / 'src'), entries, str(top / 'out' / 'dest'))
        self.assertFalse((top / 'out' / 'dest' / 'f').exists())

    def test_completion_records_require_a_marker_bound_publication(self):
        top, entries = self.source()
        dest = top / 'out' / 'dest'
        source_path = str(top / 'src')
        dest_path = str(dest)
        with self.assertRaisesRegex(gen.GenError, 'marker-bound dashboard publication'):
            gen.copy_generated(source_path, entries, dest_path, records=((gen.GENERATOR_MANIFEST, b'record'),))
        self.assertFalse(dest.exists())
        for name in gen.RECORD_FILES:
            record_entries = [(name, gen.sha256_hex(b'content'), 7, '644')]
            with self.assertRaisesRegex(gen.GenError, 'completion record names cannot be generated entries'):
                gen.copy_generated(source_path, record_entries, dest_path)
            self.assertFalse(dest.exists())
        work_path = str(top)
        with self.assertRaisesRegex(gen.GenError, 'requires both completion records'):
            gen.copy_generated(source_path, entries, dest_path, False, None, (), work_path)
        self.assertFalse(dest.exists())

    def test_the_files_are_written_with_their_modes(self):
        top, entries = self.source()
        gen.copy_generated(str(top / 'src'), entries, str(top / 'out' / 'dest'))
        self.assertEqual((top / 'out' / 'dest' / 'f').read_bytes(), b'content')


class TheRunOfTheGenerator(Env):
    def test_the_work_directory_can_be_prepared_and_a_stray_file_there_fails_the_run(self):
        planted = []

        def plant(work):
            planted.append(work)
            pathlib.Path(work, 'stray').write_text('x')
        with self.assertRaisesRegex(gen.GenError, 'the work directory holds more than apps/dashboard'):
            self.run_gen(FakeBox(), prepare_work=plant)
        self.assertEqual(len(planted), 1)
        self.assertEqual(os.path.basename(planted[0]), 'work-a')
        self.assertFalse((self.repo / 'apps').exists())

    def first(self):
        self.assertEqual(self.run_gen(FakeBox())[0], 0)

    def test_a_committed_manifest_that_cannot_be_read_is_refused(self):
        self.first()
        manifest = self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest'
        manifest.write_bytes(b'\xff\xfe')
        with self.assertRaisesRegex(gen.GenError, 'cannot read the committed manifest'):
            self.run_gen(FakeBox())
        manifest.unlink()
        manifest.mkdir()
        with self.assertRaisesRegex(gen.GenError, 'cannot read the committed manifest'):
            self.run_gen(FakeBox())

    def test_a_committed_manifest_that_is_not_what_the_writer_renders_is_refused(self):
        self.first()
        box_ = FakeBox()
        with mock.patch.object(gen, 'render_manifest', return_value='something else\n'):
            with self.assertRaisesRegex(gen.GenError, 'not in the canonical form the generator writes'):
                self.run_gen(box_)

    def test_a_directory_listed_in_the_register_without_records_gives_empty_hashes(self):
        directory = scratch(self)
        self.assertEqual(gen.register_skeleton(str(directory)), gen.register_skeleton(None))


class TheIndexReaders(unittest.TestCase):
    def repo(self):
        path = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, path, True)
        box.run_git_writer(path, ['init', '-q', '-b', 'main'])
        return path

    def test_paths_with_conflict_stages_are_reported_unmerged_and_not_tracked(self):
        repo = self.repo()
        blob = box.run_git_writer(repo, ['hash-object', '-w', '--stdin'], input=b'x').stdout.decode().strip()
        index_info = ''.join('100644 %s %d\tapps/dashboard/conflict.txt\n' % (blob, stage) for stage in (1, 2, 3))
        index_info += '100644 %s 0\tapps/dashboard/fine.txt\n' % blob
        box.run_git_writer(repo, ['update-index', '--index-info'], input=index_info.encode())
        tracked, unmerged = gen.read_tracked(str(repo), None)
        self.assertEqual(tracked, {'apps/dashboard/fine.txt': ('100644', blob)})
        self.assertEqual(unmerged, ['apps/dashboard/conflict.txt'] * 3)
        problems = gen.commit_check(str(repo))
        self.assertEqual(problems[:3], ['unmerged index entry: ' + ascii('apps/dashboard/conflict.txt')] * 3)

    def test_a_staged_manifest_that_is_not_utf8_is_refused(self):
        with self.assertRaisesRegex(gen.GenError, 'the staged manifest is not UTF-8'):
            gen._manifest_text(b'\xff\xfe')
        self.assertEqual(gen._manifest_text(b'text\n'), 'text\n')

    def test_a_working_tree_without_a_manifest_differs_from_the_staged_one(self):
        top = scratch(self)
        problems = []
        gen._index_problems(str(top), b'staged\n', {}, {}, problems)
        self.assertEqual(problems, ['the staged GENERATOR.manifest differs from the working-tree copy'])
        problems = []
        gen._index_problems(str(top), b'', {}, {}, problems)           # even an empty staged manifest is not the absence of the copy
        self.assertEqual(problems, ['the staged GENERATOR.manifest differs from the working-tree copy'])
        (top / 'apps' / 'dashboard').mkdir(parents=True)
        (top / 'apps' / 'dashboard' / 'GENERATOR.manifest').write_bytes(b'staged\n')
        problems = []
        gen._index_problems(str(top), b'staged\n', {}, {}, problems)
        self.assertEqual(problems, [])


class TheCommandLine(Env):
    def run_main(self, *argv, context=None):
        out = io.StringIO()
        status = gen.main(list(argv), stdout=out, context=context)
        return status, out.getvalue()

    def test_record_prints_the_record_of_the_pinned_node(self):
        self.assertEqual(self.run_main('record'), (0, gen.generator_md(toolchain.NODE_VERSION)))

    def test_a_broken_rule_of_the_generator_is_printed_on_one_line_and_exits_one(self):
        (self.repo / 'apps' / 'dashboard').mkdir(parents=True)
        with mock.patch.object(gen, 'REPO_ROOT', self.repo):
            status, out = self.run_main('run', '--repo', str(self.repo), context=self.ctx(FakeBox()))
        self.assertEqual(status, 1)
        self.assertTrue(out.startswith('FAIL apps/dashboard exists and has no GENERATOR.manifest'), out)
        self.assertEqual(out.count('\n'), 1)

    def test_a_command_the_parser_does_not_know_is_refused_with_status_two(self):
        parser = types.SimpleNamespace(parse_args=lambda argv: types.SimpleNamespace(command='bogus', repo=str(self.repo)))
        with mock.patch.object(gen, 'build_parser', return_value=parser):
            self.assertEqual(self.run_main('bogus'), (2, ''))

    def test_the_default_context_is_the_provisioned_node_the_local_image_and_the_persistent_directory(self):
        persistent = str(self.tmp / 'no-persistent-directory')
        with mock.patch.object(toolchain, 'node_dir', return_value=pathlib.Path('/provisioned/node')), \
                mock.patch.object(images, 'local_record', return_value={'id': 'f' * 64}):
            ctx = gen.default_context(types.SimpleNamespace(image_id=None, cache='/cache'))
        self.assertEqual((ctx.node_dir, ctx.image_id, ctx.node_version, ctx.persistent, ctx.cache),
                         ('/provisioned/node', 'f' * 64, toolchain.NODE_VERSION, persistent, '/cache'))

    def test_an_image_id_on_the_command_line_is_not_looked_up(self):
        with mock.patch.object(toolchain, 'node_dir', return_value='/provisioned/node'), \
                mock.patch.object(images, 'local_record', side_effect=AssertionError('the record must not be read')):
            ctx = gen.default_context(types.SimpleNamespace(image_id='e' * 64, cache=None))
        self.assertEqual((ctx.image_id, ctx.cache), ('e' * 64, None))


class PreSeedOverlay(Env):
    """Scratch-and-overlay seeding around pre-merged apps/dashboard/src/lib/{contract,fixtures}/ trees."""

    def seed_preseed(self, repo=None, files=None):
        base = (repo or self.repo) / 'apps' / 'dashboard'
        items = files if files is not None else {
            'src/lib/contract/parse.ts': b'export const ok = true;\n',
            'src/lib/contract/schema/index.json': b'{"contract":"oc.dashboard@1"}\n',
            'src/lib/fixtures/design/sample.json': b'{"_fixture_marker":"OC-FIXTURE-DO-NOT-SHIP-6c1d"}\n',
        }
        for rel, data in items.items():
            path = base / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            os.chmod(path, 0o644)
        return base, items

    def test_first_run_overlays_around_preseeded_contract_and_fixtures_and_passes_commit_check(self):
        from tools.dashboard.tests.test_generate import restrictive_umask, tree_files
        repo = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, repo, True)
        box.run_git_writer(repo, ['init', '-q', '-b', 'main'])
        app, items = self.seed_preseed(repo)
        reused = (app.parent, app, app / 'src' / 'lib')
        for directory in reused:
            directory.chmod(0o750)
        before = [directory.stat() for directory in reused]
        os.chmod(app / 'src' / 'lib' / 'contract', 0o700)
        box_runner = FakeBox()
        out = io.StringIO()
        with restrictive_umask():
            code = gen.run_generator(str(repo), self.ctx(box_runner), out)
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(len(box_runner.specs), 2)
        # All 38 generated files + records written; pre-seeded files untouched and absent from GENERATOR.manifest
        for rel, data in items.items():
            seeded = app / rel
            self.assertEqual(seeded.read_bytes(), data)
            self.assertEqual(stat.S_IMODE(seeded.stat().st_mode), 0o644, seeded)
        for directory, original in zip(reused, before):
            current = directory.stat()
            self.assertTrue(os.path.samestat(original, current), directory)
            self.assertEqual(stat.S_IMODE(current.st_mode), 0o750, directory)
        for directory in (app / 'src/lib/contract', app / 'src/lib/assets', app / 'src/routes'):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700, directory)
        headers, entries = gen.parse_manifest((app / 'GENERATOR.manifest').read_text())
        self.assertEqual(sorted(entries), list(gen.EXPECTED_PATHS))
        self.assertEqual(headers, gen.header_lines('26.13.1'))
        for rel in tree_files():
            self.assertEqual((app / rel).read_bytes(), tree_files()[rel])
        # Commit check passes in both index and commit modes with pre-seeded 100644 files present
        box.run_git_writer(repo, ['add', '-f', '--', 'apps/dashboard'])
        self.assertEqual(gen.commit_check(str(repo)), [])
        box.run_git_writer(repo, ['commit', '-q', '-m', 'seed'])
        self.assertEqual(gen.commit_check(str(repo), 'HEAD'), [])
        # Subsequent run verifies manifest without writing
        later = FakeBox()
        out2 = io.StringIO()
        self.assertEqual(gen.run_generator(str(repo), self.ctx(later), out2), 0, out2.getvalue())
        self.assertEqual(len(later.specs), 1)

    def test_scan_preseed_tree_accepts_actual_repository_apps_dashboard(self):
        app = ROOT / 'apps' / 'dashboard'
        if (app / 'GENERATOR.manifest').exists():
            self.skipTest('apps/dashboard is already seeded')
        hashes = gen.scan_preseed_tree(str(app))
        self.assertGreaterEqual(len(hashes), 200)
        self.assertTrue(all(rel.startswith(gen.PRESEED_PREFIXES) and (mode & 0o111) == 0 for rel, _sha, mode in hashes))

    def test_preseed_rejects_empty_unexpected_symlink_executable_oversize_nonutf8_and_fifo(self):
        # Empty apps/dashboard (zero entries) still fails closed before launching a box
        (self.repo / 'apps' / 'dashboard').mkdir(parents=True)
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'needs it absent'):
            self.run_gen(runner)

        # Empty contract directory (zero files inside a directory) is rejected
        (self.repo / 'apps' / 'dashboard' / 'src' / 'lib' / 'contract').mkdir(parents=True)
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'holds empty directory'):
            self.run_gen(runner)

        # Unexpected file at root, under src/lib/index.ts, or forbidden filename inside contract/
        bad_files = (
            'README.md',
            'src/lib/index.ts',
            'src/lib/other/foo.ts',
            'src/lib/contract/.env',
            'src/lib/contract/vite.config.ts',
            'src/lib/contract/tsconfig.json',
            'src/lib/contract/tsconfig..json',
            'src/lib/contract/tsconfig.base.json',
            'src/lib/contract/jsconfig.json',
            'src/lib/contract/jsconfig..json',
            'src/lib/contract/PACKAGE.JSON',
            'src/lib/contract/package-lock.json',
            'src/lib/contract/bun.lock.bak',
            'src/lib/contract/deno.json',
            'src/lib/contract/node_modules/x.js',
            'src/lib/contract/trailing.',
            'src/lib/contract/caf\u00e9.ts',
        )
        for rel in bad_files:
            sub = scratch(self) / 'repo'
            self.seed_preseed(sub, {rel: b'x\n'})
            app_path = str(sub / 'apps' / 'dashboard')
            with self.assertRaisesRegex(gen.GenError, 'unexpected (file|directory)', msg=rel):
                gen.scan_preseed_tree(app_path)

        # Unexpected or forbidden-name directories
        for bad_dir in (
            'src/routes',
            'src/lib/other',
            'src/lib/contract/.hidden',
            'src/lib/contract/node_modules',
            'src/lib/contract/package.json',
            'src/lib/contract/vite.config.ts',
        ):
            sub = scratch(self) / 'repo'
            self.seed_preseed(sub)
            (sub / 'apps' / 'dashboard' / bad_dir).mkdir(parents=True)
            app_path = str(sub / 'apps' / 'dashboard')
            with self.assertRaisesRegex(gen.GenError, 'unexpected directory', msg=bad_dir):
                gen.scan_preseed_tree(app_path)

        # Empty subdirectory inside pre-seed tree is rejected
        sub_empty = scratch(self) / 'repo'
        app_empty, _ = self.seed_preseed(sub_empty)
        (app_empty / 'src' / 'lib' / 'contract' / 'empty_sub').mkdir(parents=True)
        app_path = str(app_empty)
        with self.assertRaisesRegex(gen.GenError, 'holds empty directory'):
            gen.scan_preseed_tree(app_path)

        # Depth limit exceeded
        sub_depth = scratch(self) / 'repo'
        app_depth, _ = self.seed_preseed(sub_depth)
        deep = app_depth / 'src' / 'lib' / 'contract' / 'a' / 'b' / 'c'
        deep.mkdir(parents=True)
        (deep / 'leaf.ts').write_bytes(b'x\n')
        with mock.patch.object(gen, 'PRESEED_MAX_DEPTH', 4):
            app_path = str(app_depth)
            with self.assertRaisesRegex(gen.GenError, 'exceeds depth limit'):
                gen.scan_preseed_tree(app_path)

        # Symlink parent, symlink target, non-dir target, internal symlink
        sub = scratch(self)
        real_apps = sub / 'real-apps'
        (real_apps / 'dashboard' / 'src' / 'lib' / 'contract').mkdir(parents=True)
        (real_apps / 'dashboard' / 'src' / 'lib' / 'contract' / 'a.ts').write_bytes(b'x')
        (sub / 'apps-link').symlink_to(real_apps)
        app_path = str(sub / 'apps-link' / 'dashboard')
        with self.assertRaisesRegex(gen.GenError, 'a parent of the target is a link'):
            gen.scan_preseed_tree(app_path)

        sub2 = scratch(self) / 'repo'
        (sub2 / 'apps').mkdir(parents=True)
        (sub2 / 'apps' / 'dashboard').write_bytes(b'not a dir')
        app_path = str(sub2 / 'apps' / 'dashboard')
        with self.assertRaisesRegex(gen.GenError, 'target is a link or not a directory'):
            gen.scan_preseed_tree(app_path)

        sub3 = scratch(self) / 'repo'
        app3, _ = self.seed_preseed(sub3)
        (app3 / 'src' / 'lib' / 'contract' / 'link.ts').symlink_to(app3 / 'src' / 'lib' / 'contract' / 'parse.ts')
        app_path = str(app3)
        with self.assertRaisesRegex(gen.GenError, 'holds a symlink'):
            gen.scan_preseed_tree(app_path)

        # Executable file
        sub4 = scratch(self) / 'repo'
        app4, _ = self.seed_preseed(sub4)
        os.chmod(app4 / 'src' / 'lib' / 'contract' / 'parse.ts', 0o755)
        app_path = str(app4)
        with self.assertRaisesRegex(gen.GenError, 'pre-seed file is executable'):
            gen.scan_preseed_tree(app_path)

        # Oversize file
        sub5 = scratch(self) / 'repo'
        app5, _ = self.seed_preseed(sub5)
        with mock.patch.object(gen, 'MAX_FILE', 4):
            app_path = str(app5)
            with self.assertRaisesRegex(gen.GenError, 'pre-seed file too large'):
                gen.scan_preseed_tree(app_path)

        # Entry limit exceeded incrementally via os.scandir without materializing the full directory
        sub6 = scratch(self) / 'repo'
        app6, _ = self.seed_preseed(sub6)
        for i in range(15):
            (app6 / 'src' / 'lib' / 'contract' / ('extra_%02d.ts' % i)).write_bytes(b'x\n')
        real_scandir = os.scandir
        yielded = []

        class CountingScan:
            def __init__(self, inner):
                self._inner = inner

            def __enter__(self):
                self._inner.__enter__()
                return self

            def __exit__(self, *args):
                return self._inner.__exit__(*args)

            def __iter__(self):
                return self

            def __next__(self):
                item = next(self._inner)
                yielded.append(item.name)
                return item

        with mock.patch.object(gen, 'PRESEED_MAX_ENTRIES', 7), \
                mock.patch.object(os, 'scandir', side_effect=lambda fd: CountingScan(real_scandir(fd))):
            app_path = str(app6)
            with self.assertRaisesRegex(gen.GenError, 'exceeds entry limit'):
                gen.scan_preseed_tree(app_path)
        self.assertLessEqual(len(yielded), 8)

        # Cumulative byte budget exceeded even when each individual file is below MAX_FILE
        sub_bytes = scratch(self) / 'repo'
        self.seed_preseed(sub_bytes, {
            'src/lib/contract/a.ts': b'a' * 10,
            'src/lib/contract/b.ts': b'b' * 10,
            'src/lib/contract/c.ts': b'c' * 10,
        })
        with mock.patch.object(gen, 'PRESEED_MAX_TOTAL_BYTES', 25):
            app_path = str(sub_bytes / 'apps' / 'dashboard')
            with self.assertRaisesRegex(gen.GenError, 'exceeds total size limit'):
                gen.scan_preseed_tree(app_path)

        # Non-regular file (FIFO in directory walk AND direct _read_preseed_file TOCTOU guard)
        sub7 = scratch(self) / 'repo'
        app7, _ = self.seed_preseed(sub7)
        fifo = app7 / 'src' / 'lib' / 'contract' / 'pipe'
        os.mkfifo(fifo)
        app_path = str(app7)
        with self.assertRaisesRegex(gen.GenError, 'non-regular file'):
            gen.scan_preseed_tree(app_path)
        dir_fd = os.open(str(app7 / 'src' / 'lib' / 'contract'), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with self.assertRaisesRegex(gen.GenError, 'non-regular file'):
                gen._read_preseed_file(dir_fd, 'pipe', 'src/lib/contract/pipe')
        finally:
            os.close(dir_fd)

        # Non-UTF-8 filename
        sub8 = scratch(self) / 'repo'
        app8, _ = self.seed_preseed(sub8)
        bad_bytes = os.fsencode(str(app8 / 'src' / 'lib' / 'contract')) + b'/bad\xff.ts'
        with open(bad_bytes, 'wb') as fh:
            fh.write(b'x')
        app_path = str(app8)
        with self.assertRaisesRegex(gen.GenError, 'not UTF-8'):
            gen.scan_preseed_tree(app_path)

    def test_overlay_collision_dir_chain_error_and_post_overlay_tamper_detection(self):
        top = scratch(self)
        (top / 'src').mkdir()
        (top / 'src' / 'src' / 'lib' / 'contract').mkdir(parents=True)
        (top / 'src' / 'src' / 'lib' / 'contract' / 'parse.ts').write_bytes(b'clash')
        (top / 'src' / 'README.md').write_bytes(b'readme')
        app, _ = self.seed_preseed(top / 'repo')

        # Collision with pre-seeded path is refused before any write
        collide_entries = [('src/lib/contract/parse.ts', gen.sha256_hex(b'clash'), 5, '644')]
        source_path = str(top / 'src')
        app_path = str(app)
        with self.assertRaisesRegex(gen.GenError, 'generated path collides'):
            gen.copy_generated(source_path, collide_entries, app_path, True)

        # File-as-ancestor collision (generated entry nested under a pre-seeded regular file) is refused before any write
        nested_collide = [
            ('README.md', gen.sha256_hex(b'readme'), 6, '644'),
            ('src/lib/contract/parse.ts/nested.txt', gen.sha256_hex(b'clash'), 5, '644'),
        ]
        with self.assertRaisesRegex(gen.GenError, 'generated path collides'):
            gen.copy_generated(source_path, nested_collide, app_path, True)
        self.assertFalse((app / 'README.md').exists())

        # Disappeared pre-seed target refuses overlay instead of recreating dest
        missing_app = top / 'vanished' / 'apps' / 'dashboard'
        missing_app.parent.mkdir(parents=True)
        ok_entries = [('README.md', gen.sha256_hex(b'readme'), 6, '644')]
        missing_app_path = str(missing_app)
        with self.assertRaisesRegex(gen.GenError, 'pre-seed target disappeared'):
            gen.copy_generated(source_path, ok_entries, missing_app_path, True)
        self.assertFalse(missing_app.exists())

        # Snapshot drift between initial scan and overlay is refused before any write
        with self.assertRaisesRegex(gen.GenError, 'pre-seed tree changed before overlay'):
            gen.copy_generated(source_path, ok_entries, app_path, True, [('src/lib/contract/parse.ts', '0' * 64, 0o644)])
        self.assertFalse((app / 'README.md').exists())

        # _open_dir_chain_nofollow fails closed on non-directory component and closes fd
        with self.assertRaises(OSError):
            gen._open_dir_chain_nofollow(app_path, ['src', 'lib', 'contract', 'parse.ts', 'child'])

        # _open_dir_chain_nofollow closes newly opened fd when os.fchmod raises (no fd leak)
        closed_fds = []
        real_close = os.close

        def track_close(fd):
            closed_fds.append(fd)
            return real_close(fd)

        with mock.patch.object(os, 'fchmod', side_effect=OSError('fchmod denied')), \
                mock.patch.object(os, 'close', side_effect=track_close):
            app_path = str(app)
            with self.assertRaises(OSError):
                gen._open_dir_chain_nofollow(app_path, ['fresh_dir_for_fchmod'])
        self.assertEqual(len(closed_fds), 2)
        self.assertFalse((app / 'fresh_dir_for_fchmod').exists())

        generated = top / 'src' / 'generated'
        generated.mkdir()
        (generated / 'README.md').write_bytes(b'readme')
        preseed = gen.scan_preseed_tree(str(app))
        entries = [('generated/README.md', gen.sha256_hex(b'readme'), 6, '644')]
        fault = OSError('generated directory fchmod denied')
        with mock.patch.object(os, 'fchmod', side_effect=fault):
            source_path = str(top / 'src')
            app_path = str(app)
            with self.assertRaises(OSError) as caught:
                gen.copy_generated(source_path, entries, app_path, True)
        self.assertIs(caught.exception, fault)
        self.assertFalse((app / 'generated').exists())
        self.assertEqual(gen.scan_preseed_tree(str(app)), preseed)

        # Post-overlay revalidation catches executable mode drift, non-executable mode drift, byte tamper, vanished file, and vanished parent dir
        real_write = gen._write_file_at
        for mutate in (
            lambda root: os.chmod(root / 'src' / 'lib' / 'contract' / 'parse.ts', 0o755),
            lambda root: os.chmod(root / 'src' / 'lib' / 'contract' / 'parse.ts', 0o600),
            lambda root: (root / 'src' / 'lib' / 'contract' / 'parse.ts').write_bytes(b'tampered'),
            lambda root: (root / 'src' / 'lib' / 'contract' / 'parse.ts').unlink(),
            lambda root: shutil.rmtree(root / 'src' / 'lib' / 'contract'),
        ):
            case_top = scratch(self)
            (case_top / 'src').mkdir()
            (case_top / 'src' / 'README.md').write_bytes(b'readme')
            case_app, _ = self.seed_preseed(case_top / 'repo')

            def write_then_mutate(dest, rel, data, mode, created_files, created_dirs, _m=mutate, _a=case_app):
                real_write(dest, rel, data, mode, created_files, created_dirs)
                _m(_a)

            with mock.patch.object(gen, '_write_file_at', side_effect=write_then_mutate):
                source_path = str(case_top / 'src')
                app_path = str(case_app)
                with self.assertRaisesRegex(gen.GenError, 'pre-seed file changed during overlay'):
                    gen.copy_generated(source_path, ok_entries, app_path, True)
            # Failed overlay rolls back newly created README.md
            self.assertFalse((case_app / 'README.md').exists())

    def test_interrupted_overlay_rollback_safe_retry_and_subsequent_record_verification(self):
        # Simulate failure while writing GENERATOR.md (after generated files and GENERATOR.manifest were written)
        app, seeded = self.seed_preseed(self.repo)
        real_write = gen._write_file_at

        def fail_on_generator_md(dest, rel, data, mode, created_files, created_dirs):
            if rel == gen.GENERATOR_MD:
                raise OSError('simulated disk full')
            return real_write(dest, rel, data, mode, created_files, created_dirs)

        with mock.patch.object(gen, '_write_file_at', side_effect=fail_on_generator_md):
            runner = FakeBox()
            with self.assertRaisesRegex(OSError, 'simulated disk full'):
                self.run_gen(runner)

        # Every newly created file and directory was rolled back; pre-seeded files remain untouched
        self.assertFalse((app / gen.GENERATOR_MANIFEST).exists())
        self.assertFalse((app / gen.GENERATOR_MD).exists())
        self.assertFalse((app / 'package.json').exists())
        self.assertFalse((app / 'src' / 'routes').exists())
        for rel, body in seeded.items():
            self.assertEqual((app / rel).read_bytes(), body)

        # Retry succeeds cleanly on the rolled-back tree and publishes both records
        code, out = self.run_gen(FakeBox())
        self.assertEqual(code, 0, out)
        self.assertTrue((app / gen.GENERATOR_MANIFEST).is_file())
        self.assertTrue((app / gen.GENERATOR_MD).is_file())

        # Subsequent run independently verifies GENERATOR.md (missing or tampered fails closed)
        (app / gen.GENERATOR_MD).unlink()
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'GENERATOR.md is missing'):
            self.run_gen(runner)
        (app / gen.GENERATOR_MD).write_text('tampered\n', encoding='utf-8')
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'GENERATOR.md does not match'):
            self.run_gen(runner)

        # Subsequent run reads GENERATOR.manifest through bounded no-follow checks (rejects symlink, FIFO, and oversized manifest)
        (app / gen.GENERATOR_MD).write_text(gen.generator_md('26.13.1'), encoding='utf-8')
        manifest_file = app / gen.GENERATOR_MANIFEST
        manifest_bytes = manifest_file.read_bytes()
        outside = scratch(self) / 'outside.manifest'
        outside.write_bytes(manifest_bytes)
        manifest_file.unlink()
        manifest_file.symlink_to(outside)
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'cannot read the committed manifest'):
            self.run_gen(runner)
        manifest_file.unlink()
        os.mkfifo(manifest_file)
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'cannot read the committed manifest'):
            self.run_gen(runner)
        manifest_file.unlink()
        manifest_file.write_bytes(b'#' * (gen.MAX_FILE + 1))
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'cannot read the committed manifest'):
            self.run_gen(runner)
        manifest_file.write_bytes(manifest_bytes)

        # KeyboardInterrupt during overlay preserves control-exception identity, rolls back cleanly, and allows immediate retry
        ki_repo = scratch(self) / 'ki-repo'
        ki_app, ki_seeded = self.seed_preseed(ki_repo)

        ki = KeyboardInterrupt('operator cancel')

        def interrupt_on_manifest(dest, rel, data, mode, created_files, created_dirs):
            if rel == gen.GENERATOR_MANIFEST:
                raise ki
            return real_write(dest, rel, data, mode, created_files, created_dirs)

        with mock.patch.object(gen, '_write_file_at', side_effect=interrupt_on_manifest):
            repo_path = str(ki_repo)
            context = self.ctx(FakeBox())
            out = io.StringIO()
            with self.assertRaises(KeyboardInterrupt) as caught:
                gen.run_generator(repo_path, context, out)
        self.assertIs(caught.exception, ki)
        self.assertFalse((ki_app / 'package.json').exists())
        self.assertFalse((ki_app / 'src' / 'routes').exists())
        for rel, body in ki_seeded.items():
            self.assertEqual((ki_app / rel).read_bytes(), body)
        self.assertEqual(gen.run_generator(str(ki_repo), self.ctx(FakeBox()), io.StringIO()), 0)

        # Failed directory reopen after os.mkdir removes the newly created dir and allows immediate retry
        reopen_repo = scratch(self) / 'reopen-repo'
        reopen_app, _ = self.seed_preseed(reopen_repo)
        real_open = os.open

        def fail_reopen_routes(path, flags, *args, **kwargs):
            if path == 'routes' and 'dir_fd' in kwargs:
                raise OSError('reopen failed')
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(os, 'open', side_effect=fail_reopen_routes):
            repo_path = str(reopen_repo)
            context = self.ctx(FakeBox())
            out = io.StringIO()
            with self.assertRaisesRegex(OSError, 'reopen failed'):
                gen.run_generator(repo_path, context, out)
        self.assertFalse((reopen_app / 'src' / 'routes').exists())
        self.assertEqual(gen.run_generator(str(reopen_repo), self.ctx(FakeBox()), io.StringIO()), 0)

        # Pre-fdopen os.fstat failure in _write_file_at closes fd, unlinks the newly created file, and allows retry
        fstat_repo = scratch(self) / 'fstat-repo'
        fstat_app, _ = self.seed_preseed(fstat_repo)
        real_fstat = os.fstat
        fstat_seen = []

        def fail_first_write_fstat(fd):
            st = real_fstat(fd)
            if gen.stat.S_ISREG(st.st_mode) and st.st_size == 0 and not fstat_seen:
                fstat_seen.append(fd)
                raise OSError('fstat failed')
            return st

        def fail_during_generated_write(dest, rel, data, mode, created_files, created_dirs):
            with mock.patch.object(os, 'fstat', side_effect=fail_first_write_fstat):
                return real_write(dest, rel, data, mode, created_files, created_dirs)

        with mock.patch.object(gen, '_write_file_at', side_effect=fail_during_generated_write):
            repo_path = str(fstat_repo)
            context = self.ctx(FakeBox())
            out = io.StringIO()
            with self.assertRaisesRegex(OSError, 'fstat failed'):
                gen.run_generator(repo_path, context, out)
        self.assertEqual(len(fstat_seen), 1)
        self.assertFalse((fstat_app / 'package.json').exists())
        self.assertEqual(gen.run_generator(str(fstat_repo), self.ctx(FakeBox()), io.StringIO()), 0)

        # Root preparation failures (chmod or lstat on fresh dest) roll back newly created dest + parent and allow retry
        root_repo = scratch(self) / 'root-chmod-repo'
        root_repo.mkdir()
        root_dest = root_repo / 'apps' / 'dashboard'
        real_fchmod = os.fchmod

        def fail_dest_chmod(fd, mode):
            if root_dest.exists() and inode(os.fstat(fd)) == inode(os.lstat(root_dest)):
                raise OSError('dest chmod failed')
            return real_fchmod(fd, mode)

        with mock.patch.object(os, 'fchmod', side_effect=fail_dest_chmod):
            repo_path = str(root_repo)
            context = self.ctx(FakeBox())
            out = io.StringIO()
            with self.assertRaisesRegex(OSError, 'dest chmod failed'):
                gen.run_generator(repo_path, context, out)
        self.assertFalse((root_repo / 'apps').exists())
        self.assertEqual(gen.run_generator(str(root_repo), self.ctx(FakeBox()), io.StringIO()), 0)

        lstat_repo = scratch(self) / 'root-lstat-repo'
        lstat_repo.mkdir()
        lstat_dest = lstat_repo / 'apps' / 'dashboard'
        real_lstat = os.lstat
        lstat_seen = []

        def fail_dest_lstat(path, *args, **kwargs):
            if path == lstat_dest.name and 'dir_fd' in kwargs and not lstat_seen:
                lstat_seen.append(path)
                raise OSError('dest lstat failed')
            return real_lstat(path, *args, **kwargs)

        with mock.patch.object(os, 'lstat', side_effect=fail_dest_lstat):
            repo_path = str(lstat_repo)
            context = self.ctx(FakeBox())
            out = io.StringIO()
            with self.assertRaisesRegex(OSError, 'dest lstat failed'):
                gen.run_generator(repo_path, context, out)
        self.assertEqual(len(lstat_seen), 1)
        self.assertFalse((lstat_repo / 'apps').exists())
        self.assertEqual(gen.run_generator(str(lstat_repo), self.ctx(FakeBox()), io.StringIO()), 0)

        # Non-overlay failure rolls back newly created apps/dashboard root, and rollback refuses to unlink mismatched inodes
        top = scratch(self)
        (top / 'src').mkdir()
        (top / 'src' / 'a.txt').write_bytes(b'a')
        (top / 'src' / 'sub').mkdir()
        (top / 'src' / 'sub' / 'b.txt').write_bytes(b'b')
        bad_entries = [
            ('a.txt', gen.sha256_hex(b'a'), 1, '644'),
            ('sub/b.txt', '0' * 64, 1, '644'),
        ]
        preserved_ancestor = top / 'preserved'
        preserved_ancestor.mkdir()
        preserved_ancestor.chmod(0o711)
        preserved_stat = preserved_ancestor.stat()
        target = preserved_ancestor / 'early' / 'fresh' / 'apps' / 'dashboard'
        source_path = str(top / 'src')
        target_path = str(target)
        with self.assertRaisesRegex(gen.GenError, 'changed while it was copied'):
            gen.copy_generated(source_path, bad_entries, target_path)
        self.assertFalse(target.exists())
        self.assertFalse(target.parent.exists())
        for ancestor in (target.parent.parent, target.parent.parent.parent):
            self.assertEqual(gen.stat.S_IMODE(ancestor.stat().st_mode), 0o700)
        self.assertEqual(inode(preserved_ancestor.stat()), inode(preserved_stat))
        self.assertEqual(gen.stat.S_IMODE(preserved_ancestor.stat().st_mode), 0o711)

        # Direct rollback checks: preserves inode-mismatched file, tolerates missing parent/file and non-empty root
        rb = scratch(self) / 'rb'
        rb.mkdir()
        kept = rb / 'kept.txt'
        kept.write_bytes(b'keep')
        gen._rollback_created(str(rb), [
            (('kept.txt',), 0, 0),
            (('missing_dir', 'x.txt'), 0, 0),
            (('missing.txt',), 0, 0),
        ], [], [(str(rb), 0, 0)])
        self.assertTrue(kept.exists())
        st_rb = os.lstat(rb)
        gen._rollback_created(str(rb), [], [], [(str(rb), st_rb.st_dev, st_rb.st_ino)])
        self.assertTrue(rb.exists())
        fd = os.open(rb, os.O_RDONLY | os.O_DIRECTORY)
        try:
            gen._cleanup_new_entry('nonexistent', True, dir_fd=fd)
        finally:
            os.close(fd)

    def test_new_directory_stat_failure_removes_untracked_entry_and_preserves_seed(self):
        top = scratch(self)
        dest = top / 'dashboard'
        dest.mkdir()
        seed = dest / 'seed.txt'
        seed.write_bytes(b'original seed')
        new_dir = dest / 'generated'
        real_fstat = os.fstat
        real_lstat = os.lstat
        fault = OSError('new directory fstat failed')
        seen = []
        created_dirs = []

        def fail_new_directory_fstat(fd):
            st = real_fstat(fd)
            if new_dir.exists() and os.path.samestat(st, real_lstat(new_dir)):
                seen.append(fd)
                raise fault
            return st

        with mock.patch.object(os, 'fstat', side_effect=fail_new_directory_fstat):
            dest_path = str(dest)
            with self.assertRaises(OSError) as caught:
                gen._open_dir_chain_nofollow(dest_path, ['generated'], created_dirs)
        self.assertIs(caught.exception, fault)
        self.assertEqual(len(seen), 1)
        self.assertEqual(created_dirs, [])
        self.assertFalse(new_dir.exists())
        self.assertEqual(seed.read_bytes(), b'original seed')
        fd = gen._open_dir_chain_nofollow(str(dest), ['generated'], created_dirs)
        os.close(fd)
        self.assertTrue(new_dir.is_dir())
        self.assertEqual(seed.read_bytes(), b'original seed')

    def test_new_parent_stat_failure_rolls_back_recorded_identity_and_preserves_seed(self):
        top = scratch(self)
        seed = top / 'seed.txt'
        seed.write_bytes(b'original seed')
        parent = top / 'apps'
        dest = parent / 'dashboard'
        real_lstat = os.lstat
        fault = OSError('new parent lstat failed')
        seen = []

        def fail_new_parent_lstat(path, *args, **kwargs):
            if path == parent.name and 'dir_fd' in kwargs and not seen:
                seen.append(path)
                raise fault
            return real_lstat(path, *args, **kwargs)

        with mock.patch.object(os, 'lstat', side_effect=fail_new_parent_lstat):
            dest_path = str(dest)
            source_path = str(top)
            with self.assertRaises(OSError) as caught:
                gen.copy_generated(source_path, (), dest_path)
        self.assertIs(caught.exception, fault)
        self.assertEqual(len(seen), 1)
        self.assertFalse(parent.exists())
        self.assertFalse(dest.exists())
        self.assertEqual(seed.read_bytes(), b'original seed')
        gen.copy_generated(str(top), (), str(dest))
        self.assertTrue(dest.is_dir())
        self.assertEqual(seed.read_bytes(), b'original seed')

    def test_existing_parent_from_exclusive_mkdir_is_never_claimed_or_chmodded(self):
        top = scratch(self)
        parent = top / 'apps'
        dest = parent / 'dashboard'
        real_mkdir = os.mkdir
        prior = []

        def parent_already_created(path, mode=0o777, *, dir_fd=None):
            if path in (str(parent), parent.name) and not prior:
                real_mkdir(path, 0o700, dir_fd=dir_fd)
                parent.chmod(0o711)
                prior.append(parent.stat())
            return real_mkdir(path, mode, dir_fd=dir_fd)

        source_path = str(top)
        dest_path = str(dest)
        wrong_digest = [('seed.txt', '0' * 64, 4, '644')]
        (top / 'seed.txt').write_bytes(b'seed')
        with mock.patch.object(os, 'mkdir', side_effect=parent_already_created):
            with self.assertRaisesRegex(gen.GenError, 'changed while it was copied'):
                gen.copy_generated(source_path, wrong_digest, dest_path)
        self.assertEqual(len(prior), 1)
        self.assertFalse(dest.exists())
        self.assertTrue(parent.is_dir())
        self.assertEqual(inode(parent.stat()), inode(prior[0]))
        self.assertEqual(gen.stat.S_IMODE(parent.stat().st_mode), 0o711)

    def test_deep_markerless_creation_refuses_a_linked_existing_ancestor(self):
        top = scratch(self)
        existing = top / 'existing'
        existing.mkdir()
        alias = top / 'alias'
        alias.symlink_to(existing, target_is_directory=True)
        dest = alias / 'early' / 'fresh' / 'apps' / 'dashboard'
        source_path, dest_path = str(top), str(dest)
        with self.assertRaises(OSError):
            gen.copy_generated(source_path, (), dest_path)
        self.assertEqual(list(existing.iterdir()), [])

    def test_deep_markerless_creation_rejects_missing_dot_dot_ancestor(self):
        top = scratch(self)
        dest = top / 'missing' / '..' / 'deeper' / 'apps' / 'dashboard'
        source_path, dest_path = str(top), str(dest)
        with self.assertRaisesRegex(gen.GenError, 'invalid fresh destination ancestor'):
            gen.copy_generated(source_path, (), dest_path)
        self.assertEqual(list(top.iterdir()), [])

    def test_fresh_copy_normalizes_terminal_slash_and_dot_before_mutation(self):
        for suffix in ('/', '/.'):
            with self.subTest(suffix=suffix):
                top = scratch(self)
                source = top / 'source'
                source.mkdir()
                body = b'generated'
                (source / 'generated.txt').write_bytes(body)
                dest = top / 'apps' / 'dashboard'
                source_path, dest_path = str(source), str(dest) + suffix
                wrong_digest = [('generated.txt', '0' * 64, len(body), '644')]
                with self.assertRaisesRegex(gen.GenError, 'changed while it was copied'):
                    gen.copy_generated(source_path, wrong_digest, dest_path)
                self.assertFalse(dest.parent.exists())

                entries = [('generated.txt', gen.sha256_hex(body), len(body), '644')]
                gen.copy_generated(source_path, entries, dest_path)
                self.assertEqual(list(dest.parent.iterdir()), [dest])
                self.assertEqual(list(dest.iterdir()), [dest / 'generated.txt'])
                self.assertEqual((dest / 'generated.txt').read_bytes(), body)

    def test_fresh_directory_descriptor_failure_recovers_once_or_retains_marker(self):
        real_fstat = os.fstat
        for persistent in (False, True):
            with self.subTest(persistent=persistent):
                repo = scratch(self)
                dest = repo / 'apps' / 'dashboard'
                marker = repo / gen.PUBLICATION_MARKER
                fault = OSError('fresh directory descriptor read failed')
                attempts = []

                def fail_fstat(fd):
                    st = real_fstat(fd)
                    if dest.exists() and inode(st) == inode(dest.stat()):
                        attempts.append(fd)
                        if persistent or len(attempts) == 1:
                            raise fault
                    return st

                repo_path = str(repo)
                context = self.ctx(FakeBox())
                out = io.StringIO()
                with mock.patch.object(os, 'fstat', side_effect=fail_fstat):
                    with self.assertRaises(OSError) as caught:
                        gen.run_generator(repo_path, context, out)
                self.assertIs(caught.exception, fault)
                self.assertEqual(len(attempts), 2)
                self.assertEqual(dest.exists(), persistent)
                self.assertEqual(marker.exists(), persistent)
                if persistent:
                    with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
                        gen.run_generator(repo_path, context, out)
                else:
                    self.assertEqual(gen.run_generator(repo_path, self.ctx(FakeBox()), io.StringIO()), 0)

    def test_fresh_directory_named_identity_mismatch_stops_before_chmod(self):
        top = scratch(self)
        parent = top / 'apps'
        dest = parent / 'dashboard'
        parent.mkdir()
        unrelated = top / 'unrelated'
        unrelated.mkdir()
        unrelated_identity = unrelated.stat()
        real_lstat = os.lstat

        def different_named_identity(path, *args, **kwargs):
            if path == dest.name and 'dir_fd' in kwargs:
                return unrelated_identity
            return real_lstat(path, *args, **kwargs)

        source_path, dest_path = str(top), str(dest)
        with mock.patch.object(os, 'lstat', side_effect=different_named_identity), \
                mock.patch.object(os, 'fchmod') as chmod:
            with self.assertRaisesRegex(gen.GenError, 'fresh directory identity changed'):
                gen.copy_generated(source_path, (), dest_path)
        chmod.assert_not_called()
        self.assertFalse(dest.exists())
        self.assertEqual(inode(unrelated.stat()), inode(unrelated_identity))

    def test_fresh_root_recovery_checks_parent_identity_and_leaf_owner(self):
        real_fstat = os.fstat
        for fault_at in ('parent inode', 'parent uid', 'leaf uid'):
            with self.subTest(fault_at=fault_at):
                repo = scratch(self)
                parent = repo / 'apps'
                dest = parent / 'dashboard'
                marker = repo / gen.PUBLICATION_MARKER
                original = OSError('initial fresh directory stat failed')
                leaf_stats = []

                def change_identity(fd):
                    info = real_fstat(fd)
                    if not dest.exists():
                        return info
                    if inode(info) == inode(dest.stat()):
                        leaf_stats.append(info)
                        if len(leaf_stats) == 1:
                            raise original
                        if fault_at == 'leaf uid':
                            return types.SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1)
                    if inode(info) == inode(parent.stat()) and fault_at.startswith('parent'):
                        return types.SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev,
                                                     st_ino=info.st_ino + (fault_at == 'parent inode'),
                                                     st_uid=info.st_uid + (fault_at == 'parent uid'))
                    return info

                repo_path = str(repo)
                context = self.ctx(FakeBox())
                out = io.StringIO()
                with mock.patch.object(os, 'fstat', side_effect=change_identity):
                    with self.assertRaises(OSError) as caught:
                        gen.run_generator(repo_path, context, out)
                self.assertIs(caught.exception, original)
                self.assertIn('fresh directory identity recovery raised GenError', original.__notes__)
                self.assertEqual(len(leaf_stats), 2 if fault_at == 'leaf uid' else 1)
                self.assertTrue(dest.is_dir())
                self.assertTrue(marker.is_file())

    def test_fresh_root_reacquisition_control_exit_stops_recovery(self):
        real_fstat = os.fstat
        repo = scratch(self)
        dest = repo / 'apps' / 'dashboard'
        marker = repo / gen.PUBLICATION_MARKER
        original = OSError('initial fresh directory stat failed')
        interruption = KeyboardInterrupt('recovery stat interrupted')
        attempts = []

        def fail_fstat(fd):
            info = real_fstat(fd)
            if dest.exists() and inode(info) == inode(dest.stat()):
                attempts.append(fd)
                raise original if len(attempts) == 1 else interruption
            return info

        repo_path = str(repo)
        context = self.ctx(FakeBox())
        out = io.StringIO()
        with mock.patch.object(os, 'fstat', side_effect=fail_fstat), \
                mock.patch.object(gen, '_rollback_created') as rollback, \
                mock.patch.object(gen, '_publication_restored') as restored:
            with self.assertRaises(KeyboardInterrupt) as caught:
                gen.run_generator(repo_path, context, out)
        self.assertIs(caught.exception, interruption)
        self.assertIs(interruption.__context__, original)
        self.assertEqual(len(attempts), 2)
        rollback.assert_not_called()
        restored.assert_not_called()
        self.assertTrue(marker.is_file())

    def test_fresh_directory_finalization_preserves_fault_or_propagates_fresh_control(self):
        real_fchmod, real_close, real_fstat = os.fchmod, os.close, os.fstat
        for exit_type in (OSError, KeyboardInterrupt, SystemExit):
            with self.subTest(exit_type=exit_type):
                repo = scratch(self)
                dest = repo / 'apps' / 'dashboard'
                marker = repo / gen.PUBLICATION_MARKER
                original = OSError('fresh directory chmod failed')
                finalization = exit_type('fresh directory close failed')
                opened = []
                closed = []

                def fail_fchmod(fd, mode):
                    if dest.exists() and inode(real_fstat(fd)) == inode(dest.stat()):
                        opened.append(fd)
                        raise original
                    return real_fchmod(fd, mode)

                def close_then_fault(fd):
                    real_close(fd)
                    if opened and len(closed) < 3:
                        closed.append(fd)
                        if len(closed) == 1:
                            raise finalization
                        if len(closed) == 2:
                            raise OSError('another fresh directory close failed')

                repo_path = str(repo)
                context = self.ctx(FakeBox())
                out = io.StringIO()
                with mock.patch.object(os, 'fchmod', side_effect=fail_fchmod), \
                        mock.patch.object(os, 'close', side_effect=close_then_fault), \
                        mock.patch.object(gen, '_rollback_created', wraps=gen._rollback_created) as rollback, \
                        mock.patch.object(gen, '_publication_restored', wraps=gen._publication_restored) as restored:
                    with self.assertRaises(exit_type) as caught:
                        gen.run_generator(repo_path, context, out)
                self.assertEqual(closed[:1], opened)
                self.assertEqual(len(set(closed)), 3)
                if exit_type is OSError:
                    self.assertIs(caught.exception, original)
                    self.assertIn('fresh directory close raised OSError', original.__notes__)
                    rollback.assert_called_once()
                    restored.assert_called_once()
                    self.assertFalse(dest.parent.exists())
                    self.assertFalse(marker.exists())
                else:
                    self.assertIs(caught.exception, finalization)
                    self.assertIs(finalization.__context__, original)
                    self.assertIn('fresh directory close raised OSError', finalization.__notes__)
                    rollback.assert_not_called()
                    restored.assert_not_called()
                    self.assertTrue(dest.is_dir())
                    self.assertTrue(marker.is_file())

    def test_first_close_failure_enters_recovery_before_fresh_control(self):
        repo = scratch(self)
        dest = repo / 'apps' / 'dashboard'
        marker = repo / gen.PUBLICATION_MARKER
        original = OSError('first close failed after successful preparation')
        interruption = KeyboardInterrupt('next close interrupted recovery')
        real_close, real_fstat = os.close, os.fstat
        real_recover = gen._recover_fresh_roots
        events = []

        def close_then_fault(fd):
            if dest.exists():
                info = real_fstat(fd)
                for label, path in (('destination', dest), ('parent', dest.parent), ('repo', repo)):
                    if inode(info) == inode(path.stat()):
                        events.append(label)
                        real_close(fd)
                        if label == 'destination':
                            raise original
                        if label == 'parent':
                            raise interruption
                        return
            real_close(fd)

        def record_recovery(fresh, failure):
            events.append(failure)
            real_recover(fresh, failure)

        repo_path = str(repo)
        context = self.ctx(FakeBox())
        out = io.StringIO()
        with mock.patch.object(os, 'close', side_effect=close_then_fault), \
                mock.patch.object(gen, '_recover_fresh_roots', side_effect=record_recovery), \
                mock.patch.object(gen, '_rollback_created', wraps=gen._rollback_created) as rollback, \
                mock.patch.object(gen, '_publication_restored', wraps=gen._publication_restored) as restored:
            with self.assertRaises(KeyboardInterrupt) as caught:
                gen.run_generator(repo_path, context, out)
        self.assertIs(caught.exception, interruption)
        self.assertIs(interruption.__context__, original)
        self.assertEqual(events, ['destination', original, 'parent', 'repo'])
        rollback.assert_not_called()
        restored.assert_not_called()
        self.assertTrue(marker.is_file())
        self.assertEqual(list(dest.iterdir()), [])

    def test_incomplete_rollback_keeps_marker_and_refuses_both_run_paths(self):
        app, seeded = self.seed_preseed()
        marker = self.repo / '.oc-dashboard-generation-incomplete'
        fault = OSError('final preseed readback failed')
        with mock.patch.object(gen, '_verify_preseed_entries', side_effect=fault), \
                mock.patch.object(gen, '_rollback_created', return_value=None):
            runner = FakeBox()
            with self.assertRaises(OSError) as caught:
                self.run_gen(runner)
        later = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
            self.run_gen(later)
        self.assertIs(caught.exception, fault)
        self.assertTrue(marker.is_file())
        self.assertTrue((app / gen.GENERATOR_MANIFEST).is_file())
        self.assertTrue((app / gen.GENERATOR_MD).is_file())
        for rel, body in seeded.items():
            self.assertEqual((app / rel).read_bytes(), body)
        self.assertEqual(later.specs, [])
        out = io.StringIO()
        with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
            gen._verify_committed_records(app, [], [], '26.13.1', out, False)

    def test_preseed_inventory_rejects_type_or_mode_drift_before_publication(self):
        app, seeded = self.seed_preseed()
        real_stat = os.stat
        for reported_mode in (gen.stat.S_IFLNK | 0o777, gen.stat.S_IFREG | 0o600):
            def changed_stat(path, *args, **kwargs):
                if path == 'parse.ts' and kwargs.get('follow_symlinks') is False:
                    return types.SimpleNamespace(st_mode=reported_mode)
                return real_stat(path, *args, **kwargs)

            with mock.patch.object(os, 'stat', side_effect=changed_stat):
                app_path = str(app)
                with self.assertRaisesRegex(gen.GenError, 'changed during inventory'):
                    gen._preseed_inventory(app_path)
            for rel, body in seeded.items():
                self.assertEqual((app / rel).read_bytes(), body)
        self.assertFalse((self.repo / gen.PUBLICATION_MARKER).exists())

    def test_absent_destination_and_rollback_fault_keep_marker(self):
        marker = self.repo / gen.PUBLICATION_MARKER
        app = self.repo / 'apps' / 'dashboard'
        fault = OSError('first generated write refused')
        with mock.patch.object(gen, '_write_file_at', side_effect=fault), \
                mock.patch.object(gen, '_rollback_created', return_value=None):
            runner = FakeBox()
            with self.assertRaises(OSError) as caught:
                self.run_gen(runner)
        self.assertIs(caught.exception, fault)
        self.assertTrue(marker.is_file())
        self.assertTrue(app.is_dir())
        self.assertIn('publication cleanup incomplete; marker retained', fault.__notes__)
        later = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
            self.run_gen(later)
        self.assertEqual(later.specs, [])

        another = scratch(self) / 'repo'
        another.mkdir()
        other_app, seeded = self.seed_preseed(another)
        real_write = gen._write_file_at
        original = OSError('write failed after first file')

        def write_then_fail(*args):
            real_write(*args)
            raise original

        with mock.patch.object(gen, '_write_file_at', side_effect=write_then_fail), \
                mock.patch.object(gen, '_rollback_created', side_effect=OSError('rollback unavailable')):
            repo_path = str(another)
            context = self.ctx(FakeBox())
            out = io.StringIO()
            with self.assertRaises(OSError) as caught:
                gen.run_generator(repo_path, context, out)
        self.assertIs(caught.exception, original)
        self.assertTrue(any('rollback raised OSError' in note for note in original.__notes__))
        self.assertIn('publication readback or marker cleanup raised GenError', original.__notes__)
        self.assertTrue((another / gen.PUBLICATION_MARKER).is_file())
        for rel, body in seeded.items():
            self.assertEqual((other_app / rel).read_bytes(), body)

    def test_new_interruption_during_cleanup_propagates_with_safe_marker_state(self):
        for phase, after_step, original_type, exit_type in (
            ('_rollback_created', False, OSError, KeyboardInterrupt),
            ('_rollback_created', True, KeyboardInterrupt, SystemExit),
            ('_publication_restored', False, OSError, SystemExit),
            ('marker unlink', False, OSError, KeyboardInterrupt),
            ('marker unlink', True, OSError, SystemExit),
        ):
            with self.subTest(phase=phase, after_step=after_step, exit_type=exit_type):
                repo = scratch(self) / 'repo'
                repo.mkdir()
                app, seeded = self.seed_preseed(repo)
                marker = repo / gen.PUBLICATION_MARKER
                fault = original_type('final preseed verification failed')
                interruption = exit_type('publication cleanup interrupted')
                unlinking_marker = phase == 'marker unlink'
                owner, attribute, real_step = {
                    '_rollback_created': (gen, '_rollback_created', gen._rollback_created),
                    '_publication_restored': (gen, '_publication_restored', gen._publication_restored),
                    'marker unlink': (os, 'unlink', os.unlink),
                }[phase]

                def interrupt_step(path, *args, **kwargs):
                    if unlinking_marker and path != gen.PUBLICATION_MARKER:
                        return real_step(path, *args, **kwargs)
                    if after_step:
                        real_step(path, *args, **kwargs)
                    raise interruption

                with mock.patch.object(gen, '_verify_preseed_entries', side_effect=fault), \
                        mock.patch.object(owner, attribute, side_effect=interrupt_step):
                    repo_path = str(repo)
                    ctx = self.ctx(FakeBox())
                    out = io.StringIO()
                    with self.assertRaises(exit_type) as caught:
                        gen.run_generator(repo_path, ctx, out)
                self.assertIs(caught.exception, interruption)
                self.assertIs(caught.exception.__context__, fault)
                for rel, body in seeded.items():
                    self.assertEqual((app / rel).read_bytes(), body)
                records_remain = phase == '_rollback_created' and not after_step
                for name in (gen.GENERATOR_MANIFEST, gen.GENERATOR_MD):
                    self.assertEqual((app / name).exists(), records_remain)

                retry = FakeBox()
                if unlinking_marker and after_step:
                    self.assertFalse(marker.exists())
                    self.assertEqual(gen.run_generator(str(repo), self.ctx(retry), io.StringIO()), 0)
                    self.assertEqual(len(retry.specs), 2)
                    later = FakeBox()
                    self.assertEqual(gen.run_generator(str(repo), self.ctx(later), io.StringIO()), 0)
                    self.assertEqual(len(later.specs), 1)
                else:
                    self.assertTrue(marker.is_file())
                    retry_ctx = self.ctx(retry)
                    retry_out = io.StringIO()
                    with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
                        gen.run_generator(repo_path, retry_ctx, retry_out)
                    self.assertEqual(retry.specs, [])

    def test_marker_parent_and_identity_checks_refuse_uncertain_creation(self):
        os.chmod(self.repo, 0o777)
        try:
            runner = FakeBox()
            with self.assertRaisesRegex(gen.GenError, 'root is not owned and private'):
                self.run_gen(runner)
            self.assertEqual(runner.specs, [])
        finally:
            os.chmod(self.repo, 0o700)
        marker = self.repo / gen.PUBLICATION_MARKER
        held = self.repo / 'held-marker'
        real_fstat = os.fstat

        def linked_marker_fstat(fd):
            st = real_fstat(fd)
            if marker.exists() and os.path.samestat(st, os.lstat(marker)):
                os.link(marker, held)
                return real_fstat(fd)
            return st

        with mock.patch.object(os, 'fstat', side_effect=linked_marker_fstat):
            repo_path = str(self.repo)
            with self.assertRaisesRegex(gen.GenError, 'marker has invalid identity'):
                gen._create_marker(repo_path)
        self.assertTrue(marker.is_file())
        self.assertTrue(held.is_file())
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
            self.run_gen(runner)

    def test_marker_parent_normalizes_trailing_separator_and_dot_before_nofollow_open(self):
        real_open = os.open
        for spelling in (str(self.repo) + '/', str(self.repo) + '/.'):
            opened = []

            def record_open(path, flags, *args, **kwargs):
                opened.append((path, flags))
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(os, 'open', side_effect=record_open):
                fd = gen._marker_parent(spelling)
            os.close(fd)
            self.assertEqual(len(opened), 1)
            self.assertEqual(opened[0][0], str(self.repo))
            self.assertTrue(opened[0][1] & os.O_NOFOLLOW)
            self.assertTrue(opened[0][1] & os.O_DIRECTORY)

    def test_terminal_marker_clear_never_enters_rollback_after_unlink(self):
        app, seeded = self.seed_preseed()
        marker = self.repo / gen.PUBLICATION_MARKER
        real_clear = gen._clear_marker
        interrupt = KeyboardInterrupt('terminal clear interrupted')

        def clear_then_interrupt(repo, identity):
            real_clear(repo, identity)
            raise interrupt

        with mock.patch.object(gen, '_clear_marker', side_effect=clear_then_interrupt), \
                mock.patch.object(gen, '_rollback_created') as rollback:
            runner = FakeBox()
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.run_gen(runner)
        self.assertIs(caught.exception, interrupt)
        rollback.assert_not_called()
        self.assertFalse(marker.exists())
        self.assertTrue((app / gen.GENERATOR_MANIFEST).is_file())
        self.assertTrue((app / gen.GENERATOR_MD).is_file())
        for rel, body in seeded.items():
            self.assertEqual((app / rel).read_bytes(), body)
        self.assertEqual(self.run_gen(FakeBox())[0], 0)

    def test_failed_terminal_clear_and_marker_creation_stat_refuse_retry(self):
        app, seeded = self.seed_preseed()
        marker = self.repo / gen.PUBLICATION_MARKER
        fault = OSError('terminal unlink refused')
        with mock.patch.object(gen, '_clear_marker', side_effect=fault):
            runner = FakeBox()
            with self.assertRaises(OSError) as caught:
                self.run_gen(runner)
        self.assertIs(caught.exception, fault)
        self.assertTrue(marker.is_file())
        self.assertTrue((app / gen.GENERATOR_MANIFEST).is_file())
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
            self.run_gen(runner)
        for rel, body in seeded.items():
            self.assertEqual((app / rel).read_bytes(), body)

        another = scratch(self) / 'repo'
        another.mkdir()
        other_app, other_seeded = self.seed_preseed(another)
        other_marker = another / gen.PUBLICATION_MARKER
        real_fstat = os.fstat
        stat_fault = OSError('marker identity unavailable')

        def fail_marker_fstat(fd):
            st = real_fstat(fd)
            if other_marker.exists() and os.path.samestat(st, os.lstat(other_marker)):
                raise stat_fault
            return st

        with mock.patch.object(os, 'fstat', side_effect=fail_marker_fstat):
            repo_path = str(another)
            context = self.ctx(FakeBox())
            out = io.StringIO()
            with self.assertRaises(OSError) as caught:
                gen.run_generator(repo_path, context, out)
        self.assertIs(caught.exception, stat_fault)
        self.assertTrue(other_marker.is_file())
        self.assertFalse((other_app / gen.GENERATOR_MANIFEST).exists())
        for rel, body in other_seeded.items():
            self.assertEqual((other_app / rel).read_bytes(), body)
        later = FakeBox()
        repo_path = str(another)
        context = self.ctx(later)
        out = io.StringIO()
        with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
            gen.run_generator(repo_path, context, out)
        self.assertEqual(later.specs, [])

    def test_changed_marker_identity_is_never_cleared(self):
        marker = self.repo / gen.PUBLICATION_MARKER
        identity = gen._create_marker(str(self.repo))
        marker.rename(self.repo / 'original-marker')
        marker.write_bytes(b'replacement')
        repo_path = str(self.repo)
        with self.assertRaisesRegex(gen.GenError, 'marker identity changed'):
            gen._clear_marker(repo_path, identity)
        self.assertEqual(marker.read_bytes(), b'replacement')
        runner = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
            self.run_gen(runner)

    def test_uncertain_readback_or_changed_marker_keeps_original_failure(self):
        for change_marker in (False, True):
            repo = scratch(self) / ('changed' if change_marker else 'unreadable')
            repo.mkdir()
            app, seeded = self.seed_preseed(repo)
            marker = repo / gen.PUBLICATION_MARKER
            fault = OSError('final preseed verification failed')
            real_restored = gen._publication_restored

            def interrupted_readback(dest, baseline):
                if not change_marker:
                    raise OSError('inventory readback unavailable')
                restored = real_restored(dest, baseline)
                marker.rename(repo / 'original-marker')
                marker.write_bytes(b'replacement')
                return restored

            with mock.patch.object(gen, '_verify_preseed_entries', side_effect=fault), \
                    mock.patch.object(gen, '_publication_restored', side_effect=interrupted_readback):
                repo_path = str(repo)
                context = self.ctx(FakeBox())
                out = io.StringIO()
                with self.assertRaises(OSError) as caught:
                    gen.run_generator(repo_path, context, out)
            self.assertIs(caught.exception, fault)
            self.assertTrue(any('publication readback or marker cleanup raised' in note for note in fault.__notes__))
            self.assertTrue(marker.is_file())
            if change_marker:
                self.assertEqual(marker.read_bytes(), b'replacement')
            for rel, body in seeded.items():
                self.assertEqual((app / rel).read_bytes(), body)
            self.assertFalse((app / gen.GENERATOR_MANIFEST).exists())
            later = FakeBox()
            repo_path = str(repo)
            context = self.ctx(later)
            out = io.StringIO()
            with self.assertRaisesRegex(gen.GenError, 'publication is incomplete'):
                gen.run_generator(repo_path, context, out)
            self.assertEqual(later.specs, [])

    def test_commit_check_refuses_worktree_index_and_commit_markers(self):
        repo = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, repo, True)
        box.run_git_writer(repo, ['init', '-q', '-b', 'main'])
        self.seed_preseed(repo)
        self.assertEqual(gen.run_generator(str(repo), self.ctx(FakeBox()), io.StringIO()), 0)
        box.run_git_writer(repo, ['add', '-f', '--', 'apps/dashboard'])
        box.run_git_writer(repo, ['commit', '-q', '-m', 'seed'])
        marker = repo / gen.PUBLICATION_MARKER
        marker.write_bytes(b'')
        self.assertIn('generator publication is incomplete in the working tree', gen.commit_check(str(repo), 'HEAD'))
        box.run_git_writer(repo, ['add', '-f', '--', gen.PUBLICATION_MARKER])
        marker.unlink()
        self.assertIn('generator publication marker is staged', gen.commit_check(str(repo)))
        box.run_git_writer(repo, ['commit', '-q', '-m', 'marker'])
        self.assertIn('generator publication marker is in the commit', gen.commit_check(str(repo), 'HEAD'))
        box.run_git_writer(repo, ['rm', '-q', '--cached', '--', gen.PUBLICATION_MARKER])
        marker.mkdir()
        (marker / 'child').write_bytes(b'')
        box.run_git_writer(repo, ['add', '-f', '--', gen.PUBLICATION_MARKER])
        (marker / 'child').unlink()
        marker.rmdir()
        self.assertIn('generator publication marker is staged', gen.commit_check(str(repo)))
        box.run_git_writer(repo, ['commit', '-q', '-m', 'marker directory'])
        self.assertIn('generator publication marker is in the commit', gen.commit_check(str(repo), 'HEAD'))

    def test_commit_check_rejects_bad_mode_or_forbidden_name_in_preseed_trees(self):
        from tools.dashboard.tests.test_generate import tree_files
        repo = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, repo, True)
        box.run_git_writer(repo, ['init', '-q', '-b', 'main'])
        files = tree_files()
        app = repo / 'apps' / 'dashboard'
        for rel, data in files.items():
            p = app / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        entries = [(p, gen.sha256_hex(d), len(d), '644') for p, d in sorted(files.items(), key=lambda kv: kv[0].encode())]
        (app / 'GENERATOR.manifest').write_text(gen.render_manifest(gen.header_lines('26.13.1'), entries))
        (app / 'GENERATOR.md').write_text(gen.generator_md('26.13.1'))
        self.seed_preseed(repo)
        (app / 'src' / 'lib' / 'contract' / 'package.json').write_bytes(b'{}\n')
        (app / 'src' / 'lib' / 'contract' / 'tsconfig..json').write_bytes(b'{}\n')
        (app / 'src' / 'lib' / 'contract' / 'jsconfig..json').write_bytes(b'{}\n')
        (app / 'src' / 'lib' / 'contract' / 'bun.lock.bak').write_bytes(b'lock\n')
        (app / 'src' / 'lib' / 'other').mkdir(parents=True)
        (app / 'src' / 'lib' / 'other' / 'x.ts').write_bytes(b'x\n')
        box.run_git_writer(repo, ['add', '-f', '--', 'apps/dashboard'])
        oid = box.run_git_writer(repo, ['hash-object', '-w', '--', 'apps/dashboard/src/lib/contract/parse.ts']).stdout.decode().strip()
        box.run_git_writer(repo, ['update-index', '--cacheinfo', '100755,%s,apps/dashboard/src/lib/contract/parse.ts' % oid])
        problems = '\n'.join(gen.commit_check(str(repo)))
        self.assertIn("tracked path outside the manifest: 'src/lib/contract/parse.ts'", problems)
        self.assertIn("tracked path outside the manifest: 'src/lib/contract/package.json'", problems)
        self.assertIn("tracked path outside the manifest: 'src/lib/contract/tsconfig..json'", problems)
        self.assertIn("tracked path outside the manifest: 'src/lib/contract/jsconfig..json'", problems)
        self.assertIn("tracked path outside the manifest: 'src/lib/contract/bun.lock.bak'", problems)
        self.assertIn("tracked path outside the manifest: 'src/lib/other/x.ts'", problems)
        self.assertNotIn("src/lib/fixtures/design/sample.json", problems)
