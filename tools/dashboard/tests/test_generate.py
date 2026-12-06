"""generate.py: pins, the verified fetch, the safe untar, the in-box argv, the output and tree checks, the manifest, the first run
and the later runs, commit-check against a real git repository, and the register format gate.py reads. The box is a fake that
writes a canned generated tree; the real-Podman probe is in test_generate_podman.py."""
from contextlib import contextmanager, redirect_stdout
import gzip
import hashlib
import io
import os
import pathlib
import random
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, generate as gen  # noqa: E402
from tools.dashboard.tests.box_support import quiet_fake_host

CLEAR = 'ht' + 'tp://'      # a clear-text scheme, built from fragments for the negative fixture


@contextmanager
def restrictive_umask():
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


GOOD_OUTPUT = '\n'.join([
    'OC-GEN node=26.13.1 lts=Lithium',
    '┌  Welcome to the Svelte CLI! (v1.7.1)',
    '│',
    '◇  Project created',
    '│',
    '◇  Successfully setup add-ons: eslint, prettier, vitest, playwright, sveltekit-adapter, ai-tools',
    '│',
    '└  ' + "You're all set!",
    '',
])


def tree_files(extra=None, drop=()):
    files = {p: ('content of %s\n' % p).encode() for p in gen.EXPECTED_PATHS}
    files['package.json'] = b'{"devDependencies": {"vite": "^8.3.8", "playwright": "^1.65.0"}}\n'
    for d in drop:
        files.pop(d)
    files.update(extra or {})
    return files


def make_tgz(members):
    """members: [(name, bytes|None for a directory)] plus optional TarInfo overrides as (name, TarInfo, data)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        for item in members:
            if isinstance(item, tuple) and len(item) == 3:
                name, info, data = item
                tar.addfile(info, io.BytesIO(data) if data is not None else None)
                continue
            name, data = item
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            else:
                info.size = len(data)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def fake_tarballs():
    sv = make_tgz([('package/', None), ('package/package.json', b'{"name":"sv"}'), ('package/dist/', None),
                   ('package/dist/bin.mjs', b'// sv\n')])
    utils = make_tgz([('package/package.json', b'{"name":"@sveltejs/sv-utils"}'), ('package/dist/index.mjs', b'// utils\n')])
    specs = []
    for base, data in zip(gen.TARBALLS, (sv, utils)):
        spec = dict(base, sri=gen.sri_of(data), sha256=hashlib.sha256(data).hexdigest(), size=len(data))
        specs.append((spec, data))
    return specs


class FakeBox:
    """Stands in for the Podman box: writes a canned tree into the /work mount and returns canned output."""

    def __init__(self, files=None, output=GOOD_OUTPUT, status=0, per_call=None):
        self.files = files if files is not None else tree_files()
        self.output = output
        self.status = status
        self.per_call = per_call
        self.specs = []

    def __call__(self, spec):
        self.specs.append(spec)
        files = self.per_call(len(self.specs)) if self.per_call else self.files
        work = [m for m in spec.mounts if m.dst == '/work'][0].src
        for rel, data in files.items():
            path = os.path.join(work, 'apps', 'dashboard', *rel.split('/'))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as fh:
                fh.write(data)
            os.chmod(path, 0o644)
        return self.status, self.output.encode(), b''


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='gen-test-')).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.specs = fake_tarballs()
        patcher = mock.patch.object(gen, 'TARBALLS', tuple(s for s, _ in self.specs))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.data = {s['url']: d for s, d in self.specs}
        self.repo = self.tmp / 'repo'
        self.repo.mkdir()
        # the account's persistent directory is not resolved under the kill switch (PR-235 P3-2): the node of these tests is never below it, as it never was below the real one
        default = mock.patch.object(box, 'default_persistent', lambda: str(self.tmp / 'no-persistent-directory'))
        default.start()
        self.addCleanup(default.stop)

    def ctx(self, runner, **kw):
        node = self.tmp / 'installs' / 'node' / '26.13.1'
        node.mkdir(parents=True, exist_ok=True)
        return gen.Context(str(node), 'a' * 64, '26.13.1', fetch=lambda url, cap=0: self.data[url], runner=runner,
                           scratch_parent=str(self.tmp), **kw)

    def run_gen(self, runner, **kw):
        out = io.StringIO()
        code = gen.run_generator(str(self.repo), self.ctx(runner, **kw), out)
        return code, out.getvalue()


class Pins(unittest.TestCase):
    def test_the_integrity_values_are_the_ones_r11_records(self):
        self.assertEqual(gen.SV_SRI, 'sha512-6+IJhXA/4dZooCB1RxZgXsQ5S+J+++dUzkhlQ1PgUxU14rj2TdVhDjyLO+pU651vU5wFN2hppdrMZaBC+hMZmA==')
        self.assertEqual(gen.UTILS_SRI, 'sha512-cso0ZY/Qu1LdJPN8EcKQv3pBkIOfYprSWWLp7AyQ4iLbHYzbqwFakIK+ip/o5w7IIqoSf2qYw7ZgNGu68nHc5g==')
        self.assertEqual(gen.SV_SHA256, '968d0022d9aa31aeaf80a347157d0caae3f60cfd8144ee670f3f65bf400d3a2d')
        self.assertEqual(gen.UTILS_SHA256, 'd241db0b8206befc41e7fdda79364226749c7a6773cb2fd0e92491740b4b068d')
        self.assertEqual((gen.SV_VERSION, gen.UTILS_VERSION, gen.SV_TAG_COMMIT), ('1.7.1', '1.1.4', '9348502bdfa29b1f1fe5269a07900c48616abd46'))
        self.assertEqual(gen.SV_URL, 'https://registry.npmjs.org/sv/-/sv-1.7.1.tgz')
        self.assertEqual(gen.UTILS_URL, 'https://registry.npmjs.org/@sveltejs/sv-utils/-/sv-utils-1.1.4.tgz')
        for spec in gen.TARBALLS:
            self.assertRegex(spec['sri'], r'^sha512-[A-Za-z0-9+/]{86}==$')

    def test_the_argv_is_the_one_in_the_design(self):
        self.assertEqual(gen.ARGV[:9], ('create', 'apps/dashboard', '--template', 'minimal', '--types', 'ts', '--no-install',
                                        '--package-manager', 'npm'))
        self.assertEqual(gen.ARGV[9:12], ('--add', 'eslint', 'prettier'))
        self.assertEqual(gen.ARGV[12:15], ('vitest=usages:unit,component', 'playwright=demo:no', 'sveltekit-adapter=adapter:static'))
        self.assertEqual(gen.ARGV[15], 'ai-tools=ide:claude-code+delivery:tools+tools:mcp,svelte-code-writer,svelte-core-bestpractices,'
                                       'svelte-file-editor+mcpSetup:local+agentsMd:yes+optInSkills:none')
        self.assertEqual(len(gen.ARGV), 16)
        for never in ('--no-dir-check', '--no-download-check', '--install', '--from-playground', 'experimental'):
            self.assertFalse(any(never in a for a in gen.ARGV), never)

    def test_appendix_b_has_38_paths_and_no_settings_or_lock(self):
        self.assertEqual(len(gen.EXPECTED_PATHS), 38)
        self.assertEqual(len(set(gen.EXPECTED_PATHS)), 38)
        self.assertEqual(list(gen.EXPECTED_PATHS), sorted(gen.EXPECTED_PATHS, key=lambda p: p.encode()))
        for path in gen.EXPECTED_PATHS:
            self.assertFalse(path.startswith(('node_modules/', '/')), path)
        for absent in ('.claude/settings.json', 'package-lock.json', 'svelte.config.js', 'svelte.config.ts'):
            self.assertNotIn(absent, gen.EXPECTED_PATHS)
        self.assertEqual(sum(1 for p in gen.EXPECTED_PATHS if p.startswith('.claude/')), 13)

    def test_the_header_names_every_field_the_design_compares(self):
        lines = gen.header_lines('26.13.1')
        text = '\n'.join(lines)
        for needle in (gen.SV_SRI, gen.UTILS_SRI, 'node 26.13.1 lts=Lithium', 'umask 022', gen.ARGV_TEXT):
            self.assertIn(needle, text)
        self.assertTrue(all(l.startswith('# ') for l in lines))

    def test_the_launcher_asserts_what_the_design_asks_for(self):
        text = gen.launcher_text('26.13.1')
        self.assertIn("process.env.HOME !== '/nonexistent' || process.env.PATH !== '/opt/gen/bin'", text)
        grammar = gen.launcher_text('26.13.1', {'HOME': '/tmp/home', 'PATH': '/opt/node/bin:/usr/bin:/bin'})
        self.assertIn("process.env.HOME !== '/tmp/home' || process.env.PATH !== '/opt/node/bin:/usr/bin:/bin'", grammar)
        self.assertIn("'prettier', 'yarn', 'pnpm'", text)
        for needle in ("'26.13.1'", "'Lithium'", 'process.release.lts', "resolve('prettier')", 'import.meta.resolve(\'@sveltejs/sv-utils\')',
                       '/opt/gen/node_modules/@sveltejs/sv-utils/', 'NODE_', 'npm_', 'FORCE_COLOR', 'process.chdir(\'/work\')'):
            self.assertIn(needle, text)
        self.assertNotIn('@@', text)
        self.assertNotIn('child_process', text)
        # step 3: the ancestors of the target are checked in the box (the host path of the scratch directory is not what sv sees)
        for name in ('package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'deno.lock', 'pnpm-workspace.yaml',
                     '.npmrc', 'node_modules'):
            self.assertIn('"%s"' % name, text)
        self.assertIn("name.startsWith('bun.lock')", text)
        # the two in-box assertions that only the real-Podman red controls exercised
        self.assertIn("if (found !== null) fail('prettier is resolvable from the target: ' + found);", text)
        self.assertIn("fail('an ancestor of the target holds ' + dir + '/' + name);", text)
        self.assertIn("if (!utils.startsWith('file:///opt/gen/node_modules/@sveltejs/sv-utils/')) fail('sv-utils resolves to ' + utils);", text)
        self.assertIn("for (let dir = '/work'; ; dir = path.dirname(dir))", text)


class VerifiedFetch(Env):
    def test_good_tarballs_pass(self):
        got = gen.verified_tarballs(lambda url, cap=0: self.data[url])
        self.assertEqual([s['name'] for s, _ in got], ['sv', '@sveltejs/sv-utils'])

    def test_a_sha512_mismatch_stops_before_any_extraction(self):
        data = dict(self.data)
        url = gen.TARBALLS[0]['url']
        data[url] = data[url][:-1] + bytes([data[url][-1] ^ 1])
        with mock.patch.object(gen, 'safe_members') as members, mock.patch.object(gen, 'extract_to') as extract:
            with self.assertRaisesRegex(gen.GenError, 'sha512 integrity differs'):
                gen.verified_tarballs(lambda u, cap=0: data[u])
        members.assert_not_called()
        extract.assert_not_called()

    def test_a_run_with_a_tampered_tarball_never_reaches_the_box(self):
        self.data[gen.TARBALLS[1]['url']] += b'x'
        box = FakeBox()
        with self.assertRaises(gen.GenError):
            self.run_gen(box)
        self.assertEqual(box.specs, [])
        self.assertFalse((self.repo / 'apps').exists())

    def test_the_sha256_record_is_checked_too(self):
        spec = dict(gen.TARBALLS[0], sha256='0' * 64)
        with mock.patch.object(gen, 'TARBALLS', (spec, gen.TARBALLS[1])):
            with self.assertRaisesRegex(gen.GenError, 'sha256 differs'):
                gen.verified_tarballs(lambda u, cap=0: self.data[u])

    def test_a_cache_is_hash_checked_and_spares_the_network(self):
        cache = self.tmp / 'cache'
        cache.mkdir()
        for spec, data in self.specs:
            (cache / spec['file']).write_bytes(data)
        calls = []
        got = gen.verified_tarballs(lambda u, cap=0: calls.append(u), cache)
        self.assertEqual((len(got), calls), (2, []))
        (cache / self.specs[0][0]['file']).write_bytes(b'tampered')
        with self.assertRaises(gen.GenError):
            gen.verified_tarballs(lambda u, cap=0: self.data[u], cache)

    def test_http_fetch_takes_only_the_fixed_registry_urls(self):
        for url in (CLEAR + 'registry.npmjs.org/sv/-/sv-1.7.1.tgz', 'https://example.com/sv.tgz', 'https://registry.npmjs.org:8443/x',
                    'https://user@registry.npmjs.org/x', 'https://registry.npmjs.org/x?y=1', 'file:///etc/passwd'):
            with self.assertRaises(gen.GenError):
                gen.http_fetch(url)

    def test_http_fetch_ignores_environment_proxies_and_redirects(self):
        captured = {}

        class Opener:
            def open(self, req, timeout=None):
                captured['headers'] = dict(req.header_items())
                return io.BytesIO(b'data')

        def build(*handlers):
            captured['handlers'] = handlers
            return Opener()
        with mock.patch.object(gen.urllib.request, 'build_opener', build):
            self.assertEqual(gen.http_fetch(gen.SV_URL), b'data')
        proxies = [h for h in captured['handlers'] if isinstance(h, gen.urllib.request.ProxyHandler)]
        self.assertEqual([p.proxies for p in proxies], [{}])
        self.assertTrue(any(h is gen._NoRedirect for h in captured['handlers']) or any(isinstance(h, type) and h is gen._NoRedirect for h in captured['handlers']))
        self.assertEqual(captured['headers'], {'User-agent': 'dashboard-generator/1'})
        self.assertNotIn('@', gen.USER_AGENT)

    def test_a_response_over_the_cap_is_refused(self):
        class Opener:
            def open(self, req, timeout=None):
                return io.BytesIO(b'x' * 100)
        with mock.patch.object(gen.urllib.request, 'build_opener', lambda *h: Opener()):
            with self.assertRaises(gen.GenError):
                gen.http_fetch(gen.SV_URL, cap=10)


class SafeUntar(Env):
    def tgz(self, *members):
        return make_tgz(list(members))

    def hostile(self, info_type=None, name='package/x', linkname='', data=b'x'):
        info = tarfile.TarInfo(name)
        if info_type is not None:
            info.type = info_type
        info.linkname = linkname
        info.size = len(data) if info_type in (None, tarfile.REGTYPE) else 0
        return (name, info, data if info_type in (None, tarfile.REGTYPE) else None)

    def test_good_members_are_extracted_with_normalised_modes(self):
        data = self.tgz(('package/', None), ('package/a.txt', b'a'), ('package/d/', None), ('package/d/b.txt', b'b'))
        dest = self.tmp / 'out'
        with restrictive_umask():
            gen.extract_to(gen.safe_members(data), str(dest))
        self.assertEqual((dest / 'a.txt').read_bytes(), b'a')
        self.assertEqual((dest / 'd' / 'b.txt').read_bytes(), b'b')
        self.assertEqual(stat.S_IMODE((dest / 'a.txt').stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE((dest / 'd' / 'b.txt').stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((dest / 'd').stat().st_mode), 0o755)

    def test_every_member_that_is_not_a_plain_file_or_directory_under_package_is_refused(self):
        cases = {
            'absolute': self.hostile(name='/etc/x'),
            'parent': self.hostile(name='package/../x'),
            'inner parent': self.hostile(name='package/a/../../x'),
            'outside package': self.hostile(name='other/x'),
            'bare name': self.hostile(name='x'),
            'dot': self.hostile(name='package/./x'),
            'empty part': self.hostile(name='package//x'),
            'backslash': self.hostile(name='package\\x'),
            'symlink': self.hostile(tarfile.SYMTYPE, 'package/link', '/etc/passwd'),
            'hardlink': self.hostile(tarfile.LNKTYPE, 'package/hard', 'package/a'),
            'fifo': self.hostile(tarfile.FIFOTYPE, 'package/fifo'),
            'chardev': self.hostile(tarfile.CHRTYPE, 'package/dev'),
            'blockdev': self.hostile(tarfile.BLKTYPE, 'package/blk'),
        }
        for label, member in cases.items():
            with self.assertRaises(gen.GenError, msg=label):
                gen.safe_members(self.tgz(member))

    def test_duplicates_oversize_and_not_a_tarball_are_refused(self):
        with self.assertRaises(gen.GenError):
            gen.safe_members(self.tgz(('package/a', b'1'), ('package/a', b'2')))
        with mock.patch.object(gen, 'MAX_FILE', 4):
            with self.assertRaises(gen.GenError):
                gen.safe_members(self.tgz(('package/a', b'12345')))
        with mock.patch.object(gen, 'MAX_UNPACKED', 6):
            with self.assertRaises(gen.GenError):
                gen.safe_members(self.tgz(('package/a', b'1234'), ('package/b', b'1234')))
        with mock.patch.object(gen, 'MAX_MEMBERS', 2):
            with self.assertRaises(gen.GenError):
                gen.safe_members(self.tgz(('package/a', b'1'), ('package/b', b'1'), ('package/c', b'1')))
        for junk in (b'', b'not gzip', gzip.compress(b'not a tar')):
            with self.assertRaises(gen.GenError):
                gen.safe_members(junk)

    def test_extraction_never_writes_through_an_existing_link_or_directory(self):
        dest = self.tmp / 'out'
        dest.mkdir()
        with self.assertRaises(FileExistsError):
            gen.extract_to([(('a',), False, b'x')], str(dest))
        outside = self.tmp / 'outside'
        outside.mkdir()
        os.symlink(str(outside), str(self.tmp / 'link'))
        with self.assertRaises(OSError):
            gen.extract_to([(('a',), False, b'x')], str(self.tmp / 'link'))
        self.assertEqual(list(outside.iterdir()), [])

    def test_the_generator_mount_layout(self):
        gen_dir = self.tmp / 'gen'
        with restrictive_umask():
            gen.prepare_generator(self.specs, str(gen_dir), '26.13.1')
        self.assertTrue((gen_dir / 'node_modules/sv/dist/bin.mjs').is_file())
        self.assertTrue((gen_dir / 'node_modules/@sveltejs/sv-utils/package.json').is_file())
        self.assertEqual((gen_dir / 'launch.mjs').read_text(), gen.launcher_text('26.13.1'))
        self.assertEqual(os.readlink(gen_dir / 'bin' / 'node'), '/opt/node/bin/node')
        self.assertEqual(sorted(os.listdir(gen_dir / 'bin')), ['node'])         # PATH holds node and nothing else: no npm, npx, yarn
        for directory in (gen_dir, gen_dir / 'bin', gen_dir / 'node_modules', gen_dir / 'node_modules/sv',
                          gen_dir / 'node_modules/@sveltejs', gen_dir / 'node_modules/@sveltejs/sv-utils'):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)
        for file in (gen_dir / 'launch.mjs', gen_dir / 'node_modules/sv/dist/bin.mjs'):
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o644)
        with self.assertRaisesRegex(gen.GenError, 'has no'):
            gen.prepare_generator([(self.specs[0][0], make_tgz([('package/package.json', b'{}')])), self.specs[1]],
                                  str(self.tmp / 'gen2'), '26.13.1')

    def test_copy_keeps_an_existing_parent_private(self):
        src = self.tmp / 'source'
        src.mkdir()
        (src / 'file').write_bytes(b'x')
        parent = self.tmp / 'existing'
        parent.mkdir(mode=0o700)
        os.chmod(parent, 0o700)
        before = parent.stat()
        with restrictive_umask():
            gen.copy_generated(str(src), [('file', gen.sha256_hex(b'x'), 1, '644')], str(parent / 'app'))
        after = parent.stat()
        self.assertTrue(os.path.samestat(before, after))
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((parent / 'app').stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((parent / 'app' / 'file').stat().st_mode), 0o644)


class OutputChecks(unittest.TestCase):
    def test_the_expected_output_passes_with_the_prompt_decoration(self):
        self.assertEqual(gen.check_output(GOOD_OUTPUT), [])
        plain = 'Project created\nSuccessfully setup add-ons: eslint, prettier, vitest, playwright, sveltekit-adapter, ai-tools\nYou\'re all set!\n'
        self.assertEqual(gen.check_output(plain), [])

    def test_an_escape_byte_fails(self):
        self.assertTrue(gen.check_output(GOOD_OUTPUT + '\x1b[0m'))

    def test_each_required_line_is_required_exactly(self):
        for line in gen.OUTPUT_REQUIRED:
            text = GOOD_OUTPUT.replace(line, line + ' (partly)')
            self.assertTrue(gen.check_output(text), line)
            self.assertTrue(gen.check_output(GOOD_OUTPUT.replace(line, '')), line)
        text = GOOD_OUTPUT.replace('eslint, prettier, vitest, playwright', 'eslint, prettier, vitest')
        self.assertTrue(gen.check_output(text))

    def test_each_forbidden_string_fails(self):
        for bad in gen.OUTPUT_FORBIDDEN:
            self.assertTrue(gen.check_output(GOOD_OUTPUT + '\n' + bad + ' x'), bad)
        self.assertEqual(len(gen.OUTPUT_FORBIDDEN), 8)


class TreeChecks(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp(prefix='gen-tree-')).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)

    def put(self, rel, data=b'x', mode=0o644):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)

    def test_modes_are_normalised_and_mtimes_ignored(self):
        self.put('a', mode=0o600)
        self.put('b', mode=0o664)
        self.put('c', mode=0o700)
        self.put('d/e', mode=0o755)
        os.utime(self.root / 'a', (1, 1))
        entries, problems = gen.collect_tree(str(self.root))
        self.assertEqual(problems, [])
        self.assertEqual([(e[0], e[3]) for e in entries], [('a', '644'), ('b', '644'), ('c', '755'), ('d/e', '755')])
        self.assertEqual(entries[0][1], hashlib.sha256(b'x').hexdigest())

    def test_symlink_empty_directory_and_special_files_are_refused(self):
        self.put('a')
        os.symlink('a', self.root / 'link')
        (self.root / 'empty').mkdir()
        os.mkfifo(self.root / 'fifo')
        entries, problems = gen.collect_tree(str(self.root))
        text = ' '.join(problems)
        for needle in ('symlink', 'empty directory', 'not a regular file'):
            self.assertIn(needle, text)

    def test_a_link_to_a_directory_is_not_followed(self):
        outside = pathlib.Path(tempfile.mkdtemp(prefix='gen-out-'))
        self.addCleanup(shutil.rmtree, outside, True)
        (outside / 'secret').write_text('s')
        os.symlink(str(outside), self.root / 'dirlink')
        entries, problems = gen.collect_tree(str(self.root))
        self.assertEqual(entries, [])
        self.assertTrue(problems)

    def test_a_path_that_is_not_utf8_is_refused(self):
        fd = os.open(os.path.join(os.fsencode(str(self.root)), b'bad\xff'), os.O_CREAT | os.O_WRONLY, 0o644)
        os.close(fd)
        entries, problems = gen.collect_tree(str(self.root))
        self.assertTrue(any('UTF-8' in p for p in problems))

    def test_the_path_set_must_equal_appendix_b(self):
        full = [(p, 'a' * 64, 1, '644') for p in gen.EXPECTED_PATHS]
        self.assertEqual(gen.check_expected_paths(full), [])
        self.assertTrue(any('not generated' in p for p in gen.check_expected_paths(full[1:])))
        self.assertTrue(any('outside Appendix B' in p for p in gen.check_expected_paths(full + [('svelte.config.js', 'a' * 64, 1, '644')])))
        self.assertTrue(gen.check_expected_paths(full + [('.claude/settings.json', 'a' * 64, 1, '644')]))


class ManifestFormat(unittest.TestCase):
    def entries(self):
        return [(p, hashlib.sha256(p.encode()).hexdigest(), len(p), '644') for p in gen.EXPECTED_PATHS]

    def test_round_trip_and_gate_py_reads_it_the_same_way(self):
        text = gen.render_manifest(gen.header_lines('26.13.1'), self.entries())
        headers, parsed = gen.parse_manifest(text)
        self.assertEqual(len(parsed), 38)
        self.assertEqual(headers, gen.header_lines('26.13.1'))
        self.assertFalse(text.endswith('\n\n'))
        self.assertNotIn('\r', text)
        from tools.dashboard import gate
        theirs, problems = gate.parse_manifest(text)
        self.assertEqual(problems, [])
        self.assertEqual(theirs, {p: v[0] for p, v in parsed.items()})
        self.assertEqual(gen.parse_manifest(gen.render_manifest(headers, sorted(self.entries(), reverse=True)))[1], parsed)

    def test_format_departures_are_refused(self):
        good = gen.render_manifest(gen.header_lines('26.13.1'), self.entries())
        lines = good.split('\n')
        bad = [good.replace('\n', '\r\n'), good + '\n', good[:-1], '\n'.join([lines[-2], *lines[:-2], '']),
               good.replace('\t644\t', '\t0644\t', 1), good.replace('# umask 022\n', '# umask 022\n\n'),
               '\n'.join(lines[:-3] + [lines[-3], lines[-3], '']), good + 'garbage\n']
        for text in bad:
            with self.assertRaises(gen.GenError, msg=text[:60]):
                gen.parse_manifest(text)

    def test_a_size_with_leading_zeros_is_not_normalised(self):
        good = gen.render_manifest(gen.header_lines('26.13.1'), self.entries())
        line = good.splitlines()[-1].split('\t')
        padded = good.replace('\t'.join(line), '\t'.join([line[0], '0' + line[1], line[2], line[3]]))
        self.assertNotEqual(padded, good)
        with self.assertRaises(gen.GenError):
            gen.parse_manifest(padded)

    def test_an_unsorted_manifest_is_refused(self):
        good = gen.render_manifest(gen.header_lines('26.13.1'), self.entries())
        lines = good.splitlines()
        n = len(gen.header_lines('26.13.1'))
        lines[n], lines[n + 1] = lines[n + 1], lines[n]
        with self.assertRaisesRegex(gen.GenError, 'not sorted by bytes'):
            gen.parse_manifest('\n'.join(lines) + '\n')
        # the order is by bytes: '-' (0x2d) sorts before '/' (0x2f), and an upper-case letter before a lower-case one
        entries = [('a-b', 'a' * 64, 1, '644'), ('a/b', 'b' * 64, 1, '644'), ('B', 'c' * 64, 1, '644')]
        text = gen.render_manifest(gen.header_lines('26.13.1'), entries)
        self.assertEqual([l.split('\t')[3] for l in text.splitlines() if not l.startswith('#')], ['B', 'a-b', 'a/b'])

    def test_every_header_field_is_compared_never_skipped(self):
        base = gen.header_lines('26.13.1')
        entries = gen.entries_dict(self.entries())
        self.assertEqual(gen.compare_manifests(base, entries, base, entries), [])
        for i in range(len(base)):
            changed = list(base)
            changed[i] = changed[i] + ' x'
            diffs = gen.compare_manifests(base, entries, changed, entries)
            self.assertEqual(len(diffs), 1, base[i])
            self.assertIn('header line %d' % (i + 1), diffs[0])
        self.assertEqual(len(gen.compare_manifests(base, entries, base[:-1], entries)), 1)
        self.assertEqual(len(gen.compare_manifests(base, entries, base + ['# extra'], entries)), 1)
        node = gen.header_lines('26.13.2')
        self.assertTrue(gen.compare_manifests(base, entries, node, entries))
        self.assertTrue(gen.compare_manifests(base, entries, gen.header_lines('26.13.1', 'Krypton'), entries))

    def test_every_path_difference_is_reported(self):
        base = gen.header_lines('26.13.1')
        a = gen.entries_dict(self.entries())
        b = dict(a)
        first, second = sorted(b)[:2]
        del b[first]
        b['new.txt'] = ('b' * 64, 1, '644')
        b[second] = ('c' * 64, 1, '755')
        diffs = gen.compare_manifests(base, a, base, b)
        self.assertEqual(len(diffs), 3)
        text = '\n'.join(diffs)
        self.assertIn('only in the manifest: %r' % first, text)
        self.assertIn("only generated: 'new.txt'", text)
        self.assertIn('differs: %r' % second, text)


class FirstRun(Env):
    def test_two_equal_runs_write_the_tree_and_the_records(self):
        box = FakeBox()
        with restrictive_umask():
            code, out = self.run_gen(box)
        self.assertEqual(code, 0, out)
        self.assertEqual(len(box.specs), 2)
        app = self.repo / 'apps' / 'dashboard'
        for rel in gen.EXPECTED_PATHS:
            self.assertEqual((app / rel).read_bytes(), tree_files()[rel])
        headers, entries = gen.parse_manifest((app / 'GENERATOR.manifest').read_text())
        self.assertEqual(sorted(entries), list(gen.EXPECTED_PATHS))
        self.assertEqual(headers, gen.header_lines('26.13.1'))
        self.assertIn('/usr/bin/python3 -I -B tools/dashboard/generate.py run', (app / 'GENERATOR.md').read_text())
        self.assertEqual(sorted(p.name for p in app.iterdir() if p.is_file()),
                         sorted({r.split('/')[0] for r in gen.EXPECTED_PATHS if '/' not in r} | {'GENERATOR.manifest', 'GENERATOR.md'}))
        self.assertEqual(stat.S_IMODE((app / 'package.json').stat().st_mode), 0o644)
        for directory in (self.repo / 'apps', app, app / 'src', app / 'src' / 'routes'):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700, directory)
        for record in (app / 'GENERATOR.manifest', app / 'GENERATOR.md'):
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o644)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith('oc-dashboard-gen-')], [])     # the scratch is removed

    def test_fresh_publication_directories_are_private_with_standard_umask(self):
        previous = os.umask(0o022)
        try:
            code, out = self.run_gen(FakeBox())
        finally:
            os.umask(previous)
        self.assertEqual(code, 0, out)
        apps = self.repo / 'apps'
        app = apps / 'dashboard'
        for directory in (apps, app, app / 'src', app / 'src' / 'routes'):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700, directory)

    def test_two_runs_that_differ_write_nothing(self):
        def per_call(n):
            files = tree_files()
            if n == 2:
                files['README.md'] = b'a different readme\n'
            return files
        code, out = self.run_gen(FakeBox(per_call=per_call))
        self.assertEqual(code, 1)
        self.assertIn('README.md', out)
        self.assertIn('nothing was written', out)
        self.assertFalse((self.repo / 'apps').exists())

    def test_a_target_that_exists_without_a_manifest_is_refused(self):
        (self.repo / 'apps' / 'dashboard').mkdir(parents=True)
        box = FakeBox()
        with self.assertRaisesRegex(gen.GenError, 'needs it absent'):
            self.run_gen(box)
        self.assertEqual(box.specs, [])

    def test_a_failed_check_in_the_box_stops_the_run(self):
        cases = {
            'exit status': FakeBox(status=1),
            'output without the add-on line': FakeBox(output=GOOD_OUTPUT.replace('Successfully setup add-ons', 'Skipped add-ons')),
            'escape bytes': FakeBox(output=GOOD_OUTPUT + '\x1b[31m'),
            'wrong node': FakeBox(output=GOOD_OUTPUT.replace('node=26.13.1', 'node=24.22.3')),
            'wrong lts': FakeBox(output=GOOD_OUTPUT.replace('lts=Lithium', 'lts=Krypton')),
            'no check line': FakeBox(output=GOOD_OUTPUT.replace('OC-GEN node=26.13.1 lts=Lithium\n', '')),
            'a missing file': FakeBox(files=tree_files(drop=['README.md'])),
            'an extra file': FakeBox(files=tree_files({'svelte.config.js': b'x'})),
            'a settings file': FakeBox(files=tree_files({'.claude/settings.json': b'{}'})),
        }
        for label, box in cases.items():
            repo = self.tmp / ('repo-' + label.replace(' ', '-'))
            repo.mkdir()
            out = io.StringIO()
            with self.assertRaises(gen.GenError, msg=label):
                gen.run_generator(str(repo), self.ctx(box), out)
            self.assertFalse((repo / 'apps').exists(), label)

    def test_stray_output_next_to_the_target_is_refused(self):
        def per_call(n):
            return dict(tree_files())
        box = FakeBox()
        original = box.__call__

        def call(spec):
            result = original(spec)
            work = [m for m in spec.mounts if m.dst == '/work'][0].src
            pathlib.Path(work, 'stray.txt').write_text('x')
            return result
        with self.assertRaisesRegex(gen.GenError, 'more than apps/dashboard'):
            self.run_gen(call)

    def test_the_box_is_given_the_closed_argv_and_the_grammar_accepts_it(self):
        from tools.dashboard import box as box_mod
        persistent = self.tmp / 'persistent'
        persistent.mkdir(mode=0o700)
        node_root = str(persistent / 'installs' / 'node' / '26.13.1')
        os.makedirs(node_root)
        checked = []
        holder = {}

        def runner(spec):
            # the spec as the grammar of the `generate` step sees it, with the session of this run, at the moment the box would start
            session = holder['ctx'].session
            args = box_mod.build_run_args(box_mod.with_session(spec, session), persistent=str(persistent),
                                          node_root=node_root, session=session)
            checked.append((spec, args, session))
            return FakeBox()(spec)
        holder['ctx'] = self.ctx_persistent(runner, persistent)
        holder['ctx'].node_dir = node_root
        out = io.StringIO()
        with mock.patch.object(box_mod, 'default_persistent', lambda: str(persistent)):     # the grammar knows one persistent directory
            with quiet_fake_host():            # the session of the run is finished through Podman: a fake one, never the real host
                code = gen.run_generator(str(self.repo), holder['ctx'], out)
        self.assertEqual(code, 0, out.getvalue())
        spec, args, session = checked[0]
        self.assertEqual(spec.step, 'generate')
        self.assertEqual(spec.command, ('/opt/node/bin/node', '/opt/gen/launch.mjs') + gen.ARGV)
        self.assertEqual({m.dst: m.opts for m in spec.mounts}, {'/work': 'rw,Z', '/opt/gen': 'ro,Z', '/opt/node': 'ro,z'})
        for flag in ('--network=none', '--read-only', '--cap-drop=all', '--no-hosts', '--http-proxy=false', '--rm', '--pull=never'):
            self.assertIn(flag, args)
        self.assertNotIn('-i', args)                                         # stdin is /dev/null
        self.assertEqual(args[args.index('a' * 64):][0], 'a' * 64)           # the image by its 64-hex ID, never a tag
        self.assertEqual(args[args.index('a' * 64) + 1:], list(spec.command))
        self.assertIn('oc-dashboard-' + session.id, args)                    # the box carries the session's name and label
        # every source is below the session's scratch root, which is gone, with the session, afterwards
        self.assertTrue(all(m.src.startswith(str(persistent / 'scratch' / session.id) + '/') for m in spec.mounts if m.dst != '/opt/node'))
        self.assertEqual(os.listdir(persistent / 'scratch'), [])
        self.assertEqual(os.listdir(persistent / 'sessions'), [])
        # a work directory outside the session's scratch root is refused by the same grammar
        patch = mock.patch.object(box_mod, 'default_persistent', lambda: str(persistent))
        patch.start()
        self.addCleanup(patch.stop)
        live = box_mod.Session.start(str(persistent))
        self.addCleanup(self.finish_quietly, live)
        scratch = box_mod.new_scratch(live)
        os.mkdir(os.path.join(scratch, 'w'))
        os.mkdir(os.path.join(scratch, 'g'))
        good = spec.__class__(step='generate', image=spec.image, command=spec.command, mounts=(
            box_mod.Mount(os.path.join(scratch, 'w'), '/work', 'rw,Z'), box_mod.Mount(os.path.join(scratch, 'g'), '/opt/gen', 'ro,Z'),
            box_mod.Mount(node_root, '/opt/node', 'ro,z')))
        box_mod.build_run_args(box_mod.with_session(good, live), persistent=str(persistent), node_root=node_root, session=live)
        bad = spec.__class__(step='generate', image=spec.image, command=spec.command, mounts=(
            box_mod.Mount(str(self.tmp), '/work', 'rw,Z'),) + good.mounts[1:])
        with self.assertRaises(box_mod.BoxError):
            box_mod.build_run_args(box_mod.with_session(bad, live), persistent=str(persistent), node_root=node_root, session=live)

    def finish_quietly(self, session):
        with quiet_fake_host():
            session.finish()

    def ctx_persistent(self, runner, persistent):
        context = self.ctx(runner)
        context.persistent = str(persistent)
        return context

    def test_the_two_runs_use_separate_work_and_generator_directories(self):
        box = FakeBox()
        self.run_gen(box)
        work = [[m.src for m in s.mounts if m.dst == '/work'][0] for s in box.specs]
        genr = [[m.src for m in s.mounts if m.dst == '/opt/gen'][0] for s in box.specs]
        self.assertEqual(len(set(work)), 2)
        self.assertEqual(len(set(genr)), 2)

    def test_the_box_runs_through_run_box_with_create_and_read_back(self):
        # review of box.py: a generator box is created, read back and then started (box.run_box), never run from a bare `podman run`
        calls = []

        def fake_run_box(spec, *, timeout, **context):
            calls.append((spec, timeout, context))
            return FakeBox()(spec)
        persistent = self.tmp / 'p'
        persistent.mkdir(mode=0o700)
        ctx = self.ctx(None)
        ctx.persistent = str(persistent)
        with mock.patch('tools.dashboard.box.run_box', fake_run_box), quiet_fake_host():
            code = gen.run_generator(str(self.repo), ctx, io.StringIO())
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        spec, timeout, context = calls[0]
        self.assertEqual((spec.step, timeout), ('generate', gen.WALL_TIMEOUT))
        self.assertEqual(set(context), {'persistent', 'node_root', 'session'})
        self.assertEqual((context['persistent'], context['node_root']), (str(persistent), ctx.node_dir))
        self.assertTrue(hasattr(context['session'], 'name'))                  # a box.py Session: it gives the box its name and label
        self.assertEqual(spec.name, '')                                       # run_box takes both from the session
        self.assertNotIn('podman_run_command', (ROOT / 'tools/dashboard/generate.py').read_text())

    def test_a_refusal_while_making_the_scratch_root_closes_the_session(self):
        # fix round 1: the session holds a lock and a run directory, so a failure after Session.start must not leave them behind
        persistent = self.tmp / 'p'
        persistent.mkdir(mode=0o700)
        ctx = self.ctx_persistent(None, persistent)
        with mock.patch('tools.dashboard.box.new_scratch', side_effect=box.BoxError('refused: no scratch root', 1)), quiet_fake_host():
            with self.assertRaises(box.BoxError):
                ctx.new_scratch()
        self.assertIsNone(ctx.session)
        self.assertEqual(os.listdir(persistent / 'sessions'), [])
        self.assertEqual(os.listdir(persistent / 'run'), [])

    def test_a_box_removal_that_podman_did_not_confirm_is_reported(self):
        # fix round 1: Session.finish answers False when the removal was not confirmed; the result was dropped
        class Unconfirmed:
            id = 'a' * 32

            def __init__(self, base):
                self.base = base

            def finish(self):
                return False
        ctx = self.ctx(FakeBox())
        ctx.new_scratch = lambda: (setattr(ctx, 'session', Unconfirmed(self.tmp)), tempfile.mkdtemp(prefix='oc-dashboard-gen-', dir=str(self.tmp)))[1]
        code, out = self.run_gen_with(ctx)
        self.assertEqual(code, 0, out)
        self.assertIn('NOTICE Podman did not confirm the removal of the generator box', out)
        self.assertIsNone(ctx.session)
        self.assertNotIn('NOTICE', self.run_gen(FakeBox())[1])           # a confirmed (or absent) session prints nothing

    def run_gen_with(self, ctx):
        out = io.StringIO()
        return gen.run_generator(str(self.repo), ctx, out), out.getvalue()

    def test_a_refusal_of_the_read_back_is_not_a_pass(self):
        from tools.dashboard import box as box_mod
        ctx = self.ctx(None)
        out = io.StringIO()
        with mock.patch.object(gen, 'REPO_ROOT', self.repo), \
                mock.patch('tools.dashboard.box.run_box', side_effect=box_mod.BoxError('refused: the box Podman built differs', 1)):
            code = gen.main(['run', '--repo', str(self.repo)], stdout=out, context=ctx)
        self.assertEqual(code, 2)
        self.assertIn('CANNOT-CHECK BoxError', out.getvalue())
        self.assertFalse((self.repo / 'apps').exists())

    def test_no_podman_is_exit_two_never_a_pass(self):
        out = io.StringIO()
        ctx = self.ctx(None)
        for status in (127, 124):
            with mock.patch.object(gen, 'REPO_ROOT', self.repo), \
                    mock.patch('tools.dashboard.box.run_box', return_value=(status, b'', b'no podman')):
                code = gen.main(['run', '--repo', str(self.repo)], stdout=out, context=ctx)
            self.assertEqual(code, 2)
        self.assertIn('CANNOT-CHECK', out.getvalue())
        self.assertFalse((self.repo / 'apps').exists())

    def test_the_command_line_refuses_the_sandbox_directory(self):
        out = io.StringIO()
        with mock.patch('tools.dashboard.box.sandbox_roots', return_value=[str(self.tmp)]):
            code = gen.main(['run', '--repo', str(self.repo)], stdout=out, context=self.ctx(FakeBox()))
        self.assertEqual(code, 2)
        self.assertIn('sandbox', out.getvalue())


class RunCheckoutAdmission(Env):
    def test_default_and_equivalent_selectors_publish_at_the_independent_checkout(self):
        nested = self.tmp / 'nested'
        nested.mkdir()
        decoy = self.tmp / 'decoy'
        decoy.mkdir()
        parent_alias = decoy / 'parent-alias'
        parent_alias.symlink_to(self.tmp, target_is_directory=True)
        nested_alias = decoy / 'nested-alias'
        nested_alias.symlink_to(nested, target_is_directory=True)
        spellings = (
            None,
            str(self.repo),
            os.path.relpath(self.repo),
            str(self.repo) + '/',
            str(self.repo) + '/.',
            str(parent_alias / self.repo.name),
            str(pathlib.Path(os.path.relpath(nested_alias)) / '..' / self.repo.name),
        )
        ctx = self.ctx(FakeBox())
        for spelling in spellings:
            argv = ['run'] if spelling is None else ['run', '--repo', spelling]
            with self.subTest(spelling=spelling), mock.patch.object(gen, 'REPO_ROOT', self.repo), \
                    mock.patch.object(gen, 'default_context', return_value=ctx), \
                    mock.patch.object(gen, 'run_generator', return_value=0) as run:
                out = io.StringIO()
                self.assertEqual(gen.main(argv, stdout=out), 0, out.getvalue())
                run.assert_called_once_with(str(self.repo), ctx, out, False)

    def test_alternative_checkout_or_final_link_refuses_even_with_injected_context(self):
        other = self.tmp / 'other-checkout'
        other.mkdir()
        link = self.tmp / 'checkout-link'
        link.symlink_to(self.repo, target_is_directory=True)
        ctx = self.ctx(FakeBox())
        absent = self.tmp / 'missing-checkout'
        leaf = self.tmp / 'ordinary-file'
        leaf.touch()
        for spelling in ('', 'invalid\0path', str(absent), str(leaf / 'absent'), str(other), str(link),
                         str(link) + '/', str(link) + '/.'):
            for context in (None, ctx):
                with self.subTest(spelling=spelling, injected=context is not None), \
                        mock.patch.object(gen, 'REPO_ROOT', self.repo), \
                        mock.patch.object(gen, 'default_context') as default_context, \
                        mock.patch.object(gen, 'run_generator', return_value=0) as run:
                    out = io.StringIO()
                    self.assertEqual(gen.main(['run', '--repo', spelling], stdout=out, context=context), 1, out.getvalue())
                    self.assertIn("run the reviewed script from that checkout", out.getvalue())
                    default_context.assert_not_called()
                    run.assert_not_called()
        self.assertEqual(list(self.repo.iterdir()), [])
        self.assertEqual(list(other.iterdir()), [])

    def test_readback_failure_at_the_independent_root_is_cannot_check(self):
        parent_alias = self.tmp / 'same-parent'
        parent_alias.symlink_to(self.tmp, target_is_directory=True)
        alternate = str(parent_alias / self.repo.name)
        real_lstat = pathlib.Path.lstat

        def refuse_expected_root(path):
            if path == self.repo:
                raise OSError('could not read publication root identity')
            return real_lstat(path)

        with mock.patch.object(gen, 'REPO_ROOT', self.repo), \
                mock.patch.object(pathlib.Path, 'lstat', autospec=True, side_effect=refuse_expected_root), \
                mock.patch.object(gen, 'default_context') as default_context, \
                mock.patch.object(gen, 'run_generator', return_value=0) as run:
            out = io.StringIO()
            self.assertEqual(gen.main(['run', '--repo', alternate], stdout=out), 2, out.getvalue())
        self.assertIn('CANNOT-CHECK OSError: could not read publication root identity', out.getvalue())
        default_context.assert_not_called()
        run.assert_not_called()

    def test_run_help_explains_how_to_select_a_different_checkout(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as stopped:
            gen.main(['run', '--help'])
        self.assertEqual(stopped.exception.code, 0)
        self.assertIn("run the reviewed script from that checkout", ' '.join(out.getvalue().split()))

    def test_unsafe_fixed_components_are_refused_before_context_or_app_classification(self):
        for component in ('apps', 'dashboard'):
            for state in ('file', 'linked-preseed', 'linked-records'):
                with self.subTest(component=component, state=state):
                    root = self.tmp / (component + '-' + state)
                    root.mkdir()
                    app = root / gen.TARGET
                    if component == 'dashboard':
                        app.parent.mkdir()
                    entry = app.parent if component == 'apps' else app
                    if state == 'file':
                        entry.touch()
                    else:
                        target = self.tmp / (root.name + '-linked')
                        linked_app = target / 'dashboard' if component == 'apps' else target
                        linked_app.mkdir(parents=True)
                        if state == 'linked-records':
                            (linked_app / gen.GENERATOR_MANIFEST).touch()
                        entry.symlink_to(target, target_is_directory=True)
                    with mock.patch.object(gen, 'REPO_ROOT', root), \
                            mock.patch.object(gen, 'default_context') as default_context, \
                            mock.patch.object(gen, 'run_generator', return_value=0) as run:
                        out = io.StringIO()
                        self.assertEqual(gen.main(['run'], stdout=out), 1, out.getvalue())
                        self.assertIn(ascii(str(entry)), out.getvalue())
                        default_context.assert_not_called()
                        run.assert_not_called()
                    ctx = self.ctx(FakeBox())
                    root_path = str(root)
                    out = io.StringIO()
                    with mock.patch.object(os.path, 'lexists') as classify:
                        with self.assertRaisesRegex(gen.GenError, 'publication path is a link or not a directory'):
                            gen.run_generator(root_path, ctx, out)
                        classify.assert_not_called()


class LaterRuns(Env):
    def first(self):
        self.assertEqual(self.run_gen(FakeBox())[0], 0)

    def test_an_identical_regeneration_passes_without_writing(self):
        self.first()
        before = {p: p.stat().st_mtime_ns for p in (self.repo / 'apps' / 'dashboard').rglob('*') if p.is_file()}
        box = FakeBox()
        code, out = self.run_gen(box)
        self.assertEqual((code, len(box.specs)), (0, 1), out)
        self.assertEqual(before, {p: p.stat().st_mtime_ns for p in (self.repo / 'apps' / 'dashboard').rglob('*') if p.is_file()})

    def test_every_difference_is_reported_and_nothing_is_normalised(self):
        self.first()
        files = tree_files({'README.md': b'changed\n', 'src/app.html': b'changed too\n'})
        code, out = self.run_gen(FakeBox(files=files))
        self.assertEqual(code, 1)
        for needle in ("differs: 'README.md'", "differs: 'src/app.html'"):
            self.assertIn(needle, out)
        self.assertNotIn("'package.json'", out)

    def test_a_committed_manifest_that_lost_or_gained_a_path_is_reported(self):
        self.first()
        manifest = self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest'
        lines = manifest.read_text().splitlines()
        kept = [l for l in lines if not l.endswith('\tstatic/robots.txt')]
        kept.insert(len(kept), '%s\t1\t644\tzzz.txt' % ('a' * 64))
        manifest.write_text('\n'.join(kept) + '\n')
        code, out = self.run_gen(FakeBox())
        self.assertEqual(code, 1)
        self.assertIn("only generated: 'static/robots.txt'", out)
        self.assertIn("only in the manifest: 'zzz.txt'", out)

    def test_a_mode_difference_is_reported(self):
        self.first()
        files = tree_files()

        def call(spec):
            result = FakeBox(files=files)(spec)
            work = [m for m in spec.mounts if m.dst == '/work'][0].src
            os.chmod(os.path.join(work, 'apps', 'dashboard', '.npmrc'), 0o755)
            return result
        code, out = self.run_gen(call)
        self.assertEqual(code, 1)
        self.assertIn("differs: '.npmrc'", out)

    def test_a_header_difference_is_reported(self):
        self.first()
        manifest = self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest'
        text = manifest.read_text().replace('# umask 022', '# umask 077')
        manifest.write_text(text)
        code, out = self.run_gen(FakeBox())
        self.assertEqual(code, 1)
        self.assertIn('header line 5', out)

    def test_a_manifest_that_does_not_parse_is_refused(self):
        self.first()
        (self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest').write_text('garbage\n')
        with self.assertRaises(gen.GenError):
            self.run_gen(FakeBox())


GIT_ENV = {'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
           'GIT_AUTHOR_NAME': 'T', 'GIT_AUTHOR_EMAIL': 't@example.invalid', 'GIT_COMMITTER_NAME': 'T',
           'GIT_COMMITTER_EMAIL': 't@example.invalid', 'LC_ALL': 'C'}


class CommitCheck(unittest.TestCase):
    def setUp(self):
        self.repo = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, self.repo, True)
        self.git('init', '-q', '-b', 'main')
        self.files = tree_files()
        self.write_tree(self.files)
        self.entries = [(p, hashlib.sha256(d).hexdigest(), len(d), '644') for p, d in sorted(self.files.items(), key=lambda kv: kv[0].encode())]
        self.manifest = gen.render_manifest(gen.header_lines('26.13.1'), self.entries)
        (self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest').write_text(self.manifest)
        (self.repo / 'apps' / 'dashboard' / 'GENERATOR.md').write_text(gen.generator_md('26.13.1'))

    def git(self, *args):
        return box.run_git_writer(self.repo, args)

    def write_tree(self, files):
        for rel, data in files.items():
            path = self.repo / 'apps' / 'dashboard' / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def check(self, rev=None):
        return gen.commit_check(str(self.repo), rev)

    def test_the_exact_commit_passes_and_the_records_may_be_tracked(self):
        self.git('add', '-f', '--', 'apps/dashboard')
        self.assertEqual(self.check(), [])
        self.git('commit', '-q', '-m', 'x')
        self.assertEqual(self.check('HEAD'), [])

    def test_commit_checks_a_dangling_marker_without_opening_the_publication_root(self):
        self.git('add', '-f', '--', 'apps/dashboard')
        self.git('commit', '-q', '-m', 'x')
        marker = self.repo / gen.PUBLICATION_MARKER
        marker.symlink_to(self.repo / 'absent')
        self.repo.chmod(0o500)
        try:
            with mock.patch.object(gen, '_marker_parent', side_effect=AssertionError('write root opened')):
                self.assertEqual(self.check('HEAD'), ['generator publication is incomplete in the working tree'])
        finally:
            self.repo.chmod(0o700)
        marker.unlink()
        with mock.patch.object(gen, '_marker_parent', side_effect=AssertionError('write root opened')):
            self.assertEqual(self.check('HEAD'), [])

    def test_commit_marker_probe_preserves_root_mode_check_and_lookup_errors(self):
        self.repo.chmod(0o720)
        try:
            with self.assertRaisesRegex(gen.GenError, 'publication root is not owned and private'):
                self.check()
        finally:
            self.repo.chmod(0o700)
        failure = PermissionError('marker path inaccessible')
        real_lstat = pathlib.Path.lstat

        def refuse_marker(path):
            if path.name == gen.PUBLICATION_MARKER:
                raise failure
            return real_lstat(path)

        with mock.patch.object(pathlib.Path, 'lstat', autospec=True, side_effect=refuse_marker):
            with self.assertRaises(PermissionError) as caught:
                self.check()
        self.assertIs(caught.exception, failure)

    def test_commit_marker_probe_still_requires_read_access_to_the_root(self):
        real_access = os.access

        def refuse_read(path, mode, *args, **kwargs):
            if path == self.repo and mode == os.R_OK:
                return False
            return real_access(path, mode, *args, **kwargs)

        with mock.patch.object(os, 'access', side_effect=refuse_read):
            with self.assertRaises(PermissionError):
                self.check()

    def test_an_untracked_manifest_path_fails(self):
        self.git('add', '-f', '--', 'apps/dashboard')
        self.git('rm', '-q', '--cached', 'apps/dashboard/README.md')
        problems = self.check()
        self.assertTrue(any('not tracked' in p and 'README.md' in p for p in problems), problems)
        self.assertTrue(any('untracked or ignored manifest path' in p for p in problems), problems)

    def test_an_ignored_manifest_path_fails_the_way_a_global_excludes_file_would_cause(self):
        # a global excludes file may ignore CLAUDE.md: a plain `git add` leaves .claude/CLAUDE.md out
        (self.repo / '.git' / 'info').mkdir(exist_ok=True)
        (self.repo / '.git' / 'info' / 'exclude').write_text('CLAUDE.md\n')
        self.git('add', '--', 'apps/dashboard')
        problems = self.check()
        self.assertTrue(any('.claude/CLAUDE.md' in p and 'not tracked' in p for p in problems), problems)
        self.assertTrue(any(p.startswith('untracked or ignored manifest path') for p in problems), problems)
        self.git('add', '-f', '--', 'apps/dashboard')
        self.assertEqual(self.check(), [])

    def test_content_mode_and_extra_files_fail(self):
        (self.repo / 'apps' / 'dashboard' / 'README.md').write_bytes(b'changed\n')
        (self.repo / 'apps' / 'dashboard' / 'extra.txt').write_bytes(b'x')
        os.chmod(self.repo / 'apps' / 'dashboard' / 'package.json', 0o755)
        self.git('add', '-f', '--', 'apps/dashboard')
        text = '\n'.join(self.check())
        for needle in ('content differs: \'README.md\'', "tracked path outside the manifest: 'extra.txt'", "mode differs: 'package.json'"):
            self.assertIn(needle, text)

    def test_a_commit_that_lacks_a_manifest_path_fails(self):
        self.git('add', '-f', '--', 'apps/dashboard')
        self.git('rm', '-q', '--cached', 'apps/dashboard/README.md')
        self.git('commit', '-q', '-m', 'x')
        self.assertTrue(any('not in the commit' in p for p in self.check('HEAD')))

    def test_git_that_cannot_run_is_exit_two_not_a_pass(self):
        with self.assertRaises(gen.CannotCheck):
            gen.commit_check(str(self.repo / 'nowhere'))

    def test_a_forged_staged_manifest_is_judged_not_the_working_tree_copy(self):
        # review P2-4: the index holds a manifest that lists the hash of an edited file, the working tree holds the true one
        edited = self.files['vite.config.ts'] + b'// a departure with no register row\n'
        forged = [(p, hashlib.sha256(edited).hexdigest() if p == 'vite.config.ts' else sha, len(edited) if p == 'vite.config.ts' else n, m)
                  for p, sha, n, m in self.entries]
        manifest_path = self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest'
        manifest_path.write_text(gen.render_manifest(gen.header_lines('26.13.1'), forged))
        self.git('add', '-f', '--', 'apps/dashboard')
        manifest_path.write_text(self.manifest)                       # the true manifest is put back in the working tree
        problems = self.check()
        text = '\n'.join(problems)
        self.assertIn('differs from the working-tree copy', text)
        self.assertIn("content differs: 'vite.config.ts'", text)      # the staged blob is not what the staged manifest lists
        # a manifest that only the working tree has is not a staged one
        self.git('rm', '-q', '-f', '--cached', 'apps/dashboard/GENERATOR.manifest')
        self.assertEqual(self.check(), ['GENERATOR.manifest is not staged'])

    def test_a_staged_manifest_with_other_header_lines_is_refused(self):
        other = self.manifest.replace('# umask 022', '# umask 077')
        (self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest').write_text(other)
        self.git('add', '-f', '--', 'apps/dashboard')
        self.assertIn('the manifest headers are not the ones the generator writes', self.check())

    def test_generator_md_must_be_the_record_the_generator_writes(self):
        (self.repo / 'apps' / 'dashboard' / 'GENERATOR.md').write_text(gen.generator_md('26.13.1'))
        self.git('add', '-f', '--', 'apps/dashboard')
        self.assertEqual(self.check(), [])
        (self.repo / 'apps' / 'dashboard' / 'GENERATOR.md').write_text(gen.generator_md('26.13.1') + 'a forged line\n')
        self.git('add', '-f', '--', 'apps/dashboard')
        self.assertIn('GENERATOR.md is not the record the generator writes', self.check())

    def test_the_index_is_read_even_when_the_working_tree_file_is_edited_after_staging(self):
        self.git('add', '-f', '--', 'apps/dashboard')
        (self.repo / 'apps' / 'dashboard' / 'README.md').write_bytes(b'edited after staging\n')
        self.assertEqual(self.check(), [])                            # the staged blob is what is judged

    def test_a_repo_given_in_an_unnormalised_form_is_recorded_and_checked(self):
        # fix round 1: git runs only in a normalised absolute repository; --repo is normalised and recorded with box.git_subject
        self.git('add', '-f', '--', 'apps/dashboard')
        for odd in (str(self.repo.parent / '.' / self.repo.name) + '/', str(self.repo) + '//', str(self.repo.parent) + '/../' + self.repo.parent.name + '/' + self.repo.name):
            out = io.StringIO()
            self.assertEqual(gen.main(['commit-check', '--repo', odd], stdout=out), 0, (odd, out.getvalue()))
            self.assertIn('OK the generator output is committed exactly', out.getvalue())

    def stage_manifest(self, entries, headers=None):
        """Replace the manifest by one listing `entries` (same tuples as self.entries) and stage everything."""
        text = gen.render_manifest(headers or gen.header_lines('26.13.1'), entries)
        (self.repo / 'apps' / 'dashboard' / 'GENERATOR.manifest').write_text(text)
        self.git('add', '-f', '--', 'apps/dashboard')
        return text

    def both_modes(self):
        """Problems of the index and, after committing, of the commit: the manifest rules hold for both."""
        index = self.check()
        self.git('commit', '-q', '-m', 'x')
        return index, self.check('HEAD')

    def test_a_manifest_that_lists_a_glob_is_refused_in_both_modes(self):
        # re-review 1 P3-1: `src/lib/*` is not a tracked path, but `ls-files --error-unmatch` matched it as a pathspec in index mode
        entries = [e for e in self.entries if not e[0].startswith('src/lib/')]
        entries.append(('src/lib/*', hashlib.sha256(b'x').hexdigest(), 1, '644'))
        self.stage_manifest(sorted(entries, key=lambda e: e[0].encode()))
        for problems in self.both_modes():
            text = '\n'.join(problems)
            self.assertIn("manifest lists a path the generator does not write: 'src/lib/*'", text)
            self.assertIn("manifest lacks a generated path: 'src/lib/index.ts'", text)
            self.assertIn("'src/lib/*'", '\n'.join(p for p in problems if 'not tracked' in p or 'not in the commit' in p))

    def test_an_empty_manifest_is_refused_in_both_modes(self):
        self.stage_manifest([])
        for problems in self.both_modes():
            self.assertEqual(sum('lacks a generated path' in p for p in problems), len(gen.EXPECTED_PATHS), problems)
            self.assertTrue(any(p.startswith('tracked path outside the manifest') for p in problems), problems)

    def test_a_manifest_with_a_swapped_path_is_refused_in_both_modes(self):
        # README.md dropped from the manifest, a hand-written hook listed in its place (tracked, hash and mode right)
        hook = b'export const handle = () => {};\n'
        (self.repo / 'apps' / 'dashboard' / 'src').mkdir(exist_ok=True)
        (self.repo / 'apps' / 'dashboard' / 'src' / 'hooks.server.ts').write_bytes(hook)
        entries = [e for e in self.entries if e[0] != 'README.md'] + [('src/hooks.server.ts', hashlib.sha256(hook).hexdigest(), len(hook), '644')]
        self.stage_manifest(sorted(entries, key=lambda e: e[0].encode()))
        for problems in self.both_modes():
            text = '\n'.join(problems)
            self.assertIn("manifest lacks a generated path: 'README.md'", text)
            self.assertIn("manifest lists a path the generator does not write: 'src/hooks.server.ts'", text)

    def test_a_manifest_that_lists_one_path_twice_is_refused(self):
        self.assertTrue(any('twice' in p for p in gen.manifest_path_problems(list(gen.EXPECTED_PATHS) + ['README.md'])))

    def test_generator_md_must_be_tracked_in_both_modes(self):
        self.git('add', '-f', '--', 'apps/dashboard')
        self.git('rm', '-q', '--cached', 'apps/dashboard/GENERATOR.md')
        self.assertEqual(self.check(), ['GENERATOR.md is not staged'])
        self.git('add', '-f', '--', 'apps/dashboard')
        self.git('commit', '-q', '-m', 'with the record')
        self.git('rm', '-q', '--cached', 'apps/dashboard/GENERATOR.md')
        self.git('commit', '-q', '-m', 'without the record')
        self.assertEqual(self.check('HEAD'), ['GENERATOR.md is not in the commit'])

    def test_the_public_validator_accepts_exactly_the_generators_manifest(self):
        self.assertEqual(gen.manifest_problems(self.manifest), [])
        self.assertEqual(gen.manifest_path_problems(gen.EXPECTED_PATHS), [])
        # the node line may name another version (it is not compared with the pin); every other departure is a problem, never an exception
        self.assertEqual(gen.manifest_problems(gen.render_manifest(gen.header_lines('26.14.0'), self.entries)), [])
        self.assertTrue(gen.manifest_problems(gen.render_manifest(gen.header_lines('26.13.1'), self.entries[:-1])))
        self.assertTrue(gen.manifest_problems(gen.render_manifest(gen.header_lines('26.13.1'), [])))
        self.assertTrue(gen.manifest_problems(gen.render_manifest(gen.header_lines('26.13.1')[1:], self.entries)))
        for bad in (self.manifest[:-1], self.manifest + '\n', self.manifest.replace('\n', '\r\n'), '', '\n'):
            problems = gen.manifest_problems(bad)
            self.assertTrue(problems and problems[0].startswith('the manifest does not parse'), (bad[:20], problems))
        swapped = [(('src/hooks.server.ts' if e[0] == 'README.md' else e[0]),) + e[1:] for e in self.entries]
        self.assertEqual(len(gen.manifest_problems(gen.render_manifest(gen.header_lines('26.13.1'), swapped))), 2)

    def stage_as(self, rel, mode, content=None):
        """Stage apps/dashboard/<rel> with the given git mode through the index alone (the blob is the file's, or `content`'s)."""
        path = self.repo / 'apps' / 'dashboard' / rel
        if content is not None:
            path.write_bytes(content)
        self.git('add', '-f', '--', 'apps/dashboard')
        oid = self.git('hash-object', '-w', '--', 'apps/dashboard/' + rel).stdout.decode().strip()
        self.git('update-index', '--cacheinfo', '%s,%s,apps/dashboard/%s' % (mode, oid, rel))

    def test_a_record_file_staged_as_a_link_or_as_an_executable_is_refused_in_both_modes(self):
        # re-review 2 P3-2: a symlink whose blob is the exact text has the right content and checks out as a link (a manifest of about 4 KiB may
        # not check out at all); the record files are 100644 in the index and in the commit
        deviations = b'# Deviations\n'
        cases = (('GENERATOR.md', '120000'), ('GENERATOR.manifest', '120000'), ('GENERATOR.md', '100755'), ('GENERATOR.manifest', '100755'),
                 ('DEVIATIONS.md', '120000'), ('DEVIATIONS.md', '100755'))
        for rel, mode in cases:
            with self.subTest(rel=rel, mode=mode):
                self.stage_as(rel, mode, deviations if rel == 'DEVIATIONS.md' else None)
                problems = self.check()
                self.assertEqual(len([p for p in problems if 'mode differs' in p and rel in p and mode in p]), 1, problems)
                self.git('commit', '-q', '-m', 'x')
                self.assertTrue([p for p in self.check('HEAD') if 'mode differs' in p and rel in p and mode in p], rel)
                # the same files as plain files pass in both modes again
                self.stage_as(rel, '100644')
                self.assertEqual(self.check(), [])
                self.git('commit', '-q', '-m', 'plain')
                self.assertEqual(self.check('HEAD'), [])

    def test_a_record_file_or_manifest_path_staged_as_a_gitlink_is_a_mode_fail_in_both_modes(self):
        # re-review 3 W01 and note: a gitlink (160000) is not a blob. The mode is reported as the FAIL it is, whether it names a blob or a
        # commit (a commit has no blob to read: that used to be a git failure, exit 2, with no mode finding)
        deviations = b'# Deviations\n'
        self.stage_as('DEVIATIONS.md', '100644', deviations)
        self.git('add', '-f', '--', 'apps/dashboard')
        self.git('commit', '-q', '-m', 'plain')
        commit = self.git('rev-parse', 'HEAD').stdout.decode().strip()
        for rel in ('GENERATOR.manifest', 'GENERATOR.md', 'DEVIATIONS.md', 'README.md'):
            for target in ('blob', 'commit'):
                with self.subTest(rel=rel, target=target):
                    self.git('add', '-f', '--', 'apps/dashboard')
                    oid = commit if target == 'commit' else self.git('hash-object', '-w', '--', 'apps/dashboard/' + rel).stdout.decode().strip()
                    self.git('update-index', '--cacheinfo', '160000,%s,apps/dashboard/%s' % (oid, rel))
                    for rev in (None, 'commit'):
                        if rev is not None:
                            self.git('commit', '-q', '-m', 'link')
                            rev = 'HEAD'
                        problems = self.check(rev)
                        mode = [p for p in problems if p.startswith('mode differs') and rel in p and '160000' in p]
                        self.assertEqual(len(mode), 1, problems)
                        if rel in gen.RECORD_FILES:
                            self.assertIn('a record file is 100644', mode[0])
                    # the plain file passes again
                    self.stage_as(rel, '100644')
                    self.assertEqual(self.check(), [])
                    self.git('commit', '-q', '-m', 'plain')

    def test_a_repo_that_is_a_link_is_refused_as_the_guard_refuses_it(self):
        # re-review 1 P3-2: --repo is normalised with os.path.abspath, not resolved, so a link to a repository is a link (gate.py does the same)
        self.git('add', '-f', '--', 'apps/dashboard')
        link = self.repo.parent / (self.repo.name + '-link')
        os.symlink(self.repo, link)
        self.addCleanup(os.unlink, link)
        out = io.StringIO()
        self.assertEqual(gen.main(['commit-check', '--repo', str(link)], stdout=out), 2, out.getvalue())
        self.assertIn('CANNOT-CHECK', out.getvalue())
        self.assertNotIn('OK', out.getvalue())
        out = io.StringIO()
        self.assertEqual(gen.main(['commit-check', '--repo', str(self.repo)], stdout=out), 0, out.getvalue())

    def test_the_command_line_checks_the_index(self):
        self.git('add', '-f', '--', 'apps/dashboard')
        out = io.StringIO()
        self.assertEqual(gen.main(['commit-check', '--repo', str(self.repo)], stdout=out), 0, out.getvalue())
        self.git('rm', '-q', '--cached', 'apps/dashboard/README.md')
        out = io.StringIO()
        self.assertEqual(gen.main(['commit-check', '--repo', str(self.repo)], stdout=out), 1)
        self.assertIn('FAIL commit-check', out.getvalue())


def valid_manifest_text(node='26.13.1'):
    files = tree_files()
    entries = [(p, hashlib.sha256(d).hexdigest(), len(d), '644') for p, d in sorted(files.items(), key=lambda kv: kv[0].encode())]
    return gen.render_manifest(gen.header_lines(node), entries), entries


class ManifestValidatorVariants(unittest.TestCase):
    """Re-review 2 P3-1: manifest paths are compared as exact strings. A look-alike of an Appendix B path is a different path (the
    mutants that strip, normalise or case-fold the paths before comparing them must fail these)."""

    VARIANTS = {
        'case': ('README.md', 'readme.md'), 'fullwidth letter': ('README.md', chr(0xff32) + 'EADME.md'), 'cyrillic A': ('README.md', 'RE' + chr(0x410) + 'DME.md'),
        'combining mark': ('README.md', 'README.md' + chr(0x301)), 'dot slash': ('README.md', './README.md'), 'leading space': ('README.md', ' README.md'),
        'trailing space': ('README.md', 'README.md '), 'trailing tab': ('README.md', 'README.md\t'), 'nbsp': ('README.md', 'README.md' + chr(0xa0)),
        'line separator': ('README.md', 'README.md' + chr(0x2028)), 'vertical tab': ('README.md', 'README.md\x0b'), 'nul': ('README.md', 'README.md\x00'),
        'trailing slash': ('README.md', 'README.md/'), 'double slash': ('src/app.html', 'src//app.html'),
        'dot segment': ('src/app.html', 'src/./app.html'), 'parent segment': ('src/app.html', 'src/../src/app.html'),
        'backslash': ('src/app.html', 'src\\app.html'), 'trailing dot segment': ('src/app.html', 'src/app.html/.'),
    }

    def test_every_variant_is_a_path_the_generator_does_not_write(self):
        text, entries = valid_manifest_text()
        self.assertEqual(gen.manifest_problems(text), [])
        for label, (old, variant) in self.VARIANTS.items():
            with self.subTest(label):
                swapped = [((variant if e[0] == old else e[0]),) + e[1:] for e in entries]
                problems = gen.manifest_problems(gen.render_manifest(gen.header_lines('26.13.1'), swapped))
                self.assertIn('manifest lacks a generated path: %s' % ascii(old), problems)
                self.assertIn('manifest lists a path the generator does not write: %s' % ascii(variant), problems)
                self.assertEqual(len(problems), 2, problems)

    def test_the_path_set_function_compares_exact_strings(self):
        for label, (old, variant) in self.VARIANTS.items():
            with self.subTest(label):
                paths = [variant if p == old else p for p in gen.EXPECTED_PATHS]
                self.assertEqual(len(gen.manifest_path_problems(paths)), 2)
        self.assertEqual(gen.manifest_path_problems(list(gen.EXPECTED_PATHS)), [])


class ManifestValidatorNeverRaises(unittest.TestCase):
    """Re-review 2 P3-3: manifest_problems returns problems for any text, whatever it holds (a lone surrogate, control characters, a huge
    size, a value that is not text). A small generator builds the inputs from the real manifest, so the fuzz also reaches the path set."""

    WEIRD = [chr(0xdcff), chr(0xd800), chr(0xdfff), '\x00', '\x0b', '\x1b', '\x85', chr(0xa0), chr(0xfeff), chr(0x663), chr(0xff19), '\r', '\t', '\n', chr(0x2028),
             '/', '..', '*', '\\', chr(0xe9), 'e' + chr(0x301), chr(0x1f600), '9' * 5000, '0' * 70, '-1', '#', ' ']

    def corpus(self, count, seed):
        rng = random.Random(seed)
        text, _ = valid_manifest_text()
        lines = text[:-1].split('\n')
        for _ in range(count):
            kind = rng.randrange(5)
            if kind == 0:                       # a weird string inserted at a random place of the valid text
                i = rng.randrange(len(text) + 1)
                yield text[:i] + rng.choice(self.WEIRD) + text[i:]
            elif kind == 1:                     # a random number of lines, each possibly damaged
                picked = [rng.choice(lines) for _ in range(rng.randrange(0, 12))]
                picked = [l[:rng.randrange(len(l) + 1)] + rng.choice(self.WEIRD) + l[rng.randrange(len(l) + 1):] if rng.random() < 0.5 else l for l in picked]
                yield '\n'.join(picked) + rng.choice(['\n', '', '\n\n'])
            elif kind == 2:                     # an entry line whose path or size is weird
                sha = hashlib.sha256(b'x').hexdigest()
                size = rng.choice(['0', '1', '300', '9' * 20, '9' * 5000, '٣', '007'])
                path = ''.join(rng.choice(self.WEIRD + ['a', 'b', '/', '.']) for _ in range(rng.randrange(1, 6)))
                yield '\n'.join(lines[:6] + ['%s\t%s\t%s\t%s' % (sha, size, rng.choice(['644', '755', '600']), path)]) + '\n'
            elif kind == 3:                     # the valid text with random characters deleted or replaced
                chars = list(text)
                for _ in range(rng.randrange(1, 8)):
                    chars[rng.randrange(len(chars))] = rng.choice(self.WEIRD + [''])
                yield ''.join(chars)
            else:                               # a short random string
                yield ''.join(rng.choice(self.WEIRD + ['a', '\t', '\n', '#', '0']) for _ in range(rng.randrange(0, 30)))

    def test_no_text_makes_it_raise(self):
        refused = 0
        for text in self.corpus(4000, seed=20261130):
            problems = gen.manifest_problems(text)
            self.assertIsInstance(problems, list)
            self.assertTrue(all(isinstance(p, str) for p in problems))
            refused += bool(problems)
        self.assertGreater(refused, 3600, 'the generator should produce mostly bad manifests')

    def test_a_lone_surrogate_path_is_a_problem_not_an_exception(self):
        text, entries = valid_manifest_text()
        for bad in (chr(0xdcff), chr(0xd800), chr(0xdfff)):
            swapped = [((e[0] + bad if e[0] == 'README.md' else e[0]),) + e[1:] for e in entries]
            problems = gen.manifest_problems(gen.render_manifest(gen.header_lines('26.13.1'), swapped))
            self.assertIn('manifest lists a path the generator does not write: %s' % ascii('README.md' + bad), problems)
        # the sort check sees it too: an out-of-order surrogate path is reported by the parse
        first, second = text.split('\n')[6:8]
        self.assertTrue(gen.manifest_problems(text.replace(first + '\n' + second + '\n', second + '\n' + first + '\n')))

    def test_a_size_beyond_what_int_accepts_is_a_problem(self):
        text, entries = valid_manifest_text()
        huge = text.replace('\t%d\t644\tREADME.md' % len(b'content of README.md\n'), '\t' + '9' * 5000 + '\t644\tREADME.md')
        self.assertNotEqual(huge, text)
        problems = gen.manifest_problems(huge)
        self.assertTrue(problems and problems[0].startswith('the manifest does not parse'), problems)

    def test_a_value_that_is_not_text_is_a_problem(self):
        text, _ = valid_manifest_text()
        for bad in (None, text.encode(), 7, ['x'], {}):
            self.assertEqual(gen.manifest_problems(bad), ['the manifest is not text'])


class Records(unittest.TestCase):
    def test_generator_md_records_the_command_and_the_pins(self):
        text = gen.generator_md('26.13.1')
        for needle in ('/usr/bin/python3 -I -B tools/dashboard/generate.py run', gen.SV_SRI, gen.UTILS_SRI, gen.SV_TAG_COMMIT, 'Node 26.13.1',
                       gen.ARGV_TEXT):
            self.assertIn(needle, text)
        self.assertTrue(text.endswith('\n'))

    def test_the_register_skeleton_is_the_table_gate_py_reads(self):
        from tools.dashboard import gate
        text = gen.register_skeleton()
        rows, problems = gate.parse_deviations(text)
        self.assertEqual(problems, [])
        self.assertEqual(len(rows), len(gen.DEPARTURES))
        ids = [i for r in rows for i in r['ids']]
        self.assertEqual(len(ids), len(set(ids)), 'a repeated ID fails RG-DUPLICATE-ID')
        self.assertEqual({r['kind'] for r in rows}, {'add', 'edit', 'remove', 'note'})
        self.assertFalse(any(i == 'D18' for i in ids))              # D18 is PR 3's row
        for r in rows:
            if r['kind'] == 'note':
                self.assertEqual(r['file'], '-')

    def test_the_table_is_padded_the_way_prettier_writes_it(self):
        text = gen.render_table(('ID', 'File'), [('D1', 'a'), ('D22', 'longer file')])
        lines = text.splitlines()
        self.assertEqual({len(l) for l in lines}, {len(lines[0])})
        self.assertEqual(lines[1], '| --- | ----------- |')

    def test_the_skeleton_fills_committed_hashes_and_d8_ranges_from_an_app_directory(self):
        from tools.dashboard import gate
        with tempfile.TemporaryDirectory() as d:
            app = pathlib.Path(d)
            files = tree_files()
            for rel, data in files.items():
                (app / rel).parent.mkdir(parents=True, exist_ok=True)
                (app / rel).write_bytes(data)
            entries = [(p, hashlib.sha256(x).hexdigest(), len(x), '644') for p, x in sorted(files.items(), key=lambda kv: kv[0].encode())]
            (app / 'GENERATOR.manifest').write_text(gen.render_manifest(gen.header_lines('26.13.1'), entries))
            text = gen.register_skeleton(str(app))
            rows, problems = gate.parse_deviations(text)
            self.assertEqual(problems, [])
            by_id = {r['ids'][0]: r for r in rows}
            self.assertEqual(by_id['D1']['committed'], hashlib.sha256(files['vite.config.ts']).hexdigest())
            self.assertEqual(by_id['D3']['committed'], by_id['D1']['committed'])            # every row of a path holds its final hash
            self.assertEqual(by_id['D17']['committed'], '')
            self.assertEqual(by_id['D2']['committed'], '')                                  # the added file does not exist yet
            self.assertIn('vite: ^8.3.8', by_id['D8']['change'])
            self.assertIn('playwright: ^1.65.0', by_id['D8']['change'])
            # gate.py's own D8 reading accepts an in-range pin and refuses one outside
            pkg = {'devDependencies': {'vite': '8.4.0', 'playwright': '1.65.1'}}
            rep = gate.Report()
            gate.check_d8(rows, pkg, rep, 'apps/dashboard/package.json')
            self.assertEqual(rep.findings, [])
            rep = gate.Report()
            gate.check_d8(rows, {'devDependencies': {'vite': '9.0.0', 'playwright': '1.65.1'}}, rep, 'x')
            self.assertEqual([f[0] for f in rep.findings], ['RG-D8'])

    def test_the_command_line_prints_the_records(self):
        out = io.StringIO()
        self.assertEqual(gen.main(['register'], stdout=out), 0)
        self.assertIn('| ID', out.getvalue())


class SourceProperties(unittest.TestCase):
    def test_nothing_runs_npm_or_starts_a_process_itself(self):
        source = (ROOT / 'tools/dashboard/generate.py').read_text()
        for word in ('import subprocess', 'os.system', 'os.popen', 'eval(', 'exec(', 'tools.ci', 'import tools'):
            self.assertNotIn(word, source)
        self.assertEqual(source.splitlines()[0], '#!/usr/bin/python3 -I -B')

    def test_the_sv_pin_is_readable_by_the_one_constant_reader(self):
        # fix round 1: svelte_docs and gate.py read SV_VERSION from this file with toolchain.read_constant, which refuses a module that
        # mentions getattr (and the other dynamic names) anywhere; the generator once did, and the pin read as None.
        import ast
        from tools.dashboard import toolchain
        source = (ROOT / 'tools/dashboard/generate.py').read_bytes()
        self.assertEqual(toolchain.read_constant(source, 'SV_VERSION', str), gen.SV_VERSION)
        tree = ast.parse(source)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertEqual(names & toolchain.DYNAMIC_NAMES, set())
        self.assertEqual(attrs & toolchain.DYNAMIC_ATTRIBUTES, set())

    def test_the_launcher_environment_is_the_one_the_step_table_fixes(self):
        self.assertEqual(gen.Context('/n', 'a' * 64, '26.13.1').expected_env(), dict(box.STEPS['generate'].env))

    def test_only_the_registry_host_is_named_for_fetching(self):
        import re
        source = (ROOT / 'tools/dashboard/generate.py').read_text()
        hosts = set(re.findall(r'https?://([A-Za-z0-9.-]+)', source))
        self.assertEqual(hosts, {'registry.npmjs.org'})


if __name__ == '__main__':
    unittest.main()
