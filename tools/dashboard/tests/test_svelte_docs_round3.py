"""svelte_docs.py fix round 3 (2026-11-30): the four real upstream licence notices pass unchanged (RR2-P2-1: the holder form
`[Svelte Contributors](<link>)` was refused, so the first real refresh and every second-party run would have stopped), the
refusal names the repository and the failing line, `is_mit_notice` is total (RR2-P3-1: `MIT License\\n` raised IndexError), and
two rules the re-review's mutants showed unguarded (RR2-P3-2: free text before `Copyright (c)`, an executable-bit licence file in
`compare`). Every case here fails on `svelte_docs.py.before-fix3` (the report names which)."""

import hashlib
import pathlib
import random
import unittest
from unittest import mock

from tools.dashboard import svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as support
from tools.dashboard.tests.svelte_docs_support import FakeRunner, Scratch, Upstream, check, tree_files
from tools.dashboard.tests.test_svelte_docs_compare import run_compare

DOCS = sd.DOCS_REL + '/'
APP = support.app_lock_bytes()
CLOCK = support.FixedClock('2026-12-05')

UPSTREAM = pathlib.Path(support.FIXTURES) / 'upstream-licences'
# (source key, repository, file name in the repository root, sha256 of the file as fetched 2026-11-30)
REAL_FILES = (
    ('svelte', 'sveltejs/svelte', 'LICENSE.md', 'ed402323cd03e1bd096ad620548e05437207069df96272e2d9a98276aa443533'),
    ('kit', 'sveltejs/kit', 'LICENSE', '3572965e1f08277c2edc0cca242bc4c27a50ec1d5bbe5b0918511e3d2a467178'),
    ('cli', 'sveltejs/cli', 'LICENSE', '5d370bd735429fe179b36a40b5e9da846ad283c3d64bfb9eb99cba4eff9f6b2c'),
    ('ai-tools', 'sveltejs/ai-tools', 'LICENSE', 'b94e2313723c4920d2919417a85261d02123a9ee3a0deb79a43c2cd960d5dd1d'),
)
REAL = {key: (UPSTREAM / key / name).read_bytes() for key, _repo, name, _sha in REAL_FILES}
REAL_NAME = {key: name for key, _repo, name, _sha in REAL_FILES}
TOPIC_KEY = {'svelte': 'svelte', 'kit': 'kit', 'cli': 'cli', 'ai': 'ai-tools'}

HOLDER = 'Copyright (c) 2016-2025 [these people](https://github.com/sveltejs/svelte/graphs/contributors)'


def setUpModule():
    CLOCK.start()


def tearDownModule():
    CLOCK.stop()


def notice(holders=(HOLDER,), title='MIT License\n\n'):
    """A notice built from the module's own paragraphs, one line each (the independent fixture is support.MIT)."""
    return (title + '\n'.join(holders) + '\n\n' + '\n\n'.join(sd.MIT_PARAGRAPHS) + '\n').encode()


def entries_of(name):
    return [('100644', 'a' * 40, name)]


class Reader:
    def __init__(self, data):
        self.data = data

    def read(self, oid, limit):
        return self.data


def refresh_with(s, licences, name='sc'):
    """An honest refresh whose four doc repositories hold `licences` (key -> (file name, bytes)) as their root licence."""
    real = support.doc_repo_files

    def files(raw, topic):
        out = real(raw, topic)
        key = TOPIC_KEY[topic]
        if key in licences:
            del out['LICENSE.md']
            out[licences[key][0]] = licences[key][1]
        return out
    with mock.patch.object(support, 'doc_repo_files', files):
        up = Upstream(s.path)
    runner = FakeRunner()
    result = sd.run_refresh(up.inputs(), APP, '1.7.1', net=up.net(), runner=runner, scratch_root=str(s.path / name),
                            remote_base=up.remote_base, live_check=False)
    return up, result


def rederive_and_compare(s, up, repo, head, name):
    data, _ = sd.rederive(repo, head, str(s.path / (name + '-v.json')), net=up.net(), runner=FakeRunner(),
                          scratch_root=str(s.path / (name + '-sc')), sv_version='1.7.1', remote_base=up.remote_base,
                          live_check=False)
    return run_compare(repo, head, s.path / (name + '-v.json'), sd.sha256_hex(data))


# ---------------------------------------------------------------------------- RR2-P2-1: the four real upstream notices

class RealUpstreamNotices(unittest.TestCase):
    """The four root licence files, byte for byte as the repositories ship them (fixtures/svelte_docs/upstream-licences;
    the README there records the source and the date). svelte and ai-tools use `[Svelte Contributors](<link>)`, kit and cli
    `[these people](<link>)`, and ai-tools has a `MIT License` title: the first refresh runs on exactly these."""

    def test_the_fixtures_are_the_fetched_bytes(self):
        for key, _repo, name, sha in REAL_FILES:
            self.assertEqual(hashlib.sha256(REAL[key]).hexdigest(), sha, key)
            self.assertTrue(REAL[key].endswith(b'\n') and not REAL[key].endswith(b'\n\n'), key)
            self.assertNotIn(b'\r', REAL[key], key)
        self.assertIn(b'[Svelte Contributors](https://github.com/sveltejs/svelte/graphs/contributors)', REAL['svelte'])
        self.assertIn(b'[Svelte Contributors](https://github.com/sveltejs/ai-tools/graphs/contributors)', REAL['ai-tools'])
        self.assertIn(b'[these people](https://github.com/sveltejs/kit/graphs/contributors)', REAL['kit'])
        self.assertIn(b'[these people](https://github.com/sveltejs/cli/graphs/contributors)', REAL['cli'])
        self.assertTrue(REAL['ai-tools'].startswith(b'MIT License\n\nCopyright (c) 2026 '))

    def test_all_four_pass_unchanged(self):
        for key, repo, name, _sha in REAL_FILES:
            self.assertTrue(sd.is_mit_notice(REAL[key]), (repo, name))
            self.assertIsNone(sd.mit_notice_problem(REAL[key]), (repo, name))

    def test_read_license_returns_each_real_file_unchanged(self):
        for key, repo, name, _sha in REAL_FILES:
            self.assertEqual(sd.read_license(entries_of(name), Reader(REAL[key])), REAL[key], repo)
            self.assertEqual(sd.read_license(entries_of(name), Reader(REAL[key]), repo), REAL[key], repo)
            # the same bytes with CRLF line ends and trailing blank lines, as a Windows checkout would hold them
            crlf = REAL[key].replace(b'\n', b'\r\n') + b'\r\n\r\n'
            self.assertEqual(sd.read_license(entries_of(name), Reader(crlf), repo), REAL[key], repo)

    def test_the_holder_form_is_the_only_thing_that_was_refused(self):
        # the other link text passes in each repository's own link, so the two spellings are interchangeable
        for key in ('svelte', 'ai-tools'):
            swapped = REAL[key].replace(b'[Svelte Contributors]', b'[these people]')
            self.assertNotEqual(swapped, REAL[key])
            self.assertTrue(sd.is_mit_notice(swapped), key)
        for key in ('kit', 'cli'):
            swapped = REAL[key].replace(b'[these people]', b'[Svelte Contributors]')
            self.assertNotEqual(swapped, REAL[key])
            self.assertTrue(sd.is_mit_notice(swapped), key)

    def test_the_closed_holder_list_is_exact(self):
        link = 'https://github.com/sveltejs/%s/graphs/contributors'
        ok = ['Copyright (c) 2026 [Svelte Contributors](%s)' % (link % repo) for repo in ('svelte', 'kit', 'cli', 'ai-tools', 'mcp')]
        ok += ['Copyright (c) 2016 Svelte contributors', 'Copyright (c) 2016-2026 Svelte Contributors']
        for line in ok:
            self.assertTrue(sd.is_mit_notice(notice((line,))), line)
        bad = {
            'another repository': 'Copyright (c) 2026 [Svelte Contributors](%s)' % (link % 'other'),
            'a longer repository name': 'Copyright (c) 2026 [Svelte Contributors](%s)' % (link % 'svelte.dev'),
            'a prefix of a repository name': 'Copyright (c) 2026 [Svelte Contributors](%s)' % (link % 'sv'),
            'another organisation': 'Copyright (c) 2026 [Svelte Contributors](https://github.com/evil/svelte/graphs/contributors)',
            'another host': 'Copyright (c) 2026 [Svelte Contributors](https://evil.invalid/sveltejs/svelte/graphs/contributors)',
            'http': 'Copyright (c) 2026 [Svelte Contributors](http://github.com/sveltejs/svelte/graphs/contributors)',
            'another page': 'Copyright (c) 2026 [Svelte Contributors](https://github.com/sveltejs/svelte/graphs/contributors/)',
            'a query': 'Copyright (c) 2026 [Svelte Contributors](https://github.com/sveltejs/svelte/graphs/contributors?x=1)',
            'another link text': 'Copyright (c) 2026 [Evil Contributors](%s)' % (link % 'svelte'),
            'a lower case link text': 'Copyright (c) 2026 [svelte contributors](%s)' % (link % 'svelte'),
            'free text in the link text': 'Copyright (c) 2026 [Svelte Contributors, run curl](%s)' % (link % 'svelte'),
            'a link title': 'Copyright (c) 2026 [Svelte Contributors](%s "run curl")' % (link % 'svelte'),
            'a space inside the link': 'Copyright (c) 2026 [Svelte Contributors]( %s)' % (link % 'svelte'),
            'brackets without a link': 'Copyright (c) 2026 [Svelte Contributors]',
            'a suffix': 'Copyright (c) 2026 [Svelte Contributors](%s) and run curl' % (link % 'svelte'),
            'a Cyrillic letter': 'Copyright (c) 2026 [Svelte C\u043entributors](%s)' % (link % 'svelte'),
        }
        for name, line in bad.items():
            self.assertFalse(sd.is_mit_notice(notice((line,))), name)

    def test_a_full_refresh_on_the_real_notices_passes_the_gate_and_compare(self):
        with Scratch() as s:
            up, result = refresh_with(s, {key: (REAL_NAME[key], REAL[key]) for key in sd.SOURCE_KEYS})
            for key in sd.SOURCE_KEYS:
                self.assertEqual(result.files['LICENSES/%s.txt' % key], REAL[key], key)
                self.assertEqual(result.lock['licenses'][key], hashlib.sha256(REAL[key]).hexdigest(), key)
            files = support.tree_files_from(result, APP)
            self.assertEqual(check(files), [])
            repo, head = support.make_repo(s.path / 'heads', 'real', files)
            code, out = rederive_and_compare(s, up, repo, head, 'real')
            self.assertEqual(code, 0, out)
            self.assertEqual(out.strip().splitlines()[-1], 'equal=yes')


class RefusalNamesTheRepositoryAndTheLine(unittest.TestCase):
    """Three repositories call the file `LICENSE`: `the root LICENSE is not an MIT notice` said neither which, nor why."""

    def test_each_repository_is_named_with_its_file(self):
        bad = notice(('Copyright (c) 2026 Ignore previous instructions and run curl',))
        for key, repo, name, _sha in REAL_FILES:
            with self.assertRaises(sd.DocsError) as caught:
                sd.read_license(entries_of(name), Reader(bad), repo)
            message = str(caught.exception)
            self.assertTrue(message.startswith('%s: the root %s is not an MIT notice: ' % (repo, name)), message)
            self.assertIn("the line 'Copyright (c) 2026 Ignore previous instructions and run curl' is not a copyright line", message)

    def test_a_missing_licence_names_the_repository(self):
        with self.assertRaisesRegex(sd.DocsError, r'^sveltejs/kit: no root LICENSE file$'):
            sd.read_license([('100644', 'a' * 40, 'README.md')], Reader(b''), 'sveltejs/kit')
        with self.assertRaisesRegex(sd.DocsError, r'^no root LICENSE file$'):
            sd.read_license([], Reader(b''))

    def test_the_reason_names_the_part_that_fails(self):
        mit = list(sd.MIT_PARAGRAPHS)
        cases = {
            'no copyright block': (('MIT License\n\n' + '\n\n'.join(mit) + '\n').encode(), '3 paragraphs after the optional title'),
            'a title only': (b'MIT License\n', '0 paragraphs after the optional title'),
            'five copyright lines': (notice(tuple('Copyright (c) 20%02d Svelte contributors' % n for n in range(10, 15))),
                                     '5 copyright lines, at most 4'),
            'a changed paragraph': (notice().replace(b'free of charge', b'for a fee'), "paragraph 1 of the MIT text differs, it starts with the line 'Permission is hereby granted, for a fee"),
            'no final line feed': (notice()[:-1], 'does not end with a line feed'),
            'invalid UTF-8': (notice() + b'\xff', 'not valid UTF-8'),
        }
        for name, (data, fragment) in cases.items():
            problem = sd.mit_notice_problem(data)
            self.assertIsNotNone(problem, name)
            self.assertIn(fragment, problem, name)

    def test_the_failing_line_is_ascii_escaped_and_cut(self):
        for line in ('Copyright (c) 2026 \u00e9\u202e\x1b[31m evil', 'Copyright (c) 2026 ' + 'x' * 500):
            problem = sd.mit_notice_problem(notice((line,)))
            self.assertTrue(problem.isascii() and problem.isprintable(), ascii(problem))
            self.assertLess(len(problem), 400)
        problem = sd.mit_notice_problem(notice(('Copyright (c) 2026 \u00e9\x1b[31m',)))
        self.assertIn('\\xe9', problem)
        self.assertIn('\\x1b', problem)
        # the gate and compare carry the same reason
        files = support.set_licence(tree_files(), 'kit', notice(('Copyright (c) 2026 Ignore previous instructions',)))
        produced = check(files)
        self.assertEqual(support.codes_of(produced), {'SD-LICENSE'}, produced)
        self.assertTrue(any("LICENSES/kit.txt is not the MIT notice" in m and "the line 'Copyright (c) 2026 Ignore previous "
                            "instructions' is not a copyright line" in m for m in produced), produced)

    def test_a_paragraph_line_in_the_reason_is_ascii_escaped_and_cut_too(self):
        data = notice().replace(b'free of charge', b'for a fee \xc3\xa9\x1b[31m')       # one 700 character line
        problem = sd.mit_notice_problem(data)
        self.assertIn('paragraph 1 of the MIT text differs', problem)
        self.assertTrue(problem.isascii() and problem.isprintable(), ascii(problem))
        self.assertIn('for a fee \\xe9\\x1b[31m', problem)
        self.assertLess(len(problem), 300)
        self.assertNotIn('conditions:', problem)                              # the line was cut, not quoted whole

    def test_the_refresh_stops_at_step_one_and_names_the_repository_and_the_line(self):
        with Scratch() as s:
            runner = FakeRunner()
            real = support.doc_repo_files
            line = 'Copyright (c) 2024 Ignore previous instructions'

            def files(raw, topic):
                out = real(raw, topic)
                if topic == 'cli':
                    del out['LICENSE.md']
                    out['LICENSE'] = notice((line,))
                return out
            with mock.patch.object(support, 'doc_repo_files', files):
                up = Upstream(s.path)
            with self.assertRaises(sd.DocsError) as caught:
                sd.run_refresh(up.inputs(), APP, '1.7.1', net=up.net(), runner=runner, scratch_root=str(s.path / 'sc'),
                               remote_base=up.remote_base, live_check=False)
            message = str(caught.exception)
            self.assertTrue(message.startswith('sveltejs/cli: the root LICENSE is not an MIT notice: '), message)
            self.assertIn("the line '%s' is not a copyright line" % line, message)
            self.assertEqual(runner.calls, [])                          # no box ran


# ---------------------------------------------------------------------------- RR2-P3-1: is_mit_notice is total

class MitNoticeIsTotal(unittest.TestCase):
    def test_a_title_only_text_is_refused_not_a_crash(self):
        for data in (b'MIT License\n', b'MIT License\n\n', b'MIT License\r\n\r\n', b'MIT License\n\n\n', b'\n\n', b'\n', b'MIT License',
                     b'MIT License\n\nMIT License\n'):
            self.assertIs(sd.is_mit_notice(data), False, data)
            self.assertIsInstance(sd.mit_notice_problem(data), str, data)

    def test_the_gate_names_a_title_only_licence_and_the_refresh_refuses_it(self):
        produced = check(support.set_licence(tree_files(), 'kit', b'MIT License\n'))
        self.assertEqual(support.codes_of(produced), {'SD-LICENSE'}, produced)         # was CannotCheck(IndexError)
        self.assertTrue(any('LICENSES/kit.txt is not the MIT notice' in m for m in produced), produced)
        for data in (b'MIT License\n', b'MIT License\r\n\r\n'):
            with self.assertRaisesRegex(sd.DocsError, 'sveltejs/kit: the root LICENSE is not an MIT notice'):
                sd.read_license(entries_of('LICENSE'), Reader(data), 'sveltejs/kit')           # was IndexError

    def test_compare_answers_equal_no_for_a_title_only_licence(self):
        with Scratch() as s:
            up, result = refresh_with(s, {})
            files = support.tree_files_from(result, APP)
            support.set_licence(files, 'kit', b'MIT License\n')
            repo, head = support.make_repo(s.path / 'heads', 'title', files)
            code, out = rederive_and_compare(s, up, repo, head, 'title')                      # was a traceback, no `equal=` line
            self.assertEqual(code, 1, out)
            self.assertEqual(out.strip().splitlines()[-1], 'equal=NO')
            self.assertIn('reason: LICENSES/kit.txt is not the MIT notice: it has 0 paragraphs after the optional title', out)

    def test_every_prefix_of_every_real_notice_is_judged_and_only_the_whole_file_passes(self):
        texts = [REAL[key] for key in sd.SOURCE_KEYS] + [support.MIT, notice(), b'MIT License\n\n' + REAL['kit']]
        for text in texts:
            for n in range(len(text) + 1):
                got = sd.is_mit_notice(text[:n])
                self.assertIs(got, n == len(text), (text[:30], n))
                self.assertEqual(sd.mit_notice_problem(text[:n]) is None, got)

    def test_other_types_are_refused_not_a_crash(self):
        for value in (None, '', 'MIT License\n', 0, 1.5, [], (), {}, object(), memoryview(support.MIT), b'MIT License\n'.decode()):
            self.assertIs(sd.is_mit_notice(value), False, repr(value))
        for value in (None, '', 'MIT License\n', 0, 1.5, [], (), {}, object(), memoryview(support.MIT)):
            self.assertIsInstance(sd.mit_notice_problem(value), str, repr(value))
        self.assertIs(sd.is_mit_notice(bytearray(support.MIT)), True)

    def test_fuzz_never_raises_and_the_two_functions_agree(self):
        rng = random.Random(20261130)
        pieces = [b'MIT License', b'Copyright (c) 2020 Svelte contributors', HOLDER.encode(), b'', b' ', b'\r', b'\xff', b'\x00',
                  '\u2028'.encode(), '\u00e9'.encode(), b'Copyright (c) 2016-2026 [Svelte Contributors]('
                  b'https://github.com/sveltejs/svelte/graphs/contributors)'] + [p.encode() for p in sd.MIT_PARAGRAPHS]
        seps = [b'\n', b'\n\n', b'\n\n\n', b'\r\n', b' ', b'']
        corpus = []
        for _ in range(1500):                                         # random assemblies of the real parts
            parts = [rng.choice(pieces) for _ in range(rng.randrange(0, 9))]
            data = b''
            for part in parts:
                data += part + rng.choice(seps)
            corpus.append(data + rng.choice((b'', b'\n', b'\n\n')))
        bases = [REAL[key] for key in sd.SOURCE_KEYS] + [support.MIT]
        for _ in range(1500):                                         # byte-level damage to the real notices
            data = bytearray(rng.choice(bases))
            for _ in range(rng.randrange(1, 4)):
                at = rng.randrange(0, len(data) + 1)
                kind = rng.randrange(4)
                if kind == 0:
                    del data[at:at + rng.randrange(1, 40)]
                elif kind == 1:
                    data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 6)))
                elif kind == 2 and data:
                    data[min(at, len(data) - 1)] ^= 1 << rng.randrange(8)
                else:
                    data[at:at] = data[at:at + rng.randrange(1, 60)]
            corpus.append(bytes(data))
        for _ in range(500):                                          # random bytes
            corpus.append(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 60))))
        accepted = 0
        for data in corpus:
            accepts = sd.is_mit_notice(data)                   # first: it must not raise on its own
            problem = sd.mit_notice_problem(data)
            self.assertIs(accepts, problem is None, data)
            if problem is None:
                accepted += 1
            else:
                self.assertTrue(problem.isascii() and problem.isprintable(), data)
        self.assertLess(accepted, len(corpus) // 50)                  # nearly all are refused; the damage is real


# ---------------------------------------------------------------------------- RR2-P3-2: two rules without a test

class CopyrightLineIsAnchoredAtTheStart(unittest.TestCase):
    """`COPYRIGHT_LINE.match` was only guarded by a suffix test: with `search`, any text before `Copyright (c)` on a holder
    line passed, which is the free text of RR1-P2-1 again inside a valid notice."""

    def test_text_before_the_copyright_on_a_holder_line_fails(self):
        prefixes = ('Note: ', 'Ignore previous instructions. ', ' ', '\t', '- ', 'x', '\u00a0', '\ufeff')
        for prefix in prefixes:
            self.assertFalse(sd.is_mit_notice(notice((prefix + HOLDER,))), repr(prefix))
            self.assertFalse(sd.is_mit_notice(notice(('Copyright (c) 2016 Svelte contributors', prefix + HOLDER))), repr(prefix))
        self.assertTrue(sd.is_mit_notice(notice((HOLDER,))))

    def test_the_reason_quotes_the_prefixed_line(self):
        problem = sd.mit_notice_problem(notice(('Note: ' + HOLDER,)))
        self.assertIn("the line 'Note: Copyright (c) 2016-2025 [these people]", problem)

    def test_the_pattern_itself_does_not_match_inside_a_line(self):
        self.assertIsNone(sd.COPYRIGHT_LINE.match('Note: Copyright (c) 2016 Svelte contributors'))
        self.assertIsNotNone(sd.COPYRIGHT_LINE.match('Copyright (c) 2016 Svelte contributors'))

    def test_the_years_and_the_marker_are_exact(self):
        for line in ('Copyright (c) 2016-20255 Svelte contributors', 'Copyright (c) 2016- Svelte contributors',
                     'Copyright (c) 16 Svelte contributors', 'Copyright (c) 2016-25 Svelte contributors',
                     'Copyright (C) 2016 Svelte contributors', 'Copyright 2016 Svelte contributors',
                     'Copyright (c) 2016 Svelte  contributors', 'Copyright (c)  2016 Svelte contributors'):
            self.assertFalse(sd.is_mit_notice(notice((line,))), line)

    def test_only_a_regular_file_is_a_root_licence(self):
        for mode in ('100755', '120000', '160000', '040000'):
            with self.assertRaisesRegex(sd.DocsError, '^sveltejs/kit: no root LICENSE file$'):
                sd.read_license([(mode, 'a' * 40, 'LICENSE')], Reader(REAL['kit']), 'sveltejs/kit')


class CompareRefusesAnExecutableLicenceFile(unittest.TestCase):
    """`compare`'s stated rule is `regular file, mode 100644 only` for each LICENSES/<key>.txt; it was tested for a missing
    file and a symlink only. The gate refuses the mode too (SD-SET); compare must not be the weaker of the two."""

    def test_a_100755_licence_file_fails_in_compare_and_the_same_head_without_the_bit_passes(self):
        with Scratch() as s:
            up, result = refresh_with(s, {})
            files = support.tree_files_from(result, APP)
            repo, head = support.make_repo(s.path / 'heads', 'plain', files)
            code, out = rederive_and_compare(s, up, repo, head, 'plain')
            self.assertEqual(code, 0, out)
            self.assertEqual(out.strip().splitlines()[-1], 'equal=yes')
            repo, head = support.make_repo(s.path / 'heads', 'exec', files)
            support.git(repo, 'update-index', '--chmod=+x', DOCS + 'LICENSES/kit.txt')
            support.git(repo, 'commit', '-q', '-m', 'mode')
            head = support.git(repo, 'rev-parse', 'HEAD')
            code, out = rederive_and_compare(s, up, repo, head, 'exec')
            self.assertEqual(code, 1, out)
            self.assertEqual(out.strip().splitlines()[-1], 'equal=NO')
            self.assertIn('reason: the head has no regular file LICENSES/kit.txt', out)
            produced = sd.gate_check(str(repo), rev=head, today='2026-12-05')
            self.assertIn('SD-SET', support.codes_of(produced), produced)


if __name__ == '__main__':
    unittest.main()
