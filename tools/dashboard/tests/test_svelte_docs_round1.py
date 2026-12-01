"""svelte_docs.py fix round 1 (2026-11-30): a test for every rule that a mutation run found unguarded (a rule removed and the
suite still green), and for the bugs found while closing them. Each case here fails on the module as it stood before the
round, or fails when its one rule is removed; the report names which."""

import contextlib
import copy
import io
import json
import os
import pathlib
import unittest
from unittest import mock

from tools.dashboard import gate, svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as support
from tools.dashboard.tests.svelte_docs_support import (FakeNet, FakeRunner, Scratch, Upstream, add_cases, add_dev, check,
                                                       gh, tree_files, world)
from tools.dashboard.tests.test_svelte_docs_compare import World, make_head, run_compare

DOCS = sd.DOCS_REL + '/'
APP = support.app_lock_bytes()
TODAY = '2026-12-05'
CLOCK = support.FixedClock(TODAY)


def setUpModule():
    CLOCK.start()


def tearDownModule():
    CLOCK.stop()


def page_key(slug):
    return DOCS + 'pages/' + slug + '.txt'


def manifest_edit(mutate):
    files = tree_files()
    obj = json.loads(files[DOCS + 'manifest.json'])
    mutate(obj)
    return support.write_manifest(files, obj)


def manifest_raw(raw):
    files = tree_files()
    files[DOCS + 'manifest.json'] = raw
    support.set_lock(files, lambda lock: lock.update(manifest_sha256=sd.sha256_hex(raw)))
    return support.follow_report(files)


def licence(name, data):
    """A tree whose licence file `name` is `data` and whose lock records exactly that file (only the notice's text is wrong)."""
    return support.set_licence(tree_files(), name, data)


def many_entries(obj):
    obj['files'] = [{'bytes': 0, 'class': 'opt2', 'path': 'pages/docs/svelte/n%04d.txt' % i, 'sha256': '0' * 64}
                    for i in range(sd.MAX_FILES + 1)]


def duplicate_in_place(obj):
    obj['files'].insert(1, dict(obj['files'][0]))


def oversize_page():
    return check(tree_files(extra={page_key('docs/svelte/overview'): b'x' * (sd.MAX_PAGE_BYTES + 1)}))


def sections_not_an_object():
    files = tree_files()
    files[DOCS + 'sections.json'] = b'[]'
    return check(support.rehash(files))


NEEDLED = [
    # each case names the rule it is about by a fragment of that rule's own message
    ('manifest_that_is_not_json', ['SD-MANIFEST'], lambda: check(manifest_raw(b'{nope')), 'not strict JSON'),
    ('manifest_with_no_entry', ['SD-MANIFEST'], lambda: check(manifest_raw(sd.pretty_bytes({'files': []}))), 'lists 0 files'),
    ('manifest_with_one_entry_too_many', ['SD-MANIFEST'], lambda: check(manifest_edit(many_entries)),
     'lists %d files' % (sd.MAX_FILES + 1)),
    ('manifest_entry_whose_size_is_a_string', ['SD-MANIFEST'],
     lambda: check(manifest_edit(lambda o: o['files'][0].update(bytes='5'))), 'bad size or digest'),
    ('manifest_entry_whose_digest_is_not_hex', ['SD-MANIFEST'],
     lambda: check(manifest_edit(lambda o: o['files'][0].update(sha256='Z' * 64))), 'bad size or digest'),
    ('manifest_entry_whose_digest_has_a_newline', ['SD-MANIFEST'],
     lambda: check(manifest_edit(lambda o: o['files'][0].update(sha256='a' * 64 + '\n'))), 'bad size or digest'),
    ('manifest_path_listed_twice_in_sorted_order', ['SD-MANIFEST'], lambda: check(manifest_edit(duplicate_in_place)),
     'duplicate manifest path'),
    ('manifest_without_the_sections_entry_named', ['SD-MANIFEST'],
     lambda: check(manifest_edit(lambda o: o.update(files=[e for e in o['files'] if e['path'] != 'sections.json']))),
     'no sections.json entry'),
    ('page_over_the_file_bound_by_its_size', ['SD-SIZE', 'SD-MANIFEST'], oversize_page, 'bytes (bound'),
    ('sections_that_are_a_list', ['SD-SECTIONS'], sections_not_an_object, 'must be an object keyed by slug'),
    ('licence_that_is_not_the_recorded_notice_named', ['SD-LICENSE'],
     lambda: check(tree_files(extra={DOCS + 'LICENSES/cli.txt': support.MIT + b' '})), 'sha256 differs'),
    ('licence_the_lock_records_that_is_not_mit', ['SD-LICENSE'],
     lambda: check(licence('cli', b'All rights reserved.\n')), 'not the MIT notice'),
    ('licence_with_the_phrase_but_not_mit', ['SD-LICENSE'],
     lambda: check(licence('kit', b'Proprietary. Permission is hereby granted to nobody.\n')), 'not the MIT notice'),
    ('licence_with_mit_but_not_the_phrase', ['SD-LICENSE'],
     lambda: check(licence('svelte', b'MIT only, no grant.\n')), 'not the MIT notice'),
    ('licence_that_is_not_utf8', ['SD-LICENSE', 'SD-CONTENT'],
     lambda: check(licence('ai-tools', b'MIT \xff Permission is hereby granted')), 'not the MIT notice'),
]
add_cases(NeedledNegatives := type('NeedledNegatives', (unittest.TestCase,), {
    '__doc__': 'Negative cases of gate_check whose rule shares its code with a neighbour: the case names its message.'}),
    NEEDLED)


class LockFields(unittest.TestCase):
    """Every check of lock_problems is the only reason of one case (the mutation run: seven of them could be removed
    with the suite green because the generic test asks only for any problem at all)."""

    CASES = [
        (lambda l: l.update(review_date='2026-13-45'), 'review_date must be'),
        (lambda l: l.update(review_date='2026-12-04\n'), 'review_date must be'),
        (lambda l: l.update(review_date='２０２６-12-04'), 'review_date must be'),
        (lambda l: l.update(before='2026-11-27T00:00:00Z\n'), 'before must be'),
        (lambda l: l.update(refresh_node='26.13'), 'refresh_node must be'),
        (lambda l: l.update(refresh_node='26.13.1\n'), 'refresh_node must be'),
        (lambda l: l.update(schema=True), 'schema must be the integer 1'),
        (lambda l: l.update(schema=1.0), 'schema must be the integer 1'),
        (lambda l: l['resolved'].update(svelte='５.59.2'), 'resolved version of svelte'),
        (lambda l: l['resolved'].update(svelte='5.59.2\n'), 'resolved version of svelte'),
        (lambda l: l['sources']['svelte'].update(repo='evil/svelte'), 'sources.svelte.repo must be'),
        (lambda l: l['sources']['kit'].update(commit='a' * 40 + '\n'), 'sources.kit.commit must be'),
        (lambda l: l['sources']['kit'].update(tag=''), 'sources.kit.tag must be'),
        (lambda l: l['sources']['cli'].update(registry_time='2026-11-20T00:00:00Z\n'), 'sources.cli.registry_time'),
        (lambda l: l['svelte_dev'].update(repo='evil/svelte.dev'), 'svelte_dev.repo must be'),
        (lambda l: l['svelte_dev'].update(commit='a' * 39), 'svelte_dev.commit must be'),
        (lambda l: l['svelte_dev'].update(date='yesterday'), 'svelte_dev.date must be'),
        (lambda l: l['svelte_dev'].update(committer=5), 'committer, reason and compare_status'),
        (lambda l: l['svelte_dev'].update(verified='yes'), 'svelte_dev.verified must be'),
        (lambda l: l['svelte_dev'].update(behind_by=True), 'svelte_dev.behind_by must be'),
        (lambda l: l['pnpm'].update(registry_time='x'), 'pnpm.registry_time must be'),
        (lambda l: l['pnpm'].update(version='11.5'), 'pnpm.version must be'),
        (lambda l: l['pnpm'].update(version='11.5.3\n'), 'pnpm.version must be'),
        (lambda l: l['pnpm'].update(tarball_sha512='ab' * 32), 'pnpm.tarball_sha512 must be'),
        (lambda l: l['osv'].update(mal='maybe'), 'osv.mal must be'),
        (lambda l: l['osv'].update(packages=-1), 'osv.packages must be'),
        (lambda l: l['osv'].update(pnpm_lock_sha256='X' * 64), 'osv.pnpm_lock_sha256 must be'),
        (lambda l: l['osv'].update(result_sha256='a' * 64 + '\n'), 'osv.result_sha256 must be'),
        (lambda l: l['registry_time_check'].update(count=0), 'registry_time_check.count must be'),
        (lambda l: l['registry_time_check'].update(newest=''), 'registry_time_check.newest must be'),
        (lambda l: l['registry_time_check'].update(newest_time='x'), 'registry_time_check.newest_time must be'),
        (lambda l: l['registry_time_check'].update(sha256='x'), 'registry_time_check.sha256 must be'),
        (lambda l: l['port_check'].update(inputs_sha256='x'), 'port_check.inputs_sha256 must be'),
        (lambda l: l['port_check'].update(outputs_sha256='x'), 'port_check.outputs_sha256 must be'),
        (lambda l: l['port_check'].update(live_checked='yes'), 'port_check.live_checked must be'),
        (lambda l: l['port_check'].update(live_equal=1), 'port_check.live_equal must be'),
        (lambda l: l['licenses'].update(svelte='x'), 'licenses.svelte must be'),
        (lambda l: l.update(manifest_sha256='x'), 'manifest_sha256 must be 64'),
        (lambda l: l.update(report_sha256='A' * 64), 'report_sha256 must be 64'),
        (lambda l: l.update(source_resolution_sha256='a' * 64 + '\n'), 'source_resolution_sha256 must be 64'),
    ]

    def test_each_field_check_is_the_reason_of_its_own_case(self):
        files, classes = support.snapshot_files()
        base = support.make_lock(files, classes)[0]
        self.assertEqual(sd.lock_problems(base), [])
        for mutate, needle in self.CASES:
            lock = copy.deepcopy(base)
            mutate(lock)
            problems = sd.lock_problems(lock)
            self.assertEqual(len(problems), 1, (needle, problems))
            self.assertIn(needle, problems[0])

    def test_a_lock_with_a_bad_review_date_fails_as_a_lock_and_does_not_raise(self):
        files = support.with_lock(lambda l: l.update(review_date='2026-13-45'))
        got = check(files)
        self.assertEqual({m.split(':')[0] for m in got}, {'SD-LOCK'})
        self.assertTrue(any('review_date must be' in m for m in got), got)


class OneSpellingPerValue(unittest.TestCase):
    """A validator that ends in `$` also accepts a trailing newline, and `\\d` accepts every Unicode digit: a second
    spelling of one value (found while closing P3-1, which was the same class for `schema`)."""

    def test_the_value_patterns_take_one_ascii_spelling(self):
        for pattern, good in ((sd.HEX40, 'a' * 40), (sd.HEX64, 'a' * 64), (sd.HEX128, 'a' * 128),
                              (sd.DAY_RE, '2026-12-04'), (sd.TIME_RE, '2026-12-04T00:00:00Z'),
                              (sd.VERSION_RE, '26.13.1'), (sd.PNPM_VERSION_RE, '11.5.3'),
                              (sd.SEMVER_EXACT, '5.59.2'), (sd.SEMVER_EXACT, '5.59.2-rc.1')):
            self.assertTrue(pattern.match(good), good)
            self.assertIsNone(pattern.match(good + '\n'), good)
            self.assertIsNone(pattern.match(good + ' '), good)
            self.assertIsNone(pattern.match('\n' + good), good)
        for pattern, text in ((sd.DAY_RE, '２０２６-12-04'), (sd.VERSION_RE, '２６.13.1'),
                              (sd.PNPM_VERSION_RE, '1١.5.3'), (sd.SEMVER_EXACT, '5.5٩.2'),
                              (sd.TIME_RE, '2026-12-04T00:00:００Z')):
            self.assertIsNone(pattern.match(text), ascii(text))

    def test_days_times_and_versions_parse_one_spelling(self):
        self.assertIsNone(sd.parse_day('2026-12-04\n'))
        self.assertIsNone(sd.parse_day('２０２６-１２-０４'))
        self.assertIsNone(sd.parse_time('2026-12-04T00:00:00Z\n'))
        self.assertIsNone(sd.parse_time('2026-12-04T00:00:００Z'))
        with self.assertRaises(sd.DocsError):
            sd.before_for('2026-12-04\n')

    def test_a_sha_with_a_newline_is_not_a_commit_a_head_or_a_hash(self):
        inputs = {'review_date': '2026-12-04', 'svelte_dev_commit': 'a' * 40, 'commits': dict.fromkeys(sd.SOURCE_KEYS, 'b' * 40),
                  'pnpm': {'version': '11.5.3', 'tarball_sha512': 'c' * 128}}
        self.assertEqual(sd.inputs_problems(inputs), [])
        for mutate in (lambda i: i.update(svelte_dev_commit='a' * 40 + '\n'), lambda i: i['commits'].update(kit='b' * 40 + '\n'),
                       lambda i: i['pnpm'].update(version='11.5.3\n'), lambda i: i['pnpm'].update(tarball_sha512='c' * 128 + '\n'),
                       lambda i: i.update(review_date='2026-12-04\n')):
            bad = copy.deepcopy(inputs)
            mutate(bad)
            self.assertTrue(sd.inputs_problems(bad), bad)
        with self.assertRaises(sd.DocsError):
            sd.fetch_commit('/nonexistent/x.git', 'sveltejs/svelte', 'a' * 40 + '\n')
        with self.assertRaises(sd.DocsError):
            sd.head_values('/nonexistent', 'a' * 40 + '\n')
        good = sd.verdict_bytes('a' * 40, 'b' * 64, 'c' * 64, 'd' * 64, 'e' * 64, 'none')
        self.assertEqual(sd.parse_verdict(good)[1], [])
        for obj in (dict(json.loads(good), head_sha='a' * 40 + '\n'), dict(json.loads(good), report_sha256='d' * 64 + '\n')):
            self.assertTrue(sd.parse_verdict(sd.canonical_bytes(obj))[1])
        self.assertEqual(sd.parse_verdict(sd.canonical_bytes(dict(json.loads(good), schema=1.0)))[1],
                         ['schema must be the integer 1'])

    def test_a_package_name_in_the_pnpm_lock_with_a_newline_is_refused(self):
        text = "packages:\n\n  'left-pad\\n@1.3.0':\n    resolution: {}\n"
        with self.assertRaises(sd.DocsError):
            sd.parse_pnpm_lock_packages(text.encode())


class GeneratorPin(unittest.TestCase):
    def test_the_real_generator_is_readable_by_the_strict_reader(self):
        pin, why = sd.generator_pin(None, support.ROOT)
        self.assertIsNone(why)
        self.assertRegex(pin, r'^[0-9]+\.[0-9]+\.[0-9]+$')

    def test_a_generator_that_the_strict_reader_refuses_says_why_in_the_notice(self):
        files = tree_files()
        files['tools/dashboard/generate.py'] = b"SV_VERSION = '1.7.1'\nvalue = getattr(box, 'x', None)\n"
        notices = []
        self.assertEqual(check(files, notices=notices), [])
        text = '\n'.join(n for n in notices if 'generator pin' in n)
        self.assertIn('generator pin is not readable', text)
        self.assertIn('bind names dynamically', text)

    def test_a_missing_generator_and_a_non_version_each_name_their_reason(self):
        pin, why = sd.generator_pin(gate.MemTree({}), None)
        self.assertEqual((pin, why), (None, 'tools/dashboard/generate.py is not in the tree'))
        pin, why = sd.generator_pin(gate.MemTree({sd.GENERATOR_REL: b"SV_VERSION = 'latest'\n"}), None)
        self.assertIsNone(pin)
        self.assertIn('not an exact version', why)
        pin, why = sd.generator_pin(None, '/nonexistent-root')
        self.assertIsNone(pin)
        self.assertIn('cannot read', why)

    def test_the_refresh_without_a_pin_names_the_reason(self):
        with Scratch() as s:
            with self.assertRaises(sd.DocsError) as caught:
                sd.sv_version_from(None, s.path)
            self.assertIn('cannot read', str(caught.exception))
            self.assertIn('pass --sv-version', str(caught.exception))


class Agreement(unittest.TestCase):
    def test_gate_py_and_the_judge_name_the_same_four_licence_files(self):
        for name in sd.LICENSE_FILES:
            self.assertTrue(gate.LICENSE_RE.fullmatch(name), name)
        for name in ('LICENSES/x.txt', 'LICENSES/svelte.txt.bak', 'LICENSES/.svelte.txt', 'LICENSES/ai.txt', 'LICENSES/Svelte.txt'):
            self.assertIsNone(gate.LICENSE_RE.fullmatch(name), name)
        self.assertEqual(len(sd.LICENSE_FILES), 4)


# ------------------------------------------------------------------------------------------------ binding

def resolve_dev(**kw):
    net = FakeNet()
    add_dev(net, **kw)
    return sd.resolve_svelte_dev(net, support.DEV)


class BindingEdges(unittest.TestCase):
    def test_a_status_that_is_not_identical_or_ahead_is_refused_whatever_the_counts_say(self):
        for status in ('behind', 'diverged', 'unknown', ''):
            with self.assertRaisesRegex(sd.DocsError, 'not an ancestor of main', msg=status):
                resolve_dev(status=status, ahead=2, behind=0)

    def test_a_tag_object_that_answers_for_another_sha_is_refused(self):
        net = FakeNet()
        net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@5.59.2'),
                {'ref': 'refs/tags/svelte@5.59.2', 'object': {'sha': 'a' * 40, 'type': 'tag'}})
        net.add(gh('/repos/sveltejs/svelte/git/tags/' + 'a' * 40),
                {'sha': 'b' * 40, 'object': {'sha': 'c' * 40, 'type': 'commit'}})
        with self.assertRaisesRegex(sd.DocsError, 'cannot be dereferenced'):
            sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@5.59.2')

    def test_a_tag_object_that_names_a_tree_or_a_blob_is_refused_as_such(self):
        for kind in ('tree', 'blob', ''):
            net = FakeNet()
            net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@5.59.2'),
                    {'ref': 'refs/tags/svelte@5.59.2', 'object': {'sha': 'a' * 40, 'type': 'tag'}})
            net.add(gh('/repos/sveltejs/svelte/git/tags/' + 'a' * 40),
                    {'sha': 'a' * 40, 'object': {'sha': 'b' * 40, 'type': kind}})
            with self.assertRaisesRegex(sd.DocsError, 'cannot be dereferenced', msg=kind):
                sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@5.59.2')

    def chain(self, length):
        net = FakeNet()
        shas = ['%040x' % (i + 1) for i in range(length)]
        net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@5.59.2'),
                {'ref': 'refs/tags/svelte@5.59.2', 'object': {'sha': shas[0], 'type': 'tag'}})
        for i, sha in enumerate(shas):
            target = {'sha': shas[i + 1], 'type': 'tag'} if i + 1 < length else {'sha': support.SHAS['svelte'], 'type': 'commit'}
            net.add(gh('/repos/sveltejs/svelte/git/tags/' + sha), {'sha': sha, 'object': target})
        return net

    def test_a_chain_of_tag_objects_is_followed_to_a_bound_and_no_further(self):
        got = sd.resolve_tag(self.chain(4), 'sveltejs/svelte', 'svelte@5.59.2')
        self.assertEqual(got['commit'], support.SHAS['svelte'])
        with self.assertRaisesRegex(sd.DocsError, 'nested too deeply'):
            sd.resolve_tag(self.chain(5), 'sveltejs/svelte', 'svelte@5.59.2')
        with self.assertRaisesRegex(sd.DocsError, 'nested too deeply'):
            sd.resolve_tag(self.chain(50), 'sveltejs/svelte', 'svelte@5.59.2')

    def record(self, **dev):
        base = {'ahead_by': 3, 'behind_by': 0, 'commit': support.DEV, 'committer_email': 'noreply@github.com',
                'committer_name': 'GitHub', 'compare_status': 'ahead', 'date': support.DEV_DATE, 'reason': 'valid',
                'verified': True}
        base.update(dev)
        return {'schema': 1, 'sources': {}, 'svelte_dev': base}

    def test_the_hashed_ancestry_is_the_derived_verdict_not_the_count_or_the_word(self):
        ahead = sd.resolution_subset(self.record())
        for other in (self.record(compare_status='identical', ahead_by=0), self.record(ahead_by=9)):
            self.assertEqual(sd.resolution_subset(other), ahead)
        self.assertIs(ahead['svelte_dev']['ancestor'], True)
        self.assertNotIn('ahead_by', ahead['svelte_dev'])
        for other in (self.record(compare_status='behind'), self.record(compare_status='diverged'),
                      self.record(behind_by=1)):
            subset = sd.resolution_subset(other)
            self.assertIs(subset['svelte_dev']['ancestor'], False, other)
            self.assertNotEqual(sd.sha256_hex(sd.canonical_bytes(subset)), sd.sha256_hex(sd.canonical_bytes(ahead)))


# ------------------------------------------------------------------------------------------------ the window

class WindowEdges(unittest.TestCase):
    def test_a_head_without_the_docs_cannot_be_told_and_no_git_runs_for_a_bad_spelling(self):
        with Scratch() as s:
            repo, base = support.make_repo(s.path, 'r', {'a.txt': b'a\n'})
            self.assertIsNone(sd.docs_changed_since_merge_base(str(repo), base, base))
        for rev, base in (('a b', 'main'), ('main', 'a b'), ('--upload-pack=x', 'main'), ('main', '-x'), ('', 'main'),
                          ('a\nb', 'main'), (None, 'main')):
            with mock.patch.object(sd.gate, 'Git', side_effect=AssertionError('git must not run')):
                self.assertIsNone(sd.docs_changed_since_merge_base('/x', rev, base), (rev, base))

    def test_the_relock_check_from_a_lock_has_no_window_and_a_refresh_from_inputs_has_one(self):
        with Scratch() as s:
            up = Upstream(s.path)
            (s.path / 'app.json').write_bytes(APP)
            (s.path / 'inputs.json').write_text(json.dumps(up.inputs()))
            common = ['--app-lock', str(s.path / 'app.json'), '--sv-version', '1.7.1', '--no-live-check',
                      '--scratch', str(s.path / 'scratch'), '--remote-base', up.remote_base]

            def run(argv, day):
                err = io.StringIO()
                with mock.patch.object(sd, 'Net', lambda: up.net()), mock.patch.object(sd, 'make_runner', lambda root: FakeRunner()), \
                        mock.patch.object(sd, 'utc_today', lambda: day), contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(err):
                    return sd.main(argv), err.getvalue()
            self.assertEqual(run(['refresh', '--inputs', str(s.path / 'inputs.json'), '--out', str(s.path / 'out'), *common], TODAY)[0], 0)
            lock = str(s.path / 'out' / 'svelte-docs' / 'svelte-docs.lock')
            # sixteen days later: the author's refresh (inputs) is outside the window, the relock-check (lock) is not
            code, err = run(['refresh', '--inputs', str(s.path / 'inputs.json'), '--out', str(s.path / 'late'), *common], '2026-12-20')
            self.assertEqual(code, 1)
            self.assertIn('within 3 days', err)
            code, err = run(['refresh', '--lock', lock, '--require-identical', '--out', str(s.path / 'relock'), *common], '2026-12-20')
            self.assertEqual((code, err), (0, ''))
            # and the relock-check still refuses a review date after the clock
            code, err = run(['refresh', '--lock', lock, '--out', str(s.path / 'early'), *common], '2026-12-03')
            self.assertEqual(code, 1)
            self.assertIn('after the UTC date', err)

    def test_the_refresh_stops_when_its_own_output_fails_the_offline_check(self):
        with Scratch() as s:
            up = Upstream(s.path)
            (s.path / 'app.json').write_bytes(APP)
            (s.path / 'inputs.json').write_text(json.dumps(up.inputs()))
            argv = ['refresh', '--inputs', str(s.path / 'inputs.json'), '--app-lock', str(s.path / 'app.json'),
                    '--out', str(s.path / 'out'), '--sv-version', '1.7.1', '--no-live-check',
                    '--scratch', str(s.path / 'scratch'), '--remote-base', up.remote_base]
            err = io.StringIO()
            with mock.patch.object(sd, 'Net', lambda: up.net()), mock.patch.object(sd, 'make_runner', lambda root: FakeRunner()), \
                    mock.patch.object(sd, 'self_check', lambda *a, **k: ['SD-LOCK: made up']), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                self.assertEqual(sd.main(argv), 1)
            self.assertIn('does not pass the offline check', err.getvalue())
            self.assertFalse((s.path / 'out').exists())

    def test_the_second_partys_run_has_no_window_on_a_later_day(self):
        with Scratch() as s:
            w = World(s)
            with mock.patch.object(sd, 'utc_today', lambda: '2026-12-20'):
                data, second = sd.rederive(w.repo, w.head, str(s.path / 'late.json'), net=w.up.net(), runner=FakeRunner(),
                                           scratch_root=str(s.path / 'scratch3'), sv_version='1.7.1',
                                           remote_base=w.up.remote_base, live_check=False)
            self.assertEqual(data, w.data)
            self.assertEqual((second.review_date, second.run_date), ('2026-12-04', '2026-12-20'))


# ------------------------------------------------------------------------------------------------ compare

class CompareEdges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = Scratch()
        cls.w = World(cls.scratch)

    @classmethod
    def tearDownClass(cls):
        cls.scratch.__exit__()

    def test_a_head_whose_lock_is_malformed_is_not_compared(self):
        w = self.w
        files = support.tree_files_from(w.result, APP)
        files[DOCS + 'svelte-docs.lock'] = sd.pretty_bytes({'schema': 1})
        repo, head = support.make_repo(w.s.path / 'heads', 'badlock', files)
        code, out = run_compare(repo, head, w.verdict_path, w.sha)
        self.assertNotEqual(code, 0)
        self.assertIn('head: the head lock is malformed', out)
        self.assertTrue(out.rstrip().endswith('equal=NO'))

    def test_a_verdict_never_puts_its_own_bytes_on_the_operators_screen(self):
        w = self.w
        hostile = 'x\x1b[31m\nreason: fake\n‮'
        good = json.loads(w.data)
        for key in ('head_sha', 'lock_sha256', 'manifest_sha256', 'report_sha256', 'source_resolution_sha256', 'mal'):
            data = sd.canonical_bytes(dict(good, **{key: hostile}))
            path = w.write('hostile-%s.json' % key, data)
            code, out = run_compare(w.repo, w.head, path, sd.sha256_hex(data))
            self.assertNotEqual(code, 0, key)
            self.assertNotIn('\x1b', out)
            self.assertNotIn('‮', out)
            self.assertFalse([l for l in out.splitlines() if l.startswith('reason: fake')], key)
            self.assertIn("x\\x1b[31m\\nreason: fake", out)


# ------------------------------------------------------------------------------------------------ refresh edges

class RefreshEdges(unittest.TestCase):
    def test_a_rendering_without_a_page_is_refused(self):
        def empty_the_output(kind, scratch):
            if kind == 'sync':
                import shutil
                for child in (scratch / 'out').iterdir():
                    shutil.rmtree(str(child))
        with Scratch() as s:
            up = Upstream(s.path)
            with self.assertRaisesRegex(sd.DocsError, 'holds no pages'):
                sd.run_refresh(up.inputs(), APP, '1.7.1', net=up.net(), runner=FakeRunner(tamper=empty_the_output),
                               scratch_root=str(s.path / 'scratch'), remote_base=up.remote_base, live_check=False)

    def test_inputs_with_another_key_are_refused(self):
        with Scratch() as s:
            up = Upstream(s.path)
            self.assertEqual(sd.inputs_problems(up.inputs()), [])
            for bad in (dict(up.inputs(), extra=1), {k: v for k, v in up.inputs().items() if k != 'pnpm'}, [], None):
                self.assertEqual(sd.inputs_problems(bad), ['inputs must be an object with exactly the keys %s' % ', '.join(sd.INPUT_KEYS)])
            with self.assertRaisesRegex(sd.DocsError, 'exactly the keys'):
                sd.run_refresh(dict(up.inputs(), extra=1), APP, '1.7.1', net=up.net(), runner=FakeRunner(),
                               scratch_root=str(s.path / 'scratch'), remote_base=up.remote_base)

    def test_the_pnpm_tarball_is_bounded_in_files_and_bytes(self):
        data = support.pnpm_tarball()
        for name, value in (('PNPM_MAX_FILES', 1), ('PNPM_MAX_BYTES', 10)):
            with Scratch() as s, mock.patch.object(sd, name, value):
                with self.assertRaisesRegex(sd.DocsError, 'too large'):
                    sd.extract_pnpm(data, '11.5.3', s.path / 'p')
        with Scratch() as s:
            self.assertEqual(sd.extract_pnpm(data, '11.5.3', s.path / 'p'), 'bin/pnpm.mjs')

    def test_a_link_under_the_docs_path_is_refused_as_a_link(self):
        with Scratch() as s:
            repo, sha = support.make_repo(pathlib.Path(s.path) / 'remote', 'r', support.doc_repo_files(support.mini_docs(), 'svelte'),
                                          symlinks={'documentation/docs/linked.md': '/etc/hostname'})
            with self.assertRaisesRegex(sd.DocsError, 'link or submodule'):
                sd.pristine_files(repo, sha, sd.DOCS_SUBDIR)

    def test_an_unsafe_path_in_a_tree_is_refused_before_any_blob_is_read(self):
        entries = [('100644', 'a' * 40, 'documentation/docs/a/../x.md')]
        with Scratch() as s, mock.patch.object(sd, 'blob_reader', contextlib.nullcontext):
            with self.assertRaisesRegex(sd.DocsError, 'unsafe path under'):
                sd.pristine_files(s.path, 'a' * 40, sd.DOCS_SUBDIR, entries=entries)
            with self.assertRaisesRegex(sd.DocsError, 'unsafe path in the tree'):
                sd.materialize(s.path, 'a' * 40, s.path / 'out', entries=[('100644', 'a' * 40, '../x')])
            self.assertFalse((s.path / 'x').exists())

    def test_a_sync_output_that_holds_a_link_anywhere_at_the_top_is_refused(self):
        with Scratch() as s:
            out = s.path / 'out'
            (out / 'svelte').mkdir(parents=True)
            (out / 'svelte' / 'a.md').write_bytes(b'x')
            os.symlink('/etc', str(out / 'zzz'))             # not a topic: only the walk of the top level sees it
            with self.assertRaisesRegex(sd.DocsError, 'link or special file'):
                sd.read_output_tree(out)

    def test_the_fetch_must_land_on_the_commit_and_the_object_must_be_a_commit(self):
        sha = 'a' * 40
        for rev_parse, kind, regex in ((b'f' * 40 + b'\n', b'commit\n', 'FETCH_HEAD'), (sha.encode() + b'\n', b'tag\n', 'not a commit')):
            def fake(repo, *args, **kw):
                return {'rev-parse': rev_parse, 'cat-file': kind}.get(args[0], b'')
            with Scratch() as s, mock.patch.object(sd, 'git_run', fake):
                with self.assertRaisesRegex(sd.DocsError, regex):
                    sd.fetch_commit(s.path / 'x.git', 'sveltejs/svelte', sha)

    def test_an_oserror_is_a_could_not_check_never_a_traceback(self):
        err = io.StringIO()
        with Scratch() as s, contextlib.redirect_stderr(err):
            (s.path / 'app.json').write_bytes(APP)
            self.assertEqual(sd.main(['check', '--dir', str(s.path / 'missing'), '--app-lock', str(s.path / 'app.json')]), 2)
        self.assertIn('could not check', err.getvalue())


class IncludeRefusals(unittest.TestCase):
    def raw(self, text):
        files = support.mini_docs()
        files['svelte/01-intro/01-overview.md'] = support.page('Overview', text)
        files['svelte/01-intro/.generated/part.md'] = b'included text\n'
        return files

    def test_an_unsafe_target_is_refused_by_the_path_rule_and_a_missing_one_by_the_copy(self):
        for target in ('../../etc/hostname', '/etc/hostname', 'a\0b', '.generated\\part.md', '', '.', 'a/../b'):
            files = self.raw('@include %s\n' % target)
            with self.assertRaisesRegex(sd.DocsError, '@include path refused', msg=repr(target)):
                sd.render_docs(files, sd.ALL_TOPICS, include_from=files)
        files = self.raw('@include .generated/none.md\n')
        with self.assertRaisesRegex(sd.DocsError, 'not in the pristine copy'):
            sd.render_docs(files, sd.ALL_TOPICS, include_from=files)

    def test_nesting_stops_at_the_bound(self):
        files = self.raw('@include .generated/part.md\n')
        files['svelte/01-intro/.generated/part.md'] = b'@include part.md\n'
        with self.assertRaisesRegex(sd.DocsError, 'too deep'):
            sd.render_docs(files, sd.ALL_TOPICS, include_from=files)
        files = self.raw('@include .generated/a.md\n')
        files['svelte/01-intro/.generated/a.md'] = b'@include b.md\n'
        files['svelte/01-intro/.generated/b.md'] = b'end\n'
        _, texts = sd.render_docs(files, sd.ALL_TOPICS, include_from=files)
        self.assertIn('end', texts['docs/svelte/overview'])


if __name__ == '__main__':
    unittest.main()
