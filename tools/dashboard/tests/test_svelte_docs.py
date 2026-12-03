"""svelte_docs.py: the stdlib renderer, the manifest and classes, the lock shape and every rule of gate_check."""

import copy
import json
import os
import pathlib
import sys
import unittest
from unittest import mock

from tools.dashboard import box, gate, svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as support
from tools.dashboard.tests.box_support import Scratch as BoxScratch
from tools.dashboard.tests.svelte_docs_support import add_cases, check, tree_files, with_lock

DOCS = sd.DOCS_REL + '/'


def page_key(slug):
    return DOCS + 'pages/' + slug + '.txt'


class Renderer(unittest.TestCase):
    def render(self, files=None, topics=sd.ALL_TOPICS, **kw):
        return sd.render_docs(files if files is not None else support.processed(support.mini_docs()), topics, **kw)

    def test_pages_and_sections_use_the_section_less_slug(self):
        sections, texts = self.render()
        self.assertIn('docs/svelte/overview', texts)
        self.assertIn('docs/svelte/$state', texts)
        self.assertEqual(sections['docs/svelte/overview'], {'metadata': {'title': 'Overview of svelte'},
                                                              'slug': 'docs/svelte/overview'})
        self.assertEqual(texts['docs/svelte/overview'], 'Overview text for svelte.\n'.rstrip())

    def test_numeric_prefixes_and_index_are_removed_and_dot_and_assets_dirs_are_not_pages(self):
        files = support.mini_docs()
        files['svelte/01-intro/.generated/x.md'] = support.page('Hidden')
        files['svelte/01-intro/+assets/y.md'] = support.page('Asset')
        files['svelte/01-intro/.dot.md'] = support.page('Dot')
        _, texts = self.render(files)
        self.assertNotIn('docs/svelte/x', texts)
        self.assertFalse([s for s in texts if 'Hidden' in texts[s] or s.endswith('/y') or s.endswith('/.dot')])

    def test_the_ai_topic_is_dropped_from_the_snapshot_files(self):
        sections, texts = self.render()
        self.assertTrue(any(s.startswith('docs/ai/') for s in texts))
        files = sd.render_files(sections, texts)
        self.assertFalse([p for p in files if '/ai/' in p])
        self.assertEqual(sorted({p.split('/')[2] for p in files if p != 'sections.json'}), ['cli', 'kit', 'svelte'])
        self.assertNotIn('"docs/ai/', files['sections.json'].decode())

    def test_sections_json_is_compact_js_json(self):
        sections, texts = self.render()
        data = sd.render_files(sections, texts)['sections.json']
        self.assertNotIn(b'": ', data)
        self.assertNotIn(b', "', data)
        self.assertEqual(json.loads(data)['docs/cli/start']['metadata'], {'title': 'Getting started'})

    def test_playground_links_and_llm_ignore_blocks_are_removed(self):
        files = support.mini_docs()
        files['svelte/01-intro/01-overview.md'] = support.page(
            'Overview', 'See [the playground](/playground/abc?x=1) here.\nAnd [other](https://svelte.dev/playground/def) there.\n'
                        '<!-- llm-ignore-start -->\nsecret\n<!-- llm-ignore-end -->\nend\n')
        _, texts = self.render(files)
        text = texts['docs/svelte/overview']
        self.assertIn('See the playground here.\nAnd other there.', text)
        self.assertNotIn('secret', text)
        self.assertNotIn('/playground', text)

    def test_a_missing_title_and_a_slug_conflict_are_errors(self):
        files = support.mini_docs()
        files['svelte/01-intro/03-x.md'] = b'---\ndescription: none\n---\n\nbody\n'
        with self.assertRaises(sd.DocsError):
            self.render(files)
        files = support.mini_docs()
        files['svelte/02-other/index.md'] = support.page('Other')
        files['svelte/02-other/01-overview.md'] = support.page('Dup')
        with self.assertRaises(sd.DocsError) as caught:
            self.render(files)
        self.assertIn('conflicts', str(caught.exception))

    def test_frontmatter_quotes_and_javascript_trim(self):
        meta, body = sd.extract_frontmatter('---\ntitle: "Quoted: yes"\nnote: it\'s\n---\n\n  body ﻿\n')
        self.assertEqual(meta['title'], 'Quoted: yes')
        self.assertEqual(body, 'body')

    def test_invalid_utf8_is_refused(self):
        files = support.mini_docs()
        files['svelte/01-intro/01-overview.md'] = b'---\ntitle: x\n---\n\xff\n'
        with self.assertRaises(sd.DocsError):
            self.render(files)

    def test_page_names_outside_the_slug_pattern_are_refused(self):
        files = support.mini_docs()
        files['svelte/01-intro/03-a b.md'] = support.page('Space')
        sections, texts = self.render(files)
        with self.assertRaises(sd.DocsError):
            sd.render_files(sections, texts)

    def test_two_runs_are_byte_identical(self):
        one = sd.render_files(*self.render())
        two = sd.render_files(*self.render())
        self.assertEqual(one, two)
        self.assertEqual(sd.build_manifest(one, {p: 'opt2' for p in one}), sd.build_manifest(two, {p: 'opt2' for p in two}))


class Includes(unittest.TestCase):
    def raw(self, text, target=b'included text\n'):
        files = support.mini_docs()
        files['svelte/01-intro/01-overview.md'] = support.page('Overview', text)
        files['svelte/01-intro/.generated/part.md'] = target
        return files

    def test_an_include_is_resolved_inside_the_pristine_copy(self):
        files = self.raw('before\n@include .generated/part.md\nafter\n')
        _, texts = sd.render_docs(files, sd.ALL_TOPICS, include_from=files)
        self.assertIn('before\nincluded text\n\nafter', texts['docs/svelte/overview'])

    def test_trailing_horizontal_space_is_not_part_of_an_include_path(self):
        files = self.raw('@include .generated/part.md \t \n')
        _, texts = sd.render_docs(files, sd.ALL_TOPICS, include_from=files)
        self.assertIn('included text', texts['docs/svelte/overview'])

    def test_parent_directory_absolute_nul_and_backslash_includes_fail(self):
        for target in ('../../etc/hostname', '/etc/hostname', 'a\0b', '.generated\\part.md', '', '.', 'a/../b'):
            files = self.raw('@include %s\n' % target)
            with self.assertRaises(sd.DocsError, msg=repr(target)):
                sd.render_docs(files, sd.ALL_TOPICS, include_from=files)

    def test_an_include_that_leaves_the_root_by_resolution_fails(self):
        files = self.raw('@include ../../../x.md\n')
        files['x.md'] = b'outside\n'
        with self.assertRaises(sd.DocsError):
            sd.render_docs(files, sd.ALL_TOPICS, include_from=files)

    def test_a_missing_target_and_deep_nesting_fail(self):
        files = self.raw('@include .generated/none.md\n')
        with self.assertRaises(sd.DocsError):
            sd.render_docs(files, sd.ALL_TOPICS, include_from=files)
        files = self.raw('@include .generated/part.md\n', target=b'@include part.md\n')
        with self.assertRaises(sd.DocsError):
            sd.render_docs(files, sd.ALL_TOPICS, include_from=files)

    def test_includes_are_not_resolved_when_no_pristine_copy_is_given(self):
        files = self.raw('@include ../../../../etc/hostname\n')
        _, texts = sd.render_docs(files, sd.ALL_TOPICS)
        self.assertIn('@include', texts['docs/svelte/overview'])


class Classes(unittest.TestCase):
    def test_equal_to_option_two_then_raw_else_reviewed(self):
        one = {'sections.json': b'a', 'pages/docs/svelte/a.txt': b'1', 'pages/docs/svelte/b.txt': b'2',
               'pages/docs/svelte/c.txt': b'3'}
        two = {'sections.json': b'a', 'pages/docs/svelte/a.txt': b'1', 'pages/docs/svelte/b.txt': b'X',
               'pages/docs/svelte/c.txt': b'Y'}
        raw = {'pages/docs/svelte/a.txt': b'1', 'pages/docs/svelte/b.txt': b'2'}
        classes = sd.classify(one, two, raw)
        self.assertEqual(classes, {'sections.json': 'opt2', 'pages/docs/svelte/a.txt': 'opt2',
                                   'pages/docs/svelte/b.txt': 'raw', 'pages/docs/svelte/c.txt': 'reviewed'})

    def test_a_page_only_in_option_one_is_reviewed(self):
        self.assertEqual(sd.classify({'p': b'1'}, {}, {}), {'p': 'reviewed'})

    def test_the_report_is_canonical_and_holds_only_path_class_and_sha256(self):
        files, classes = support.snapshot_files()
        one = sd.build_report(files, classes)
        two = sd.build_report(dict(reversed(list(files.items()))), classes)
        self.assertEqual(one, two)
        obj = json.loads(one)
        self.assertEqual(set(obj), {'files', 'licenses', 'schema'})
        self.assertTrue(all(set(e) == {'class', 'path', 'sha256'} for e in obj['files']))
        self.assertEqual(one, sd.canonical_bytes(obj))
        self.assertNotIn(b'/home', one)

    def test_the_reviewed_summary_is_a_fenced_block_of_single_quoted_ascii_paths(self):
        block = sd.summary_block(['pages/docs/kit/$app-server.txt', 'pages/docs/kit/é.txt'])
        lines = block.split('\n')
        self.assertEqual(lines[1], '```')
        self.assertEqual(lines[-1], '```')
        self.assertEqual(lines[2], "'pages/docs/kit/$app-server.txt'")
        self.assertEqual(lines[3], "'pages/docs/kit/\\xe9.txt'")


class LockShape(unittest.TestCase):
    def lock(self):
        files, classes = support.snapshot_files()
        return support.make_lock(files, classes)[0]

    def test_a_valid_lock_has_no_problems(self):
        self.assertEqual(sd.lock_problems(self.lock()), [])

    def test_unknown_keys_missing_keys_and_wrong_types_are_problems(self):
        for mutate in (lambda l: l.update({'exception': True}), lambda l: l.update({'topics': ['cli']}),
                       lambda l: l.pop('osv'), lambda l: l.update({'schema': 2}),
                       lambda l: l['sources']['svelte'].update({'extra': 1}),
                       lambda l: l['sources']['svelte'].update({'commit': 'abc'}),
                       lambda l: l['svelte_dev'].update({'verified': 'yes'}),
                       lambda l: l['svelte_dev'].update({'behind_by': True}),
                       lambda l: l['pnpm'].update({'tarball_sha512': 'ab' * 32}),
                       lambda l: l['osv'].update({'mal': 'maybe'}),
                       lambda l: l['resolved'].update({'svelte': '^5.0.0'}),
                       lambda l: l['registry_time_check'].update({'count': 0}),
                       lambda l: l.update({'before': '2026-11-27'})):
            lock = copy.deepcopy(self.lock())
            mutate(lock)
            self.assertTrue(sd.lock_problems(lock), mutate)

    def test_before_is_exactly_midnight_seven_days_before_the_review_day(self):
        self.assertEqual(sd.before_for('2026-12-04'), '2026-11-27T00:00:00Z')
        self.assertEqual(sd.before_for('2026-03-02'), '2026-02-23T00:00:00Z')
        with self.assertRaises(sd.DocsError):
            sd.before_for('2026-13-01')

    def test_time_parsing(self):
        self.assertIsNotNone(sd.parse_time('2026-11-20T19:07:12.345Z'))
        for bad in ('2026-11-20', '2026-11-20T19:07:12+00:00', '2026-11-31T00:00:00Z', None, 5):
            self.assertIsNone(sd.parse_time(bad))


class GateCheckPasses(unittest.TestCase):
    def test_no_docs_directory_is_not_a_failure(self):
        files = {'apps/dashboard/package-lock.json': support.app_lock_bytes()}
        self.assertEqual(check(files), [])

    def test_a_valid_snapshot_passes(self):
        self.assertEqual(check(tree_files()), [])

    def test_a_valid_snapshot_passes_from_a_real_git_tree(self):
        with support.Scratch() as s:
            repo, _ = support.make_repo(s.path, 'r', {k: v for k, v in tree_files().items()})
            self.assertEqual(sd.gate_check(str(repo), rev='HEAD', today='2026-12-05'), [])

    def test_a_valid_snapshot_passes_from_a_directory(self):
        with support.Scratch() as s:
            for path, data in tree_files().items():
                if path.startswith(DOCS):
                    target = s.path / path[len(DOCS):]
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            tree = sd.tree_from_directory(str(s.path))
            self.assertEqual(sd.gate_check(None, tree=tree, today='2026-12-05', app_lock=support.app_lock_bytes()), [])

    def test_runtime_start_without_a_run_date_skips_every_run_date_rule(self):
        files = tree_files()
        self.assertEqual(sd.gate_check(None, tree=gate.MemTree(files), today=None), [])
        self.assertTrue(check(files, today='2026-12-20'))
        future = tree_files(review='2027-01-10')
        self.assertEqual(sd.gate_check(None, tree=gate.MemTree(future), today=None), [])
        self.assertTrue(check(future, today='2026-12-05'))

    def test_the_gate_py_call_shape(self):
        import inspect
        params = list(inspect.signature(sd.gate_check).parameters)
        self.assertEqual(params, ['repo_root', 'tree', 'rev', 'today', 'base_rev', 'notices', 'app_lock', 'reviewed'])

    def test_a_docs_only_refresh_is_judged_by_the_docs_locks_own_window(self):
        # the app lock stamp is not consulted: only the docs lock's review date and today
        self.assertEqual(check(tree_files(review='2026-12-03'), today='2026-12-06'), [])


def tf(**kw):
    return tree_files(**kw)


def page_edit(slug, data=None, append=None):
    """A valid tree whose page `slug` has other bytes, with the manifest and lock following (only the page differs)."""
    files = tf()
    key = page_key(slug)
    files[key] = data if data is not None else files[key] + append
    return support.rehash(files)


def sections_edit(mutate):
    """A valid tree whose sections.json was edited by `mutate(obj)` and re-serialised compactly, manifest and lock following."""
    files = tf()
    key = DOCS + 'sections.json'
    obj = json.loads(files[key])
    mutate(obj)
    files[key] = sd.js_json(obj)
    return support.rehash(files)


def sections_raw(data):
    files = tf()
    files[DOCS + 'sections.json'] = data
    return support.rehash(files)


def manifest_edit(mutate, canonical=True):
    files = tf()
    obj = json.loads(files[DOCS + 'manifest.json'])
    mutate(obj)
    if canonical:
        return support.write_manifest(files, obj)
    raw = json.dumps(obj, sort_keys=True, indent=2).encode() + b'\n'
    files[DOCS + 'manifest.json'] = raw
    return support.set_lock(files, lambda lock: lock.update(manifest_sha256=sd.sha256_hex(raw)))


def lock_edit(mutate, **kw):
    return with_lock(mutate, **kw)


def app_lock_with(**versions):
    files = tf()
    files[sd.APP_LOCK_REL] = support.app_lock_bytes(**versions)
    return files


def hidden(ch):
    return lambda: check(page_edit('docs/svelte/overview', append=('x%sy' % ch).encode('utf-8')))


def slug_case(slug):
    def build():
        def mutate(obj):
            obj['docs/svelte/overview']['slug'] = slug
        return check(sections_edit(mutate))
    return build


def three_big_pages():
    files, classes = support.snapshot_files()
    sections = json.loads(files['sections.json'])
    for i in range(3):
        files['pages/docs/svelte/big%d.txt' % i] = b'x' * 800 * 1024
        sections['docs/svelte/big%d' % i] = {'metadata': {'title': 'Big'}, 'slug': 'docs/svelte/big%d' % i}
    files['sections.json'] = sd.js_json(sections)
    return check(tree_files(files=files, classes={p: 'opt2' for p in files}))


def big_licences():
    files = tf()
    big = b'MIT License. Permission is hereby granted. ' + b'x' * 900 * 1024
    for key in sd.SOURCE_KEYS:
        support.set_licence(files, key, big)
    return check(files)


def drop_cli():
    files = tf()
    for key in [k for k in files if '/cli/' in k]:
        del files[key]
    sections = {k: v for k, v in json.loads(files[DOCS + 'sections.json']).items() if '/cli/' not in k}
    files[DOCS + 'sections.json'] = sd.js_json(sections)
    manifest = json.loads(files[DOCS + 'manifest.json'])
    manifest['files'] = [e for e in manifest['files'] if '/cli/' not in e['path']]
    support.write_manifest(files, manifest)
    return check(support.rehash(files))


def exempt_newest_late():
    # review 2026-12-02: before 2026-11-25; the tool commit is the named exception (dated 11-26); a package of its lock
    # was published after before and before the commit date
    files = tree_files(review='2026-12-02')
    support.set_lock(files, lambda lock: lock['registry_time_check'].update(newest_time='2026-11-25T12:00:00.000Z'))
    return check(files, today='2026-12-03')


def newest_after_commit():
    def mutate(lock):
        lock['svelte_dev'].update(date='2026-11-20T00:00:00Z')
        lock['registry_time_check'].update(newest_time='2026-11-21T00:00:00.000Z')
    return check(with_lock(mutate))


def dev_commit_inside_cooldown(extra=None):
    def mutate(lock):
        lock['svelte_dev'].update(commit='a' * 40, date='2026-11-29T00:00:00Z')
        lock['registry_time_check'].update(newest_time='2026-11-20T00:00:00.000Z')
        if extra:
            lock['svelte_dev'].update(extra)
    return check(with_lock(mutate))


def exemption_day_passed():
    entry = dict(gate.COOLDOWN_EXCEPTIONS[0], last_review_day='2026-12-01')
    with mock.patch.object(gate, 'COOLDOWN_EXCEPTIONS', (entry,)):
        return check(tree_files(review='2026-12-02'), today='2026-12-03')


def dup_manifest_path(obj):
    obj['files'].append(dict(obj['files'][0]))


def sort_manifest(obj):
    obj['files'].sort(key=lambda e: e['path'])


def invalid_name_entry(obj):
    obj['files'].append({'bytes': 1, 'class': 'opt2', 'path': 'pages/docs/svelte/.hidden.txt', 'sha256': '0' * 64})
    sort_manifest(obj)


def reverse_manifest(obj):
    obj['files'].reverse()


def set_class(value):
    def mutate(obj):
        obj['files'][0]['class'] = value
    return lambda: check(manifest_edit(mutate))


def stale_review(review, today):
    return lambda: check(tree_files(review=review), today=today)


def github(mutate):
    return lambda: check(with_lock(mutate))


def dev_update(**kw):
    return github(lambda lock: lock['svelte_dev'].update(kw))


def not_utf8():
    files = tf()
    files[page_key('docs/svelte/overview')] = b'\xff\xfe broken'
    return check(support.rehash(files))


def swap_mode(mode, slug='docs/svelte/overview'):
    def build():
        files = tf()
        files[page_key(slug)] = (mode, files[page_key(slug)])
        return check(files)
    return build


def with_extra(path, data=b'x\n'):
    return lambda: check(tf(extra={DOCS + path: data}))


def lock_replaced(fn):
    def build():
        raw = tf()[DOCS + 'svelte-docs.lock']
        return check(tf(lock_bytes=fn(raw)))
    return build


def lock_indent2():
    obj = json.loads(tf()[DOCS + 'svelte-docs.lock'])
    return check(tf(lock_bytes=(json.dumps(obj, sort_keys=True, indent=2) + '\n').encode()))


def schema_float():
    raw = tf()[DOCS + 'svelte-docs.lock']
    return check(tf(lock_bytes=raw.replace(b'"schema": 1', b'"schema": 1.0')))


def lock_without(key):
    return lambda: check(with_lock(lambda lock: lock.pop(key)))


def lock_with(**kw):
    return lambda: check(with_lock(lambda lock: lock.update(kw)))


NEGATIVE = [
    # ---- the closed set (SD-SET)
    ('a_markdown_file', ['SD-SET'], with_extra('README.md')),
    ('a_markdown_page', ['SD-SET'], with_extra('pages/docs/svelte/x.md')),
    ('a_dot_entry', ['SD-SET'], with_extra('.hidden')),
    ('a_dot_page_name', ['SD-SET'], with_extra('pages/docs/svelte/.x.txt')),
    ('a_json_file_outside_the_set', ['SD-SET'], with_extra('other.json')),
    ('a_page_two_levels_deep', ['SD-SET'], with_extra('pages/docs/svelte/a/b.txt')),
    ('an_extra_licence_file', ['SD-SET'], with_extra('LICENSES/notes.txt')),
    ('a_dot_licence_file', ['SD-SET'], with_extra('LICENSES/.x.txt')),
    ('a_symlink_page', ['SD-SET', 'SD-MANIFEST'], swap_mode('120000')),
    ('an_executable_page', ['SD-SET', 'SD-MANIFEST'], swap_mode('100755')),
    ('a_missing_sections_json', ['SD-SET'], lambda: check(tf(drop=[DOCS + 'sections.json']))),
    ('a_topic_outside_the_constant', ['SD-SET'], with_extra('pages/docs/other/overview.txt')),
    ('an_ai_page', ['SD-SET', 'SD-TOPICS'], with_extra('pages/docs/ai/overview.txt')),
    # ---- the licence notices (SD-LICENSE)
    ('a_missing_licence_file', ['SD-LICENSE'], lambda: check(tf(drop=[DOCS + 'LICENSES/kit.txt']))),
    ('a_licence_file_other_than_the_recorded_notice', ['SD-LICENSE'],
     with_extra('LICENSES/cli.txt', b'Proprietary. Permission is hereby granted to nobody.\n')),
    ('a_licence_file_that_differs_by_one_byte', ['SD-LICENSE'],
     with_extra('LICENSES/svelte.txt', support.MIT + b' ')),
    # ---- the lock (SD-LOCK)
    ('a_lock_field_named_exception', ['SD-LOCK'], lock_with(exception={'repo': 'sveltejs/svelte.dev'})),
    ('a_topic_added_in_the_lock', ['SD-LOCK'], lock_with(topics=['cli', 'kit', 'svelte', 'ai'])),
    ('a_missing_lock_field', ['SD-LOCK'], lock_without('port_check')),
    ('a_missing_licences_field', ['SD-LOCK'], lock_without('licenses')),
    ('a_licences_field_with_a_fifth_name', ['SD-LOCK'],
     lock_with(licenses=dict({k: support.LICENSE_HASH for k in sd.SOURCE_KEYS}, extra='0' * 64))),
    ('an_exception_field_inside_the_tool_commit_record', ['SD-LOCK'],
     github(lambda lock: lock['svelte_dev'].update(exception='sync-docs'))),
    ('a_lock_not_in_canonical_form', ['SD-LOCK'], lock_indent2),
    ('a_lock_that_is_not_json', ['SD-LOCK'], lambda: check(tf(lock_bytes=b'{not json'))),
    ('a_lock_with_a_duplicate_key', ['SD-LOCK'], lock_replaced(lambda raw: raw.replace(b'{', b'{"schema": 1,', 1))),
    ('a_schema_written_as_a_float', ['SD-LOCK'], schema_float),
    ('a_schema_of_two', ['SD-LOCK'], lock_with(schema=2)),
    # ---- the manifest (SD-MANIFEST)
    ('a_flipped_page_byte', ['SD-MANIFEST'], lambda: check(_flip())),
    ('an_edited_manifest', ['SD-MANIFEST', 'SD-LOCK'], lambda: check(_edit_manifest_bytes())),      # a class is in the report too
    ('a_manifest_that_does_not_equal_the_locks_hash', ['SD-MANIFEST'], lock_with(manifest_sha256='0' * 64)),
    ('a_page_file_not_in_the_manifest', ['SD-MANIFEST'], with_extra('pages/docs/svelte/extra.txt', b'extra\n')),
    ('a_manifest_entry_without_a_file', ['SD-MANIFEST'],
     lambda: check(tf(drop=[page_key('docs/svelte/overview')]))),
    ('a_manifest_with_sorted_entries_in_another_layout', ['SD-MANIFEST'],
     lambda: check(manifest_edit(sort_manifest, canonical=False))),
    ('a_manifest_with_unsorted_entries_in_canonical_layout', ['SD-MANIFEST'],
     lambda: check(manifest_edit(reverse_manifest))),
    ('a_manifest_with_a_duplicate_path', ['SD-MANIFEST'], lambda: check(manifest_edit(dup_manifest_path))),
    ('a_manifest_entry_with_an_extra_key', ['SD-MANIFEST'],
     lambda: check(manifest_edit(lambda obj: obj['files'][0].update(extra=1)))),
    ('a_manifest_that_is_not_an_object_of_files', ['SD-MANIFEST'],
     lambda: check(manifest_edit(lambda obj: obj.update(more=1)))),
    ('a_manifest_without_the_sections_entry', ['SD-MANIFEST'],
     lambda: check(manifest_edit(lambda obj: obj.update(files=[e for e in obj['files'] if e['path'] != 'sections.json'])))),
    # ---- names
    ('a_manifest_path_outside_the_entry_pattern', ['SD-NAMES'], lambda: check(manifest_edit(invalid_name_entry))),
    # ---- content
    ('a_page_that_is_not_utf8', ['SD-CONTENT'], not_utf8),
] + [('a_page_with_%s' % name, ['SD-CONTENT'], hidden(ch)) for name, ch in (
    ('a_zero_width_space', '​'), ('a_bidi_override', '‮'), ('a_tag_character', '\U000e0041'),
    ('a_byte_order_mark', '﻿'), ('a_carriage_return', '\r'), ('a_nul', '\0'), ('an_escape', '\x1b'),
    ('a_bell', '\x07'), ('a_delete', '\x7f'), ('a_c1_control', '\x85'), ('a_private_use_character', ''))] + [
    # ---- sections.json (SD-SECTIONS)
    ('sections_with_use_cases', ['SD-SECTIONS'],
     lambda: check(sections_edit(lambda o: o['docs/svelte/overview']['metadata'].update(use_cases='x')))),
    ('sections_with_an_extra_key', ['SD-SECTIONS'],
     lambda: check(sections_edit(lambda o: o['docs/svelte/overview'].update(extra=1)))),
    ('sections_with_a_long_title', ['SD-SECTIONS'],
     lambda: check(sections_edit(lambda o: o['docs/svelte/overview']['metadata'].update(title='x' * 201)))),
    ('sections_with_a_hidden_character_in_a_title', ['SD-CONTENT', 'SD-SECTIONS'],
     lambda: check(sections_edit(lambda o: o['docs/svelte/overview']['metadata'].update(title='a​b')))),
    ('sections_that_name_other_pages_than_the_manifest', ['SD-SECTIONS'],
     lambda: check(sections_edit(lambda o: o.update({'docs/svelte/zzz': {'metadata': {'title': 'Z'}, 'slug': 'docs/svelte/zzz'}})))),
    ('sections_that_are_not_compact_json', ['SD-SECTIONS'],
     lambda: check(sections_raw(json.dumps(json.loads(tf()[DOCS + 'sections.json']), indent=1).encode()))),
    ('sections_whose_key_is_not_the_slug', ['SD-SECTIONS'],
     lambda: check(sections_edit(lambda o: o['docs/svelte/overview'].update(slug='docs/svelte/start')))),
    ('sections_that_are_not_json', ['SD-SECTIONS'], lambda: check(sections_raw(b'{nope'))),
] + [('a_slug_%s' % name, ['SD-SECTIONS'], slug_case(slug)) for name, slug in (
    ('parent_dir', 'docs/kit/..'), ('current_dir', 'docs/kit/.'), ('with_a_space', 'docs/kit/a b'),
    ('of_the_ai_topic', 'docs/ai/x'), ('empty_name', 'docs/kit/'))] + [
    # ---- topics
    ('a_manifest_without_the_cli_topic', ['SD-TOPICS'], drop_cli),
    # ---- class
    ('a_class_other_than_the_three', ['SD-CLASS'], set_class('other')),
    ('a_class_that_is_null', ['SD-CLASS'], set_class(None)),
    ('a_class_in_upper_case', ['SD-CLASS'], set_class('OPT2')),
    # ---- size
    ('three_pages_over_the_total_bound', ['SD-SIZE'], three_big_pages),
    ('licence_files_that_push_the_total_over_the_bound', ['SD-SIZE', 'SD-LICENSE'], big_licences),
    ('one_page_over_the_file_bound', ['SD-SIZE', 'SD-MANIFEST'],
     lambda: check(tf(extra={page_key('docs/svelte/overview'): b'x' * (sd.MAX_PAGE_BYTES + 1)}))),
    # ---- tags, versions, the app lock
    ('a_tag_with_another_version', ['SD-TAGS'],
     github(lambda l: l['sources']['svelte'].update(tag='svelte@5.59.1'))),
    ('a_tag_with_another_name', ['SD-TAGS'], github(lambda l: l['sources']['kit'].update(tag='kit@3.4.1'))),
    ('svelte_that_differs_in_minor', ['SD-VERSIONS'], lambda: check(app_lock_with(svelte='5.60.2'))),
    ('svelte_that_differs_in_major', ['SD-VERSIONS'], lambda: check(app_lock_with(svelte='6.59.2'))),
    ('kit_that_differs_in_minor', ['SD-VERSIONS'], lambda: check(app_lock_with(**{'@sveltejs/kit': '3.5.1'}))),
    ('mcp_that_differs_in_patch', ['SD-VERSIONS'], lambda: check(app_lock_with(**{'@sveltejs/mcp': '0.1.32'}))),
    ('a_missing_app_lock', ['SD-APPLOCK'], lambda: check(tf(drop=[sd.APP_LOCK_REL]))),
    ('an_app_lock_without_the_packages', ['SD-APPLOCK'], lambda: check(tf(extra={sd.APP_LOCK_REL: b'{"packages": {}}'}))),
    # ---- the cooldown (SD-COOLDOWN)
    ('before_that_is_not_review_minus_seven_days', ['SD-COOLDOWN'], github(lambda l: l.update(before='2026-11-28T00:00:00Z'))),
    ('a_review_date_after_the_run_date', ['SD-COOLDOWN'], stale_review('2026-12-04', '2026-12-03')),
    ('a_review_date_far_in_the_future', ['SD-COOLDOWN'], stale_review('2027-01-10', '2026-12-05')),
    ('a_review_date_older_than_the_window', ['SD-COOLDOWN'], stale_review('2026-12-01', '2026-12-05')),
    ('a_run_date_that_is_not_a_day', ['SD-COOLDOWN'], stale_review('2026-12-04', 'yesterday')),
    ('a_source_registry_time_after_before', ['SD-COOLDOWN'],
     github(lambda l: l['sources']['svelte'].update(registry_time='2026-11-27T00:00:01.000Z'))),
    ('pnpm_published_after_before', ['SD-COOLDOWN'],
     github(lambda l: l['pnpm'].update(registry_time='2026-11-27T00:00:01.000Z'))),
    ('a_tool_commit_inside_the_cooldown_that_is_not_the_exception', ['SD-COOLDOWN'], dev_commit_inside_cooldown),
    ('the_same_with_a_lock_field_that_claims_an_exception', ['SD-LOCK'],
     lambda: dev_commit_inside_cooldown({'exception': 'sync-docs'})),
    ('a_review_day_after_the_last_review_day', ['SD-COOLDOWN'], exemption_day_passed),
    ('a_newest_package_time_after_before', ['SD-COOLDOWN'], exempt_newest_late),
    ('a_newest_package_time_after_the_commit_date', ['SD-COOLDOWN'], newest_after_commit),
    # ---- the recorded GitHub and OSV facts (SD-GITHUB)
    ('a_committer_other_than_github', ['SD-GITHUB'], dev_update(committer='someone')),
    ('an_unverified_commit', ['SD-GITHUB'], dev_update(verified=False)),
    ('a_signature_reason_other_than_valid', ['SD-GITHUB'], dev_update(reason='unsigned')),
    ('a_compare_status_of_behind', ['SD-GITHUB'], dev_update(compare_status='behind', behind_by=1)),
    ('a_compare_status_of_diverged', ['SD-GITHUB'], dev_update(compare_status='diverged')),
    ('a_commit_that_is_ahead_and_behind', ['SD-GITHUB'], dev_update(compare_status='ahead', behind_by=2)),
    ('an_osv_malware_hit', ['SD-GITHUB'], github(lambda l: l['osv'].update(mal='HIT'))),
]

add_cases(GateCheckNegatives := type('GateCheckNegatives', (unittest.TestCase,), {
    '__doc__': 'Every rule of C.3 and the snapshot-check row of "Checks before merge": one failing tree each; each case '
               'asserts the exact set of codes it produces.'}), NEGATIVE)


def _flip():
    files = tf()
    key = page_key('docs/svelte/overview')
    files[key] = files[key][:-3] + b'X' + files[key][-2:]
    return files


def _edit_manifest_bytes():
    files = tf()
    key = DOCS + 'manifest.json'
    raw = files[key].replace(b'"opt2"', b'"raw"', 1)
    files[key] = raw
    return files


class GateCheckNoticesAndExemption(unittest.TestCase):
    def test_the_exemption_commit_inside_the_cooldown_passes_through_the_constant_only(self):
        # review 2026-12-02: before = 2026-11-25, the commit (2026-11-26) is inside the cooldown, review day is on or
        # before last_review_day, and the commit equals the constant
        self.assertEqual(check(tree_files(review='2026-12-02'), today='2026-12-03'), [])
        self.assertTrue(gate.cooldown_exception_applies(sd.SVELTE_DEV, support.DEV, 'sync-docs', '2026-12-02'))

    def test_on_review_day_2026_12_04_the_normal_rule_passes_and_the_exemption_is_unused(self):
        self.assertFalse(gate.cooldown_exception_applies(sd.SVELTE_DEV, support.DEV, 'sync-docs', '2026-12-04'))
        self.assertEqual(check(tree_files(review='2026-12-04'), today='2026-12-05'), [])

    def test_the_exemption_is_a_constant_not_a_lock_value(self):
        src = pathlib.Path(sd.__file__).read_text()
        self.assertIn('gate.cooldown_exception_applies', src)
        self.assertNotIn("lock['exception", src)
        self.assertEqual(set(sd.LOCK_TOP_KEYS) & {'exception', 'exceptions', 'topics'}, set())

    def test_patch_drift_and_sv_drift_are_notices_only(self):
        files = tree_files()
        files[sd.APP_LOCK_REL] = support.app_lock_bytes(svelte='5.59.9')
        files['tools/dashboard/generate.py'] = b"SV_VERSION = '1.8.0'\n"
        notices = []
        self.assertEqual(check(files, notices=notices), [])
        text = '\n'.join(notices)
        self.assertIn('patch drift: svelte', text)
        self.assertIn('sv drift: generator pin 1.8.0, docs lock 1.7.1', text)

    def test_an_unreadable_generator_pin_is_a_notice(self):
        files = tree_files()
        files['tools/dashboard/generate.py'] = b"SV_VERSION = '1.' + '8'\n"
        notices = []
        self.assertEqual(check(files, notices=notices), [])
        self.assertIn('generator pin is not readable', '\n'.join(notices))

    def test_reviewed_pages_come_back_as_a_list_and_a_counting_notice(self):
        files, classes = support.snapshot_files()
        classes = dict(classes)
        classes['pages/docs/svelte/$state.txt'] = 'reviewed'
        notices, reviewed = [], []
        self.assertEqual(check(tree_files(files=files, classes=classes), notices=notices, reviewed=reviewed), [])
        self.assertEqual(reviewed, ['pages/docs/svelte/$state.txt'])
        self.assertEqual([n for n in notices if 'reviewed' in n], ["1 page(s) of class reviewed need a person's reading (see the job summary)"])

    def test_no_reviewed_page_means_no_list_and_no_notice(self):
        notices, reviewed = [], []
        check(tree_files(), notices=notices, reviewed=reviewed)
        self.assertEqual(reviewed, [])
        self.assertFalse([n for n in notices if 'reviewed' in n])


class JobSummary(unittest.TestCase):
    """The reviewed pages and the notices reach the job summary quoted so that no page name or lock value can inject a
    shell expansion, Markdown or HTML."""

    HOSTILE = ['pages/docs/svelte/$state.txt', 'a`b', 'a\nb', 'a|b', 'a<b>c', "a'b", 'a"b', '```', '- x', '[x](javascript:1)',
               '\u202e', '\U000e0041', '\x1b[31m', '${IFS}$(id)']

    def test_a_dollar_path_is_one_single_quoted_line_inside_the_fence(self):
        text = sd.summary_block(['pages/docs/svelte/$state.txt'])
        self.assertEqual(text.split('\n'), ['reviewed pages (1):', '```', "'pages/docs/svelte/$state.txt'", '```'])

    def test_every_hostile_name_is_exactly_one_ascii_single_quoted_line_that_cannot_close_the_fence(self):
        text = sd.summary_block(self.HOSTILE)
        lines = text.split('\n')
        body = lines[2:-1]
        self.assertEqual(lines[0], 'reviewed pages (%d):' % len(self.HOSTILE))
        self.assertEqual((lines[1], lines[-1]), ('```', '```'))
        self.assertEqual(len(body), len(self.HOSTILE))
        for line in body:
            self.assertTrue(line.isascii() and line.isprintable(), line)
            self.assertTrue(line.startswith("'") and line.endswith("'"), line)
            self.assertNotIn('`', line[:1])
            self.assertEqual(line.count("'") - line.count("\\'"), 2, line)       # no unescaped quote inside

    def test_the_quoting_round_trips_through_python_literal_evaluation(self):
        import ast
        for name in self.HOSTILE:
            self.assertEqual(ast.literal_eval(sd.quote_line(name)), name)

    def test_summary_text_puts_notices_in_their_own_fenced_block_of_quoted_lines(self):
        text = sd.summary_text(['pages/docs/svelte/$state.txt'], ['patch drift: svelte docs lock 5.59.2', 'x|<b>'])
        lines = text.split('\n')
        self.assertEqual(lines[:4], ['reviewed pages (1):', '```', "'pages/docs/svelte/$state.txt'", '```'])
        self.assertEqual(lines[4:], ['notices (2):', '```', "'patch drift: svelte docs lock 5.59.2'", "'x|<b>'", '```', ''])

    def test_without_notices_there_is_no_notice_block(self):
        self.assertNotIn('notices', sd.summary_text([], []))


    def test_the_live_port_check_that_did_not_run_or_was_not_equal_is_a_notice(self):
        notices = []
        check(with_lock(lambda l: l['port_check'].update({'live_checked': False, 'live_equal': False})), notices=notices)
        self.assertIn('not run', '\n'.join(notices))
        notices = []
        check(with_lock(lambda l: l['port_check'].update({'live_equal': False})), notices=notices)
        self.assertIn('did not equal', '\n'.join(notices))

    def test_failure_messages_are_printable_ascii(self):
        files = tree_files(extra={DOCS + 'pages/docs/svelte/x‮.txt': b'x'})
        self.assertTrue(check(files))
        for message in check(files):
            self.assertTrue(message.isascii())


FIXTURES = pathlib.Path(support.FIXTURES)


class LiveSlugs(unittest.TestCase):
    """The recorded keys of the live sections.json: why the pattern is as wide as it is."""

    def slugs(self):
        return (FIXTURES / 'live-slugs-2026-11-26.txt').read_text().split()

    def test_there_are_206_live_slugs_and_every_one_outside_ai_matches_the_pattern(self):
        slugs = self.slugs()
        self.assertEqual(len(slugs), 206)
        kept = [s for s in slugs if not s.startswith('docs/ai/')]
        self.assertEqual(len(kept), 189)
        self.assertEqual([s for s in kept if not gate.SLUG_RE.fullmatch(s)], [])
        for slug in kept:
            self.assertTrue(gate.PAGE_RE.fullmatch(sd.page_path(slug)))

    def test_the_ai_slugs_do_not_match(self):
        ai = [s for s in self.slugs() if s.startswith('docs/ai/')]
        self.assertEqual(len(ai), 17)
        self.assertEqual([s for s in ai if gate.SLUG_RE.fullmatch(s)], [])

    def test_a_narrower_pattern_would_reject_thirteen_of_them(self):
        import re
        narrow = re.compile(r'^docs/(cli|kit|svelte)/[a-z0-9$_-][a-z0-9$_.-]*$')
        kept = [s for s in self.slugs() if not s.startswith('docs/ai/')]
        self.assertEqual(len([s for s in kept if not narrow.fullmatch(s)]), 13)

    def test_the_traversal_slugs_do_not_match(self):
        for slug in ('docs/kit/..', 'docs/kit/.', 'docs/kit/', 'docs/kit/a/b', 'docs/kit/.hidden'):
            self.assertIsNone(gate.SLUG_RE.fullmatch(slug), slug)

    def test_a_real_sized_snapshot_of_the_live_names_round_trips_through_the_checks(self):
        files = {'sections.json': None}
        sections = {}
        for slug in [s for s in self.slugs() if not s.startswith('docs/ai/')]:
            sections[slug] = {'metadata': {'title': slug.split('/')[-1]}, 'slug': slug}
            files[sd.page_path(slug)] = ('Text of %s.\n' % slug).encode()
        files['sections.json'] = sd.js_json(sections)
        self.assertEqual(check(tree_files(files=files, classes={p: 'opt2' for p in files})), [])


class GateWiring(unittest.TestCase):
    """`gate.py svelte-docs` calls gate_check on a real git tree (the way CI runs it: main's script, a head revision)."""

    def run_gate(self, repo, *extra):
        proc = box.run_program(['/usr/bin/python3', '-I', '-B', str(support.ROOT / 'tools' / 'dashboard' / 'gate.py'),
                               'svelte-docs', '--repo', str(repo), '--rev', 'HEAD', *extra],
                              stdout=box.PIPE, stderr=box.PIPE, cwd=str(support.ROOT), env={'PATH': '/usr/bin:/bin'})
        return proc.returncode, proc.stdout.decode()

    def test_pass_fail_and_absent_through_the_real_script(self):
        with support.Scratch() as s:
            repo, _ = support.make_repo(s.path, 'ok', tree_files())
            code, out = self.run_gate(repo, '--today', '2026-12-05')
            self.assertEqual(code, 0, out)
            files = tree_files()
            key = page_key('docs/svelte/overview')
            files[key] = files[key] + b'x'
            bad, _ = support.make_repo(s.path, 'bad', files)
            code, out = self.run_gate(bad, '--today', '2026-12-05')
            self.assertEqual(code, 1)
            self.assertIn("FAIL SD-GATE-CHECK 'apps/dashboard/svelte-docs': SD-MANIFEST:", out)
            none, _ = support.make_repo(s.path, 'none', {'a.txt': b'a'})
            self.assertEqual(self.run_gate(none, '--today', '2026-12-05')[0], 0)
            self.assertEqual(self.run_gate(none)[0], 0)
            # no --today: gate.py reads the UTC date from the system clock (exit 0 or 1 by the fixture's date, never 2)
            self.assertIn(self.run_gate(repo)[0], (0, 1))

    def test_box_refresh_docs_is_refused_with_the_one_message_and_never_reaches_main(self):
        """`box.py refresh-docs` used to hand over to svelte_docs.main; its install box has a network, and no networked step runs until the
        egress relay lands (docs/prds/prd_l1.md), so it refuses before it looks at the checkout, reaches svelte_docs or starts anything."""
        import contextlib
        import io
        expected = 'refused: %s (asked for: refresh-docs: its install box has a network)' % box.NETWORKED_REFUSAL
        with BoxScratch() as host:
            for argv in ([], ['--help'], ['--inputs', '/x', '--app-lock', '/y']):
                with mock.patch.object(box, 'import_lane', side_effect=AssertionError('svelte_docs was reached')), \
                        mock.patch.object(box, 'find_app_repo', side_effect=AssertionError('the checkout was looked at first')), \
                        mock.patch.object(sd, 'main', side_effect=AssertionError('main was reached')):
                    with self.assertRaises(box.BoxError) as caught:
                        box.cmd_refresh_docs()
                    self.assertEqual((str(caught.exception), caught.exception.code), (expected, 1))
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), mock.patch.object(sys, 'stderr', err):
                        self.assertEqual(box.main(['refresh-docs', *argv]), 1)
                    self.assertEqual(out.getvalue(), '')
                    self.assertIn(expected, err.getvalue())
            self.assertEqual(host.calls(), [])


class WindowFromGit(unittest.TestCase):
    """gate.py passes `--rev` and the base: whether the PR touches svelte-docs/ is read from git as the head's tree against
    the merge-base's (never against the HEAD of the checkout), so a docs-only refresh needs no re-stamp, an unrelated
    later PR is not judged by an old review date, and a PR branched before a refresh landed on main is not judged by it."""

    def repo(self, s, files=None, review='2026-12-01'):
        repo, base = support.make_repo(s.path, 'r', files if files is not None else tree_files(review=review))
        self.main = support.git(repo, 'branch', '--show-current')
        support.git(repo, 'branch', 'pr')
        return repo, base

    def commit(self, repo, branch, files):
        support.git(repo, 'checkout', '-q', branch)
        for rel, data in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        support.git(repo, 'add', '-A')
        support.git(repo, 'commit', '-q', '-m', 'x')
        sha = support.git(repo, 'rev-parse', 'HEAD')
        support.git(repo, 'checkout', '-q', self.main)
        return sha

    def edited_docs(self, review):
        files = tree_files(review=review)
        key = page_key('docs/svelte/overview')
        files[key] = files[key] + b'\nmore\n'
        return support.rehash(files)

    def test_an_unrelated_pr_is_not_judged_by_an_old_review_date(self):
        with support.Scratch() as s:
            repo, base = self.repo(s)
            head = self.commit(repo, 'pr', {'README.txt': b'unrelated\n'})
            self.assertIs(sd.docs_changed_since_merge_base(str(repo), head, base), False)
            self.assertEqual(sd.gate_check(str(repo), rev=head, today='2026-12-20', base_rev=base), [])

    def test_a_pr_that_changes_the_docs_is_judged_by_the_window(self):
        with support.Scratch() as s:
            repo, base = self.repo(s)
            head = self.commit(repo, 'pr', self.edited_docs('2026-12-01'))
            self.assertIs(sd.docs_changed_since_merge_base(str(repo), head, base), True)
            self.assertEqual(sd.gate_check(str(repo), rev=head, today='2026-12-03', base_rev=base), [])
            late = sd.gate_check(str(repo), rev=head, today='2026-12-20', base_rev=base)
            self.assertEqual(sorted({m.split(':')[0] for m in late}), ['SD-COOLDOWN'])

    def test_a_future_review_date_fails_whether_or_not_the_docs_changed(self):
        with support.Scratch() as s:
            repo, base = self.repo(s, review='2027-01-10')
            unchanged = self.commit(repo, 'pr', {'README.txt': b'unrelated\n'})
            self.assertIs(sd.docs_changed_since_merge_base(str(repo), unchanged, base), False)
            for rev in (unchanged, base):
                got = sd.gate_check(str(repo), rev=rev, today='2026-12-05', base_rev=base)
                self.assertEqual([m.split(':')[0] for m in got], ['SD-COOLDOWN'])
                self.assertIn('is after the run date', got[0])

    def test_the_head_checkout_cannot_switch_the_window_off(self):
        # the dashboard.yml layout: the repository is a checkout of the head itself, so HEAD == rev; only the base counts
        with support.Scratch() as s:
            repo, base = self.repo(s)
            head = self.commit(repo, 'pr', self.edited_docs('2026-12-01'))
            support.git(repo, 'checkout', '-q', 'pr')
            late = sd.gate_check(str(repo), rev=head, today='2026-12-20', base_rev=base)
            self.assertEqual(sorted({m.split(':')[0] for m in late}), ['SD-COOLDOWN'])

    def test_a_pr_branched_before_a_refresh_on_main_is_not_judged_by_it(self):
        with support.Scratch() as s:
            repo, old_base = self.repo(s)
            self.commit(repo, self.main, {k: v for k, v in tree_files(review='2026-12-04').items()})
            head = self.commit(repo, 'pr', {'README.txt': b'unrelated\n'})
            tip = support.git(repo, 'rev-parse', self.main)
            self.assertIs(sd.docs_changed_since_merge_base(str(repo), head, tip), False)
            self.assertEqual(sd.gate_check(str(repo), rev=head, today='2026-12-20', base_rev=tip), [])

    def test_a_pr_that_adds_the_docs_to_a_base_without_them_is_judged(self):
        with support.Scratch() as s:
            repo, base = self.repo(s, files={'a.txt': b'a\n'})
            head = self.commit(repo, 'pr', tree_files(review='2026-12-01'))
            self.assertIs(sd.docs_changed_since_merge_base(str(repo), head, base), True)
            self.assertTrue(sd.gate_check(str(repo), rev=head, today='2026-12-20', base_rev=base))

    def test_when_it_cannot_be_told_the_window_applies(self):
        with support.Scratch() as s:
            repo, base = self.repo(s)
            head = self.commit(repo, 'pr', {'README.txt': b'unrelated\n'})
            self.assertIsNone(sd.docs_changed_since_merge_base(str(repo), 'nonexistent-branch', base))
            self.assertIsNone(sd.docs_changed_since_merge_base(str(repo), head, 'f' * 40))
            self.assertIsNone(sd.docs_changed_since_merge_base(str(repo), head, '--upload-pack=x'))
            self.assertTrue(sd.gate_check(str(repo), rev=head, today='2026-12-20', base_rev='f' * 40))
            self.assertTrue(sd.gate_check(str(repo), rev=head, today='2026-12-20'))        # no base at all


class CheckCodes(unittest.TestCase):
    """Every check code is the subject of at least one negative case, and every case names real codes."""

    def test_every_code_is_covered_by_a_registered_negative_case(self):
        named = {code for table in support.TABLES for entry in table for code in entry[1]}
        self.assertEqual(sorted(set(sd.CHECK_CODES) - named), [])
        self.assertEqual(sorted(named - set(sd.CHECK_CODES)), [])

    def test_case_names_are_unique_and_each_case_has_its_own_method(self):
        names = [entry[0] for table in support.TABLES for entry in table]
        self.assertEqual(len(names), len(set(names)))


class SafeFiles(unittest.TestCase):
    def test_read_regular_file_refuses_a_link_and_a_large_file(self):
        with support.Scratch() as s:
            (s.path / 'a').write_bytes(b'abc')
            os.symlink(str(s.path / 'a'), str(s.path / 'b'))
            self.assertEqual(sd.read_regular_file(s.path / 'a', 10), b'abc')
            with self.assertRaises(sd.DocsError):
                sd.read_regular_file(s.path / 'b', 10)
            with self.assertRaises(sd.DocsError):
                sd.read_regular_file(s.path / 'a', 2)
            with self.assertRaises(sd.DocsError):
                sd.read_regular_file(s.path / 'missing', 2)

    def test_the_real_generator_pin_is_readable_when_generate_py_exists(self):
        if not (support.ROOT / sd.GENERATOR_REL).exists():
            self.skipTest('generate.py is not in this tree yet')
        self.assertEqual(sd.generator_sv_version(None, support.ROOT), '1.7.1')

    def test_the_generator_pin_is_read_by_ast_and_never_imported(self):
        with support.Scratch() as s:
            marker = s.path / 'marker'
            gen = s.path / 'tools' / 'dashboard'
            gen.mkdir(parents=True)
            (gen / 'generate.py').write_text("import os\nopen(%r, 'w').write('ran')\nSV_VERSION = '1.7.1'\n" % str(marker))
            self.assertEqual(sd.generator_sv_version(None, s.path), '1.7.1')
            self.assertFalse(marker.exists())
            (gen / 'generate.py').write_text("SV_VERSION = '1.7.1'\nSV_VERSION = '1.7.2'\n")
            self.assertIsNone(sd.generator_sv_version(None, s.path))


if __name__ == '__main__':
    unittest.main()
