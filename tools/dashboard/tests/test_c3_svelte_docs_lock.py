"""svelte_docs.py: the lock shape and the offline judgment on input that is malformed, unreadable or oversized, the
file readers, and the small network client. Every case asserts what the module refuses or reports, not only that the
line ran."""

import email.message
import io
import json
import os
import unittest
import urllib.error
import urllib.response
from unittest import mock

from tools.dashboard import gate, svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as support
from tools.dashboard.tests.svelte_docs_support import FakeNet, Scratch, check, tree_files


class SmallReaders(unittest.TestCase):
    def test_a_day_that_is_not_text_is_no_day(self):
        self.assertIsNone(sd.parse_day(20261204))
        self.assertIsNone(sd.parse_day(None))
        self.assertIsNone(sd.parse_day('2026-12-4'))
        self.assertIsNotNone(sd.parse_day('2026-12-04'))

    def test_text_without_a_front_matter_block_has_no_metadata_and_keeps_its_text(self):
        self.assertEqual(sd.extract_frontmatter('just text\n'), ({}, 'just text\n'))

    def test_a_front_matter_line_that_is_not_a_pair_continues_the_value_before_it(self):
        meta, body = sd.extract_frontmatter('---\ntitle: First\nsecond line\nthird\nname: x\n---\n\nBody\n')
        self.assertEqual(meta, {'title': 'First\nsecond line\nthird', 'name': 'x'})
        self.assertEqual(body, 'Body')

    def test_a_front_matter_block_without_any_pair_has_no_metadata_but_its_body_is_cut_off(self):
        meta, body = sd.extract_frontmatter('---\nnot a pair\nnor this\n---\n\nBody\n')
        self.assertEqual(meta, {})
        self.assertEqual(body, 'Body')

    def test_the_reviewed_pages_of_a_manifest_are_its_reviewed_entries_sorted(self):
        manifest = {'files': [{'path': 'pages/b.txt', 'class': 'reviewed'}, {'path': 'pages/a.txt', 'class': 'opt2'},
                              {'path': 'pages/a2.txt', 'class': 'reviewed'}]}
        self.assertEqual(sd.reviewed_paths(manifest), ['pages/a2.txt', 'pages/b.txt'])
        self.assertEqual(sd.reviewed_paths({}), [])

    def test_an_unregistered_check_code_is_a_programming_error(self):
        found = sd.Findings()
        with self.assertRaisesRegex(ValueError, 'unregistered check code SD-NOPE'):
            found.fail('SD-NOPE', 'x')
        self.assertEqual(found.failures, [])
        found.fail('SD-SET', 'a\x1b[31mred')
        self.assertEqual(len(found.failures), 1)
        self.assertTrue(found.failures[0].startswith('SD-SET: a'))
        self.assertNotIn('\x1b', found.failures[0])


class LockShape(unittest.TestCase):
    def lock(self):
        files, classes = support.snapshot_files()
        return support.make_lock(files, classes)[0]

    def test_the_lock_the_helpers_build_has_no_problem(self):
        self.assertEqual(sd.lock_problems(self.lock()), [])

    def test_a_lock_that_is_not_an_object_is_one_problem_and_nothing_more(self):
        for bad in ([], 'text', 5, None):
            problems = sd.lock_problems(bad)
            self.assertEqual(len(problems), 1, bad)
            self.assertIn('lock must be an object with exactly the keys', problems[0])

    def test_every_nested_record_that_is_not_an_object_is_named_and_the_rest_still_judged(self):
        for field in ('resolved', 'sources', 'svelte_dev', 'pnpm', 'osv', 'registry_time_check', 'port_check', 'licenses'):
            lock = self.lock()
            lock[field] = 'not an object'
            problems = sd.lock_problems(lock)
            self.assertEqual(len(problems), 1, (field, problems))
            self.assertTrue(problems[0].startswith(field + ' must be an object with exactly the keys'), problems)

    def test_a_nested_record_with_a_missing_key_is_refused_too(self):
        lock = self.lock()
        del lock['pnpm']['version']
        lock['osv']['extra'] = 1
        problems = sd.lock_problems(lock)
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(any(p.startswith('pnpm must be an object') for p in problems))
        self.assertTrue(any(p.startswith('osv must be an object') for p in problems))


class TreeReading(unittest.TestCase):
    def test_a_file_the_tree_cannot_size_and_that_is_too_large_is_a_size_failure_not_a_crash(self):
        class Unsized(gate.MemTree):
            def entries(self):
                return [gate.Entry(e.path, e.mode, e.oid, None) for e in super().entries()]

        files = tree_files()
        page = next(p for p in files if p.endswith('.txt') and '/pages/' in p)
        files[page] = b'x' * (sd.MAX_PAGE_BYTES + 1)
        failures = sd.gate_check(None, tree=Unsized(files), today=support.CLOCK, notices=[])
        sizes = [f for f in failures if f.startswith('SD-SIZE: ')]
        self.assertEqual(len(sizes), 1, failures)
        self.assertIn(page, sizes[0])
        self.assertIn('too large', sizes[0])

    def test_a_read_that_fails_for_another_reason_is_not_swallowed(self):
        class Broken(gate.MemTree):
            def read(self, entry, limit=gate.MAX_BLOB):
                if entry.path.endswith('manifest.json'):
                    raise gate.CannotCheck('the object store is gone')
                return super().read(entry, limit)

        with self.assertRaisesRegex(gate.CannotCheck, 'the object store is gone'):
            sd.gate_check(None, tree=Broken(tree_files()), today=support.CLOCK, notices=[])

    def judge_without(self, name):
        """The failures of a tree in which the file `name` is larger than a file may be (so it is not read at all)."""
        files = tree_files()
        files[sd.DOCS_REL + '/' + name] = b' ' * (sd.MAX_PAGE_BYTES + 1)
        failures = check(files)
        sizes = [f for f in failures if f.startswith('SD-SIZE: ') and name in f]
        self.assertEqual(len(sizes), 1, failures)
        return failures

    def test_an_oversized_lock_is_not_judged_for_its_shape_its_manifest_hash_or_its_licences(self):
        failures = self.judge_without('svelte-docs.lock')
        self.assertFalse([f for f in failures if f.startswith(('SD-LOCK', 'SD-LICENSE', 'SD-TAGS', 'SD-VERSIONS'))], failures)

    def test_an_oversized_manifest_is_not_judged_for_its_entries_or_hashed_against_the_lock(self):
        failures = self.judge_without('manifest.json')
        self.assertFalse([f for f in failures if f.startswith('SD-MANIFEST')], failures)

    def test_an_oversized_sections_file_is_not_compared_with_the_manifest(self):
        failures = self.judge_without('sections.json')
        self.assertFalse([f for f in failures if f.startswith('SD-SECTIONS')], failures)

    def test_a_file_that_is_not_utf_8_is_a_content_failure_and_is_still_judged_as_what_it_claims_to_be(self):
        files = tree_files()
        files[sd.DOCS_REL + '/svelte-docs.lock'] = b'\xff\xfe not utf-8'
        failures = check(files)
        self.assertIn('SD-CONTENT: %s/svelte-docs.lock is not valid UTF-8' % sd.DOCS_REL, failures)
        self.assertTrue(any(f.startswith('SD-LOCK: svelte-docs.lock is not strict JSON') for f in failures), failures)

    def test_a_generator_pin_equal_to_the_lock_makes_no_drift_notice(self):
        files = tree_files()
        files[sd.GENERATOR_REL] = ('%s = "%s"\n' % (sd.GENERATOR_SV_CONSTANT, support.RESOLVED['sv'])).encode()
        notices = []
        failures = check(files, notices=notices)
        self.assertEqual(failures, [])
        self.assertFalse([n for n in notices if n.startswith('sv')], notices)

    def test_a_generator_pin_that_differs_from_the_lock_is_a_drift_notice(self):
        files = tree_files()
        files[sd.GENERATOR_REL] = ('%s = "%s"\n' % (sd.GENERATOR_SV_CONSTANT, '1.7.2')).encode()
        notices = []
        self.assertEqual(check(files, notices=notices), [])
        self.assertTrue(any(n.startswith('sv drift: generator pin 1.7.2, docs lock 1.7.1') for n in notices), notices)


class ReadRegularFile(unittest.TestCase):
    def test_a_directory_is_not_a_regular_file(self):
        with Scratch() as s:
            with self.assertRaisesRegex(sd.DocsError, 'is not a regular file'):
                sd.read_regular_file(s.path, 100)

    def test_a_file_that_grows_after_it_was_measured_is_still_bounded(self):
        with Scratch() as s:
            path = s.path / 'f.txt'
            path.write_bytes(b'0123456789')
            real = os.fstat

            def shrunk(fd):
                info = real(fd)
                return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, info.st_uid, info.st_gid, 0,
                                       info.st_atime, info.st_mtime, info.st_ctime))
            with mock.patch.object(sd.os, 'fstat', shrunk):
                with self.assertRaisesRegex(sd.DocsError, 'is larger than 4 bytes'):
                    sd.read_regular_file(path, 4)
                self.assertEqual(sd.read_regular_file(path, 10), b'0123456789')

    def test_a_file_that_is_too_large_by_its_size_is_refused_and_a_missing_one_is_named(self):
        with Scratch() as s:
            path = s.path / 'f.txt'
            path.write_bytes(b'0123456789')
            with self.assertRaisesRegex(sd.DocsError, 'is larger than 4 bytes'):
                sd.read_regular_file(path, 4)
            with self.assertRaisesRegex(sd.DocsError, 'cannot open'):
                sd.read_regular_file(s.path / 'missing', 4)


class AppLock(unittest.TestCase):
    def test_an_app_lock_the_tree_cannot_read_is_a_reason_not_a_crash(self):
        class Unreadable(gate.MemTree):
            def read(self, entry, limit=gate.MAX_BLOB):
                if entry.path == sd.APP_LOCK_REL:
                    raise gate.CannotCheck('the app lock is unreadable here')
                return super().read(entry, limit)

        tree = Unreadable(tree_files())
        self.assertEqual(sd.app_lock_versions(tree), ({}, 'the app lock is unreadable here'))
        failures = sd.gate_check(None, tree=tree, today=support.CLOCK, notices=[])
        self.assertEqual(support.codes_of(failures), {'SD-APPLOCK'}, failures)

    def test_an_app_lock_that_is_not_strict_json_or_has_no_packages_object_has_no_versions(self):
        versions, problem = sd.versions_from_app_lock(b'{not json')
        self.assertEqual(versions, {})
        self.assertTrue(problem)
        self.assertEqual(sd.versions_from_app_lock(b'[]'), ({}, 'the app lock has no packages object'))
        self.assertEqual(sd.versions_from_app_lock(b'{"packages": []}'), ({}, 'the app lock has no packages object'))
        versions, problem = sd.versions_from_app_lock(support.app_lock_bytes())
        self.assertEqual((problem, versions['svelte']), (None, support.RESOLVED['svelte']))

    def test_an_app_lock_that_does_not_resolve_a_package_exactly_has_no_versions(self):
        data = json.dumps({'packages': {'node_modules/svelte': {'version': '5'}}}).encode()
        versions, problem = sd.versions_from_app_lock(data)
        self.assertEqual(versions, {})
        self.assertEqual(problem, 'the app lock does not resolve svelte to an exact version')


class MergeBase(unittest.TestCase):
    def test_a_revision_that_cannot_be_spelled_or_a_repository_git_cannot_run_in_gives_no_answer(self):
        self.assertIsNone(sd.docs_changed_since_merge_base('/x', 'bad rev', 'main'))
        self.assertIsNone(sd.docs_changed_since_merge_base('/x', 'main', 5))
        with Scratch() as s:
            real = s.path / 'real'
            real.mkdir()
            link = s.path / 'link'
            os.symlink(str(real), str(link))
            # git is refused a path that is reached through a link, and the refusal is "cannot tell", never a traceback
            self.assertIsNone(sd.docs_changed_since_merge_base(str(link), 'a' * 40, 'b' * 40))


class FakeResponse(urllib.response.addinfourl):
    def __init__(self, status, body=b'{}'):
        super().__init__(io.BytesIO(body), email.message.Message(), 'https://api.github.com/x', status)
        self.msg = 'answer'


class ScriptedOpener:
    """The opener of a Net: answers one scripted outcome per call (a response, or an exception to raise)."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def open(self, req, timeout=None):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def http_error(code, body=b"busy"):
    return urllib.error.HTTPError('https://api.github.com/x', code, 'err', email.message.Message(), io.BytesIO(body))


class NetRetries(unittest.TestCase):
    def net(self, *outcomes):
        for outcome in outcomes:
            if isinstance(outcome, urllib.error.HTTPError):
                self.addCleanup(outcome.close)
        net = sd.Net()
        net.opener = ScriptedOpener(*outcomes)
        return net

    def fetch(self, net):
        with mock.patch.object(sd.time, 'sleep') as sleep:
            try:
                return net.fetch('https://api.github.com/x'), sleep
            except sd.CannotCheck as exc:
                return exc, sleep

    def test_a_server_error_is_tried_once_more_and_the_second_answer_is_the_answer(self):
        net = self.net(http_error(503), FakeResponse(200, b'{"ok":1}'))
        result, sleep = self.fetch(net)
        self.assertEqual(result, (200, b'{"ok":1}'))
        self.assertEqual(net.opener.calls, 2)
        sleep.assert_called_once_with(1.0)

    def test_two_server_errors_in_a_row_cannot_be_checked(self):
        net = self.net(http_error(500), http_error(502))
        result, sleep = self.fetch(net)
        self.assertIsInstance(result, sd.CannotCheck)
        self.assertIn('request failed: https://api.github.com/x', str(result))
        self.assertEqual(net.opener.calls, 2)
        self.assertEqual([c.args for c in sleep.call_args_list], [(1.0,), (2.0,)])

    def test_a_network_error_is_retried_and_then_cannot_be_checked(self):
        net = self.net(urllib.error.URLError('unreachable'), TimeoutError('slow'))
        result, sleep = self.fetch(net)
        self.assertIsInstance(result, sd.CannotCheck)
        self.assertIn('slow', str(result))
        self.assertEqual(net.opener.calls, 2)

    def test_a_client_error_is_an_answer_and_is_not_retried(self):
        net = self.net(http_error(404, b'missing'))
        result, sleep = self.fetch(net)
        self.assertEqual(result, (404, b'missing'))
        self.assertEqual(net.opener.calls, 1)
        sleep.assert_not_called()


class JsonFetching(unittest.TestCase):
    def test_a_404_is_none_only_when_it_is_allowed(self):
        net = FakeNet({'https://registry.npmjs.org/x': (404, b'{}')})
        self.assertIsNone(sd.fetch_json(net, 'https://registry.npmjs.org/x', allow_404=True))
        with self.assertRaisesRegex(sd.CannotCheck, 'answered 404'):
            sd.fetch_json(net, 'https://registry.npmjs.org/x')

    def test_any_other_status_cannot_be_checked(self):
        net = FakeNet({'https://registry.npmjs.org/x': (500, b'{}')})
        with self.assertRaisesRegex(sd.CannotCheck, 'https://registry.npmjs.org/x answered 500'):
            sd.fetch_json(net, 'https://registry.npmjs.org/x', allow_404=True)

    def test_an_answer_that_is_not_strict_json_cannot_be_checked(self):
        net = FakeNet({'https://registry.npmjs.org/x': (200, b'{"a": 1, "a": 2}')})
        with self.assertRaises(sd.CannotCheck):
            sd.fetch_json(net, 'https://registry.npmjs.org/x')

    def test_a_github_answer_that_is_not_strict_json_or_not_an_object_cannot_be_checked(self):
        net = FakeNet({sd.GITHUB_API + '/a': (200, b'{"a": 1, "a": 2}'), sd.GITHUB_API + '/b': (200, b'[1]'),
                       sd.GITHUB_API + '/c': (200, b'{"fine": true}'), sd.GITHUB_API + '/d': (404, b'{}'),
                       sd.GITHUB_API + '/e': (500, b'{}')})
        with self.assertRaises(sd.CannotCheck):
            sd.github_get(net, '/a')
        with self.assertRaisesRegex(sd.CannotCheck, 'a non-object'):
            sd.github_get(net, '/b')
        self.assertEqual(sd.github_get(net, '/c'), {'fine': True})
        with self.assertRaisesRegex(sd.DocsError, 'GitHub has no /d'):
            sd.github_get(net, '/d')
        with self.assertRaisesRegex(sd.CannotCheck, 'GitHub answered 500 for /e'):
            sd.github_get(net, '/e')


if __name__ == '__main__':
    unittest.main()
