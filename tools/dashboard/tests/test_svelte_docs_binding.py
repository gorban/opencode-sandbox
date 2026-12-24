"""svelte_docs.py step 0 and the registry and OSV checks: tag-to-upstream binding, ancestry, signature, hashes of the
canonical subset, the generic client. The network is a fake keyed by URL; nothing here reaches a real host."""

import io
import json
import pathlib
import unittest
import urllib.error
from unittest import mock

from tools.dashboard import svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as support
from tools.dashboard.tests.svelte_docs_support import FakeNet, add_dev, add_tag, gh, world

FIXTURES = pathlib.Path(support.FIXTURES)
RESOLVED = support.RESOLVED


class Derivation(unittest.TestCase):
    def test_tags_come_from_the_resolved_versions(self):
        got = sd.derive_sources(RESOLVED)
        self.assertEqual(got, {'svelte': ('sveltejs/svelte', 'svelte@5.59.2'),
                               'kit': ('sveltejs/kit', '@sveltejs/kit@3.4.1'),
                               'cli': ('sveltejs/cli', 'sv@1.7.1'),
                               'ai-tools': ('sveltejs/ai-tools', '@sveltejs/mcp@0.1.31')})

    def test_a_missing_or_inexact_version_is_refused(self):
        for bad in ({'svelte': '5.59.2'}, dict(RESOLVED, svelte='^5.59.2'), dict(RESOLVED, sv=None)):
            with self.assertRaises(sd.DocsError):
                sd.derive_sources(bad)


class TagResolution(unittest.TestCase):
    def test_an_annotated_tag_is_dereferenced_to_its_commit(self):
        net = world()
        got = sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@5.59.2')
        self.assertEqual(got['commit'], support.SHAS['svelte'])
        self.assertEqual(got['ref_object_type'], 'tag')
        self.assertNotEqual(got['ref_object_sha'], got['commit'])
        self.assertEqual(len(net.calls), 2)

    def test_a_lightweight_tag_names_the_commit_directly(self):
        got = sd.resolve_tag(world(), 'sveltejs/cli', 'sv@1.7.1')
        self.assertEqual((got['ref_object_type'], got['ref_object_sha'], got['commit']),
                         ('commit', support.SHAS['cli'], support.SHAS['cli']))

    def test_a_scoped_tag_with_a_slash_and_at_signs_is_requested_unescaped(self):
        net = world()
        sd.resolve_tag(net, 'sveltejs/kit', '@sveltejs/kit@3.4.1')
        self.assertEqual(net.calls[0][1], 'https://api.github.com/repos/sveltejs/kit/git/ref/tags/@sveltejs/kit@3.4.1')

    def test_a_branch_or_non_tag_name_is_refused(self):
        net = FakeNet()
        net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@9.9.9'), {'message': 'Not Found'}, 404)
        with self.assertRaises(sd.DocsError):
            sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@9.9.9')

    def test_the_answer_must_be_the_exact_ref(self):
        net = FakeNet()
        net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@5.59.2'),
                {'ref': 'refs/tags/svelte@5.59.2-rc', 'object': {'sha': 'a' * 40, 'type': 'commit'}})
        with self.assertRaises(sd.DocsError):
            sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@5.59.2')

    def test_an_object_that_is_not_a_tag_or_commit_is_refused(self):
        net = FakeNet()
        net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@5.59.2'),
                {'ref': 'refs/tags/svelte@5.59.2', 'object': {'sha': 'a' * 40, 'type': 'tree'}})
        with self.assertRaises(sd.DocsError):
            sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@5.59.2')

    def test_a_tag_object_that_points_at_a_tree_or_loops_is_refused(self):
        for target_type in ('tree', 'tag'):
            net = FakeNet()
            net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@5.59.2'),
                    {'ref': 'refs/tags/svelte@5.59.2', 'object': {'sha': 'a' * 40, 'type': 'tag'}})
            net.add(gh('/repos/sveltejs/svelte/git/tags/' + 'a' * 40),
                    {'sha': 'a' * 40, 'object': {'sha': 'a' * 40, 'type': target_type}})
            with self.assertRaises(sd.DocsError):
                sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@5.59.2')

    def test_a_rate_limit_or_server_error_cannot_be_checked(self):
        net = FakeNet()
        net.add(gh('/repos/sveltejs/svelte/git/ref/tags/svelte@5.59.2'), {'message': 'rate limit'}, 403)
        with self.assertRaises(sd.CannotCheck):
            sd.resolve_tag(net, 'sveltejs/svelte', 'svelte@5.59.2')


class ToolCommit(unittest.TestCase):
    def resolve(self, **kw):
        net = FakeNet()
        add_dev(net, **kw)
        return sd.resolve_svelte_dev(net, support.DEV)

    def test_the_recorded_real_commit_is_committed_by_github_with_a_valid_signature(self):
        real = json.loads((FIXTURES / 'github-svelte-dev-commit-22418bc.json').read_text())
        net = FakeNet()
        net.add(gh('/repos/sveltejs/svelte.dev/commits/' + support.DEV), real)
        net.add(gh('/repos/sveltejs/svelte.dev/compare/%s...main' % support.DEV),
                {'status': 'identical', 'ahead_by': 0, 'behind_by': 0})
        got = sd.resolve_svelte_dev(net, support.DEV)
        self.assertEqual((got['committer_name'], got['verified'], got['reason'], got['date']),
                         ('GitHub', True, 'valid', '2026-11-26T18:15:09Z'))

    def test_identical_and_an_older_main_commit_are_accepted(self):
        self.assertEqual(self.resolve()['compare_status'], 'identical')
        older = self.resolve(status='ahead', ahead=4, behind=0)
        self.assertEqual((older['compare_status'], older['ahead_by'], older['behind_by']), ('ahead', 4, 0))

    def test_a_commit_built_on_top_of_mains_tip_is_refused(self):
        with self.assertRaises(sd.DocsError) as caught:
            self.resolve(status='behind', ahead=0, behind=1)
        self.assertIn('not an ancestor of main', str(caught.exception))

    def test_a_diverged_fork_commit_is_refused(self):
        with self.assertRaises(sd.DocsError):
            self.resolve(status='diverged', ahead=2, behind=3)

    def test_ahead_with_a_nonzero_behind_by_is_refused(self):
        with self.assertRaises(sd.DocsError):
            self.resolve(status='ahead', ahead=2, behind=1)

    def test_identical_with_a_nonzero_ahead_by_is_inconsistent(self):
        with self.assertRaises(sd.DocsError):
            self.resolve(status='identical', ahead=1, behind=0)

    def test_a_commit_not_committed_by_github_is_refused(self):
        for kw in ({'committer': 'Someone'}, {'email': 'someone@example.invalid'}):
            with self.assertRaises(sd.DocsError, msg=kw):
                self.resolve(**kw)

    def test_a_commit_without_a_verified_signature_is_refused(self):
        for kw in ({'verified': False}, {'reason': 'unsigned'}, {'verified': False, 'reason': 'unknown_key'}):
            with self.assertRaises(sd.DocsError, msg=kw):
                self.resolve(**kw)

    def test_an_unusable_date_or_another_commit_is_refused(self):
        with self.assertRaises(sd.DocsError):
            self.resolve(date='yesterday')
        net = FakeNet()
        add_dev(net)
        net.add(gh('/repos/sveltejs/svelte.dev/commits/' + support.DEV),
                {'sha': 'f' * 40, 'commit': {'committer': {'name': 'GitHub', 'email': 'noreply@github.com',
                                                           'date': support.DEV_DATE},
                                             'verification': {'verified': True, 'reason': 'valid'}}})
        with self.assertRaises(sd.DocsError):
            sd.resolve_svelte_dev(net, support.DEV)

    def test_a_short_or_malformed_sha_is_refused(self):
        with self.assertRaises(sd.DocsError):
            sd.resolve_svelte_dev(FakeNet(), '22418bc')

    def test_the_hash_subset_carries_the_status_and_both_counts(self):
        subset = self.resolve(status='ahead', ahead=4, behind=0)
        for key in ('compare_status', 'ahead_by', 'behind_by', 'committer_name', 'date', 'verified', 'reason'):
            self.assertIn(key, subset)


class SourceResolution(unittest.TestCase):
    def test_all_five_sources_resolve_and_hash_stably(self):
        one = sd.source_resolution(world(), RESOLVED, support.DEV)
        two = sd.source_resolution(world(), RESOLVED, support.DEV)
        self.assertEqual(one, two)
        self.assertEqual({k: v['commit'] for k, v in one[0]['sources'].items()}, support.SHAS)
        self.assertRegex(one[1], r'^[0-9a-f]{64}$')

    def test_the_hash_does_not_change_when_main_moves_forward(self):
        """r11 correction: the commit count ahead and identical-versus-ahead move with svelte.dev's main; an honest second
        run must hash the same."""
        base = sd.source_resolution(world(), RESOLVED, support.DEV)[1]
        for kw in ({'status': 'ahead', 'ahead': 2}, {'status': 'ahead', 'ahead': 40}, {'status': 'identical'}):
            self.assertEqual(base, sd.source_resolution(world(**kw), RESOLVED, support.DEV)[1], kw)

    def test_the_hash_changes_with_the_commit_the_tags_the_signature_and_the_date(self):
        base = sd.source_resolution(world(), RESOLVED, support.DEV)[1]
        other = dict(support.SHAS, kit='e' * 40)
        self.assertNotEqual(base, sd.source_resolution(world(other), RESOLVED, support.DEV)[1])
        self.assertNotEqual(base, sd.source_resolution(world(date='2026-11-26T18:15:10Z'), RESOLVED, support.DEV)[1])
        self.assertNotEqual(base, sd.source_resolution(_world_sv(), dict(RESOLVED, sv='1.7.2'), support.DEV)[1])

    def test_the_hashed_subset_holds_the_derived_ancestry_verdict_and_no_count_ahead(self):
        record, _ = sd.source_resolution(world(status='ahead', ahead=7), RESOLVED, support.DEV)
        subset = sd.resolution_subset(record)
        dev = subset['svelte_dev']
        self.assertEqual(sorted(dev), ['ancestor', 'behind_by', 'commit', 'committer_email', 'committer_name', 'date',
                                       'reason', 'verified'])
        self.assertIs(dev['ancestor'], True)
        self.assertEqual(dev['behind_by'], 0)
        self.assertNotIn('ahead_by', json.dumps(subset))
        self.assertNotIn('compare_status', json.dumps(subset))
        self.assertEqual(record['svelte_dev']['ahead_by'], 7)          # kept in the record, not hashed
        self.assertEqual(sorted(subset['sources']['svelte']), ['commit', 'ref_object_sha', 'ref_object_type', 'tag'])

    def test_no_request_carries_credentials_and_every_url_is_a_read(self):
        net = world()
        sd.source_resolution(net, RESOLVED, support.DEV)
        for method, url, headers, body in net.calls:
            self.assertEqual(method, 'GET')
            self.assertTrue(url.startswith('https://api.github.com/repos/'))
            self.assertFalse({k.lower() for k in headers} & {'authorization', 'cookie', 'x-github-token'})


def _world_sv():
    """A network whose sv tag is another one (the derived tag name changes with the resolved version)."""
    net = world()
    add_tag(net, 'sveltejs/cli', 'sv@1.7.2', support.SHAS['cli'], annotated=False)
    return net


class Client(unittest.TestCase):
    def test_the_client_refuses_http_other_hosts_ports_and_credentials(self):
        net = sd.Net()
        for url in ('http://api.github.com/x', 'https://evil.example/x', 'https://api.github.com:8443/x',
                    'https://user@api.github.com/x', 'https://api.github.com.evil.example/x', 'file:///etc/passwd'):
            with self.assertRaises(sd.CannotCheck, msg=url):
                net.fetch(url)

    def test_the_request_has_a_generic_user_agent_and_no_credentials(self):
        net = sd.Net()
        seen = []

        class Resp:
            status = 200

            def read(self, n):
                return b'{}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        net.opener = mock.Mock()
        net.opener.open.side_effect = lambda req, timeout=None: (seen.append(req), Resp())[1]
        status, _ = net.fetch('https://api.github.com/rate_limit')
        self.assertEqual(status, 200)
        req = seen[0]
        headers = {k.lower(): v for k, v in req.header_items()}
        self.assertEqual(headers['user-agent'], sd.USER_AGENT)
        self.assertNotIn('authorization', headers)
        self.assertNotIn('cookie', headers)
        self.assertRegex(sd.USER_AGENT, r'^[a-z0-9-]+$')

    def test_the_opener_has_no_proxy_and_a_redirect_is_an_answer(self):
        net = sd.Net()
        # ProxyHandler({}) registers no hook, and the default ProxyHandler (environment proxies) is not added
        self.assertFalse([h for h in net.opener.handlers if isinstance(h, urllib.request.ProxyHandler)])
        net.opener = mock.Mock()
        body = io.BytesIO(b'moved')
        net.opener.open.side_effect = urllib.error.HTTPError('https://api.github.com/x', 301, 'moved', {}, body)
        self.assertEqual(net.fetch('https://api.github.com/x'), (301, b'moved'))
        self.assertTrue(body.closed)

    def test_http_error_body_is_closed_when_the_response_is_too_large(self):
        net = sd.Net()
        net.opener = mock.Mock()
        body = io.BytesIO(b'too large')
        net.opener.open.side_effect = urllib.error.HTTPError('https://api.github.com/x', 404, 'missing', {}, body)
        with self.assertRaises(sd.CannotCheck):
            net.fetch('https://api.github.com/x', limit=2)
        self.assertTrue(body.closed)

    def test_a_response_over_the_limit_cannot_be_checked(self):
        with self.assertRaises(sd.CannotCheck):
            sd.Net._read(mock.Mock(read=lambda n: b'x' * n), 10)


import urllib.request  # noqa: E402  (used by Client)


class RegistryTimes(unittest.TestCase):
    def test_the_recorded_real_packument_time_is_read(self):
        real = json.loads((FIXTURES / 'registry-mcp-time.json').read_text())
        net = FakeNet()
        net.add(sd.registry_url('@sveltejs/mcp'), real)
        self.assertEqual(sd.registry_times(net, '@sveltejs/mcp', ['0.1.31']), {'0.1.31': '2026-11-17T14:15:36.883Z'})

    def test_scoped_names_are_escaped(self):
        self.assertEqual(sd.registry_url('@sveltejs/kit'), 'https://registry.npmjs.org/@sveltejs%2Fkit')
        self.assertEqual(sd.registry_url('left-pad'), 'https://registry.npmjs.org/left-pad')

    def test_the_registry_time_and_not_the_tag_date_is_the_source_date(self):
        net = FakeNet()
        for key, _repo, npm_name, _t in sd.SOURCES:
            net.add(sd.registry_url(npm_name), support.packument({RESOLVED[npm_name]: support.TIMES[key]}))
        self.assertEqual(sd.source_registry_times(net, RESOLVED), support.TIMES)
        self.assertTrue(all(url.startswith(sd.REGISTRY) for _m, url, _h, _b in net.calls))

    def test_a_missing_version_or_time_map_is_refused(self):
        net = FakeNet()
        net.add(sd.registry_url('x'), support.packument({'1.0.0': '2026-01-01T00:00:00.000Z'}))
        with self.assertRaises(sd.DocsError):
            sd.registry_times(net, 'x', ['2.0.0'])
        net.add(sd.registry_url('y'), {'name': 'y'})
        with self.assertRaises(sd.DocsError):
            sd.registry_times(net, 'y', ['1.0.0'])


class PnpmLockCheck(unittest.TestCase):
    def test_the_package_set_is_read_from_the_packages_section(self):
        self.assertEqual(sd.parse_pnpm_lock_packages(support.PNPM_LOCK.encode()),
                         [('@scope/pkg', '2.0.1'), ('left-pad', '1.3.0')])

    def test_exotic_entries_are_refused(self):
        for key in ("'foo@https://codeload.github.com/x/y/tar.gz/abc'", "'foo@git+ssh://git@github.com/x/y.git'",
                    'foo@link:../x', "'foo@file:../x'", "bad name@1.0.0", 'noversion'):
            text = "lockfileVersion: '9.0'\n\npackages:\n\n  %s:\n    resolution: {}\n" % key
            with self.assertRaises(sd.DocsError, msg=key):
                sd.parse_pnpm_lock_packages(text.encode())

    def test_a_flow_style_entry_that_pnpm_would_install_is_refused_not_skipped(self):
        for line in ("  evil-pkg@6.6.6: {resolution: {integrity: sha512-CCCC}}", "  evil-pkg@6.6.6: &x", "  - evil-pkg@6.6.6",
                     " evil-pkg@6.6.6:", "  'evil-pkg@6.6.6': {}", "  evil-pkg@6.6.6"):
            text = "lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {}\n%s\n" % line
            with self.assertRaises(sd.DocsError, msg=line):
                sd.parse_pnpm_lock_packages(text.encode())

    def test_blank_lines_comments_and_deeper_lines_are_not_entries(self):
        text = "packages:\n\n  # a comment\n  left-pad@1.3.0:\n    resolution: {integrity: x}\n    engines: {node: '>=1'}\n\n  c@2.0.0:\n    dev: true\n"
        self.assertEqual(sd.parse_pnpm_lock_packages(text.encode()), [('c', '2.0.0'), ('left-pad', '1.3.0')])

    def test_a_lock_without_packages_is_refused(self):
        with self.assertRaises(sd.DocsError):
            sd.parse_pnpm_lock_packages(b"lockfileVersion: '9.0'\n")


class RegistryTimeCheck(unittest.TestCase):
    PAIRS = [('@scope/pkg', '2.0.1'), ('left-pad', '1.3.0')]
    BEFORE = sd.parse_time('2026-11-27T00:00:00Z')
    DEV = sd.parse_time('2026-11-26T18:15:09Z')

    def net(self, a='2026-11-10T00:00:00.000Z', b='2026-11-12T00:00:00.000Z'):
        net = FakeNet()
        net.add(sd.registry_url('@scope/pkg'), support.packument({'2.0.1': a}))
        net.add(sd.registry_url('left-pad'), support.packument({'1.3.0': b}))
        return net

    def test_the_newest_entry_and_a_stable_hash_are_recorded(self):
        one = sd.registry_time_check(self.net(), self.PAIRS, self.BEFORE, self.DEV)
        two = sd.registry_time_check(self.net(), self.PAIRS, self.BEFORE, self.DEV)
        self.assertEqual(one, two)
        self.assertEqual((one['count'], one['newest'], one['newest_time']), (2, 'left-pad@1.3.0', '2026-11-12T00:00:00.000Z'))
        other = sd.registry_time_check(self.net(b='2026-11-13T00:00:00.000Z'), self.PAIRS, self.BEFORE, self.DEV)
        self.assertNotEqual(one['sha256'], other['sha256'])

    def test_a_package_published_inside_the_cooldown_stops_the_refresh(self):
        with self.assertRaises(sd.DocsError) as caught:
            sd.registry_time_check(self.net(b='2026-11-27T00:00:01.000Z'), self.PAIRS, self.BEFORE, self.DEV)
        self.assertIn('cooldown', str(caught.exception))

    def test_a_package_published_after_the_tool_commit_stops_the_refresh(self):
        before_late = sd.parse_time('2026-12-01T00:00:00Z')
        with self.assertRaises(sd.DocsError) as caught:
            sd.registry_time_check(self.net(b='2026-11-26T18:15:10.000Z'), self.PAIRS, before_late, self.DEV)
        self.assertIn('svelte.dev commit date', str(caught.exception))


class OsvCheck(unittest.TestCase):
    PAIRS = [('@scope/pkg', '2.0.1'), ('left-pad', '1.3.0')]

    def net(self, replies):
        net = FakeNet()

        def handler(method, body):
            payload = json.loads(body)
            if 'queries' in payload:
                return 200, json.dumps({'results': replies(payload['queries'])}).encode()
            return 200, json.dumps({'vulns': [{'id': 'MAL-2026-PAGE'}]}).encode()
        net.routes[('POST', sd.OSV_API + '/v1/querybatch')] = handler
        net.routes[('POST', sd.OSV_API + '/v1/query')] = handler
        return net

    def test_no_malware_advisory_is_none_and_the_hash_covers_ids_and_packages_only(self):
        record, ids = sd.osv_check(self.net(lambda qs: [{} for _ in qs]), self.PAIRS, b'lock')
        self.assertEqual((record['mal'], ids, record['packages']), ('none', [], 2))
        self.assertEqual(record['pnpm_lock_sha256'], sd.sha256_hex(b'lock'))
        noisy, _ = sd.osv_check(self.net(lambda qs: [{'vulns': [{'id': 'GHSA-x', 'summary': 'secret text'}]} for _ in qs]),
                                self.PAIRS, b'lock')
        self.assertEqual(noisy['result_sha256'], record['result_sha256'])
        self.assertEqual(noisy['mal'], 'none')

    def test_a_mal_advisory_is_a_hit_even_on_a_later_page(self):
        record, ids = sd.osv_check(self.net(lambda qs: [{'vulns': [{'id': 'MAL-2026-1'}]}] + [{} for _ in qs[1:]]),
                                   self.PAIRS, b'lock')
        self.assertEqual((record['mal'], ids), ('HIT', ['MAL-2026-1']))
        record, ids = sd.osv_check(self.net(lambda qs: [{'next_page_token': 't'}] + [{} for _ in qs[1:]]),
                                   self.PAIRS, b'lock')
        self.assertEqual((record['mal'], ids), ('HIT', ['MAL-2026-PAGE']))

    def test_any_shape_other_than_the_documented_one_cannot_be_checked(self):
        for replies in (lambda qs: [None for _ in qs], lambda qs: [[] for _ in qs], lambda qs: ['x' for _ in qs],
                        lambda qs: [{'vulns': None} for _ in qs], lambda qs: [{'vulns': 'x'} for _ in qs],
                        lambda qs: [{'vulns': [None]} for _ in qs], lambda qs: [{'vulns': [{}]} for _ in qs],
                        lambda qs: [{'vulns': [{'id': 5}]} for _ in qs], lambda qs: [{'next_page_token': 5} for _ in qs],
                        lambda qs: [{'next_page_token': ''} for _ in qs]):
            with self.assertRaises(sd.CannotCheck):
                sd.osv_check(self.net(replies), self.PAIRS, b'lock')

    def test_a_follow_up_page_that_is_not_an_object_cannot_be_checked(self):
        net = FakeNet()
        net.routes[('POST', sd.OSV_API + '/v1/querybatch')] = lambda m, b: (200, json.dumps(
            {'results': [{'next_page_token': 't'}] + [{} for _ in json.loads(b)['queries'][1:]]}).encode())
        net.routes[('POST', sd.OSV_API + '/v1/query')] = (200, b'null')
        with self.assertRaises(sd.CannotCheck):
            sd.osv_check(net, self.PAIRS, b'lock')

    def test_a_result_list_of_the_wrong_length_cannot_be_checked(self):
        with self.assertRaises(sd.CannotCheck):
            sd.osv_check(self.net(lambda qs: [{}]), self.PAIRS, b'lock')


if __name__ == '__main__':
    unittest.main()
