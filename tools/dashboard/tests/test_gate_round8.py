"""Regression tests for S4 round 8 (re-review 7: N16, P3). Each test of new behaviour fails on the round-7 gate.py
(`gate.py.before-round8`); the package.json tests pin behaviour that was already right and are proved by a mutant (see the report).

N16 (a) the gate.py comment said a root package.json is "neither added nor read by this gate"; it is refused by `exact-pins`
        (EP-FORBIDDEN-FILE), with or without `.github/renovate.json` in the same head.
    (b) the 12 refused names plus the accepted one are Renovate's documented list (app-strings.ts), not a superset of it.
    (c) `.github/renovate.json` is strict ASCII JSON and its `extends` (at any depth) holds built-in presets only: a `local>` preset
        can be a file of this very repository, so a shared-defaults file could carry what the reviewed file does not show."""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import agent, neg, paths_only  # noqa: E402

ACCEPTED = '.github/renovate.json'
REAL = (ROOT / ACCEPTED).read_bytes()


def config(**keys):
    base = {'extends': [':disableDependencyDashboard'], 'automerge': False}
    base.update(keys)
    return json.dumps(base)


def judged(data):
    """The findings of the whole agent-config judge for a tree holding this renovate.json."""
    return agent({ACCEPTED: data})


def rules(data):
    return [r for r, _, _ in judged(data).findings]


def pins(files):
    """The whole exact-pins judge on a head that holds only these files (no apps/dashboard/package.json, so the pins files are not read)."""
    rep = gate.Report()
    gate.exact_pins(gate.MemTree(files), rep)
    return rep


GOOD_PRESETS = [':disableDependencyDashboard', 'config:recommended', 'config:best-practices', 'group:allNonMajor',
                'helpers:pinGitHubActionDigests', 'schedule:weekly', 'default:pinDigestsDisabled', 'docker:pinDigests',
                'customManagers:githubActionsVersions', 'mergeConfidence:all-badges', ':semanticCommits', 'security:openssf-scorecard']

BAD_PRESETS = [
    # every other source, the two the reviewer named first
    'local>owner/repo', 'local>owner/repo:name', 'github>owner/repo//path', 'github>owner/repo', 'github>owner/repo:x#v1',
    'gitlab>owner/repo', 'gitea>owner/repo', 'forgejo>owner/repo', 'bitbucket>owner/repo', '>owner/repo', 'internal>config:recommended',
    'github>config:recommended', 'local>',
    # file paths, URLs, the implicit local and npm sources
    'owner/repo', 'owner/repo:x', './default.json5', '../default.json', '/default.json', 'https://example.invalid/p.json',
    'http://example.invalid/p.json', 'file:///etc/hosts', 'npm>foo', 'npm>@scope/x', '@scope/x', '@scope', 'foo', 'foo:bar',
    # a built-in spelling with an argument, a tag, a path, trailing text, another case or no name
    ':x#tag', ':x(arg)', 'config:recommended(x)', 'config:recommended#v1', 'config:a/b', 'config:a>b', 'config:', ':', '',
    ' config:recommended', 'config:recommended ', 'config:recommended\n', 'Config:recommended', 'CONFIG:recommended',
]


class RenovateExtends(unittest.TestCase):
    def test_the_real_file_passes_every_check(self):
        self.assertEqual(gate.renovate_config_problems(REAL), [])
        self.assertEqual(judged(REAL).findings, [])
        self.assertEqual(json.loads(REAL)['extends'], [':disableDependencyDashboard'])

    def test_built_in_presets_pass_at_the_top_and_in_package_rules(self):
        self.assertEqual(gate.renovate_config_problems(config(extends=GOOD_PRESETS).encode()), [])
        nested = config(packageRules=[{'matchManagers': ['mise'], 'extends': [':automergeDigest', 'group:monorepos']}])
        self.assertEqual(gate.renovate_config_problems(nested.encode()), [])
        self.assertEqual(gate.renovate_config_problems(config(extends=[]).encode()), [])

    @neg('AC-RENOVATE-EXTENDS')
    def test_the_reviewers_local_preset_and_github_path_are_refused(self):
        rep = None
        for entry in ('local>owner/repo', 'github>owner/repo//path'):
            rep = judged(config(extends=[':disableDependencyDashboard', entry]))
            self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-EXTENDS'], entry)
            self.assertEqual([p for _, p, _ in rep.findings], [ACCEPTED])
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_every_other_preset_source_is_refused(self):
        rep = None
        for entry in BAD_PRESETS:
            rep = judged(config(extends=[entry]))
            self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-EXTENDS'], repr(entry))
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_an_entry_that_is_not_a_string_and_an_extends_that_is_not_a_list(self):
        rep = None
        for value in ([1], [None], [['config:recommended']], [{'a': 'b'}], [True], ':disableDependencyDashboard', {'a': 'b'}, None, 7):
            rep = judged(config(extends=value))
            self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-EXTENDS'], repr(value))
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_extends_in_a_nested_package_rule_or_any_other_object_is_refused(self):
        rep = None
        bad = ['local>owner/repo']
        for obj in (
            config(packageRules=[{'matchManagers': ['mise'], 'extends': bad}]),
            config(packageRules=[{'matchManagers': ['mise'], 'extends': [':x', 'github>owner/repo//path']}]),
            config(packageRules=[{'a': 1}, {'b': {'c': [{'extends': bad}]}}]),
            config(customManagers=[{'customType': 'regex', 'extends': bad}]),
            config(lockFileMaintenance={'extends': bad}),
            config(vulnerabilityAlerts={'enabled': False, 'extends': bad}),
            json.dumps({'a': {'b': {'c': {'d': {'extends': bad}}}}}),
            json.dumps({'a': [[[{'extends': bad}]]]}),
        ):
            rep = judged(obj)
            self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-EXTENDS'], obj)
        # a clean extends beside the bad one in another place is still one finding for the bad one only
        self.assertEqual(len(gate.renovate_config_problems(config(packageRules=[{'extends': bad}, {'extends': [':x']}]).encode())), 1)
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_global_extends_and_other_spellings_of_the_key_are_refused(self):
        rep = None
        for key in ('globalExtends', 'GLOBALEXTENDS', 'Extends', 'EXTENDS', 'eXtends', 'globalextends'):
            for obj in ({key: [':x']}, {'packageRules': [{key: [':x']}]}, {key: []}):
                rep = judged(json.dumps(obj))
                self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-EXTENDS'], (key, obj))
        return rep

    @neg('AC-RENOVATE-EXTENDS')
    def test_an_escaped_key_is_read_as_the_key_it_spells(self):
        """`ext\\u0065nds` is the key `extends` after parsing; the check reads parsed keys, not bytes."""
        rep = judged('{"ext\\u0065nds": ["local>owner/repo"]}\n')
        self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-EXTENDS'])
        self.assertEqual([r for r, _, _ in judged('{"ext\\u0065nds": [":ok"]}\n').findings], [])
        return rep

    def test_a_file_that_is_not_the_accepted_name_is_not_read(self):
        """The content rules hold the one accepted file; the spelling variants are the path rules, not a second finding."""
        for path in ('docs/renovate.json', 'tools/ci/renovate.json5', 'apps/dashboard/renovate.json'):
            self.assertEqual([r for r, _, _ in agent({path: config(extends=['local>a/b'])}).findings], [], path)
        rep = agent({'.github/Renovate.json': config(extends=['local>a/b'])})
        self.assertEqual([r for r, _, _ in rep.findings], ['AC-PATH-SPELLING'])

    def test_a_missing_accepted_file_has_no_content_finding(self):
        self.assertEqual(agent({}).findings, [])

    def test_the_groups_are_the_documented_internal_groups(self):
        """lib/config/presets/internal/index.ts exports these 16 groups."""
        self.assertEqual(sorted(gate.RENOVATE_PRESET_GROUPS), sorted([
            'abandonments', 'config', 'customManagers', 'default', 'docker', 'global', 'group', 'helpers', 'mergeConfidence',
            'monorepo', 'packages', 'preview', 'replacements', 'schedule', 'security', 'workarounds']))
        self.assertEqual(gate.RENOVATE_REMOTE_KEYS, ('extends', 'globalextends'))


class RenovateStrictJson(unittest.TestCase):
    @neg('AC-RENOVATE-JSON')
    def test_duplicate_keys_are_refused_at_every_depth(self):
        rep = None
        for text in ('{"a": 1, "a": 2}', '{"extends": [":x"], "extends": ["local>owner/repo"]}', '{"extends": ["local>owner/repo"], "extends": [":x"]}',
                     '{"packageRules": [{"b": 1, "b": 2}]}', '{"a": {"b": {"c": 1, "c": 1}}}', '{"ext\\u0065nds": [":x"], "extends": [":x"]}'):
            rep = judged(text + '\n')
            self.assertIn('AC-RENOVATE-JSON', [r for r, _, _ in rep.findings], text)
        return rep

    @neg('AC-RENOVATE-JSON')
    def test_a_non_ascii_character_is_refused_in_bytes_and_after_unescaping(self):
        rep = None
        for data in ('{"description": "caf\u00e9"}\n'.encode(), '{"a": "\u2028"}\n'.encode(), b'{"a": "\xff"}\n', b'\xef\xbb\xbf{}\n',
                     '{"caf\u00e9": 1}\n'.encode(), b'{"a": "\\u00e9"}\n', b'{"a": "\\u2028"}\n', b'{"a": "\\ud800"}\n', b'{"\\u00e9": 1}\n',
                     b'{"\\uff45xtends": ["local>a/b"]}\n', b'{"a": {"b": ["\\u0131"]}}\n'):
            rep = judged(data)
            self.assertIn('AC-RENOVATE-JSON', [r for r, _, _ in rep.findings], data)
        return rep

    def test_a_raw_non_ascii_byte_is_named_by_its_offset(self):
        self.assertEqual(gate.renovate_config_problems(b'{"a": "\xc3\xa9"}'), [('AC-RENOVATE-JSON', 'byte 7 is not ASCII')])
        self.assertEqual(gate.renovate_config_problems(b'\xef\xbb\xbf{}')[0][1], 'byte 0 is not ASCII')

    @neg('AC-RENOVATE-JSON')
    def test_what_is_not_strict_json_is_refused(self):
        rep = None
        for data in (b'', b'{', b'{} {}', b'{"a": NaN}', b'{"a": Infinity}', b'{"a": 1,}', b'{a: 1}', b"{'a': 1}", b'// c\n{}', b'{ /* c */ }',
                     b'{"a": 1} // c', b'[' * 5000, b'{"a":' * 5000, b'[' * 5000 + b']' * 5000, b'[]', b'"extends"', b'null', b'6'):
            rep = judged(data)
            self.assertIn('AC-RENOVATE-JSON', [r for r, _, _ in rep.findings], data[:40])
        return rep

    @neg('AC-RENOVATE-JSON')
    def test_a_file_over_the_bound_is_refused_without_reading_it(self):
        pad = b'{"description": "' + b'a' * gate.RENOVATE_FILE_LIMIT + b'"}\n'
        self.assertEqual(gate.renovate_config_problems(pad), [('AC-RENOVATE-JSON', 'over %d bytes' % gate.RENOVATE_FILE_LIMIT)])
        rep = judged(pad)
        self.assertEqual([r for r, _, _ in rep.findings], ['AC-RENOVATE-JSON'])
        self.assertIn('over %d bytes' % gate.RENOVATE_FILE_LIMIT, rep.findings[0][2])
        fits = b'{"description": "' + b'a' * 8000 + b'"}\n'
        self.assertEqual(judged(fits).findings, [])
        return rep

    def test_deep_nesting_is_judged_not_crashed_on(self):
        for depth in (50, 900, 3200, 5000, 100000):
            hidden = b'{"a":' * depth + b'{"extends": ["local>owner/repo"]}' + b'}' * depth
            self.assertTrue(judged(hidden + b'\n').findings, depth)
        self.assertEqual(judged(b'{"a":' * 50 + b'1' + b'}' * 50 + b'\n').findings, [])

    def test_whitespace_and_key_order_are_free(self):
        self.assertEqual(judged('{"b": 1,\n\n  "a": [ ":x" ]}\n').findings, [])
        self.assertEqual(judged('{"extends": [":x"]}').findings, [])

    def test_the_messages_are_ascii(self):
        for data in ('{"extends": ["local>\u2028x"]}'.encode(), b'{"extends": ["local>\\u2028x"]}', b'{"ext\\u00e9nds": ["\\u00e9"]}'):
            for _, _, message in judged(data).findings:
                self.assertTrue(message.isascii(), message)


class PackageJsonKey(unittest.TestCase):
    """N16 (a): the `renovate` key of a root package.json is read by Renovate only when no earlier file exists. It is closed because a
    root package.json is refused by exact-pins, not because `.github/renovate.json` exists: the PR decides whether that file exists."""
    PKG = '{"name": "x", "renovate": {"extends": ["local>owner/repo"], "automerge": true}}\n'

    @neg('EP-FORBIDDEN-FILE')
    def test_a_root_package_json_with_a_renovate_key_is_refused_with_the_config_present(self):
        rep = pins({'package.json': self.PKG, ACCEPTED: '{}\n'})
        self.assertEqual([(r, p) for r, p, _ in rep.findings], [('EP-FORBIDDEN-FILE', 'package.json')])
        return rep

    @neg('EP-FORBIDDEN-FILE')
    def test_a_root_package_json_with_a_renovate_key_is_refused_when_the_config_is_deleted_in_the_same_pr(self):
        """The head of such a PR has a root package.json and no .github/renovate.json (nor any other Renovate file)."""
        files = {'package.json': self.PKG}
        self.assertNotIn(ACCEPTED, files)
        rep = pins(files)
        self.assertEqual([(r, p) for r, p, _ in rep.findings], [('EP-FORBIDDEN-FILE', 'package.json')])
        # the other root spellings of the same file
        for name in ('Package.json', 'package.json ', 'PACKAGE.JSON', 'package.json.'):
            self.assertIn('EP-FORBIDDEN-FILE', pins({name: self.PKG}).ids(), name)
        return rep

    def test_agent_config_alone_does_not_see_it_so_the_protection_is_exact_pins(self):
        """What the gate.py comment now says: agent-config reports nothing for the root package.json (and nothing about the deleted
        configuration), and exact-pins is a judge of both routes, so the refusal reaches the required check."""
        self.assertEqual(agent({'package.json': self.PKG}).findings, [])
        self.assertEqual(paths_only({'package.json': self.PKG}).findings, [])
        self.assertIn('exact-pins', gate.JUDGES)
        self.assertIn('exact-pins', gate.TRUSTED_JUDGES)

    def test_the_comment_names_the_real_protection_and_the_documented_source(self):
        source = (ROOT / 'tools/dashboard/gate.py').read_text()
        start = source.index('# Renovate reads the first of its documented')
        block = source[start:source.index('RENOVATE_ACCEPTED = ', start)]
        for needle in ('EP-FORBIDDEN-FILE', 'exact-pins', 'app-strings.ts', 'configFilePatterns', 'documented list itself',
                       'AC-RENOVATE-EXTENDS'):
            self.assertIn(needle, block, needle)
        for stale in ('neither added nor read', 'superset', "reviewer's notes", 'read by the reviewer'):
            self.assertNotIn(stale, block, stale)
        self.assertNotIn('superset', source)


class RulesAreRegistered(unittest.TestCase):
    def test_the_two_new_rule_ids(self):
        for rule_id in ('AC-RENOVATE-JSON', 'AC-RENOVATE-EXTENDS'):
            self.assertIn(rule_id, gate.RULES)
        self.assertIn(ACCEPTED, gate.RULES['AC-RENOVATE-CONFIG'])


if __name__ == '__main__':
    unittest.main()
