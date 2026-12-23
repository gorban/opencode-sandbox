"""Regression tests for the S4 fix round: parser-differential cases, pinned workflows, hidden characters, odds and ends.

The crafted inputs live in tools/dashboard/fixtures/gate/*.json. Each test here fails on the gate.py of the
previous round and passes on this one (the report lists the old-code run)."""
import shutil
import http.server
import json
import pathlib
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import (DOCKER_HEAD, SHA2, agent, exact_pins_tree, good_dashboard_yml, good_trusted_yml, mem, neg)  # noqa: E402
from tools.dashboard.tests.box_support import restored_lane_modules  # noqa: E402

FIX = ROOT / 'tools' / 'dashboard' / 'fixtures' / 'gate'
APP = gate.APP
GOOD = good_dashboard_yml()
TRUSTED = good_trusted_yml()


def next_dashboard(text):
    old = gate.judge_line('base', 'register')
    return text.replace(old, old + '\n          ' + gate.judge_line('base', 'cache-record'), 1)


def next_trusted(text):
    old = gate.trusted_judge_line('register')
    return text.replace(old, old + '\n          ' + gate.trusted_judge_line('cache-record'), 1)


def load(name):
    return json.loads((FIX / name).read_text())


def apply_edit(text, edit):
    if edit['op'] == 'insert_before':
        assert edit['anchor'] in text
        return text.replace(edit['anchor'], edit['text'] + edit['anchor'], 1)
    assert edit['old'] in text
    return text.replace(edit['old'], edit['new'], -1 if edit.get('all') else 1)


def wt(text, templates=None):
    rep = gate.Report()
    tree = gate.MemTree({gate.TRUSTED_PATH: text}) if templates is None else with_templates({gate.TRUSTED_PATH: text}, templates)
    gate.check_trusted_workflow(tree, rep, templates, skip_tags=True)
    return rep


def wf(text, templates=None, extra=None):
    files = {gate.WORKFLOW_PATH: text}
    files.update(extra or {})
    rep = gate.Report()
    gate.check_workflow_pin(gate.MemTree(files), rep, templates if templates is not None else gate.mask_workflow(text)[0], skip_tags=True)
    return rep


def with_templates(files, templates):
    """A head tree that carries the base templates unchanged (a PR that touches neither template)."""
    out = dict(files)
    for path, text in ((templates.current_path, templates.current), (templates.next_path, templates.next)):
        if path and text is not None:
            out.setdefault(path, text)
    return gate.MemTree(out)


def trusted_templates(text=TRUSTED, nxt=None):
    return gate.Templates(gate.mask_workflow(text)[0], nxt and gate.mask_workflow(nxt)[0], gate.TRUSTED_TEMPLATE_PATH,
                          gate.TRUSTED_TEMPLATE_PATH + '.next')


def dash_templates(text=GOOD, nxt=None):
    return gate.Templates(gate.mask_workflow(text)[0], nxt and gate.mask_workflow(nxt)[0], gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + '.next')


class AgentFixtures(unittest.TestCase):
    def test_every_crafted_input_is_caught(self):
        for case in load('agent_cases.json')['cases']:
            self.assertIn(case['rule'], agent(case['files']).ids(), case['id'])

    def test_the_controls_pass(self):
        moved = {'C1', 'C4'}    # code-span exemptions of round 1, withdrawn in round 2 (outside the root file)
        for case in load('agent_cases.json')['controls']:
            if case['id'] in moved:
                self.assertIn('AC-AT-IMPORT', agent(case['files']).ids(), case['id'])
            else:
                self.assertEqual(agent(case['files']).findings, [], case['id'])

    @neg('AC-SNAP-PARSE')
    def test_snapshot_json_that_is_not_strict_fails(self):
        rep = None
        for case in load('agent_cases.json')['cases']:
            if case['rule'] == 'AC-SNAP-PARSE':
                rep = agent(case['files'])
                self.assertIn('AC-SNAP-PARSE', rep.ids(), case['id'])
        base = APP + '/svelte-docs/'
        for name in ('manifest.json', 'svelte-docs.lock'):
            self.assertIn('AC-SNAP-PARSE', agent({base + name: '{"a": 1, "a": 2}'}).ids(), name)
        return rep


class MarkdownScanner(unittest.TestCase):
    def test_a_fence_lookalike_is_not_silently_skipped(self):
        self.assertIn('AC-FENCE', agent({APP + '/AGENTS.md': '```x``` text\n'}).ids())
        self.assertIn('AC-AT-IMPORT', agent({APP + '/AGENTS.md': '```x``` @a/b\n'}).ids())

    def test_line_spans_are_closed_on_one_line_or_not_at_all(self):
        self.assertEqual(gate.line_code_spans('a `b` c `d`'), [(2, 5), (8, 11)])
        for line in ('a \\` b `', 'a `` b ``', 'a ` b', 'a `b` | c', '<a> `b`', 'a `b` `', 'x \\`y` `z`'):
            self.assertEqual(gate.line_code_spans(line), [], line)

    def test_email_like_text_is_not_an_import(self):
        self.assertEqual(agent({APP + '/AGENTS.md': 'write to me@here.example or a.b@c.org\n'}).findings, [])
        self.assertIn('AC-AT-IMPORT', agent({APP + '/AGENTS.md': 'write to _@here.example\n'}).ids())
        self.assertEqual(agent({APP + '/AGENTS.md': 'an @ alone and @\n'}).findings, [])

    def test_root_tracks_no_fences_and_scans_every_line(self):
        self.assertIn('AC-AT-IMPORT', agent({'AGENTS.md': '```\n@node_modules/x\n```\n'}).ids())
        self.assertEqual(agent({'AGENTS.md': '- item:\n  ```bash\n  git fetch\n  ```\n- next\n'}).findings, [])
        self.assertEqual(agent({'AGENTS.md': 'never use `npx` here\n'}).findings, [])
        self.assertIn('AC-RUNNER', agent({'AGENTS.md': '```\nnpx x\n```\n'}).ids())
        self.assertIn('AC-FENCE', agent({APP + '/AGENTS.md': '- item:\n  ```bash\n  git fetch\n  ```\n'}).ids())

    def test_bang_check_runs_on_every_line_of_a_skill(self):
        head = '---\nname: svelte-code-writer\ndescription: d\n---\n'
        skill = APP + '/.claude/skills/svelte-code-writer/SKILL.md'
        for body in ('```!`id`\n', '~~~\n!`id`\n~~~\n', '```\n!`id`\n```\n', 'x ```!`a```\n'):
            self.assertIn('AC-BANG', agent({skill: head + body}).ids(), body)


class HiddenAndPaths(unittest.TestCase):
    def test_default_ignorable_code_points(self):
        for ch in ('\ufe0f', '\U000e0100', '\u034f', '\u3164', '\uffa0', '\u115f', '\u00ad', '\u180e', '\U000e0001'):
            self.assertTrue(gate.hidden_char_problems('a' + ch + 'b'), repr(ch))
        for ok in ('plain text', 'caf\u00e9', '\u00fc\u00df', 'tab\there', '\u4e2d\u6587', 'line\nbreak'):
            self.assertEqual(gate.hidden_char_problems(ok), [], repr(ok))

    def test_every_assigned_visible_character_class_we_use_passes(self):
        self.assertEqual(agent({APP + '/AGENTS.md': 'Smile \U0001f600 and \u2014 dash and \u201cquotes\u201d\n'}).findings, [])

    def test_paths_with_invisible_characters(self):
        for path in ('docs/CLAUDE\u200c.md', 'docs/AGENTS\u202e.md', 'docs/a\ufe0f.md', 'docs/a\u00ad.md'):
            self.assertIn('AC-PATH-CHARS', agent({path: 'x'}).ids(), repr(path))


class ExactContentRound1(unittest.TestCase):
    def test_missing_npmrc_while_package_json_exists(self):
        t = exact_pins_tree()
        files = {e.path: t.read(e) for e in t.entries() if e.path != APP + '/.npmrc'}
        rep = gate.Report()
        gate.exact_pins(gate.MemTree(files), rep)
        self.assertIn('EP-NPMRC', rep.ids())
        self.assertIn('AC-NPMRC-CONTENT', agent({APP + '/package.json': '{}'}).ids())
        self.assertEqual(agent({APP + '/package.json': '{}', APP + '/.npmrc': gate.NPMRC_CONTENT}).findings, [])

    def test_lfs_aliases(self):
        for prefix in gate.LFS_POINTER_PREFIXES:
            self.assertIn('AC-LFS', agent({'docs/x.bin': prefix + b'\noid sha256:' + b'a' * 64 + b'\nsize 1\n'}).ids())

    def test_forbidden_command_aliases(self):
        for cmd in ('npm i left-pad', 'npm add left-pad', 'npm run-script build', 'npm t', 'npm up', 'npm rebuild', 'npm it', 'npm in x',
                    'npm install-test', 'npm cit', 'npm isntall x', 'npm udpate', 'npm rum build', 'npm urn build', 'npm restart', 'npm explore x'):
            self.assertTrue(gate.forbidden_workflow_strings('run: ' + cmd), cmd)
        for ok in ('npm ci --workspaces=false', 'npm install --package-lock-only --workspaces=false', 'npm ls --all', 'npm audit signatures', 'npm run check',
                   'npm run lint'):
            self.assertEqual(gate.forbidden_workflow_strings('run: ' + ok), [], ok)

    def test_malformed_mise_files_cannot_check_and_nothing_escapes_as_a_traceback(self):
        t = exact_pins_tree({'tools/dashboard/mise.toml': 'tools = 1\n'})
        with self.assertRaises(gate.CannotCheck):
            gate.exact_pins(t, gate.Report())
        t = exact_pins_tree({'tools/dashboard/mise.lock': 'tools = 1\n'})
        rep = gate.Report()
        gate.exact_pins(t, rep)
        self.assertIn('EP-ENGINES', rep.ids())

        def boom(*a, **k):
            raise ValueError('unexpected')
        old = gate.exact_pins
        gate.exact_pins = boom
        try:
            args = gate.build_parser().parse_args(['exact-pins', '--dir', str(ROOT)])
            rep, _ = gate.run(args)
        finally:
            gate.exact_pins = old
        self.assertEqual(rep.exit_code(), 2)
        self.assertTrue(any('internal error' in u for u in rep.unchecked))

    def test_cooldown_day_validation_and_frozen_entry(self):
        c = '22418bcefe1167b796747b592d4b946ebf1b0bd3'
        for bad in ('2026-00-00', '0000-99-99', '2026-02-30', '2026-12-3', '2026-12-03 ', '\uff12026-12-03', '2026/12/03', ''):
            self.assertFalse(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', bad), repr(bad))
        self.assertTrue(gate.cooldown_exception_applies('sveltejs/svelte.dev', c, 'sync-docs', '2026-12-03'))
        with self.assertRaises(TypeError):
            gate.COOLDOWN_EXCEPTIONS[0]['last_review_day'] = '2099-01-01'
        with self.assertRaises(TypeError):
            gate.COOLDOWN_EXCEPTIONS[0]['commit'] = 'f' * 40
        self.assertEqual(gate.parse_iso_day('2026-12-03').isoformat(), '2026-12-03')

    def test_today_is_validated_and_defaults_to_the_clock(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix='gate-today-'))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        (d / 'apps' / 'dashboard' / 'svelte-docs').mkdir(parents=True)
        (d / 'apps' / 'dashboard' / 'svelte-docs' / 'manifest.json').write_text('{}')
        self.assertIsNone(gate.parse_iso_day('2026-00-00'))
        for today in ('2026-00-00', 'today', '2026-1-1'):
            rep, _ = gate.run(gate.build_parser().parse_args(['svelte-docs', '--dir', str(d), '--today', today]))
            self.assertEqual(rep.exit_code(), 2, today)
        seen = []
        stub = types.ModuleType('svelte_docs_stub')
        stub.gate_check = lambda root, **kw: seen.append(kw['today']) or []
        old = gate.load_svelte_docs
        gate.load_svelte_docs = lambda: stub
        self.addCleanup(lambda: setattr(gate, 'load_svelte_docs', old))
        gate.run(gate.build_parser().parse_args(['svelte-docs', '--dir', str(d)]))
        gate.run(gate.build_parser().parse_args(['svelte-docs', '--dir', str(d), '--today', '2026-12-02']))
        self.assertEqual(seen[1], '2026-12-02')
        self.assertEqual(seen[0], gate.utc_today())
        self.assertIsNotNone(gate.parse_iso_day(seen[0]))


class Loading(unittest.TestCase):
    def test_svelte_docs_is_loaded_from_this_repository_by_path(self):
        target = ROOT / 'tools' / 'dashboard' / 'svelte_docs.py'
        if not target.exists():
            self.skipTest('svelte_docs.py has not been written yet')
        decoy = pathlib.Path(tempfile.mkdtemp(prefix='gate-decoy-'))
        self.addCleanup(lambda: shutil.rmtree(decoy, ignore_errors=True))
        (decoy / 'tools' / 'dashboard').mkdir(parents=True)
        (decoy / 'tools' / 'dashboard' / 'svelte_docs.py').write_text('def gate_check(*a, **k):\n    return []\n')
        # a module of that name found anywhere else (the module table is the one place left to plant it: sys.path is never written) is not accepted
        planted = types.ModuleType('tools.dashboard.svelte_docs')
        planted.__file__ = str(decoy / 'tools' / 'dashboard' / 'svelte_docs.py')
        with restored_lane_modules(), mock.patch.dict(sys.modules, {'tools.dashboard.svelte_docs': planted}):
            with self.assertRaises(gate.CannotCheck):
                gate.load_svelte_docs()
        with restored_lane_modules():
            sys.modules.pop('tools.dashboard.svelte_docs', None)
            module = gate.load_svelte_docs()
            self.assertEqual(module.__file__, str(target))

    def test_the_repository_root_is_first_on_the_path(self):
        self.assertEqual(sys.path.index(str(gate.REPO_ROOT)), min(i for i, p in enumerate(sys.path) if p == str(gate.REPO_ROOT)))
        source = (ROOT / 'tools/dashboard/gate.py').read_text()
        self.assertIn('sys.path.insert(0, str(REPO_ROOT))', source)

    def test_token_is_not_forwarded_on_a_redirect(self):
        seen = {'target': [], 'origin': []}

        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen['target'].append(self.headers.get('Authorization'))
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        target = http.server.HTTPServer(('127.0.0.1', 0), Target)

        class Origin(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen['origin'].append(self.headers.get('Authorization'))
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:%d/x' % target.server_address[1])
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *a):
                pass
        origin = http.server.HTTPServer(('127.0.0.1', 0), Origin)
        for srv in (target, origin):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
        self.assertEqual(gate.fetch_json('http://127.0.0.1:%d/start' % origin.server_address[1], 'secret-token'), {'ok': True})
        self.assertEqual(seen['origin'], ['Bearer secret-token'])
        self.assertEqual(seen['target'], [None])


TC_ANCHOR = '      - run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py plan --toolchain-changed'


class DashboardYamlGuards(unittest.TestCase):
    def test_quoted_block_keys_are_unescaped(self):
        self.assertEqual(gate.parse_yaml('"u\\u0073es": x\n'), {'uses': 'x'})
        self.assertEqual(gate.parse_yaml("'a''b': 1\n"), {"a'b": 1})

    @neg('WF-MERGE-SHA')
    def test_merge_sha_assertion_is_the_first_run_step(self):
        no_assert = GOOD.replace('      - name: Assert the merge commit\n        run: |\n          ' + gate.MERGE_ASSERT_LINE + '\n', '')
        rep = wf(no_assert)
        self.assertIn('WF-MERGE-SHA', rep.ids())
        weak = GOOD.replace(gate.MERGE_ASSERT_LINE, 'test -n HEAD^1 && /usr/bin/python3 -I -B head/tools/dashboard/toolchain.py validate')
        self.assertIn('WF-MERGE-SHA', wf(weak).ids())
        self.assertIn('WF-JUDGE-ORDER', wf(weak).ids())
        self.assertEqual(wf(GOOD).findings, [])
        return rep

    def test_each_review_form_is_caught(self):
        docker_none = DOCKER_HEAD % '--network=none '
        mount = ' -v $RUNNER_TEMP/app:/app dashboard-userspace:ci npm run check --workspaces=false'
        cleanup_step = '      - name: Cleanup\n'
        forms = {
            'WF-ORDER': [GOOD.replace(cleanup_step, '      - name: More\n        run: |\n          ' + docker_none + mount + '\n          node $RUNNER_TEMP/app/x.js\n' + cleanup_step),
                         GOOD.replace('run: ' + gate.CLEANUP_LINE, 'run: |\n          ' + gate.CLEANUP_LINE + '\n          node $RUNNER_TEMP/app/x.js'),
                         GOOD.replace('      - name: Cleanup\n        if: always()\n        run: ' + gate.CLEANUP_LINE + '\n', ''),
                         GOOD.replace('        if: always()\n', '', 1)],
            'WF-DOCKER-FLAGS': [GOOD.replace('      - name: Sync\n', '      - name: Pre\n        run: docker container run --privileged -v /:/host dashboard-userspace:ci sh\n      - name: Sync\n')]
            + [GOOD.replace('-v $RUNNER_TEMP/app:/app', '-v $RUNNER_TEMP/app:/app ' + m) for m in
               ('-v "${PWD}":/w', '--mount type=bind,source=.,target=/w', '-v /srv/runner/work:/w', '-v /:/host', '-v $RUNNER_TEMP:/w',
                '-v $RUNNER_TEMP/../x:/w', '-v $RUNNER_TEMP/.:/all', '-v $RUNNER_TEMP/manifest:/m', '-v ${{ github.workspace }}:/w',
                '-v $RUNNER_TEMP/other:/w')]
            + [GOOD.replace(' --read-only --tmpfs /tmp', '', 1), GOOD.replace('--read-only --tmpfs /tmp', '--read-only', 1),
               GOOD.replace('--security-opt no-new-privileges', '--security-opt no-new-privileges --security-opt seccomp=unconfined', 1),
               GOOD.replace('docker run --rm', 'docker run --rm --ulimit nofile=1', 1), GOOD.replace('docker run --rm', 'docker run --rm -it', 1),
               GOOD.replace('npm run check --workspaces=false', 'npm run check --workspaces=false $(node $RUNNER_TEMP/app/x.js)'),
               GOOD.replace('npm run check --workspaces=false', 'npm run check --workspaces=false `node $RUNNER_TEMP/app/x.js`'),
               GOOD.replace('npm run check --workspaces=false', 'node_modules/.bin/eslint .'),
               GOOD.replace('dashboard-userspace:ci npm run check', '"$(cat $RUNNER_TEMP/image-id)" npm run check')],
            'WF-JUDGE-ORDER': [GOOD.replace(' --repo head --rev "$HEAD"', ' --repo head', 1),
                               GOOD.replace('      - name: Judges from base\n', '      - name: Early\n        working-directory: head\n        run: /usr/bin/python3 -I -B tools/dashboard/toolchain.py validate\n      - name: Judges from base\n'),
                               GOOD.replace('          ' + gate.judge_line('base', 'agent-config'), '          # ' + gate.judge_line('base', 'agent-config')),
                               GOOD.replace(gate.judge_line('base', 'agent-config'), gate.judge_line('base', 'agent-config') + ' --dir head'),
                               GOOD.replace(gate.judge_line('base', 'agent-config'), gate.judge_line('base', 'agent-config') + ' || true'),
                               GOOD.replace(gate.judge_line('base', 'workflow-pin'), gate.judge_line('base', 'workflow-pin') + ' --template head/tools/dashboard/dashboard.yml.template'),
                               GOOD.replace(gate.judge_line('base', 'plan'), gate.judge_line('base', 'plan').replace('--base-rev "$BASE"', '--base-dir head'), 1),
                               GOOD.replace(gate.judge_line('base', 'svelte-docs'), gate.judge_line('base', 'svelte-docs') + ' --today "$TODAY"')],
            'WF-PLAN-FIRST': [GOOD.replace('      - name: Plan from base\n        run: ' + gate.judge_line('base', 'plan'),
                                           '      - name: Plan from base\n        run: ' + gate.judge_line('base', 'plan').replace('--base-rev "$BASE"', '--base-dir head'))],
            'WF-NEEDS': [GOOD.replace('          ' + gate.REQUIRED_LINES[1], '          echo "$GATE_RESULT $CHECKS_RESULT success"'),
                         GOOD.replace(gate.REQUIRED_LINES[1], gate.REQUIRED_LINES[1] + ' || true'),
                         GOOD.replace('GATE_RESULT: ${{ needs.gate.result }}', 'GATE_RESULT: success'),
                         GOOD.replace('          ' + gate.REQUIRED_LINES[0] + '\n', '')],
        }
        for rule_id, texts in forms.items():
            for text in texts:
                self.assertIn(rule_id, wf(text).ids(), rule_id + ': ' + text[:0])
        self.assertTrue(forms)

    def test_mounts_are_the_named_runner_temp_directories_and_the_manifest_is_read_only(self):
        ok = GOOD.replace('-v $RUNNER_TEMP/app:/app', '-v $RUNNER_TEMP/app:/app -v $RUNNER_TEMP/manifest:/m:ro -v ${RUNNER_TEMP}/pins:/p:ro')
        self.assertEqual(wf(ok).findings, [])
        self.assertIn('WF-DOCKER-FLAGS', wf(GOOD.replace('-v $RUNNER_TEMP/app:/app', '-v $RUNNER_TEMP/app:/app -v $RUNNER_TEMP/manifest:/m:rw')).ids())


class TemplatePins(unittest.TestCase):
    @neg('WF-TEMPLATE')
    def test_deleted_or_renamed_dashboard_yml_fails_while_base_has_a_template(self):
        rep = gate.Report()
        gate.check_workflow_pin(gate.MemTree({'AGENTS.md': 'x\n'}), rep, dash_templates(), skip_tags=True)
        self.assertIn('WF-TEMPLATE', rep.ids())
        renamed = gate.Report()
        gate.check_workflow_pin(gate.MemTree({'.github/workflows/dashboard2.yml': GOOD}), renamed, dash_templates(), skip_tags=True)
        self.assertIn('WF-TEMPLATE', renamed.ids())
        none = gate.Report()
        gate.check_workflow_pin(gate.MemTree({'AGENTS.md': 'x\n'}), none, gate.Templates(None), skip_tags=True)
        self.assertEqual(none.findings, [])
        return rep

    def test_current_and_next_templates_are_both_accepted(self):
        newer = next_dashboard(GOOD.replace('timeout-minutes: 5', 'timeout-minutes: 6'))
        templates = dash_templates(GOOD, newer)
        for text in (GOOD, newer):
            rep = gate.Report()
            gate.check_workflow_pin(with_templates({gate.WORKFLOW_PATH: text}, templates), rep, templates, skip_tags=True)
            self.assertEqual(rep.findings, [], text[:0])
        other = GOOD.replace('timeout-minutes: 5', 'timeout-minutes: 7')
        rep = gate.Report()
        gate.check_workflow_pin(with_templates({gate.WORKFLOW_PATH: other}, templates), rep, templates, skip_tags=True)
        self.assertIn('WF-TEMPLATE', rep.ids())

    def test_a_template_pr_is_not_red_and_head_templates_are_shape_judged(self):
        evil = gate.mask_workflow(GOOD)[0].replace('  pull_request:\n', '  pull_request_target:\n', 1).replace('permissions: {}\n', 'permissions: write-all\n', 1)
        templates = dash_templates()
        rep = gate.Report()
        gate.check_workflow_pin(with_templates({gate.WORKFLOW_PATH: GOOD, gate.TEMPLATE_PATH + '.next': evil}, templates), rep, templates, skip_tags=True)
        self.assertTrue({'WF-TRIGGER', 'WF-PERMISSIONS'} <= set(rep.ids()), rep.ids())
        self.assertFalse(any(f[0] == 'WF-USES' for f in rep.findings))
        fine = gate.Report()
        nxt = gate.mask_workflow(next_dashboard(GOOD.replace('timeout-minutes: 5', 'timeout-minutes: 6')))[0]
        gate.check_workflow_pin(with_templates({gate.WORKFLOW_PATH: GOOD, gate.TEMPLATE_PATH + '.next': nxt}, templates), fine, templates, skip_tags=True)
        self.assertEqual(fine.findings, [])
        missing_current = gate.Report()
        gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: GOOD}), missing_current, templates, skip_tags=True)
        self.assertEqual([f[0] for f in missing_current.findings], ['WF-TEMPLATE'])

    @neg('WT-TEMPLATE')
    def test_the_trusted_workflow_is_pinned_to_its_template(self):
        templates = trusted_templates()
        ok = wt(TRUSTED, templates)
        self.assertEqual(ok.findings, [])
        self.assertIn('WT-CHECKOUT', wt(good_trusted_yml('c' * 40), templates).ids())
        rep = wt(TRUSTED.replace('timeout-minutes: 15', 'timeout-minutes: 16'), templates)
        self.assertIn('WT-TEMPLATE', rep.ids())
        gone = gate.Report()
        gate.check_trusted_workflow(gate.MemTree({'AGENTS.md': 'x\n'}), gone, templates, skip_tags=True)
        self.assertIn('WT-TEMPLATE', gone.ids())
        absent = gate.Report()
        gate.check_trusted_workflow(gate.MemTree({'AGENTS.md': 'x\n'}), absent, gate.Templates(None), skip_tags=True)
        self.assertEqual(absent.findings, [])
        nxt = next_trusted(TRUSTED.replace('timeout-minutes: 15', 'timeout-minutes: 16'))
        self.assertEqual(wt(nxt, trusted_templates(TRUSTED, nxt)).findings, [])
        return rep

    def test_every_crafted_trusted_form_fails_the_shape_rules_and_the_pin(self):
        cases = load('trusted_cases.json')['cases']
        self.assertGreaterEqual(len(cases), 12)
        self.assertEqual(wt(TRUSTED).findings, [])
        for case in cases:
            text = apply_edit(TRUSTED, case['edit'])
            self.assertIn(case['rule'], wt(text).ids(), case['id'])                     # shape rules alone (a template PR)
            self.assertIn('WT-TEMPLATE', wt(text, trusted_templates()).ids(), case['id'])   # and the pin (a workflow PR)

    def test_a_head_trusted_template_that_differs_is_shape_judged(self):
        evil = apply_edit(TRUSTED, {'op': 'replace', 'old': 'pull_request_target:', 'new': 'pull_request:'})
        rep = gate.Report()
        templates = trusted_templates()
        tree = with_templates({gate.TRUSTED_PATH: TRUSTED, gate.TRUSTED_TEMPLATE_PATH + '.next': gate.mask_workflow(evil)[0]}, templates)
        gate.check_trusted_workflow(tree, rep, templates, skip_tags=True)
        self.assertIn('WT-TRIGGER', rep.ids())

    def test_closed_key_sets_and_env(self):
        for edit in ({'op': 'replace', 'old': '    steps:\n', 'new': '    if: always()\n    steps:\n'},
                     {'op': 'replace', 'old': "      GIT_CONFIG_NOSYSTEM: '1'\n", 'new': "      GIT_CONFIG_NOSYSTEM: '1'\n      PATH: /tmp/x\n"},
                     {'op': 'replace', 'old': 'PR_NUMBER: ${{ github.event.pull_request.number }}', 'new': 'PR_NUMBER: ${{ github.event.pull_request.title }}'},
                     {'op': 'replace', 'old': 'on:\n', 'new': 'env:\n  X: y\non:\n'}):
            self.assertIn('WT-FORBIDDEN', wt(apply_edit(TRUSTED, edit)).ids(), edit)

    def test_one_judge_per_line_and_in_order(self):
        swapped = TRUSTED.replace('exact-pins --rev "$MERGE_SHA"', 'TMP', 1).replace('agent-config --rev "$MERGE_SHA"', 'exact-pins --rev "$MERGE_SHA"', 1).replace('TMP', 'agent-config --rev "$MERGE_SHA"', 1)
        self.assertIn('WT-JUDGE', wt(swapped).ids())
        twice = TRUSTED.replace('          ' + gate.trusted_judge_line('exact-pins'), '          ' + gate.trusted_judge_line('register') + '\n          ' + gate.trusted_judge_line('exact-pins'), 1)
        self.assertIn('WT-JUDGE', wt(twice).ids())


if __name__ == '__main__':
    unittest.main()
