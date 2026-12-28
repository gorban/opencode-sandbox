"""Gate 1 PR1: cache-only generator-record judge and transitional workflow shapes."""
import ast
from collections import Counter
import contextlib
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate, generate, toolchain  # noqa: E402
from tools.dashboard.tests import gate_support  # noqa: E402
from tools.dashboard.tests.gate_support import neg  # noqa: E402

LANE_PATH = gate.APP + '/src/lib/contract/schema.ts'


class CacheRecordSourceQuality(unittest.TestCase):
    def test_command_literals_stay_below_sonar_duplicate_threshold(self):
        source = (ROOT / gate.TOOLS_GATE_PY).read_text()
        counts = Counter(node.value for node in ast.walk(ast.parse(source))
                         if isinstance(node, ast.Constant) and isinstance(node.value, str))
        self.assertEqual({value: counts[value] for value in ('cache-record', 'cat-file') if counts[value] >= 3}, {})


def protected_base(extra=None):
    files = {
        LANE_PATH: 'export {};\n',
        gate.TOOLS_TOOLCHAIN_PY: (ROOT / gate.TOOLS_TOOLCHAIN_PY).read_bytes(),
        'tools/dashboard/generate.py': (ROOT / 'tools/dashboard/generate.py').read_bytes(),
    }
    files.update(extra or {})
    return gate.MemTree(files)


def manifest(node=toolchain.NODE_VERSION, lts=generate.NODE_LTS):
    lines = gate.manifest_headers(node, lts)
    lines += ['%s\t1\t644\t%s' % ('0' * 64, path) for path in gate.GENERATED_PATHS]
    return ('\n'.join(lines) + '\n').encode()


def canonical_seed(base=None, manifest_bytes=None, record_bytes=None):
    return gate.MemTree({
        gate.CACHE_RECORD_PATHS[0]: manifest_bytes if manifest_bytes is not None else manifest(),
        gate.CACHE_RECORD_PATHS[1]: record_bytes if record_bytes is not None else generate.generator_md(toolchain.NODE_VERSION, True).encode(),
    })


def judge(base, result):
    rep = gate.Report()
    gate.cache_record(base, result, rep)
    return rep


def add_next_cache_line(text, trusted=False):
    old = gate.trusted_judge_line('register') if trusted else gate.judge_line('base', 'register')
    if text.count(old) != 1:
        raise ValueError('the workflow fixture must contain exactly one register judge line')
    if trusted:
        return text.replace(old, old + '\n          ' + gate.trusted_judge_line('cache-record'))
    step = ('      - name: Judge register from base\n'
            "        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}\n"
            '        run: ' + old)
    if step in text:
        cache_step = ('      - name: Judge cache-record from base\n'
                      "        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}\n"
                      '        run: ' + (gate.judge_line_v2('base', 'cache-record') if gate.RESOLVE_BASE_LINE in text else gate.judge_line('base', 'cache-record')))
        return text.replace(step, step + '\n' + cache_step)
    return text.replace(old, old + '\n          ' + gate.judge_line('base', 'cache-record'))


def command_workflow_pin(head, ordinary, trusted, ordinary_next=None, trusted_next=None):
    """Run the complete ordinary/trusted transitional validator against protected template bytes."""
    rep = gate.Report()
    templates = {
        gate.TEMPLATE_PATH: gate.Templates(ordinary, ordinary_next, gate.TEMPLATE_PATH,
                                           gate.TEMPLATE_PATH + gate.NEXT_SUFFIX),
        gate.TRUSTED_TEMPLATE_PATH: gate.Templates(trusted, trusted_next, gate.TRUSTED_TEMPLATE_PATH,
                                                   gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX),
    }
    args = gate.build_parser().parse_args([
        'workflow-pin', '--no-tag-lookup', '--template', 'ordinary', '--trusted-template', 'trusted',
    ])
    real_load_templates = gate.load_templates

    def load_templates(current, nxt, relative):
        return templates.get(relative) or real_load_templates(current, nxt, relative)

    with mock.patch.object(gate, 'load_templates', side_effect=load_templates):
        gate._command_workflow_pin(args, head, None, rep)
    return rep


class CacheRecordPasses(unittest.TestCase):
    def test_pre_seed_to_pre_seed_is_not_applicable(self):
        rep = judge(protected_base(), protected_base())
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.notices, ['cache record not applicable before the seed'])

    def test_empty_app_is_pre_seed(self):
        base = protected_base()
        del base._files[LANE_PATH]
        self.assertEqual(judge(base, base).findings, [])

    def test_first_cache_only_seed_passes(self):
        base = protected_base()
        self.assertEqual(judge(base, canonical_seed(base)).findings, [])

    def test_renderer_matches_the_generator_and_manifest_header_parser(self):
        base = protected_base()
        values = gate._protected_record_constants(base)
        self.assertEqual(gate.cache_record_bytes(values), generate.generator_md(toolchain.NODE_VERSION, True).encode())
        parsed = gate.parse_manifest(manifest().decode())
        self.assertEqual(parsed.header, (toolchain.NODE_VERSION, generate.NODE_LTS))
        entries, problems = parsed
        self.assertEqual(problems, [])
        self.assertEqual(set(entries), set(gate.GENERATED_PATHS))

    def test_seeded_records_are_historical_after_moving_constants(self):
        base0 = protected_base()
        seeded = canonical_seed(base0)
        result_files = dict(seeded._files)
        result = gate.MemTree({path: (mode, data) for path, (mode, data) in result_files.items()} | {
            gate.TOOLS_TOOLCHAIN_PY: "NODE_VERSION = '99.0.0'\n",
            'tools/dashboard/generate.py': "NODE_LTS = 'Future'\n",
        })
        self.assertEqual(judge(seeded, result).findings, [])

    def test_seeded_record_keeps_its_historical_argument_vector(self):
        seeded = canonical_seed(protected_base())
        original = gate.CACHE_RECORD_ARGV_TEXT
        gate.CACHE_RECORD_ARGV_TEXT = original + ' future-option'
        self.addCleanup(lambda: setattr(gate, 'CACHE_RECORD_ARGV_TEXT', original))
        self.assertNotIn(gate.R_CR_COMMAND, judge(seeded, seeded).ids())


class CacheRecordNegativeRules(unittest.TestCase):
    @neg(gate.R_CR_STATE)
    def test_leaf_app_entry_is_never_pre_seed(self):
        return judge(protected_base(), gate.MemTree({gate.APP: 'leaf\n'}))

    def test_nested_dependency_paths_are_never_pre_seed_for_either_judge(self):
        for rel in ('src/lib/node_modules/x.js', 'src/lib/package.json'):
            with self.subTest(rel):
                tree = protected_base({gate.APP + '/' + rel: 'x\n'})
                rep = judge(protected_base(), tree)
                self.assertIn(gate.R_CR_STATE, rep.ids())
                register_rep = gate.Report()
                gate.register(tree, register_rep)
                self.assertIn(gate.R_RG_DEPS, register_rep.ids())

    @neg(gate.R_CR_RECORD)
    def test_missing_record_is_policy_red(self):
        first = None
        for path in gate.CACHE_RECORD_PATHS:
            with self.subTest(path=path):
                seed = canonical_seed()
                del seed._files[path]
                rep = judge(protected_base(), seed)
                self.assertIn(gate.R_CR_RECORD, rep.ids())
                first = first or rep
        return first

    def test_every_wrong_record_mode_and_oversize_is_policy_red(self):
        for path in gate.CACHE_RECORD_PATHS:
            for value in (('100755', b'x\n'), ('120000', b'target'), ('160000', b''), ('100644', b'x' * (gate.MAX_BLOB + 1))):
                with self.subTest(path=path, mode=value[0]):
                    seed = canonical_seed()
                    seed._files[path] = value
                    self.assertIn(gate.R_CR_RECORD, judge(protected_base(), seed).ids())

    @neg(gate.R_CR_MANIFEST)
    def test_alternate_self_consistent_header_is_red(self):
        return judge(protected_base(), canonical_seed(manifest_bytes=manifest('99.0.0', 'Future')))

    def test_self_consistent_alternate_node_and_lts_records_still_use_protected_base(self):
        record = generate.generator_md(toolchain.NODE_VERSION, True)
        record = record.replace('Node %s (LTS %s)' % (toolchain.NODE_VERSION, generate.NODE_LTS),
                                'Node 99.0.0 (LTS Future)').encode()
        rep = judge(protected_base(), canonical_seed(manifest_bytes=manifest('99.0.0', 'Future'), record_bytes=record))
        self.assertIn(gate.R_CR_MANIFEST, rep.ids())
        self.assertIn(gate.R_CR_CONTENT, rep.ids())

    def test_malformed_manifest_forms_are_red(self):
        for data in (b'bad\n', manifest().replace(b'\n', b'\r\n'), b'\xff\n'):
            with self.subTest(data=data[:20]):
                self.assertIn(gate.R_CR_MANIFEST, judge(protected_base(), canonical_seed(manifest_bytes=data)).ids())

    @neg(gate.R_CR_CONTENT)
    def test_legacy_record_is_red(self):
        return judge(protected_base(), canonical_seed(record_bytes=generate.generator_md(toolchain.NODE_VERSION).encode()))

    def test_every_noncanonical_first_seed_record_is_red(self):
        good = generate.generator_md(toolchain.NODE_VERSION, True).encode()
        changes = (
            good.replace(b' run --cache-only', b' run'),
            good.replace(b'--cache-only', b'--cache'),
            good.replace(b'run --cache-only', b'--cache-only run'),
            good.replace(b'run --cache-only', b'run\n/usr/bin/python3 -I -B tools/dashboard/generate.py run --cache-only'),
            good.replace(b'run --cache-only\n', b'run --cache-only \n'),
            good.replace(b'run --cache-only\n', b'run --cache-only\n# comment\n'),
            good.replace(b'\n', b'\r\n'),
            b'\xff' + good,
        )
        for changed in changes:
            with self.subTest(changed=changed[:30]):
                self.assertIn(gate.R_CR_CONTENT, judge(protected_base(), canonical_seed(record_bytes=changed)).ids())

    @neg(gate.R_CR_HISTORY)
    def test_historical_manifest_edit_is_red(self):
        base = canonical_seed()
        result = canonical_seed()
        result._files[gate.CACHE_RECORD_PATHS[0]] = ('100644', manifest().replace(b'\t1\t', b'\t2\t', 1))
        return judge(base, result)

    def test_historical_generator_record_edit_is_red_even_with_exact_command_unchanged(self):
        base = canonical_seed()
        result = canonical_seed(record_bytes=generate.generator_md(toolchain.NODE_VERSION, True).replace(
            'The version of the tool is carried', 'The version of the tool was carried').encode())
        rep = judge(base, result)
        self.assertIn(gate.R_CR_HISTORY, rep.ids())
        self.assertNotIn(gate.R_CR_COMMAND, rep.ids())

    @neg(gate.R_CR_COMMAND)
    def test_historical_record_must_name_only_the_exact_cache_command(self):
        base = canonical_seed(record_bytes=b'# Generator record\n\n## Recorded command sequence\n\n```\nwrong\n```\n')
        return judge(base, base)

    def test_exact_canonical_historical_record_is_command_safe(self):
        base = canonical_seed()
        self.assertNotIn(gate.R_CR_COMMAND, judge(base, base).ids())

    def test_historical_record_rejects_every_extra_generator_command_occurrence(self):
        good = generate.generator_md(toolchain.NODE_VERSION, True).encode()
        legacy = b'/usr/bin/python3 -I -B tools/dashboard/generate.py run'
        extras = (
            good + b'```\n' + legacy + b'\n```\n',
            b'```\n' + legacy + b'\n```\n' + good,
            good + b'```\n' + gate.CACHE_RECORD_COMMAND.encode() + b' --extra\n```\n',
            good + b'```\nenv X=1 ' + legacy + b'\n```\n',
            good + b'```\n/usr/bin/python3  -I -B tools/dashboard/generate.py run\n```\n',
            good + b'```\n/usr/bin/python3 -B -I tools/dashboard/generate.py run\n```\n',
            good + b'```\npython3 -I -B tools/dashboard/generate.py run\n```\n',
            good + b'```\n/usr/bin/python3 -I -B "tools/dashboard/generate.py" run\n```\n',
            good + b'Extra command: /usr/bin/python3 -B -m tools.dashboard.generate run\n',
            good + b'Extra command: /usr/bin/env python3 -m tools.dashboard.generate run\n',
            good + b"Extra command: /usr/bin/python3 -B tools/dashboard/gener''ate.py run\n",
            good + b'Extra prose with no generator spelling at all.\n',
        )
        for record in extras:
            with self.subTest(record=record[-100:]):
                base = canonical_seed(record_bytes=record)
                self.assertIn(gate.R_CR_COMMAND, judge(base, base).ids())

    def test_historical_record_rejects_invalid_sri_lengths_and_trailing_argv_space(self):
        good = generate.generator_md(toolchain.NODE_VERSION, True).encode()
        sri = generate.SV_SRI.encode()
        changes = (
            good.replace(sri, sri[:-4] + b'==', 1),
            good.replace(gate.CACHE_RECORD_ARGV_TEXT.encode() + b'\n```', gate.CACHE_RECORD_ARGV_TEXT.encode() + b' \n```'),
        )
        for record in changes:
            with self.subTest(record=record[-120:]):
                base = canonical_seed(record_bytes=record)
                self.assertIn(gate.R_CR_COMMAND, judge(base, base).ids())

    @neg(gate.R_CR_ROLLBACK)
    def test_seeded_base_cannot_return_to_pre_seed(self):
        return judge(canonical_seed(), protected_base())

    def test_protected_source_custody_failures_are_cannot_check(self):
        for path, value in (
                (gate.TOOLS_TOOLCHAIN_PY, None),
                (gate.TOOLS_TOOLCHAIN_PY, ('100755', (ROOT / gate.TOOLS_TOOLCHAIN_PY).read_bytes())),
                ('tools/dashboard/generate.py', ('120000', b'target')),
                ('tools/dashboard/generate.py', ('100644', b'x' * (gate.MAX_BLOB + 1))),
                ('tools/dashboard/generate.py', ('100644', (ROOT / 'tools/dashboard/generate.py').read_bytes().replace(
                    ("NODE_LTS = %r" % generate.NODE_LTS).encode(), b'NODE_LTS = choose_lts()', 1)))):
            with self.subTest(path=path):
                base = protected_base()
                if value is None:
                    del base._files[path]
                else:
                    base._files[path] = value
                seed = canonical_seed()
                with self.assertRaises(gate.CannotCheck):
                    judge(base, seed)

    def test_protected_cache_command_constants_must_still_form_the_reviewed_command(self):
        source = (ROOT / 'tools/dashboard/generate.py').read_bytes().replace(
            b"CACHE_ONLY_OPTION = '--cache-only'", b"CACHE_ONLY_OPTION = '--cache-only-changed'", 1)
        base = protected_base({'tools/dashboard/generate.py': source})
        with self.assertRaisesRegex(gate.CannotCheck, 'cache-only command constants differ'):
            gate._protected_record_constants(base)

    def test_historical_command_parser_reports_each_structural_boundary(self):
        good = generate.generator_md(toolchain.NODE_VERSION, True).encode()
        cases = (
            (b'\xff' + good, gate.MSG_NOT_UTF8),
            (good.replace(b'\n', b'\r\n'), 'not LF text with a final newline'),
            (good[:-1], 'not LF text with a final newline'),
            (good.replace(b'quotes `npx sv@1.7.1 create`', b'quotes `npx sv@1.7.2 create`'),
             'different sv versions'),
            (good.replace(b'git tag `sv@1.7.1`', b'git tag `sv@wrong`'),
             'tag differs from its sv version'),
            (good.replace(b'# Generator record', b'# generator record'),
             'differs from the complete canonical cache-only record'),
        )
        for data, problem in cases:
            with self.subTest(problem=problem):
                self.assertIn(problem, gate._cache_command_problem(data))
        self.assertFalse(gate._historical_argv_ok('python gen/sv/dist/bin.mjs create apps/dashboard --template minimal'))

    def test_historical_judge_stops_when_protected_records_are_incomplete(self):
        base = canonical_seed()
        del base._files[gate.CACHE_RECORD_PATHS[0]]
        rep = gate.Report()
        gate._judge_historical_seed(base, (manifest(), generate.generator_md(
            toolchain.NODE_VERSION, True).encode()), rep)
        self.assertEqual(rep.ids(), [gate.R_CR_RECORD])


class CacheRecordCommand(unittest.TestCase):
    def setUp(self):
        self.repo = gate_support.scratch_repo_of(self, files={LANE_PATH: 'export {};\n'})
        self.commit = gate.Git(self.repo).run('rev-parse', 'HEAD').stdout.decode().strip()

    def run_gate(self, *argv):
        args = gate.build_parser().parse_args(['cache-record', '--repo', self.repo, *argv])
        return gate.run(args)[0]

    def test_explicit_full_commit_ids_pass(self):
        rep = self.run_gate('--base-rev', self.commit, '--rev', self.commit)
        self.assertEqual(rep.exit_code(), 0)

    def test_omitted_or_symbolic_revisions_and_directories_are_cannot_check(self):
        cases = (
            ('--base-rev', self.commit),
            ('--rev', self.commit),
            ('--base-rev', 'HEAD', '--rev', self.commit),
            ('--base-rev', self.commit[:12], '--rev', self.commit),
            ('--base-rev', self.commit.upper(), '--rev', self.commit),
            ('--base-rev', self.commit, '--rev', self.commit, '--dir', self.repo),
            ('--base-rev', self.commit, '--rev', self.commit, '--base-dir', self.repo),
        )
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertEqual(self.run_gate(*argv).exit_code(), 2)

    def test_full_tree_object_is_not_a_commit(self):
        tree = gate.Git(self.repo).run('rev-parse', 'HEAD^{tree}').stdout.decode().strip()
        self.assertEqual(self.run_gate('--base-rev', tree, '--rev', self.commit).exit_code(), 2)

    def test_dirty_files_and_repository_config_or_hooks_cannot_change_the_verdict(self):
        app = pathlib.Path(self.repo) / gate.APP
        app.mkdir(parents=True, exist_ok=True)
        (app / gate.FILE_GENERATOR_MD).write_text('hostile dirty working tree\n')
        (app / gate.FILE_GENERATOR_MANIFEST).write_bytes(manifest())
        gate_support.box.run_git_writer(self.repo, ['add', '-A', '-f'], timeout=120)
        gate_support.box.run_git_writer(self.repo, ['commit', '-q', '-m', 'hostile replacement'], timeout=120)
        replacement = gate.Git(self.repo).run('rev-parse', 'HEAD').stdout.decode().strip()
        replace_ref = pathlib.Path(self.repo) / '.git' / 'refs' / 'replace' / self.commit
        replace_ref.parent.mkdir(parents=True)
        replace_ref.write_text(replacement + '\n')
        (app / gate.FILE_GENERATOR_MD).write_text('different hostile dirty working tree\n')
        marker = pathlib.Path(self.repo).parent / 'hook-ran'
        hooks = pathlib.Path(self.repo) / '.git' / 'hostile-hooks'
        hooks.mkdir()
        hook = hooks / 'post-checkout'
        hook.write_text('#!/bin/sh\ntouch %s\n' % marker)
        hook.chmod(0o755)
        config = pathlib.Path(self.repo) / '.git' / 'config'
        config.write_text(config.read_text() + '\n[core]\n\thooksPath = hostile-hooks\n')
        self.assertEqual(replace_ref.read_text(), replacement + '\n')
        self.assertEqual(self.run_gate('--base-rev', self.commit, '--rev', self.commit).exit_code(), 0)
        self.assertFalse(marker.exists())

    def test_judged_defect_exits_one_and_protected_source_failure_exits_two(self):
        broken = generate.generator_md(toolchain.NODE_VERSION, True).encode() + b'extra\n'
        seeded_files = {
            LANE_PATH: 'export {};\n', gate.CACHE_RECORD_PATHS[0]: manifest(), gate.CACHE_RECORD_PATHS[1]: broken,
        }
        seeded_repo = gate_support.scratch_repo_of(self, files=seeded_files)
        seeded_commit = gate.Git(seeded_repo).run('rev-parse', 'HEAD').stdout.decode().strip()
        args = gate.build_parser().parse_args([
            'cache-record', '--repo', seeded_repo, '--base-rev', seeded_commit, '--rev', seeded_commit,
        ])
        self.assertEqual(gate.run(args)[0].exit_code(), 1)

        canonical = canonical_seed()
        for path, (_, data) in canonical._files.items():
            full = pathlib.Path(self.repo) / path
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_bytes(data)
        gate_support.box.run_git_writer(self.repo, ['add', '-A', '-f'], timeout=120)
        gate_support.box.run_git_writer(self.repo, ['commit', '-q', '-m', 'seed'], timeout=120)
        head = gate.Git(self.repo).run('rev-parse', 'HEAD').stdout.decode().strip()
        self.assertEqual(self.run_gate('--base-rev', self.commit, '--rev', head).exit_code(), 2)

    def test_receipt_merge_parents_and_final_ok_bind_the_same_head_and_base(self):
        git = gate.Git(self.repo)
        tree = git.run('rev-parse', self.commit + '^{tree}').stdout.decode().strip()
        head = gate_support.box.run_git_writer(
            self.repo, ['commit-tree', tree, '-p', self.commit, '-m', 'head'], timeout=120).stdout.decode().strip()
        merge = gate_support.box.run_git_writer(
            self.repo, ['commit-tree', tree, '-p', self.commit, '-p', head, '-m', 'merge'], timeout=120).stdout.decode().strip()
        (pathlib.Path(self.repo) / '.git' / 'FETCH_HEAD').write_text(head + '\n')
        trusted_script = '\n'.join(('set -euo pipefail', gate.TRUSTED_GIT_LINES[0], gate.TRUSTED_GIT_LINES[2], gate.TRUSTED_RECORD_LINE))

        def trusted_run(main_sha, pr_head_sha):
            return gate_support.box.run_program(
                ['/usr/bin/bash', '-c', trusted_script], cwd=self.repo,
                env={'PATH': '/usr/bin:/bin', 'MAIN_SHA': main_sha, 'PR_HEAD_SHA': pr_head_sha},
                capture_output=True, text=True)

        receipt = trusted_run(self.commit, head)
        self.assertEqual((receipt.returncode, receipt.stdout), (0, 'judged pr_head=%s base=%s\n' % (head, self.commit)))
        self.assertNotEqual(trusted_run('c' * 40, head).returncode, 0)
        self.assertNotEqual(trusted_run(self.commit, 'd' * 40).returncode, 0)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = gate.main(['cache-record', '--repo', self.repo, '--base-rev', self.commit, '--rev', merge])
        self.assertEqual(code, 0)
        self.assertTrue(output.getvalue().endswith('OK cache-record\n'))
        batch = git.run('cat-file', '--batch', input_bytes=(merge + '\n').encode()).stdout
        _, commit_text = batch.split(b'\n', 1)
        commit_text = commit_text.decode()
        parents = [merge] + [line.split()[1] for line in commit_text.splitlines() if line.startswith('parent ')]
        self.assertEqual(parents, [merge, self.commit, head])


class TransitionalWorkflowShapes(unittest.TestCase):
    def test_pr2_commits_only_the_exact_new_shaped_next_templates(self):
        ordinary_current = (ROOT / gate.TEMPLATE_PATH).read_text()
        ordinary_next = (ROOT / (gate.TEMPLATE_PATH + gate.NEXT_SUFFIX)).read_text()
        trusted_current = (ROOT / gate.TRUSTED_TEMPLATE_PATH).read_text()
        trusted_next = (ROOT / (gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX)).read_text()

        self.assertEqual(ordinary_next, add_next_cache_line(ordinary_current))
        self.assertEqual(trusted_next, add_next_cache_line(trusted_current, trusted=True))
        ordinary_live = (ROOT / gate.WORKFLOW_PATH).read_text()
        trusted_live = (ROOT / gate.TRUSTED_PATH).read_text()
        self.assertEqual(gate.mask_workflow(ordinary_live)[0], ordinary_current)
        self.assertEqual(gate.mask_workflow(trusted_live)[0], trusted_current)
        self.assertNotIn(gate.bootstrap_judge_line('cache-record'), ordinary_next)

        rep = gate.Report()
        gate._judge_text(add_next_cache_line(ordinary_live), rep, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX,
                         gate.workflow_structure, gate.R_WF_PARSE)
        self.assertEqual(rep.findings, [])
        rep = gate.Report()
        gate._judge_text(add_next_cache_line(trusted_live, trusted=True), rep,
                         gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX,
                         gate.trusted_workflow_structure, gate.R_WT_PARSE)
        self.assertEqual(rep.findings, [])

    def test_rollout_helpers_cover_unbound_and_exact_current_templates(self):
        templates = gate.Templates('current')
        self.assertIsNone(gate._workflow_rollout_state(gate.MemTree({}), templates, gate.WORKFLOW_PATH))
        rep = gate.Report()
        self.assertFalse(gate._head_template_use_next('current-path', 'current', templates, rep, gate.R_WF_TEMPLATE))
        self.assertEqual(rep.findings, [])

    def test_workflow_command_fixtures_remain_in_memory(self):
        ordinary = gate.mask_workflow(gate_support.good_dashboard_yml())[0]
        trusted = gate.mask_workflow(gate_support.good_trusted_yml())[0]
        head = gate.MemTree(gate_support.with_ci_baselines({
            gate.WORKFLOW_PATH: gate_support.good_dashboard_yml(), gate.TEMPLATE_PATH: ordinary,
            gate.TRUSTED_PATH: gate_support.good_trusted_yml(), gate.TRUSTED_TEMPLATE_PATH: trusted,
        }))
        with mock.patch.object(pathlib.Path, 'write_text', side_effect=AssertionError('workflow fixture reached disk')), \
                mock.patch.object(gate, 'check_workflow_pin', wraps=gate.check_workflow_pin) as ordinary_check, \
                mock.patch.object(gate, 'check_trusted_workflow', wraps=gate.check_trusted_workflow) as trusted_check:
            self.assertEqual(command_workflow_pin(head, ordinary, trusted).findings, [])
        ordinary_templates = ordinary_check.call_args.args[2]
        trusted_templates = trusted_check.call_args.args[2]
        self.assertEqual((ordinary_templates.current, ordinary_templates.next,
                          ordinary_templates.current_path, ordinary_templates.next_path),
                         (ordinary, None, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX))
        self.assertEqual((trusted_templates.current, trusted_templates.next,
                          trusted_templates.current_path, trusted_templates.next_path),
                         (trusted, None, gate.TRUSTED_TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX))

    def test_pr2_stages_only_new_shaped_next_templates_in_both_families(self):
        ordinary_old = gate.mask_workflow(gate_support.good_dashboard_yml())[0]
        trusted_old = gate.mask_workflow(gate_support.good_trusted_yml())[0]
        ordinary_new = gate.mask_workflow(add_next_cache_line(gate_support.good_dashboard_yml()))[0]
        trusted_new = gate.mask_workflow(add_next_cache_line(gate_support.good_trusted_yml(), trusted=True))[0]

        def head(ordinary_next=None, trusted_next=None):
            files = {
                gate.WORKFLOW_PATH: gate_support.good_dashboard_yml(), gate.TEMPLATE_PATH: ordinary_old,
                gate.TRUSTED_PATH: gate_support.good_trusted_yml(), gate.TRUSTED_TEMPLATE_PATH: trusted_old,
            }
            if ordinary_next is not None:
                files[gate.TEMPLATE_PATH + gate.NEXT_SUFFIX] = ordinary_next
            if trusted_next is not None:
                files[gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX] = trusted_next
            return gate.MemTree(gate_support.with_ci_baselines(files))

        accepted = command_workflow_pin(head(ordinary_new, trusted_new), ordinary_old, trusted_old)
        self.assertEqual(accepted.findings, [])
        copied = command_workflow_pin(head(ordinary_old, trusted_old), ordinary_old, trusted_old)
        self.assertTrue({gate.R_WF_JUDGE, gate.R_WT_JUDGE} <= set(copied.ids()), copied.findings)
        split = command_workflow_pin(head(ordinary_new, None), ordinary_old, trusted_old)
        self.assertTrue({gate.R_WF_TEMPLATE, gate.R_WT_TEMPLATE} <= set(split.ids()), split.findings)

    def test_current_workflows_keep_the_old_closed_sequence(self):
        rep = gate.Report()
        gate._judge_text(gate_support.good_dashboard_yml(), rep, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertEqual(rep.findings, [])
        rep = gate.Report()
        gate._judge_text(gate_support.good_trusted_yml(), rep, gate.TRUSTED_PATH, gate.trusted_workflow_structure, gate.R_WT_PARSE)
        self.assertEqual(rep.findings, [])

    def test_next_templates_require_the_new_closed_sequence(self):
        ordinary = add_next_cache_line(gate_support.good_dashboard_yml())
        trusted = add_next_cache_line(gate_support.good_trusted_yml(), trusted=True)
        rep = gate.Report()
        gate._judge_text(ordinary, rep, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertEqual(rep.findings, [])
        rep = gate.Report()
        gate._judge_text(trusted, rep, gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX, gate.trusted_workflow_structure, gate.R_WT_PARSE)
        self.assertEqual(rep.findings, [])

    def test_ordinary_live_and_canonical_template_accept_exact_next_bytes_during_promotion(self):
        ordinary = add_next_cache_line(gate_support.good_dashboard_yml())
        ordinary_templates = gate.Templates(
            gate.mask_workflow(gate_support.good_dashboard_yml())[0], gate.mask_workflow(ordinary)[0],
            gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX)
        ordinary_tree = gate.MemTree({
            gate.WORKFLOW_PATH: ordinary,
            gate.TEMPLATE_PATH: ordinary_templates.next,
        })
        rep = gate.Report()
        gate.check_workflow_pin(ordinary_tree, rep, ordinary_templates, skip_tags=True)
        self.assertEqual(rep.findings, [])

    def test_trusted_live_and_canonical_template_accept_exact_next_bytes_during_promotion(self):
        trusted = add_next_cache_line(gate_support.good_trusted_yml(), trusted=True)
        trusted_templates = gate.Templates(
            gate.mask_workflow(gate_support.good_trusted_yml())[0], gate.mask_workflow(trusted)[0],
            gate.TRUSTED_TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX)
        trusted_tree = gate.MemTree({
            gate.TRUSTED_PATH: trusted,
            gate.TRUSTED_TEMPLATE_PATH: trusted_templates.next,
        })
        rep = gate.Report()
        gate.check_trusted_workflow(trusted_tree, rep, trusted_templates, skip_tags=True)
        self.assertEqual(rep.findings, [])

    def test_promoted_current_template_bytes_outside_the_two_protected_versions_are_red(self):
        ordinary = add_next_cache_line(gate_support.good_dashboard_yml())
        ordinary_templates = gate.Templates(
            gate.mask_workflow(gate_support.good_dashboard_yml())[0], gate.mask_workflow(ordinary)[0],
            gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX)
        rep = gate.Report()
        gate.check_workflow_pin(gate.MemTree({
            gate.WORKFLOW_PATH: ordinary,
            gate.TEMPLATE_PATH: ordinary_templates.next.replace('timeout-minutes: 15', 'timeout-minutes: 16'),
        }), rep, ordinary_templates, skip_tags=True)
        self.assertIn(gate.R_WF_TEMPLATE, rep.ids())

        trusted = add_next_cache_line(gate_support.good_trusted_yml(), trusted=True)
        trusted_templates = gate.Templates(
            gate.mask_workflow(gate_support.good_trusted_yml())[0], gate.mask_workflow(trusted)[0],
            gate.TRUSTED_TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX)
        rep = gate.Report()
        gate.check_trusted_workflow(gate.MemTree({
            gate.TRUSTED_PATH: trusted,
            gate.TRUSTED_TEMPLATE_PATH: trusted_templates.next.replace('timeout-minutes: 15', 'timeout-minutes: 16'),
        }), rep, trusted_templates, skip_tags=True)
        self.assertIn(gate.R_WT_TEMPLATE, rep.ids())

    def test_ordinary_rollout_accepts_only_the_two_protected_transition_states(self):
        old = gate_support.good_dashboard_yml()
        new = add_next_cache_line(old)
        current_bytes, next_bytes = gate.mask_workflow(old)[0], gate.mask_workflow(new)[0]
        templates = gate.Templates(current_bytes, next_bytes, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX)
        for live in (old, new):
            for current in (current_bytes, next_bytes):
                for nxt in (None, current_bytes, next_bytes):
                    allowed = ((live, current, nxt) == (old, current_bytes, next_bytes)
                               or (live, current, nxt) == (new, next_bytes, None))
                    with self.subTest(live_is_new=live == new, current_is_new=current == next_bytes, next_kind=nxt):
                        files = {gate.WORKFLOW_PATH: live, gate.TEMPLATE_PATH: current}
                        if nxt is not None:
                            files[gate.TEMPLATE_PATH + gate.NEXT_SUFFIX] = nxt
                        state = gate._workflow_rollout_state(gate.MemTree(files), templates, gate.WORKFLOW_PATH)
                        self.assertEqual(state != 'invalid', allowed, state)

    def test_trusted_rollout_accepts_only_the_two_protected_transition_states(self):
        old = gate_support.good_trusted_yml()
        new = add_next_cache_line(old, trusted=True)
        current_bytes, next_bytes = gate.mask_workflow(old)[0], gate.mask_workflow(new)[0]
        templates = gate.Templates(current_bytes, next_bytes, gate.TRUSTED_TEMPLATE_PATH,
                                   gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX)
        for live in (old, new):
            for current in (current_bytes, next_bytes):
                for nxt in (None, current_bytes, next_bytes):
                    allowed = ((live, current, nxt) == (old, current_bytes, next_bytes)
                               or (live, current, nxt) == (new, next_bytes, None))
                    with self.subTest(live_is_new=live == new, current_is_new=current == next_bytes, next_kind=nxt):
                        files = {gate.TRUSTED_PATH: live, gate.TRUSTED_TEMPLATE_PATH: current}
                        if nxt is not None:
                            files[gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX] = nxt
                        state = gate._workflow_rollout_state(gate.MemTree(files), templates, gate.TRUSTED_PATH)
                        self.assertEqual(state != 'invalid', allowed, state)

    def test_ordinary_and_trusted_rollout_states_cannot_split(self):
        ordinary_old = gate_support.good_dashboard_yml()
        ordinary_new = add_next_cache_line(ordinary_old)
        ordinary = gate.Templates(gate.mask_workflow(ordinary_old)[0], gate.mask_workflow(ordinary_new)[0],
                                  gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX)
        trusted_old = gate_support.good_trusted_yml()
        trusted_new = add_next_cache_line(trusted_old, trusted=True)
        trusted = gate.Templates(gate.mask_workflow(trusted_old)[0], gate.mask_workflow(trusted_new)[0],
                                 gate.TRUSTED_TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX)
        head = gate.MemTree({
            gate.WORKFLOW_PATH: ordinary_old,
            gate.TEMPLATE_PATH: ordinary.current,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX: ordinary.next,
            gate.TRUSTED_PATH: trusted_new,
            gate.TRUSTED_TEMPLATE_PATH: trusted.next,
        })
        rep = gate.Report()
        templates = {gate.TEMPLATE_PATH: ordinary, gate.TRUSTED_TEMPLATE_PATH: trusted}
        args = gate.build_parser().parse_args([
            'workflow-pin', '--no-tag-lookup',
            '--template', 'ordinary', '--template-next', 'ordinary-next',
            '--trusted-template', 'trusted', '--trusted-template-next', 'trusted-next',
        ])
        real_load_templates = gate.load_templates

        def load_templates(current, nxt, relative):
            return templates.get(relative) or real_load_templates(current, nxt, relative)

        with mock.patch.object(gate, 'load_templates', side_effect=load_templates):
            gate._command_workflow_pin(args, head, None, rep)
        self.assertTrue({gate.R_WF_TEMPLATE, gate.R_WT_TEMPLATE} <= set(rep.ids()))

    def test_next_templates_reject_omission_duplication_reordering_and_head_run(self):
        ordinary = add_next_cache_line(gate_support.good_dashboard_yml())
        cache = gate.judge_line('base', 'cache-record')
        variants = (
            ordinary.replace('          ' + cache + '\n', ''),
            ordinary.replace('          ' + cache, '          ' + cache + '\n          ' + cache),
            ordinary.replace('          ' + cache + '\n', '').replace('          ' + gate.judge_line('base', 'register'),
                                                                    '          ' + cache + '\n          ' + gate.judge_line('base', 'register')),
            ordinary.replace(cache, gate.judge_line('head', 'cache-record')),
        )
        for text in variants:
            with self.subTest():
                rep = gate.Report()
                gate._judge_text(text, rep, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX, gate.workflow_structure, gate.R_WF_PARSE)
                self.assertIn(gate.R_WF_JUDGE, rep.ids())
        self.assertNotIn(gate.bootstrap_judge_line('cache-record'), gate.BOOTSTRAP_HEAD_LINES)

    def test_trusted_next_rejects_omission_duplication_reordering_and_alternate_arguments(self):
        trusted = add_next_cache_line(gate_support.good_trusted_yml(), trusted=True)
        cache = gate.trusted_judge_line('cache-record')
        variants = (
            trusted.replace('          ' + cache + '\n', ''),
            trusted.replace('          ' + cache, '          ' + cache + '\n          ' + cache),
            trusted.replace('          ' + cache + '\n', '').replace('          ' + gate.trusted_judge_line('register'),
                                                                   '          ' + cache + '\n          ' + gate.trusted_judge_line('register')),
            trusted.replace(cache, cache + ' --extra'),
        )
        for text in variants:
            with self.subTest():
                rep = gate.Report()
                gate._judge_text(text, rep, gate.TRUSTED_TEMPLATE_PATH + gate.NEXT_SUFFIX,
                                 gate.trusted_workflow_structure, gate.R_WT_PARSE)
                self.assertIn(gate.R_WT_JUDGE, rep.ids())


if __name__ == '__main__':
    unittest.main()
