"""Tests for moved-base merge-commit verification (gate.py check-base and resolved-base workflow)."""

from __future__ import annotations

import contextlib
import io
import itertools
import os
import pathlib
import shutil
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard.tests import gate_support  # noqa: E402
from tools.dashboard import box, gate  # noqa: E402


def _git_write(repo: pathlib.Path, *args: str) -> str:
    proc = box.run_git_writer(str(repo), list(args))
    return proc.stdout.decode('utf-8').strip()


def _commit_file(repo: pathlib.Path, rel: str, text: str, msg: str) -> str:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding='utf-8')
    _git_write(repo, 'add', rel)
    _git_write(repo, 'commit', '-m', msg)
    return _git_write(repo, 'rev-parse', 'HEAD')


@contextlib.contextmanager
def _scratch_root():
    top = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
    try:
        yield top
    finally:
        shutil.rmtree(top, ignore_errors=True)


def _make_merge_commit(repo: pathlib.Path, tree_oid: str, parents: list[str], msg: str) -> str:
    args = ['commit-tree', tree_oid]
    for parent in parents:
        args.extend(['-p', parent])
    args.extend(['-m', msg])
    return _git_write(repo, *args)


def _clone_pair(src: pathlib.Path, head_rev: str, base_rev: str | None = None) -> tuple[pathlib.Path, pathlib.Path]:
    parent = src.parent
    head = parent / 'head'
    base = parent / 'base'
    for d in (head, base):
        if d.exists():
            shutil.rmtree(d)
    shutil.copytree(src, head)
    _git_write(head, 'checkout', '--detach', '--quiet', head_rev)
    shutil.copytree(src, base)
    if base_rev is not None:
        _git_write(base, 'checkout', '--detach', '--quiet', base_rev)
    return head, base


def _run_legacy_merge_assert(head: pathlib.Path, base: pathlib.Path, head_sha: str, event_base: str) -> bool:
    """Exact semantics of the present MERGE_ASSERT_LINE check (HEAD == $HEAD && HEAD^1 == $BASE && base HEAD == $BASE)."""
    head_git = gate.Git(head)
    h_head = head_git.run('rev-parse', '--verify', '--quiet', '--end-of-options', 'HEAD').stdout.decode().strip()
    parsed = gate._parse_batch_commits(head_git.run(gate.GIT_CAT_FILE, '--batch', input_bytes=b'HEAD\n').stdout)
    if not parsed or parsed[0] is None or not parsed[0][1]:
        return False
    h_p1 = parsed[0][1][0]
    b_head = gate.Git(base).run('rev-parse', '--verify', '--quiet', '--end-of-options', 'HEAD').stdout.decode().strip()
    return h_head == head_sha and h_p1 == event_base and b_head == event_base


def _run_check_base_cli(head: pathlib.Path, base: pathlib.Path, head_sha: str, event_base: str, pr_head: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = gate.main([
            'check-base',
            '--head-repo', str(head),
            '--base-repo', str(base),
            f'--head={head_sha}',
            f'--event-base={event_base}',
            f'--pr-head={pr_head}',
        ])
    return rc, out.getvalue(), err.getvalue()


def _build_fixture_repo(tmp: pathlib.Path) -> dict[str, object]:
    """Create a real local git repository with main history, a PR branch, a side merge, and synthetic merge commits."""
    repo = tmp / 'origin'
    repo.mkdir()
    _git_write(repo, 'init', '-b', 'main')
    m0 = _commit_file(repo, 'file.txt', 'm0\n', 'main 0')
    m1 = _commit_file(repo, 'file.txt', 'm1\n', 'main 1')
    t1 = _git_write(repo, 'rev-parse', f'{m1}^{{tree}}')

    # Side branch merged into main via commit-tree so main has a merge commit whose 2nd parent is NOT on main's first-parent history
    _git_write(repo, 'checkout', '-b', 'merged-side', m0)
    side_commit = _commit_file(repo, 'side.txt', 'side\n', 'side commit')
    t_side = _git_write(repo, 'rev-parse', f'{side_commit}^{{tree}}')
    m2 = _make_merge_commit(repo, t1, [m1, side_commit], 'merge side into main')
    _git_write(repo, 'update-ref', 'refs/heads/main', m2)
    _git_write(repo, 'checkout', 'main')
    m3 = _commit_file(repo, 'file.txt', 'm3\n', 'main 3')
    t3 = _git_write(repo, 'rev-parse', f'{m3}^{{tree}}')

    # PR branch forked from m1
    _git_write(repo, 'checkout', '-b', 'pr-branch', m1)
    pr_head = _commit_file(repo, 'pr.txt', 'pr\n', 'pr change')
    t_pr = _git_write(repo, 'rev-parse', f'{pr_head}^{{tree}}')

    # Merge commit: HEAD^1 = m2 (older than m3, newer than m1), HEAD^2 = pr_head
    merge_on_m2 = _make_merge_commit(repo, t_pr, [m2, pr_head], 'merge pr into m2')
    # Merge commit on main tip m3: HEAD^1 = m3, HEAD^2 = pr_head
    merge_on_m3 = _make_merge_commit(repo, t3, [m3, pr_head], 'merge pr into m3')
    # Swapped parents: HEAD^1 = pr_head, HEAD^2 = m2
    swapped = _make_merge_commit(repo, t_pr, [pr_head, m2], 'swapped parents')
    # First parent is a merged side-branch commit (ancestor of main, NOT on main's first-parent history)
    merge_on_side = _make_merge_commit(repo, t_side, [side_commit, pr_head], 'merge onto side commit')
    # Single-parent commit on m3 (no second parent)
    single_parent = _make_merge_commit(repo, t3, [m3], 'single parent commit')
    # Octopus 3-parent commit: parents m3, pr_head, side_commit
    octopus = _make_merge_commit(repo, t3, [m3, pr_head, side_commit], 'octopus')

    _git_write(repo, 'checkout', 'main')

    return {
        'origin': repo,
        'm0': m0,
        'm1': m1,
        'm2': m2,
        'm3': m3,
        'side_commit': side_commit,
        'pr_head': pr_head,
        'merge_on_m2': merge_on_m2,
        'merge_on_m3': merge_on_m3,
        'swapped': swapped,
        'merge_on_side': merge_on_side,
        'single_parent': single_parent,
        'octopus': octopus,
    }


class CheckBaseTests(unittest.TestCase):
    def test_event_base_behind_passes_new_and_fails_legacy(self):
        with _scratch_root() as tmp:
            fx = _build_fixture_repo(tmp)
            head, base = _clone_pair(fx['origin'], fx['merge_on_m2'])
            # Legacy check fails because event_base (m1) != HEAD^1 (m2)
            base_legacy = tmp / 'base-legacy'
            shutil.copytree(fx['origin'], base_legacy)
            _git_write(base_legacy, 'checkout', '--detach', '--quiet', fx['m1'])
            self.assertFalse(_run_legacy_merge_assert(head, base_legacy, fx['merge_on_m2'], fx['m1']))

            # New check-base accepts m2 (on main's first-parent history, with m1 an ancestor of m2)
            rc, out, err = _run_check_base_cli(head, base, fx['merge_on_m2'], fx['m1'], fx['pr_head'])
            self.assertEqual(rc, 0, err)
            self.assertEqual(out.strip(), fx['m2'])
            self.assertIn('behind main tip', err)
            self.assertIn('dashboard-trusted.yml', err)

            # Checking out base at the resolved SHA detaches base cleanly to m2
            _git_write(base, 'checkout', '--detach', '--quiet', out.strip())
            self.assertEqual(_git_write(base, 'rev-parse', 'HEAD'), fx['m2'])

    def test_base_equal_passes_both_and_notes_main_tip(self):
        with _scratch_root() as tmp:
            fx = _build_fixture_repo(tmp)
            head, base = _clone_pair(fx['origin'], fx['merge_on_m3'])
            self.assertTrue(_run_legacy_merge_assert(head, base, fx['merge_on_m3'], fx['m3']))
            rc, out, err = _run_check_base_cli(head, base, fx['merge_on_m3'], fx['m3'], fx['pr_head'])
            self.assertEqual(rc, 0, err)
            self.assertEqual(out.strip(), fx['m3'])
            self.assertIn('matches main tip', err)

    def test_first_parent_not_on_main_refused(self):
        with _scratch_root() as tmp:
            fx = _build_fixture_repo(tmp)
            # Side-branch commit is an ancestor of main via merge 2nd parent, NOT main's own first-parent history
            head, base = _clone_pair(fx['origin'], fx['merge_on_side'])
            rc, out, err = _run_check_base_cli(head, base, fx['merge_on_side'], fx['m0'], fx['pr_head'])
            self.assertEqual(rc, 1)
            self.assertEqual(out, '')
            self.assertIn('not on main', err)
            self.assertIn('close and reopen the pull request', err)

    def test_two_parents_swapped_refused(self):
        with _scratch_root() as tmp:
            fx = _build_fixture_repo(tmp)
            head, base = _clone_pair(fx['origin'], fx['swapped'])
            # PR branched from m1, so m1 IS an ancestor of HEAD^1 (pr_head), yet swapped parents MUST be refused
            rc, out, err = _run_check_base_cli(head, base, fx['swapped'], fx['m1'], fx['pr_head'])
            self.assertEqual(rc, 1)
            self.assertEqual(out, '')
            self.assertTrue('second parent' in err or 'not on main' in err, err)

    def test_commit_without_second_parent_refused_and_octopus_refused(self):
        with _scratch_root() as tmp:
            fx = _build_fixture_repo(tmp)
            head, base = _clone_pair(fx['origin'], fx['single_parent'])
            # Legacy assertion actually allowed a single-parent commit whose sole parent == BASE
            self.assertTrue(_run_legacy_merge_assert(head, base, fx['single_parent'], fx['m3']))
            # New check-base refuses any commit without exactly two parents
            rc, out, err = _run_check_base_cli(head, base, fx['single_parent'], fx['m3'], fx['pr_head'])
            self.assertEqual(rc, 1)
            self.assertEqual(out, '')
            self.assertIn('two parents', err)

            # Octopus 3-parent commit also refused
            head_o, base_o = _clone_pair(fx['origin'], fx['octopus'])
            rc_o, out_o, err_o = _run_check_base_cli(head_o, base_o, fx['octopus'], fx['m3'], fx['pr_head'])
            self.assertEqual(rc_o, 1)
            self.assertEqual(out_o, '')
            self.assertIn('two parents', err_o)

    def test_event_base_newer_than_first_parent_and_bad_args_refused(self):
        with _scratch_root() as tmp:
            fx = _build_fixture_repo(tmp)
            head, base = _clone_pair(fx['origin'], fx['merge_on_m2'])
            # Rollback: event_base (m3) is newer than HEAD^1 (m2) -> refused
            rc, out, err = _run_check_base_cli(head, base, fx['merge_on_m2'], fx['m3'], fx['pr_head'])
            self.assertEqual(rc, 1)
            self.assertEqual(out, '')
            self.assertIn('ancestor', err)

            # HEAD mismatch -> refused
            rc_h, _, err_h = _run_check_base_cli(head, base, fx['merge_on_m3'], fx['m1'], fx['pr_head'])
            self.assertEqual(rc_h, 1)
            self.assertIn('does not match', err_h)

            # Invalid SHA / flag injection -> refused
            rc_bad, _, err_bad = _run_check_base_cli(head, base, '--upload-pack=evil', fx['m1'], fx['pr_head'])
            self.assertEqual(rc_bad, 1)
            self.assertIn('40-hex', err_bad)

            # Missing required arguments -> refused with exit 2
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_miss = gate.main(['check-base'])
            self.assertEqual(rc_miss, 2)
            self.assertIn('requires', err_buf.getvalue())

    def test_pre_dashboard_yml_bootstrap_downgrade_refused(self):
        """P2-1: when main_tip has dashboard.yml, detaching base to an older commit lacking dashboard.yml or gate.py is refused."""
        with _scratch_root() as tmp:
            repo = tmp / 'origin'
            repo.mkdir()
            _git_write(repo, 'init', '-b', 'main')
            m_pre = _commit_file(repo, 'README.md', 'before dashboard\n', 'pre dashboard')
            m_wf_only = _commit_file(repo, gate.WORKFLOW_PATH, 'name: wf\n', 'add workflow only')
            m_full = _commit_file(repo, gate.TOOLS_GATE_PY, '# gate\n', 'add gate.py')
            m_tip = _commit_file(repo, 'README.md', 'latest\n', 'latest main')

            _git_write(repo, 'checkout', '-b', 'pr', m_pre)
            pr_head = _commit_file(repo, 'pr.txt', 'pr\n', 'pr change')
            t_pr = _git_write(repo, 'rev-parse', f'{pr_head}^{{tree}}')
            merge_pre = _make_merge_commit(repo, t_pr, [m_pre, pr_head], 'downgrade to pre-dashboard')
            merge_wf_only = _make_merge_commit(repo, t_pr, [m_wf_only, pr_head], 'downgrade lacking gate.py')
            merge_full = _make_merge_commit(repo, t_pr, [m_full, pr_head], 'valid post-dashboard base')
            _git_write(repo, 'checkout', 'main')

            # Downgrade to commit without dashboard.yml -> refused
            head_pre, base_pre = _clone_pair(repo, merge_pre)
            rc1, out1, err1 = _run_check_base_cli(head_pre, base_pre, merge_pre, m_pre, pr_head)
            self.assertEqual(rc1, 1)
            self.assertEqual(out1, '')
            self.assertIn('lacks', err1)

            # Downgrade to commit with dashboard.yml but missing gate.py -> refused
            head_wf, base_wf = _clone_pair(repo, merge_wf_only)
            rc2, out2, err2 = _run_check_base_cli(head_wf, base_wf, merge_wf_only, m_pre, pr_head)
            self.assertEqual(rc2, 1)
            self.assertEqual(out2, '')
            self.assertIn('lacks', err2)

            # Valid commit with both dashboard.yml and gate.py (behind m_tip) -> accepted
            head_ok, base_ok = _clone_pair(repo, merge_full)
            rc3, out3, err3 = _run_check_base_cli(head_ok, base_ok, merge_full, m_pre, pr_head)
            self.assertEqual(rc3, 0, err3)
            self.assertEqual(out3.strip(), m_full)
            self.assertIn(m_tip[:12], err3)


class ResolvedBaseWorkflowShapeTests(unittest.TestCase):
    def _resolved_workflow_text(self) -> str:
        staged = ROOT / (gate.TEMPLATE_PATH + gate.STAGED_SUFFIX)
        if staged.is_file():
            return gate._unmask(staged.read_text(encoding='utf-8'))
        return (ROOT / gate.WORKFLOW_PATH).read_text(encoding='utf-8')

    def test_resolved_base_workflow_passes_structure_and_rejects_tampering(self):
        text = self._resolved_workflow_text()
        if gate.RESOLVE_BASE_LINE not in text:
            self.skipTest('resolved-base workflow not staged or adopted in this checkout')
        rep = gate.Report()
        gate._judge_text(text, rep, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertEqual(rep.findings, [], rep.findings)

        # Reject mutating base checkout ref away from refs/heads/main
        bad_ref = text.replace('ref: refs/heads/main', 'ref: ${{ github.event.pull_request.base.sha }}', 1)
        rep_ref = gate.Report()
        gate._judge_text(bad_ref, rep_ref, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertTrue(rep_ref.findings)

        # Reject shallow fetch-depth on base checkout
        bad_depth = text.replace('fetch-depth: 0', 'fetch-depth: 1', 1)
        rep_depth = gate.Report()
        gate._judge_text(bad_depth, rep_depth, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertTrue(rep_depth.findings)

        # Reject shallow fetch-depth on head checkout (4472)
        bad_head_depth = text.replace('fetch-depth: 2', 'fetch-depth: 1', 1)
        rep_hd = gate.Report()
        gate._judge_text(bad_head_depth, rep_hd, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertTrue(rep_hd.findings)

        # Reject dropping RESOLVE_BASE_LINE from toolchain-changed (4483), policy-changed, and checks (4569)
        parts = text.split(gate.RESOLVE_BASE_LINE)
        self.assertEqual(len(parts), 5)
        for idx in (1, 2, 3):
            mutated = gate.RESOLVE_BASE_LINE.join(parts[:idx + 1]) + 'true' + gate.RESOLVE_BASE_LINE.join(parts[idx + 1:])
            rep_m = gate.Report()
            gate._judge_text(mutated, rep_m, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
            self.assertTrue(rep_m.findings, idx)

        # Reject altering second run step of checks away from plan judge (4572)
        plan_v2 = gate.judge_line_v2('base', 'plan')
        last_plan = text.rfind(plan_v2)
        bad_checks_plan = text[:last_plan] + 'true' + text[last_plan + len(plan_v2):]
        rep_cp = gate.Report()
        gate._judge_text(bad_checks_plan, rep_cp, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertTrue(rep_cp.findings)

        # Reject setting legacy BASE env in a resolved-base job
        bad_env = text.replace('EVENT_BASE: ${{ github.event.pull_request.base.sha }}',
                               'BASE: ${{ github.event.pull_request.base.sha }}\n      EVENT_BASE: ${{ github.event.pull_request.base.sha }}', 1)
        rep_env = gate.Report()
        gate._judge_text(bad_env, rep_env, gate.WORKFLOW_PATH, gate.workflow_structure, gate.R_WF_PARSE)
        self.assertTrue(rep_env.findings)

    def test_staged_rollout_states_accept_only_atomic_stage_and_promote(self):
        old_live = gate_support.good_dashboard_yml()
        old_cur = gate.mask_workflow(old_live)[0]
        old_next = old_cur + '\n# next\n'
        staged = old_cur + '\n# staged\n'
        next_staged = old_cur + '\n# next-staged\n'

        # Stage PR on base with next-staged
        base_pre = gate.Templates(old_cur, old_next, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX)
        head_stage = gate.MemTree({
            gate.WORKFLOW_PATH: old_live,
            gate.TEMPLATE_PATH: old_cur,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX: old_next,
            gate.TEMPLATE_PATH + gate.STAGED_SUFFIX: staged,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX + gate.STAGED_SUFFIX: next_staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_stage, base_pre, gate.WORKFLOW_PATH), 'next-staged')

        # Staging without next.staged when base.next exists -> invalid
        head_half = gate.MemTree({
            gate.WORKFLOW_PATH: old_live,
            gate.TEMPLATE_PATH: old_cur,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX: old_next,
            gate.TEMPLATE_PATH + gate.STAGED_SUFFIX: staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_half, base_pre, gate.WORKFLOW_PATH), 'invalid')

        # P2-1: orphaned .next.staged without .staged MUST be invalid (and orphaned base.next_staged fails closed)
        head_orphan_next_staged = gate.MemTree({
            gate.WORKFLOW_PATH: old_live,
            gate.TEMPLATE_PATH: old_cur,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX: old_next,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX + gate.STAGED_SUFFIX: next_staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_orphan_next_staged, base_pre, gate.WORKFLOW_PATH), 'invalid')
        base_orphan_next_staged = gate.Templates(
            old_cur, old_next, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX,
            staged=None, next_staged=next_staged,
        )
        self.assertNotIn(next_staged, base_orphan_next_staged.accepted())
        self.assertEqual(gate._workflow_rollout_state(head_orphan_next_staged, base_orphan_next_staged, gate.WORKFLOW_PATH), 'invalid')

        # Promote PR on base with staged + next_staged -> atomic swap and delete both .staged files
        base_staged = gate.Templates(old_cur, old_next, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX,
                                     staged=staged, next_staged=next_staged)
        head_promote = gate.MemTree({
            gate.WORKFLOW_PATH: gate._unmask(staged),
            gate.TEMPLATE_PATH: staged,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX: next_staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_promote, base_staged, gate.WORKFLOW_PATH), 'next-staged')

        # Partial promotion leaving .staged behind -> invalid
        head_leftover = gate.MemTree({
            gate.WORKFLOW_PATH: gate._unmask(staged),
            gate.TEMPLATE_PATH: staged,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX: next_staged,
            gate.TEMPLATE_PATH + gate.STAGED_SUFFIX: staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_leftover, base_staged, gate.WORKFLOW_PATH), 'invalid')

        # Unchanged staged state stays valid, and staging identical current bytes is invalid
        self.assertEqual(gate._workflow_rollout_state(head_stage, base_staged, gate.WORKFLOW_PATH), 'next-staged')
        head_same_staged = gate.MemTree({
            gate.WORKFLOW_PATH: old_live,
            gate.TEMPLATE_PATH: old_cur,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX: old_next,
            gate.TEMPLATE_PATH + gate.STAGED_SUFFIX: old_cur,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX + gate.STAGED_SUFFIX: next_staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_same_staged, base_pre, gate.WORKFLOW_PATH), 'invalid')

        # Staging when base has no .next template accepts only staged without next.staged
        base_no_next = gate.Templates(old_cur, None, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX)
        head_stage_only = gate.MemTree({
            gate.WORKFLOW_PATH: old_live,
            gate.TEMPLATE_PATH: old_cur,
            gate.TEMPLATE_PATH + gate.STAGED_SUFFIX: staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_stage_only, base_no_next, gate.WORKFLOW_PATH), 'old')
        head_extra_next = gate.MemTree({
            gate.WORKFLOW_PATH: old_live,
            gate.TEMPLATE_PATH: old_cur,
            gate.TEMPLATE_PATH + gate.STAGED_SUFFIX: staged,
            gate.TEMPLATE_PATH + gate.NEXT_SUFFIX + gate.STAGED_SUFFIX: next_staged,
        })
        self.assertEqual(gate._workflow_rollout_state(head_extra_next, base_no_next, gate.WORKFLOW_PATH), 'invalid')
        # Exhaustive table over all 8 base (next, staged, next_staged) presence combinations x all 48 head
        # (current, next, staged, next_staged) combinations so no orphan or split transition gap can exist.
        self._assert_exhaustive_rollout_table(old_live, old_cur, old_next, staged, next_staged)
        rep_u = gate.Report()
        self.assertFalse(gate._head_template_use_next(base_pre.staged_path, staged, base_pre, rep_u, gate.R_WF_TEMPLATE))
        self.assertEqual(rep_u.findings, [])

        # Base staged / next_staged character checks (P2-2)
        bad_tpl = gate.Templates(
            old_cur, old_next, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX,
            staged=staged + '\u200b', next_staged=next_staged + '\r',
        )
        rep_ch = gate.Report()
        gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: old_live}), rep_ch, bad_tpl, skip_tags=True)
        self.assertIn(gate.R_WF_CHARS, rep_ch.ids())

    @staticmethod
    def _expected_rollout_state(b_flags, h_tuple, old_cur, old_next, staged, next_staged):
        b_has_next, b_has_staged, b_has_ns = b_flags
        if (b_has_staged or b_has_ns) and not (b_has_staged and b_has_next == b_has_ns):
            return 'invalid'
        allowed = {
            (False, False, False): {
                (old_cur, old_cur, None, None, None): 'old',
                (old_cur, old_cur, old_next, None, None): 'next-staged',
                (old_cur, old_cur, next_staged, None, None): 'next-staged',
                (old_cur, old_cur, None, staged, None): 'old',
            },
            (True, False, False): {
                (old_cur, old_cur, old_next, None, None): 'next-staged',
                (old_next, old_next, None, None, None): 'promoted',
                (old_cur, old_cur, old_next, staged, next_staged): 'next-staged',
            },
            (False, True, False): {
                (old_cur, old_cur, None, staged, None): 'old',
                (staged, staged, None, None, None): 'old',
            },
            (True, True, True): {
                (old_cur, old_cur, old_next, staged, next_staged): 'next-staged',
                (staged, staged, next_staged, None, None): 'next-staged',
            },
        }
        return allowed[b_flags].get(h_tuple, 'invalid')

    def _assert_exhaustive_rollout_table(self, old_live, old_cur, old_next, staged, next_staged):
        live_vals = {old_cur: old_live, old_next: gate._unmask(old_next), staged: gate._unmask(staged)}
        base_combos = itertools.product((False, True), repeat=3)
        head_combos = list(itertools.product((None, old_cur, old_next, staged), (None, old_next, next_staged), (None, staged), (None, next_staged)))
        for b_flags in base_combos:
            b_has_next, b_has_staged, b_has_ns = b_flags
            b_next = old_next if b_has_next else None
            tpl = gate.Templates(
                old_cur, b_next, gate.TEMPLATE_PATH, gate.TEMPLATE_PATH + gate.NEXT_SUFFIX,
                staged=staged if b_has_staged else None,
                next_staged=next_staged if b_has_ns else None,
            )
            if (b_has_staged or b_has_ns) and not (b_has_staged and b_has_next == b_has_ns):
                self.assertEqual(tpl.accepted(), [t for t in (old_cur, b_next) if t is not None])
            for h_cur, h_next, h_staged, h_ns in head_combos:
                h_live_key = h_cur if h_cur in live_vals else old_cur
                files = {gate.WORKFLOW_PATH: live_vals[h_live_key]}
                for path, val in (
                    (gate.TEMPLATE_PATH, h_cur),
                    (gate.TEMPLATE_PATH + gate.NEXT_SUFFIX, h_next),
                    (gate.TEMPLATE_PATH + gate.STAGED_SUFFIX, h_staged),
                    (gate.TEMPLATE_PATH + gate.NEXT_SUFFIX + gate.STAGED_SUFFIX, h_ns),
                ):
                    if val is not None:
                        files[path] = val
                h_tuple = (h_live_key, h_cur, h_next, h_staged, h_ns)
                got = gate._workflow_rollout_state(gate.MemTree(files), tpl, gate.WORKFLOW_PATH)
                exp = self._expected_rollout_state(b_flags, h_tuple, old_cur, old_next, staged, next_staged)
                self.assertEqual(got, exp, f'base={b_flags} head={h_tuple}')

    def test_check_base_defensive_parser_and_integrity_guards(self):
        sha_a = 'a' * 40
        sha_b = 'b' * 40
        sha_c = 'c' * 40
        with self.assertRaisesRegex(ValueError, 'expected commit object'):
            gate._parse_batch_commits(f'{sha_a} blob 2\nhi\n'.encode('ascii'))
        with self.assertRaisesRegex(ValueError, 'malformed parent OID'):
            gate._parse_batch_commits(f'{sha_a} commit 11\nparent bad\n\n'.encode('ascii'))

        # Batch scanner handles None (end of history), discontinuity, and full-batch continuation
        self.assertEqual(gate._scan_first_parent_batch([None], sha_a, 0), (None, None, 0))
        with self.assertRaisesRegex(ValueError, 'discontinuity'):
            gate._scan_first_parent_batch([(sha_a, [sha_b]), (sha_c, [])], sha_c, 0)
        self.assertEqual(gate._scan_first_parent_batch([(sha_a, [sha_b])], sha_c, 0), (None, sha_b, 1))

        # _first_parent_distance refuses broken first batch entry
        fake_git = mock.Mock()
        fake_git.run.return_value = mock.Mock(stdout=b'bad missing\n')
        with self.assertRaisesRegex(ValueError, 'cannot read main first-parent'):
            gate._first_parent_distance(fake_git, sha_a, sha_b)

        # resolve_merge_base defensive guards: missing commit, bad main_tip, tree disagreement
        with _scratch_root() as tmp:
            fx = _build_fixture_repo(tmp)
            head, base = _clone_pair(fx['origin'], fx['merge_on_m3'])
            with mock.patch.object(gate, '_parse_batch_commits', return_value=[None]):
                with self.assertRaisesRegex(ValueError, 'cannot read merge commit'):
                    gate.resolve_merge_base(str(head), str(base), fx['merge_on_m3'], fx['m3'], fx['pr_head'])
            orig_run = gate.Git.run

            def fake_bad_main_tip(self_git, *args, **kwargs):
                if self_git.repo == str(base) and args[:1] == ('rev-parse',) and 'HEAD^{commit}' in args:
                    return mock.Mock(stdout=b'not-a-sha\n')
                return orig_run(self_git, *args, **kwargs)

            with mock.patch.object(gate.Git, 'run', fake_bad_main_tip):
                with self.assertRaisesRegex(ValueError, 'not a commit'):
                    gate.resolve_merge_base(str(head), str(base), fx['merge_on_m3'], fx['m3'], fx['pr_head'])

            with mock.patch.object(gate, '_rev_tree_oid', side_effect=['1' * 40, '2' * 40]):
                with self.assertRaisesRegex(ValueError, 'disagrees with main'):
                    gate.resolve_merge_base(str(head), str(base), fx['merge_on_m3'], fx['m3'], fx['pr_head'])


if __name__ == '__main__':
    unittest.main()
