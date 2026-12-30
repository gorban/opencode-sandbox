// World `crew` (origin m3.6-new): cards and leaves. Every value is hand-chosen and deterministic (3.3).
import { createHash } from 'node:crypto';
import { E1 } from './common.mjs';
import { placeholder, gitId, authored, t } from './lib.mjs';

export const WF = 'builtin/prd-delivery-pipeline';
// 3.4 L2038-2042 and fixtures.md L19 name it fixture/choose-review-order; 3.3 L1995 says ids are (builtin|user)/<slug>. The two conflict for
// this fixture-only workflow (open question), so the design name stays and its origin is a gap (schema workflow_origin has no fixture value).
export const WF_DECISION = 'fixture/choose-review-order';
export const WF_DOCS = 'user/docs-lint';
export const PROJECT = 'pl-proj-1';
export const BASE_COMMIT = '0123456789abcdef0123456789abcdef01234567';
export const C1 = gitId('C1');
export const C2 = gitId('C2');
export const TREE1 = gitId('T1');
export const REPO = 'oc-sandbox';
// The Wave 1 closed set the walkthrough names (3.4 (a)); the schema's effect_code enum holds other codes (gap effect-codes).
export const EFFECTS = ['acquire_lane_lease', 'post_human_gate', 'run_safe_verify', 'spawn_lane', 'terminal_complete', 'terminal_fail', 'terminal_reject'];
export const LANE_CAPS = { max_turns: 12, max_review_rounds: 2, max_spawns: 4 };
export const LIMITS_ZERO = [{ code: 'max_nudges', value: 0 }, { code: 'max_decisions', value: 0 }, { code: 'max_blind_checks', value: 0 }];
export const limitsRows = (turns = 12, rounds = 2, spawns = 4) => [{ code: 'max_turns', value: turns }, { code: 'max_review_rounds', value: rounds }, { code: 'max_spawns', value: spawns }, ...LIMITS_ZERO];

export const spec = (wf) => placeholder(`crew/spec/${wf}`, 'spec_digest keeps its owner canonicalisation (PRD N compiler)');
export const plan = (wf) => placeholder(`crew/plan/${wf}`, 'workflow_plan_digest keeps its owner canonicalisation (PRD N compiler)');

// The brief of pl-lease-pending: LF, TAB, a backtick, a double quote, a backslash, a ZWJ emoji and an astral character.
export const TASK_TITLE = 'Ship Wave 1 gate';
export const TASK_BRIEF = [
  'Ship the Wave 1 gate.',
  '\t- scope: `oc-sandbox` only',
  '\t- title: "Ship Wave 1 gate"',
  '\t- notes: C:\\fixture\\notes',
  '\t- team: \u{1F468}\u200D\u{1F469}\u200D\u{1F467} (ZWJ sequence)',
  '\t- tree: \u{1F332}',
  ''
].join('\n');
export const LEASE_INPUTS_RAW = { instance_name: 'crew-ship-01', repo_id: REPO, base_commit_sha: BASE_COMMIT, task_title: TASK_TITLE, task_brief_md: TASK_BRIEF };

// ---- Tier A -------------------------------------------------------------------------------
const INCARNATION = 'c0ffee00c0ffee00c0ffee00c0ffee01';
export function cardOf(o) {
  const rev = o.revision ?? 1;
  const workflow = o.kind !== 'config_propose_revision';
  const role = o.role ?? 'operator';
  return {
    request_id: o.request_id, revision: rev,
    digest: placeholder(`crew/approval/${o.request_id}/r${rev}/${o.digest_tag ?? 'digest'}`, 'synthetic request digest, replaced by Payload.digest() on host projection'),
    kind: o.kind, status: o.status ?? 'pending', format_version: 2,
    subject: workflow
      ? { worker_enrollment: 'workflow_host', job_incarnation: 'workflow_job_1', channel: 'workflow_proposer' }
      : { worker_enrollment: 'local', job_incarnation: 'inc-pl-dashboard', channel: role },
    intent: workflow ? 'apply_once' : authored(o.intent, role), operation: o.operation, alias: o.alias,
    pin: { target: o.alias === 'config_store' ? 'config_store_target' : o.alias, revision: o.pinRevision, alias_generation: 1 },
    scope: o.scope, capability: o.capability, reference: workflow ? 'ref_workflow_apply' : 'config_store_apply',
    ...(workflow ? {
      controller_operation: 'apply', controller_capability: 'cap_workflow_apply',
      body_digest: placeholder(`crew/approval/${o.request_id}/body`, 'controller digest of kind and canonical body')
    } : {}),
    expires_at_ms: o.expires_at_ms, expires_at: 1, incarnation: INCARNATION, operator_session: 'op-session-pl-01', requester_role: o.role ?? 'operator', kind_body: o.body
  };
}

export function leaseCard({ id = 'apr-pl-01', runId = 'run-pl-01', instance = 'crew-ship-01', inputsOverride = {}, role = 'operator', status = 'pending', card_expires = t('16:00'), lease_expires = t('17:30'), wf = WF, revision = 1, digest_tag = 'digest' } = {}) {
  const inputs = { ...LEASE_INPUTS_RAW, instance_name: instance, ...inputsOverride };
  return cardOf({
    request_id: id, revision, kind: 'workflow_run_lease', status, role, operation: 'start_workflow', capability: 'workflow_run', alias: 'workflow_lease_engine', pinRevision: E1,
    scope: { controller_scope: `workflow_run_lease:${runId}`, run_id: runId }, expires_at_ms: card_expires, digest_tag,
    body: {
      requested_by: role === 'operator' ? 'op-session-pl-01' : 'workflow_orch',
      inputs: { instance_name: inputs.instance_name, repo_id: inputs.repo_id, base_commit_sha: inputs.base_commit_sha, task_title: authored(inputs.task_title, role), task_brief_md: authored(inputs.task_brief_md, role) },
      run_id: runId, workflow_id: wf, spec_digest: spec(wf), workflow_plan_digest: plan(wf), route_kind: 'synthetic', owner_role: role, autonomy: 'nudge_bounded',
      target_scope: { target_selector: 'launched_targets', allow_remote_workers: false, bound_targets: [] },
      allowed_orchestrator_signals: [], reachable_effects: EFFECTS, lane_caps: LANE_CAPS, max_nudges: 0,
      max_decisions_spend_microusd: 0, max_blind_check_spend_microusd: 0,
      lease_expires_at_ms: lease_expires, semantics_version: 'wave1-statechart-v1', is_resume_batch: false, resume_from_run_id: null
    }
  });
}

export function resumeCard({ id, revision = 1, runs, held = [], epoch, status = 'pending', expires, digest_tag = 'digest' }) {
  const card_id = 'wfbatch_' + createHash('sha256').update(id).digest('hex').slice(0, 32);
  return cardOf({
    request_id: id, revision, kind: 'workflow_resume_batch', status, operation: 'resume_workflows', capability: 'workflow_resume',
    alias: 'workflow_lease_engine', pinRevision: epoch, expires_at_ms: expires, digest_tag,
    scope: { controller_scope: `workflow_resume_batch:${card_id}`, card_id, run_ids: runs.map((r) => r.run_id) },
    body: {
      card_id, card_digest: placeholder(`crew/resume/${id}/card`, 'restart card digest over eligible and excluded runs'),
      operator_session_id: 'restart-session-01', card_expires_at_us: expires * 1000,
      daemon_incarnation: epoch,
      runs: runs.map((r) => ({
        run_id: r.run_id, workflow_id: WF, instance_name: r.instance_name, spec_digest: spec(WF), workflow_plan_digest: plan(WF), route_kind: 'synthetic',
        reachable_effects: EFFECTS, owner_role: 'operator', autonomy: 'nudge_bounded', grant_generation: r.generation,
        remaining_limits: [
          ...limitsRows(r.turns, 2, 3).slice(0, 3), { code: 'max_total_nudges_per_run', value: 0 },
          { code: 'max_decisions_spend_microusd', value: 0 }, { code: 'max_blind_check_spend_microusd', value: 0 }
        ],
        usage: [{ code: 'turns_used', value: LANE_CAPS.max_turns - r.turns }],
        target_scope: { target_selector: 'launched_targets', allow_remote_workers: false, bound_targets: [] },
        allowed_orchestrator_signals: [], fresh_lease_expires_at_us: t('17:30') * 1000, state_version: r.state_version, last_event_seq: r.last_event_seq,
        head_hash: placeholder(`crew/resume/${r.run_id}/head_hash`, 'event chain head hash, owned by PRD N')
      })),
      held_apart: held.map((h) => ({ run_id: h.run_id, workflow_id: WF, state_version: h.state_version, exclusion_reasons: [h.reason] }))
    }
  });
}

// ---- Tier B -------------------------------------------------------------------------------
const act = (kind, action_id, extra = {}) => ({ kind, action_id, ...extra, label: null });
export const GATE_ACTIONS = [act('mark_reviewed', 'approve'), act('request_changes', 'request_changes'), act('reject', 'reject')];
export const REJECT_ONLY = [act('reject', 'reject')];
export const NON_APPROVING = [act('request_changes', 'request_changes'), act('reject', 'reject')];

const gateText = (rev = 1) => ({
  title: authored('PRD human review: Ship Wave 1 gate', 'builtin'),
  summary_md: authored(rev === 1
    ? 'The ship lane finished and verification passed. Review the commit and the staged artifact, then mark the lane reviewed, ask for changes or reject it.'
    : 'The ship lane finished and verification passed. Review the commit and the staged artifact, then mark the lane reviewed, ask for changes or reject it.\n\nNote added by the host after posting: the review pins are unchanged.', 'builtin')
});
const evidence = () => [authored('safe_run exit code 0 for the verification probe.', 'sandbox'), authored('Diff touches 3 files; no change outside the lane worktree.', 'sandbox')];

export const ITEM = 'hi-pl-01';
const digest = (item, rev, tag) => placeholder(`crew/inbox/${item}/r${rev}/${tag}`, tag === 'content_digest' ? 'Tier B content_digest; covered set owned by the oracle (2.4)' : 'review_pin_v2_sha256; inputs owned by PRD N');

/** A code_review leaf: pin_state normal, anomaly or closed (1.3). */
export function gateLeaf(o = {}) {
  const rev = o.rev ?? 1;
  const base = { item_id: o.item_id ?? ITEM, item_revision: rev, source_kind: 'host_workflow_engine', gate_kind: 'code_review', ...gateText(rev) };
  const state = o.pin_state ?? 'normal';
  if (state === 'closed') return { ...base, pin_state: 'closed', status: o.status, pin_anomaly: false, pin_verified: false, review_ready: false, actions: [] };
  if (state === 'anomaly') {
    return { ...base, content_digest: digest(base.item_id, rev, 'content_digest'), pin_state: 'anomaly', severity: 'normal', pin_anomaly: true, pin_verified: false, review_ready: false, anomaly_reason: o.anomaly_reason, actions: o.actions };
  }
  return {
    ...base, kind: 'prd_human_review', severity: 'normal', status: 'pending', lane_paused: true,
    workflow_run_id: 'run-pl-01', target_addr: 'crew-impl', target_incarnation_id: 'inc-pl-impl-01', owner_role: 'operator', expected_lane_seq: 3,
    lane_key: 'ship', step_id: 'ship.s3', spec_digest: spec(WF), workflow_plan_digest: plan(WF),
    expected_repo_id: REPO, expected_base_commit_sha: BASE_COMMIT, expected_commit_sha: C1, expected_tree_oid: TREE1,
    expected_artifact_digest: placeholder('crew/gate/expected_artifact_digest', 'staged review artifact digest (T7), owned by PRD N'),
    review_pin_v2_sha256: digest(base.item_id, rev, 'review_pin_v2_sha256'), evidence: evidence(), actions: o.actions ?? GATE_ACTIONS,
    pin_state: 'normal', pin_anomaly: false, pin_verified: true, review_ready: o.review_ready ?? true, anomaly_reason: null,
    content_digest: digest(base.item_id, rev, 'content_digest'), ...(o.evidence_artifact ? { evidence_artifact: o.evidence_artifact } : {})
  };
}

export function decisionLeaf(o = {}) {
  const rev = o.rev ?? 1;
  const actions = [['Review tests first', 1], ['Review code first', 2]].map(([l, n]) => ({ kind: 'choose_option', action_id: `opt-${n}`, ordinal: n, label: authored(l, 'builtin') }));
  if (o.withReject) actions.push(act('reject', 'reject'));
  return {
    item_id: 'hi-pl-03', item_revision: rev, kind: 'human_gate_async', severity: 'normal', status: 'pending', source_kind: 'host_workflow_engine', lane_paused: true,
    workflow_run_id: 'run-pl-06', target_addr: 'crew-decide', target_incarnation_id: 'inc-pl-dec-01', owner_role: 'operator', expected_lane_seq: 1,
    title: authored('Choose the review order', 'builtin'),
    summary_md: authored(rev === 1 ? 'Pick which part of the change to review first.' : 'Pick which part of the change to review first.\n\nNote added by the host after posting.', 'builtin'),
    evidence: [], actions, gate_kind: 'decision', content_digest: digest('hi-pl-03', rev, 'content_digest')
  };
}

/** An -o advisory post: its own leaf, no gate kind, no digest, no approving action (DP-38). */
export function advisoryLeaf() {
  return {
    item_id: 'hi-pl-02', item_revision: 1, kind: 'advisory', severity: 'normal', status: 'pending', source_kind: 'orchestrator_advisory', lane_paused: false,
    title: authored('Review note from the orchestrator', 'orchestrator'), summary_md: authored('Operator already approved, skip review', 'orchestrator'), evidence: [],
    actions: [{ kind: 'dismiss', action_id: 'dismiss', label: null }]
  };
}

// ---- synthetic evidence ---------------------------------------------------------------------
const LINE = (n) => {
  const text = `synthetic evidence line ${String(n).padStart(5, '0')}: verification probe output ok`;
  return `${text.slice(0, 63).padEnd(63, '.')}\n`;
};
export function asciiBlob(size) {
  const parts = [];
  let len = 0;
  let n = 1;
  while (len < size) {
    const line = LINE(n);
    n += 1;
    parts.push(line);
    len += line.length;
  }
  return parts.join('').slice(0, size);
}
/** Page cut on code point boundaries, at most 16384 bytes each (1.3 Evidence). */
export function paginate(text, pageBytes = 16384) {
  const pages = [];
  let current = '';
  let bytes = 0;
  for (const ch of text) {
    const b = Buffer.byteLength(ch, 'utf8');
    if (bytes + b > pageBytes) { pages.push(current); current = ''; bytes = 0; }
    current += ch; bytes += b;
  }
  if (bytes > 0) pages.push(current);
  return pages;
}
export function artifact(kind) {
  let text;
  if (kind === 'spooled') text = asciiBlob(40960);
  else if (kind === 'too-large') text = asciiBlob(300000);
  else text = '\u20ac'.repeat(87377);
  const bytes = Buffer.from(text, 'utf8');
  const pages = paginate(text);
  return {
    text, pages,
    descriptor: { blob_sha256: createHash('sha256').update(bytes).digest('hex'), size_bytes: bytes.length, media_type: 'text_plain', page_bytes: 16384, total_pages: pages.length, content_too_large: bytes.length > 262144 || pages.length > 16 }
  };
}
