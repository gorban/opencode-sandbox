// World `design` (origin design-locked): the locked dashboard-design fixture, merged to oc.dashboard@1.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, ok, putFile, placeholder, gitId, t, G, pick, schemaKeys } from './lib.mjs';
import { A, model, msOf, describeFrame, pageCursor } from './common.mjs';

export const REPO = join(ROOT, '..', '..', '..', '..', '..');
export const DESIGN_SRC = 'docs/prds/spikes/m/dashboard-design/brief/fixtures/workspace.json';
export const WEBUI_SRC = 'docs/prds/spikes/m/web-ui/fixtures/workspace.mjs';
const src = JSON.parse(readFileSync(join(REPO, DESIGN_SRC), 'utf8'));
export const designSource = src;

const ORIGIN = 'design-locked';
export const DESIGN_SEQ = 10;
const sbId = (addr) => `sb-${addr.replace(' / ', '--')}`;
const o = { seq: DESIGN_SEQ };

// The two rows whose names break the address grammar (DP-36): valid synthetic addresses here; the
// long and Arabic names live in the hostile world.
const ADDR_FIX = {
  'an-extremely-long-sandbox-name-that-keeps-going-to-test-truncation-and-wrapping': 'long-name-row',
  '\u0645\u062e\u062a\u0628\u0631-\u062a\u062c\u0631\u064a\u0628\u064a': 'arabic-name-row'
};

const HEALTH = {
  'on track': { code: 'on_track' },
  'possible stall \u00b7 38 min without progress': { code: 'possible_stall', minutes: 38 },
  'unknown \u00b7 telemetry stale': { code: 'unknown_telemetry_stale' },
  idle: { code: 'idle' },
  'exited with code 137': { code: 'exited', exit_code: 137 },
  offline: { code: 'offline' }
};
const modelOf = (text) => {
  if (text === '\u2014') return undefined;
  const [alias, variant] = text.split(' \u00b7 ');
  return model(alias, variant);
};
const grantOf = (g) => { const [kind, name] = g.split(':'); return { kind, name }; };

function threadNodes(threads, parent) {
  const out = [];
  for (const th of threads) {
    const side = th.label === '#review';
    const main = th.label === '#main';
    let kind = 'task';
    if (main) kind = 'main';
    else if (side) kind = 'side';
    const node = { thread_id: th.id, kind, unread: th.unread ?? 0 };
    if (parent) node.parent_id = parent;
    if (!main) node.title = A(th.label, side ? 'orchestrator' : 'sandbox');
    out.push(node, ...threadNodes(th.children ?? [], th.id));
  }
  return out;
}

export function sandboxRow(s) {
  const addr = ADDR_FIX[s.addr] ?? s.addr;
  const row = {
    id: sbId(addr), addr, worker_ref: s.worker, incarnation_id: `inc-${addr.replace(' / ', '-').replace(/[^a-z0-9-]/g, '')}`,
    status: s.status, attention: s.attention, grants: s.grants.map(grantOf), health: HEALTH[s.health],
    last_meaningful_change: msOf(s.last_meaningful_change), threads: threadNodes(s.threads)
  };
  const m = modelOf(s.model); if (m) row.model = m;
  if (s.branch !== '\u2014') row.branch = A(s.branch, 'sandbox');
  return row;
}

export function designTree() {
  const projects = src.projects.map((p) => ({ id: p.id, label: A(p.label, 'operator'), sandboxes: p.sandboxes.map(sandboxRow) }));
  return ok({ projects }, o);
}

export function designHeader() {
  const orch = src.orchestrator;
  return ok({
    approval_inbox_pending: src.header.approval_inbox_pending,
    human_inbox_open: src.header.human_inbox_open,
    health_ribbon: [
      { code: 'quota_high', level: 'warning', provider_id: 'claude-max', window: 'five_hour', percent: 88 },
      { code: 'auto_nudged', level: 'info', subject: 'review-auth', count: 1, cap: 2 },
      { code: 'worker_reconnecting', level: 'warning', subject: 'gpu-box' }
    ],
    quota: src.header.quota.map((q) => ({
      provider_id: q.account, label: A(q.account, 'operator'), window_5h_pct: q.window_5h_pct, window_7d_pct: q.window_7d_pct,
      resets_5h: msOf(q.resets_5h), resets_7d: msOf(q.resets_7d)
    })),
    paid_fallback: { locked: src.header.paid_fallback.locked },
    orchestrator: { kind: 'orchestrator', status: orch.status, model: modelOf(orch.model), summary_code: 'coordinating', summary_params: [7, 3], last_activity: msOf(orch.last_activity) }
  }, o);
}

export function designTargets() {
  const rows = src.thread_example.composer_targets.map((c) => {
    if (c === '-o') return { id: 'tgt-orchestrator', kind: 'orchestrator' };
    if (c.startsWith('@')) return { id: `tgt-${c.slice(1)}`, kind: 'peer', addr: c };
    return { id: `tgt-${c.replace(' / ', '--')}`, kind: c.includes(' / ') ? 'remote' : 'local', addr: c };
  });
  return ok({ targets: rows }, o);
}

const BADGE = { Operator: 'operator', Agent: 'agent', 'Tool call': 'tool_call', 'Orchestrator -o': 'orchestrator', 'TUI Input \u00b7 In-Sandbox': 'tui_input', 'Sandbox-Local / Unverified': 'sandbox_local_unverified' };
const MSG_KIND = { m1: 'prompt', m2: 'status_report', m3: undefined, m4: 'prompt', m5: 'status_report', m6: 'prompt', m7: 'status_report', m8: 'status_report' };

export function designThread() {
  const ex = src.thread_example;
  const entries = ex.messages.map((m, i) => {
    const peer = m.badge.startsWith('Peer: ');
    const source = { m1: 'operator', m4: 'orchestrator' }[m.id] ?? 'sandbox';
    const e = {
      msg_id: m.id, seq: i + 1, badge: peer ? 'peer' : BADGE[m.badge], authority_rank: { operator: 2, orchestrator: 1 }[source] ?? 0,
      provenance_anomaly: false, untrusted_content: source === 'sandbox', time: t(m.time)
    };
    if (peer) e.sender = m.badge.slice('Peer: '.length);
    if (m.text !== undefined) { e.msg_kind = MSG_KIND[m.id]; e.body = A(m.text, source); }
    else { e.tool = A(m.tool, 'sandbox'); e.summary = A(m.summary, 'sandbox'); e.collapsed = m.collapsed; } // the tool_call leaf has no msg_kind or body
    return e;
  });
  return ok({ sandbox_addr: ex.sandbox, thread_id: 't1', incarnation_id: 'inc-feat-dashboard', entries }, o);
}

// ---- Tier A -------------------------------------------------------------------------------
function card(a, x) {
  return {
    request_id: a.request_id, revision: a.revision,
    digest: placeholder(`design/approval/${a.request_id}/digest`, 'Tier A digest = Payload.digest() over the DP-47 Payload (kind, expires_at_ms, body); the Payload change has not landed'),
    kind: x.kind, status: 'pending', format_version: 2,
    subject: { worker_enrollment: 'local', job_incarnation: 'inc-orchestrator', channel: 'orchestrator' },
    intent: x.intent, operation: x.operation, alias: a.target, pin: { target: a.target, revision: 1, alias_generation: 1 },
    scope: x.scope, capability: x.capability, reference: `ref-${a.request_id}`, expires_at_ms: msOf(a.expires_at), expires_at: 1,
    incarnation: 'a1b2c3d4e5f60718a1b2c3d4e5f60718', operator_session: 'op-session-d1', requester_role: 'orchestrator', kind_body: x.body
  };
}

function approvalCards() {
  const [pf, sl] = src.approval_inbox;
  // the design prints the operation as a sentence; the schema carries it as the Authored intent (merge-map row changes to wrap(orchestrator))
  const pfCard = card(pf, {
    kind: 'paid_fallback_grant', operation: 'grant_paid_fallback', capability: 'llm_paid_route', intent: A(pf.operation, 'orchestrator'),
    scope: { allowed_models: ['gpt-sol'], max_spend_microusd: Math.round(pf.scope.max_spend_usd * 1e6), max_concurrent: pf.scope.max_concurrent },
    body: {
      grant_id: 'grant-d-paid', source_bucket_id: 'bucket-openai-pro', target_api_route_id: 'route-gpt-sol-paid', api_key_id: 'cred-gpt-sol-paid', allowed_models: ['gpt-sol'],
      max_spend_microusd: 15000000, max_concurrent: 1, grant_expires_at_ms: msOf(pf.expires_at),
      security_delta: [{ code: 'new_paid_route' }, { code: 'spend_cap', max_spend_microusd: 15000000 }]
    }
  });
  const slCard = card(sl, {
    kind: 'sandbox_launch_plan', operation: 'launch_sandbox', capability: 'sandbox_launch', intent: A(sl.operation, 'orchestrator'),
    scope: { capabilities: ['cap:postgres', 'cap:browser.chromium@1.0'], model: model('claude-fable', 'medium') },
    body: { plan_digest: placeholder('design/approval/apr-a91d/plan_digest', 'sandbox plan digest, owned by PRD L/M3'), addr: 'feat-docs', security_delta: [{ code: 'new_sandbox' }, { code: 'browser_capability' }] }
  });
  return [pfCard, slCard];
}

export function designApprovals() {
  const [pf, sl] = approvalCards();
  const head = schemaKeys('queries', 'approval_head');
  const frames = { 'query.approvals.list': ok({ approvals: [pf, sl].map((c) => pick(c, head)) }, o) };
  frames['query.approval.get:apr-7f3c'] = ok(pf, o);
  frames['query.approval.get:apr-a91d'] = ok(sl, o);
  return frames;
}

// ---- Tier B -------------------------------------------------------------------------------
const rowKeys = () => ({
  decision: schemaKeys('queries', 'inbox_row_decision'), normal: schemaKeys('queries', 'inbox_row_normal'), advisory: schemaKeys('queries', 'inbox_row_advisory')
});
export function designInbox() {
  const [i1, i2, i3] = src.human_inbox;
  const commit = `4be19c2${gitId('design/hi-1/commit').slice(0, 33)}`;
  const dig = (id) => placeholder(`design/inbox/${id}/content_digest`, 'Tier B content_digest; covered set owned by the oracle (2.4)');
  const hi1 = {
    item_id: i1.item_id, item_revision: 1, kind: 'prd_human_review', severity: i1.severity, status: 'pending', source_kind: 'host_workflow_engine', lane_paused: true,
    workflow_run_id: 'wf-0192', target_addr: 'feat-dashboard', target_incarnation_id: 'inc-feat-dashboard', owner_role: 'operator', expected_lane_seq: 1,
    lane_key: 'implement', step_id: 'implement.s1', spec_digest: placeholder('design/spec/wf-0192', 'owner canonicalisation (PRD N)'), workflow_plan_digest: placeholder('design/plan/wf-0192', 'owner canonicalisation (PRD N)'),
    expected_repo_id: 'oc-sandbox', expected_base_commit_sha: gitId('design/B0'), expected_commit_sha: commit, expected_tree_oid: gitId('design/T1'),
    expected_artifact_digest: placeholder('design/inbox/hi-1/expected_artifact_digest', 'staged review artifact digest (T7), owned by PRD N'),
    review_pin_v2_sha256: placeholder('design/inbox/hi-1/review_pin_v2_sha256', 'review pin digest, owned by PRD N'),
    text_template: { code: 'prd_ready_for_review', prd_id: 'prd_m3a1', commit }, evidence: [],
    // a code_review gate carries exactly the three const pairs (approve/mark_reviewed, request_changes, reject); the design's Snooze is a gap
    actions: [{ kind: 'mark_reviewed', action_id: 'approve', label: null }, { kind: 'request_changes', action_id: 'request_changes', label: null }, { kind: 'snooze', action_id: 'snooze', label: null }],
    gate_kind: 'code_review', pin_state: 'normal', pin_anomaly: false, pin_verified: true, review_ready: true, anomaly_reason: null, content_digest: dig('hi-1')
  };
  // hi-2: an -o advisory (DP-38): the advisory leaf has its own kind and only snooze, navigate and dismiss
  const hi2 = {
    item_id: i2.item_id, item_revision: 1, kind: 'advisory', severity: i2.severity, status: 'pending', source_kind: 'orchestrator_advisory', lane_paused: false,
    title: A(i2.title, 'orchestrator'), summary_md: A(i2.summary, 'orchestrator'),
    evidence: ['Light', 'Dark', 'Follow system'].map((l) => A(l, 'orchestrator')), actions: [{ kind: 'dismiss', action_id: 'dismiss', label: null }]
  };
  const hi3 = {
    item_id: i3.item_id, item_revision: 1, kind: 'stuck_lane_escalation', severity: i3.severity, status: 'pending', source_kind: 'supervision_escalation', lane_paused: false,
    target_addr: 'review-auth', target_incarnation_id: 'inc-review-auth', owner_role: 'operator',
    text_template: { code: 'stuck_lane', subject: 'review-auth', nudges: 2, minutes: 38, suggested_check: 'inspect_test_runner_output' }, evidence: [],
    actions: [{ kind: 'navigate', action_id: 'open_thread', label: null }, { kind: 'snooze', action_id: 'snooze_30m', minutes: 30, label: null }, { kind: 'dismiss', action_id: 'dismiss', label: null }],
    gate_kind: 'decision', content_digest: dig('hi-3')
  };
  const K = rowKeys();
  const get = (it) => ok(it, o);
  const frames = {};
  const rows = [pick(hi1, K.normal), pick(hi2, K.advisory), pick(hi3, K.decision)];
  const list = ok({ items: rows }, o);
  G('text-template', list, [{ op: 'set', path: '/data/items/0/title', value: A('prd_m3a1 ready for human review', 'builtin') }, { op: 'set', path: '/data/items/2/title', value: A('review-auth: no progress after 2 nudges', 'builtin') }]);
  G('supervision-escalation-leaf', list, [{ op: 'relabel', path: '/data/items/2/source_kind', value: 'host_workflow_engine' }, { op: 'relabel', path: '/data/items/2/lane_paused', value: true }, { op: 'set', path: '/data/items/2/workflow_run_id', value: 'wf-0192' }]);
  frames['query.inbox.list'] = list;
  const g1 = get(hi1);
  G('code-review-snooze', g1, [{ op: 'truncate', path: '/data/actions', max: 2 }]);
  G('text-template', g1, [{ op: 'delete', path: '/data/text_template' }, { op: 'set', path: '/data/title', value: A('prd_m3a1 ready for human review', 'builtin') }, { op: 'set', path: '/data/summary_md', value: A('All checkboxes complete except Human review. Commit 4be19c2.', 'builtin') }]);
  frames['query.inbox.get:hi-1'] = g1;
  const g2 = get(hi2);
  frames['query.inbox.get:hi-2'] = g2;
  const g3 = get(hi3);
  G('text-template', g3, [{ op: 'delete', path: '/data/text_template' }, { op: 'set', path: '/data/title', value: A('review-auth: no progress after 2 nudges', 'builtin') }, { op: 'set', path: '/data/summary_md', value: A('Last meaningful change 38 min ago. Suggested check: inspect test runner output.', 'builtin') }]);
  G('supervision-escalation-leaf', g3, [{ op: 'relabel', path: '/data/source_kind', value: 'host_workflow_engine' }, { op: 'relabel', path: '/data/lane_paused', value: true }, { op: 'set', path: '/data/workflow_run_id', value: 'wf-0192' }, { op: 'set', path: '/data/expected_lane_seq', value: 1 }]);
  frames['query.inbox.get:hi-3'] = g3;
  return frames;
}

// ---- diff and surfaces ---------------------------------------------------------------------
export function designDiff(canary) {
  const d = src.diff_example;
  const range = (h) => { const m = /@@ -(\d+),(\d+) \+(\d+),(\d+) @@/.exec(h); return { old_start: +m[1], old_len: +m[2], new_start: +m[3], new_len: +m[4] }; };
  return {
    canary, file: d.file, added: d.added, removed: d.removed,
    hunks: d.hunks.map((h) => ({ header: A(h.header, 'sandbox'), range: range(h.header), lines: h.lines.map((l) => A(l, 'sandbox')) }))
  };
}

export function designSurfaces() {
  const own = (p) => (p === 'Deterministic Workflow' ? 'workflow_default' : 'orchestrator_overlay');
  const frames = {};
  const run = 'wf-0192';
  src.workflow_surfaces.forEach((s, i) => {
    const owner = own(s.provenance);
    const a = owner === 'workflow_default' ? 'builtin' : 'orchestrator';
    const base = { surface_id: `srf-${s.kind.replaceAll('_', '-')}`, owner_kind: owner, priority: i + 1, kind: s.kind };
    let body, needsTitle = true;
    switch (s.kind) {
      case 'status_card': body = { title: A(s.title, a), status: s.status, detail: A(s.detail, a) }; needsTitle = false; break;
      case 'metric_kpi': { const [v, of] = s.value.split(' / ').map(Number); body = { label: A(s.label, a), value: v, of }; break; }
      case 'kv_table': body = { rows: s.rows.map(([key, value]) => ({ key: A(key, a), value: A(value, a) })) }; break;
      case 'lane_health_matrix': body = { lanes: s.lanes.map((l) => ({ lane_ref: l.lane, state: l.state })) }; break;
      case 'timeline_log': body = { events: s.events.map(([at, text]) => ({ at: t(at), text: A(text, a) })) }; break;
      case 'checklist_progress': body = { title: A(s.title, a), items: s.items.map(([text, done]) => ({ text: A(text, a), done })) }; needsTitle = false; break;
      case 'sparkline_series': body = { label: A(s.label, a), values: s.values }; break;
      case 'action_chips': body = { chips: [{ chip_kind: 'open_thread', target_id: 't1' }, { chip_kind: 'open_diff', target_id: 'diff-feat-dashboard' }, { chip_kind: 'open_inbox_item', target_id: 'hi-1' }] }; break;
      default: throw new Error(s.kind);
    }
    const f = ok({ run_id: run, surface_count: src.workflow_surfaces.length, surface: { ...base, ...body }, ...(i + 1 < src.workflow_surfaces.length ? { next_cursor: pageCursor('surfaces', i + 2) } : {}) }, o);
    if (needsTitle) G('surface-title-required', f, [{ op: 'set', path: '/data/surface/title', value: A('title', a) }]);
    frames[`query.run.surfaces:${run}:${i + 1}`] = f;
  });
  return frames;
}

export function buildDesign(scenarios) {
  const f = (rel, scenario, frames, extra) => putFile(rel, { scenario, origin: ORIGIN, now: Date.parse('2026-11-25T15:30:00-06:00'), frames, extra });
  const desc = describeFrame({ seq: DESIGN_SEQ });
  const appr = designApprovals(), inbox = designInbox(), surf = designSurfaces();
  const hdrFrames = { 'query.contract.describe': desc, 'query.workspace.header': designHeader() };
  const thread = { 'query.thread.events:feat-dashboard:t1': designThread() };
  const F = {
    header: f('design/header.json', 'design-triage', hdrFrames),
    tree: f('design/workspace.json', 'design-triage', { 'query.workspace.tree': designTree() }),
    targets: f('design/composer-targets.json', 'design-triage', { 'query.targets.list': designTargets() }),
    thread: f('design/thread.feat-dashboard.main.json', 'design-follow', thread),
    approvals: f('design/approvals.json', 'design-triage', appr),
    inbox: f('design/human-inbox.json', 'design-triage', inbox),
    surfaces: f('design/surfaces.catalog.json', 'design-follow', surf)
  };
  putFile('design/diff.json', { scenario: 'design-follow', origin: ORIGIN, now: Date.parse('2026-11-25T15:30:00-06:00'), extra: { diff: designDiff('@@canary@@') } });
  const map = (rel, frames) => Object.fromEntries(Object.keys(frames).map((k) => [k, rel]));
  const common = { ...map(F.header, hdrFrames), ...map(F.tree, { 'query.workspace.tree': 1 }), ...map(F.targets, { 'query.targets.list': 1 }) };
  scenarios.push(
    { id: 'design-triage', world: 'design', origin: ORIGIN, wave: 1, now: 'clock', seq: DESIGN_SEQ, feeds: 'triage: counts, approvals, inbox, tree', frames: { ...common, ...map(F.approvals, appr), ...map(F.inbox, inbox) } },
    { id: 'design-follow', world: 'design', origin: ORIGIN, wave: 1, now: 'clock', seq: DESIGN_SEQ, feeds: 'follow work: thread, composer, surfaces, diff', frames: { ...common, ...map(F.thread, thread), ...map(F.surfaces, surf) }, catalogues: { diff: 'design/diff.json' } }
  );
}
