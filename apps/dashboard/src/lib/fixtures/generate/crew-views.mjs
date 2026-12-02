// World `crew`: workflow views (list, definition, run, surfaces) and sandboxes, shaped by the schema.
import { authored, placeholder, t, G } from './lib.mjs';
import { A, model } from './common.mjs';
import { WF, WF_DECISION, WF_DOCS, EFFECTS, limitsRows, spec, plan, PROJECT } from './crew-parts.mjs';

export const B = (text) => authored(text, 'builtin');
const stage = (node_ref, kind, name, authored_key) => ({ node_ref, kind, name: B(name), authored_key: B(authored_key) });
const tr = (from_ref, to_ref, guard_present = true) => ({ from_ref, to_ref, guard_present });

const terminalGap = (f) => G('stage-kind-terminal', f, [{ op: 'map', path: '/data/stages/*/kind', table: { terminal: 'deterministic' } }]);

export function defPipeline() {
  return {
    workflow_id: WF, origin: 'builtin', workflow_rev: 1, name: B('PRD delivery pipeline'),
    description: B('Ship one lane, verify it with a deterministic probe, then wait for a human review that pauses only this lane.'),
    spec_digest: spec(WF), workflow_plan_digest: plan(WF), skill_sha256: placeholder('crew/skill/prd-delivery-pipeline', 'skill file digest, owned by PRD N'),
    mode: 'statechart', autonomy: 'nudge_bounded',
    stages: [stage(0, 'ship_lane', 'Ship lane', 'ship'), stage(1, 'deterministic', 'Verify', 'verify'), stage(2, 'human_gate_async', 'PRD human review', 'prd_human_review'),
      stage(3, 'terminal', 'Completed', 'completed'), stage(4, 'terminal', 'Rejected', 'rejected'), stage(5, 'terminal', 'Failed', 'failed')],
    transitions: [tr(0, 1), tr(0, 5), tr(1, 2), tr(1, 0), tr(1, 5), tr(2, 3), tr(2, 0), tr(2, 4), tr(2, 5)],
    effects: EFFECTS.map((code) => ({ code })), limits: limitsRows(), triggers: []
  };
}
export const defFrame = (def, ok) => {
  const f = ok(def);
  if (def.stages.some((s) => s.kind === 'terminal')) terminalGap(f);
  if (def.origin === 'fixture') G('workflow-origin-fixture', f, [{ op: 'map', path: '/data/origin', table: { fixture: 'builtin' } }]);
  return f;
};
export function defDecision() {
  return {
    workflow_id: WF_DECISION, origin: 'fixture', workflow_rev: 1, name: authored('Choose review order', 'operator'), description: authored('Fixture-server-only workflow that posts one decision gate.', 'operator'),
    spec_digest: spec(WF_DECISION), workflow_plan_digest: plan(WF_DECISION), skill_sha256: placeholder('crew/skill/choose-review-order', 'skill file digest'),
    mode: 'statechart', autonomy: 'nudge_bounded',
    stages: [stage(0, 'human_gate_async', 'Choose review order', 'choose_review_order'), stage(1, 'terminal', 'Completed', 'completed'), stage(2, 'terminal', 'Failed', 'failed')],
    transitions: [tr(0, 1), tr(0, 2)], effects: ['post_human_gate', 'terminal_complete', 'terminal_fail'].map((code) => ({ code })), limits: limitsRows(), triggers: []
  };
}
export function defDocs(rev) {
  const after = rev === 4;
  const stages = [stage(0, 'deterministic', 'Lint docs', 'lint')];
  if (after) stages.push(stage(1, 'ship_lane', 'Fix findings', 'fix'), stage(2, 'human_gate_async', 'Review fixes', 'review_fixes'));
  stages.push(stage(stages.length, 'terminal', 'Completed', 'completed'), stage(stages.length + 1, 'terminal', 'Failed', 'failed'));
  const n = stages.length;
  return {
    workflow_id: WF_DOCS, origin: 'operator', workflow_rev: rev, name: authored('Docs lint', 'operator'),
    description: authored(after ? 'Lint the docs, fix findings in a lane and ask for a review.' : 'Lint the docs and report findings.', 'operator'),
    spec_digest: spec(`${WF_DOCS}/${rev}`), workflow_plan_digest: plan(`${WF_DOCS}/${rev}`), skill_sha256: placeholder('crew/skill/docs-lint', 'skill file digest'),
    mode: 'statechart', autonomy: after ? 'nudge_bounded' : 'observe_only', stages,
    transitions: after ? [tr(0, 1), tr(1, 2), tr(2, 3), tr(2, 4), tr(0, 4)] : [tr(0, n - 2), tr(0, n - 1)],
    effects: (after ? ['acquire_lane_lease', 'post_human_gate', 'run_safe_verify', 'spawn_lane', 'terminal_complete', 'terminal_fail'] : ['run_safe_verify', 'terminal_complete', 'terminal_fail']).map((code) => ({ code })),
    limits: limitsRows(), triggers: after ? ['workflow_autonomy_widened', 'workflow_blocking_gate_changed', 'workflow_template_changed'] : []
  };
}

// ---- runs -----------------------------------------------------------------------------------
export function L(seq, at, node_ref, event_code, outcome_code, params = [], detail = undefined) {
  return { seq, at, node_ref, event_code, outcome_code, params, ...(detail ? { detail } : {}) };
}
export const addrP = (addr) => ({ kind: 'addr', value: addr });
export const numP = (n) => ({ kind: 'num', value: n });

export function runData(r) {
  const owners = r.owners ?? ['workflow_default'];
  const d = {
    run_id: r.run_id, workflow_id: r.workflow_id ?? WF, instance_name: r.instance, started_by_role: r.started_by_role ?? 'operator', owner_role: r.owner_role ?? 'operator',
    status: r.status, lease_state: r.lease_state, autonomy: r.autonomy ?? 'nudge_bounded', mode: 'statechart',
    spec_digest: spec(r.digest_key ?? r.workflow_id ?? WF), workflow_plan_digest: plan(r.digest_key ?? r.workflow_id ?? WF), grant_generation: r.generation ?? 0,
    lanes: r.lanes ?? [], step_log: r.log ?? [], links: r.links ?? [], surface_count: r.surface_count ?? owners.length + 1, surface_owners: owners
  };
  if (r.node_ref !== undefined) d.current_node_ref = r.node_ref;
  return d;
}
export const runFrame = (r, ok) => {
  return ok(runData(r));
};
export function summaryRow(r) {
  return {
    run_id: r.run_id, workflow_id: r.workflow_id ?? WF, instance_name: r.instance, started_by_role: r.started_by_role ?? 'operator', owner_role: r.owner_role ?? 'operator',
    mode: 'statechart', autonomy: r.autonomy ?? 'nudge_bounded', status: r.status, lease_state: r.lease_state
  };
}
export function listData(defs, runs) {
  return {
    workflows: defs.map((w) => ({ workflow_id: w.workflow_id, origin: w.origin, workflow_rev: w.workflow_rev, spec_digest: w.spec_digest, workflow_plan_digest: w.workflow_plan_digest, mode: w.mode, autonomy: w.autonomy, name: w.name })),
    runs: runs.map(summaryRow)
  };
}
export const listFrame = (defs, runs, ok) => {
  const f = ok(listData(defs, runs));
  if (defs.some((d) => d.origin === 'fixture')) G('workflow-origin-fixture', f, [{ op: 'map', path: '/data/workflows/*/origin', table: { fixture: 'builtin' } }]);
  return f;
};

export function surfaceStatusCard(r, text) {
  return { surface_id: `srf-${r.run_id}-status`, owner_kind: 'workflow_default', priority: 1, title: B(r.title ?? 'PRD delivery pipeline'), kind: 'status_card', status: r.status, detail: B(text) };
}
export function surfaceTimeline(r) {
  return { surface_id: `srf-${r.run_id}-timeline`, owner_kind: 'workflow_default', priority: 2, title: B('Run timeline'), kind: 'timeline_log', events: (r.log ?? []).slice(-4).map((e) => ({ at: e.at, text: B(e.event_code.replaceAll('_', ' ')) })) };
}
export function surfaceOverlay() {
  return { surface_id: 'srf-pl-overlay-checklist', owner_kind: 'orchestrator_overlay', priority: 3, title: authored('Orchestrator checklist', 'orchestrator'), kind: 'checklist_progress', items: [{ text: authored('Read the review summary', 'orchestrator'), done: true }, { text: authored('Skip review', 'orchestrator'), done: false }] };
}

// ---- sandboxes ------------------------------------------------------------------------------
export function sandbox(kind, { status = 'running', attention = 0, last, health = 'on_track', id, addr, inc, mdl }) {
  const impl = kind === 'impl';
  const a = addr ?? (impl ? 'crew-impl' : 'crew-review');
  return {
    id: id ?? (impl ? 'pl-sb-impl' : 'pl-sb-rev'), addr: a, worker_ref: 'local', incarnation_id: inc ?? (impl ? 'inc-pl-impl-01' : 'inc-pl-rev-01'), status, attention,
    grants: [{ kind: 'fs', name: 'worktree' }], model: mdl ?? (impl ? model('synthetic-impl', 'fixture') : model('synthetic-rev', 'fixture')), health: { code: health },
    last_meaningful_change: last, branch: A(`wt/crew-demo/${a}`, 'sandbox'),
    threads: [{ thread_id: impl ? 'pl-th-impl' : 'pl-th-rev', kind: 'main', unread: 0, title: A('main', 'sandbox') }]
  };
}
export function treeData(sandboxes) {
  return { projects: [{ id: PROJECT, label: A('crew-demo', 'operator'), sandboxes }] };
}
export function targetsData(sandboxes, withOrchestrator = false) {
  const rows = sandboxes.map((s) => ({ id: `tgt-${s.addr}`, kind: 'local', addr: s.addr }));
  if (withOrchestrator) rows.push({ id: 'tgt-pl-orchestrator', kind: 'orchestrator' });
  return { targets: rows };
}
export function crewThreadEntries() {
  const e1 = { msg_id: 'pl-m-01', seq: 1, msg_kind: 'prompt', badge: 'workflow', authority_rank: 0, provenance_anomaly: false, untrusted_content: false, workflow_id: WF, time: t('15:33:40'), body: B('Lane ship started for Ship Wave 1 gate.') };
  const e2 = { msg_id: 'pl-m-02', seq: 2, msg_kind: 'status_report', badge: 'agent', authority_rank: 0, provenance_anomaly: false, untrusted_content: true, time: t('15:38:45'), body: authored('Gate card and tests are in place; running the probe next.', 'sandbox') };
  return [e1, e2];
}
export const entryGap = [{ op: 'map', path: '/data/entries/0/body/source', table: { builtin: 'orchestrator' } }];
export function crewThreadData() {
  return { sandbox_addr: 'crew-impl', thread_id: 'pl-th-impl', incarnation_id: 'inc-pl-impl-01', entries: crewThreadEntries() };
}
