// World `crew` (origin m3.6-new): scenario states, projection to frames (one file per scenario), gap marks.
import { ok, err, putFile, placeholder, authored, t, G, pick, schemaKeys } from './lib.mjs';
import { approvalPreview, model, E1, E2, E3, pageCursor, describeFrame } from './common.mjs';
import * as P from './crew-parts.mjs';
import * as V from './crew-views.mjs';

const { WF, WF_DECISION, WF_DOCS } = P;
const { L, addrP, numP, B } = V;

// ---- run log segments (main branch) -----------------------------------------------------------
const AP = t('15:33:10');
const seg = {
  approved: () => [
    L(1, AP, 0, 'run_started', 'ok'), L(2, t('15:33:12'), 0, 'stage_entered', 'ok'),
    L(3, t('15:33:40'), 0, 'stage_entered', 'ok', [addrP('crew-impl')]), L(4, t('15:33:40'), 0, 'stage_entered', 'ok', [addrP('crew-review')])
  ],
  progress: () => [L(5, t('15:38:45'), 0, 'stage_completed', 'ok', [numP(4)], authored('Gate card and tests are in place; running the probe next.', 'sandbox'))],
  retry: () => [L(6, t('15:43:00'), 1, 'stage_completed', 'error', [numP(1)]), L(7, t('15:43:01'), 0, 'stage_entered', 'ok')],
  laneDone: () => [L(8, t('15:49:30'), 0, 'stage_completed', 'ok'), L(9, t('15:49:35'), 1, 'stage_entered', 'ok')],
  pass: () => [L(10, t('15:53:10'), 1, 'stage_completed', 'ok', [numP(0)]), L(11, t('15:53:12'), 2, 'gate_posted', 'ok')],
  fail: () => [L(10, t('15:53:10'), 1, 'stage_completed', 'error', [numP(1)]), L(11, t('15:53:11'), 5, 'run_failed', 'error')]
};
const logTo = (...names) => names.flatMap((n) => seg[n]());

const RUN1 = { run_id: 'run-pl-01', instance: 'crew-ship-01' };
const lane = (state) => [{ lane_key: 'ship', state, target_addr: 'crew-impl' }];
const approvedLinks = [{ kind: 'approval', id: 'apr-pl-01' }, { kind: 'sandbox', id: 'pl-sb-impl' }, { kind: 'sandbox', id: 'pl-sb-rev' }];
const gateLinks = [...approvedLinks, { kind: 'inbox_item', id: 'hi-pl-01' }];
const run1 = (o) => ({ ...RUN1, generation: 1, ...o });

const SBX = {
  running: () => [V.sandbox('impl', { last: t('15:38:45') }), V.sandbox('rev', { last: t('15:33:40'), health: 'idle' })],
  verifying: () => [V.sandbox('impl', { last: t('15:49:30'), health: 'idle' }), V.sandbox('rev', { last: t('15:33:40'), health: 'idle' })],
  gate: () => [V.sandbox('impl', { attention: 1, last: t('15:53:12'), health: 'idle' }), V.sandbox('rev', { last: t('15:33:40'), health: 'idle' })],
  gate2: (last) => [V.sandbox('impl', { attention: 1, last, health: 'idle' }), V.sandbox('rev', { last: t('15:33:40'), health: 'idle' })],
  done: () => [V.sandbox('impl', { last: t('16:08:31'), health: 'idle' }), V.sandbox('rev', { last: t('15:33:40'), health: 'idle' })],
  failed: () => [V.sandbox('impl', { attention: 1, last: t('15:53:11'), health: 'idle' }), V.sandbox('rev', { last: t('15:33:40'), health: 'idle' })],
  offline: (last) => [V.sandbox('impl', { status: 'offline', last, health: 'offline' }), V.sandbox('rev', { status: 'offline', last: t('15:33:40'), health: 'offline' })],
  reconnecting: (last) => [V.sandbox('impl', { status: 'offline', last, health: 'unknown_telemetry_stale' }), V.sandbox('rev', { status: 'offline', last: t('15:33:40'), health: 'unknown_telemetry_stale' })]
};

// ---- scenario definitions ---------------------------------------------------------------------
export const defs = [];
const def = (id, parent, seq, now, wave, feeds, ...rest) => {
  const [state, extra = {}] = rest;
  defs.push({ id, parent, seq, now, wave, feeds, state, ...extra });
};
const leaseApr = (o = {}) => P.leaseCard(o);
const apprOk = () => [leaseApr({ status: 'approved' })];

def('pl-idle', null, 100, t('15:30'), 1, 'list; empty runs', { sandboxes: [], approvals: [], inbox: [], runs: [] });
def('pl-lease-pending', 'pl-idle', 110, t('15:32'), 1, 'Tier A lease card', { sandboxes: [], approvals: [leaseApr()], inbox: [], runs: [], missingRuns: ['run-pl-01'] });
def('pl-lease-withheld', 'pl-lease-pending', 111, t('15:32'), 1, 'Withheld must-display field: Deny present, Approve disabled (added)', {
  sandboxes: [], inbox: [], runs: [], missingRuns: ['run-pl-01'],
  approvals: [(() => { const c = leaseApr(); c.kind_body.inputs.task_brief_md = { placeholder: 'WITHHELD', reason_code: 'self_check_failed' }; return c; })()]
}, { variant_of: 'pl-lease-pending' });
def('pl-ship-running', 'pl-lease-pending', 120, t('15:40'), 1, 'run view; fleet rows', {
  sandboxes: SBX.running(), approvals: apprOk(), inbox: [], thread: true,
  runs: [run1({ status: 'running', lease_state: 'active', node_ref: 0, lanes: lane('ok'), links: approvedLinks, log: logTo('approved', 'progress') })]
});
def('pl-verify-running', 'pl-ship-running', 130, t('15:52'), 1, 'run mid-step', {
  sandboxes: SBX.verifying(), approvals: apprOk(), inbox: [], thread: true,
  runs: [run1({ status: 'running', lease_state: 'active', node_ref: 1, lanes: lane('ok'), links: approvedLinks, log: logTo('approved', 'progress', 'retry', 'laneDone') })]
});
def('pl-verify-failed', 'pl-verify-running', 140, t('15:55'), 1, 'states sheet "Error"', {
  sandboxes: SBX.failed(), approvals: apprOk(), inbox: [], thread: true,
  runs: [run1({ status: 'failed', lease_state: 'released', node_ref: 5, lanes: lane('ok'), links: approvedLinks, log: logTo('approved', 'progress', 'retry', 'laneDone', 'fail') })]
});
const gateRun = (extra = {}) => run1({ status: 'running', lease_state: 'active', node_ref: 2, lanes: lane('waiting'), links: gateLinks, log: logTo('approved', 'progress', 'retry', 'laneDone', 'pass'), ...extra });
const G1 = (o = {}) => ({ sandboxes: SBX.gate(), approvals: apprOk(), inbox: [P.gateLeaf()], runs: [gateRun()], thread: true, ...o });
def('pl-gate-open', 'pl-verify-running', 150, t('15:58'), 1, 'Human Inbox drawer', G1());
const spooled = P.artifact('spooled'), tooLarge = P.artifact('too-large'), tooLarge17 = P.artifact('too-large-17');
def('pl-gate-evidence-spooled', 'pl-gate-open', 160, t('15:58'), 1, 'evidence viewed (1.3)', G1({ inbox: [P.gateLeaf({ evidence_artifact: spooled.descriptor })], artifacts: { 'hi-pl-01': spooled } }));
def('pl-gate-too-large', 'pl-gate-open', 161, t('15:58'), 1, 'no pager, no approving control', G1({ inbox: [P.gateLeaf({ evidence_artifact: tooLarge.descriptor, actions: P.NON_APPROVING })] }));
def('pl-gate-too-large-17', 'pl-gate-open', 162, t('15:58'), 1, 'a size under 256 KiB that is still too large', G1({ inbox: [P.gateLeaf({ evidence_artifact: tooLarge17.descriptor, actions: P.NON_APPROVING })] }));
def('pl-gate-run-paused', 'pl-gate-open', 163, t('15:58'), 1, 'RUN_PAUSED', G1({
  epoch: E2, sandboxes: SBX.reconnecting(t('15:53:12')),
  approvals: [...apprOk(), P.resumeCard({ id: 'apr-pl-06', runs: [{ run_id: 'run-pl-01', instance_name: 'crew-ship-01', generation: 2, turns: 8, state_version: 5, last_event_seq: 12 }], epoch: E2, expires: t('16:27:10') })],
  runs: [gateRun({ status: 'paused', lease_state: 'reconfirm_required', log: [...logTo('approved', 'progress', 'retry', 'laneDone', 'pass'), L(12, t('15:57:00'), 2, 'run_paused', 'ok')], links: [...gateLinks, { kind: 'approval', id: 'apr-pl-06' }] })]
}));
const anomaly = (reason, actions) => P.gateLeaf({ pin_state: 'anomaly', anomaly_reason: reason, actions });
def('pl-gate-pin-anomaly', 'pl-gate-open', 164, t('15:58'), 1, 'no approving action; reject alone', G1({ inbox: [anomaly('review_pin_mismatch', P.REJECT_ONLY)] }));
def('pl-gate-pin-anomaly-badid', 'pl-gate-open', 165, t('15:58'), 1, 'variant: stored repo_id holds U+202E', G1({ inbox: [anomaly('malformed_pin_input', P.REJECT_ONLY)] }), { variant_of: 'pl-gate-pin-anomaly' });
def('pl-gate-pin-anomaly-norun', 'pl-gate-open', 166, t('15:58'), 1, 'variant: no workflow_runs row, recovery line only', G1({ inbox: [anomaly('workflow_run_missing', [])], runs: [], missingRuns: ['run-pl-01'] }), { variant_of: 'pl-gate-pin-anomaly' });
def('pl-gate-pin-anomaly-noplan', 'pl-gate-open', 167, t('15:58'), 1, 'variant: pinned plan fails integrity, recovery line only', G1({ inbox: [anomaly('review_pin_mismatch', [])] }), { variant_of: 'pl-gate-pin-anomaly' });
def('pl-gate-revised', 'pl-gate-open', 168, t('16:01'), 1, 'stale tab', G1({ inbox: [P.gateLeaf({ rev: 2 })], runs: [gateRun({ log: [...logTo('approved', 'progress', 'retry', 'laneDone', 'pass'), L(12, t('16:00:10'), 2, 'gate_posted', 'ok', [numP(2)])] })] }));
def('pl-gate-target-changed', 'pl-gate-open', 169, t('16:06'), 1, 'TARGET_CHANGED', G1({ sandboxes: SBX.gate2(t('16:02')), runs: [gateRun({ log: [...logTo('approved', 'progress', 'retry', 'laneDone', 'pass'), L(12, t('16:02:00'), 0, 'stage_completed', 'ok', [], authored('Pushed a new commit after the gate was posted.', 'sandbox'))] })] }));
const closed = (status) => P.gateLeaf({ pin_state: 'closed', status });
def('pl-gate-superseded', 'pl-gate-open', 170, t('16:06'), 1, 'states sheet "Revoked"', G1({
  sandboxes: SBX.offline(t('16:04:20')), inbox: [closed('superseded')],
  runs: [gateRun({ status: 'revoked', lease_state: 'revoked', lanes: lane('ok'), log: [...logTo('approved', 'progress', 'retry', 'laneDone', 'pass'), L(12, t('16:04:20'), 2, 'run_failed', 'error', [], B('Lease revoked by the operator.'))] })]
}));
def('pl-gate-expired', 'pl-gate-open', 172, t('16:30'), 1, 'closed leaf with status expired: the gate timed out (added)', G1({
  sandboxes: SBX.done(), inbox: [closed('expired')],
  runs: [gateRun({ status: 'failed', lease_state: 'released', node_ref: 5, lanes: lane('ok'), log: [...logTo('approved', 'progress', 'retry', 'laneDone', 'pass'), L(12, t('16:25:00'), 2, 'gate_resolved', 'timeout'), L(13, t('16:25:01'), 5, 'run_failed', 'timeout')] })]
}), { variant_of: 'pl-gate-superseded' });
def('pl-completed', 'pl-gate-open', 171, t('16:10'), 1, 'run done', G1({
  sandboxes: SBX.done(), inbox: [closed('resolved')],
  runs: [gateRun({ status: 'completed', lease_state: 'released', node_ref: 3, lanes: lane('ok'), log: [...logTo('approved', 'progress', 'retry', 'laneDone', 'pass'), L(12, t('16:08:30'), 2, 'gate_resolved', 'ok', [numP(1)]), L(13, t('16:08:31'), 3, 'run_completed', 'ok')] })]
}));

// decision side fixture: its own world
const run6 = (o = {}) => ({ run_id: 'run-pl-06', instance: 'crew-decide-01', workflow_id: WF_DECISION, status: 'running', lease_state: 'active', generation: 1, node_ref: 0, lanes: [], links: [{ kind: 'inbox_item', id: 'hi-pl-03' }], owners: ['workflow_default'], surface_count: 1, log: [L(1, t('15:34:00'), 0, 'run_started', 'ok'), L(2, t('15:35:50'), 0, 'gate_posted', 'ok')], ...o });
const decideSbx = () => [V.sandbox('impl', { last: t('15:34:30'), id: 'pl-sb-dec', addr: 'crew-decide', inc: 'inc-pl-dec-01' })];
const D = (leaf) => ({ sandboxes: decideSbx(), approvals: [], inbox: [leaf], runs: [run6()], decision: true });
def('pl-decision-open', null, 200, t('15:36'), 1, 'decision gate (synthetic contract fixture)', D(P.decisionLeaf()), { pending: ['design-fixture-workflow-id'] });
def('pl-decision-open-reject', 'pl-decision-open', 201, t('15:36'), 1, 'variant: another action set', D(P.decisionLeaf({ withReject: true })), { variant_of: 'pl-decision-open', pending: ['design-fixture-workflow-id'] });
def('pl-decision-revised', 'pl-decision-open', 202, t('15:37'), 1, 'revised hi-pl-03 for decision.STALE_ITEM_REVISION (added)', D(P.decisionLeaf({ rev: 2 })), { variant_of: 'pl-decision-open', pending: ['design-fixture-workflow-id'] });

// ---- restart set ----------------------------------------------------------------------------
const RS = (run_id, instance, o) => ({ run_id, instance, mode: 'statechart', links: [], log: [], lanes: [], ...o });
const rlog = (a) => [L(1, a, 0, 'run_started', 'ok'), L(2, t('15:41:00'), 0, 'run_paused', 'ok')];
const restartRuns = (o = {}) => [
  RS('run-pl-01', 'crew-ship-01', { status: 'paused', lease_state: 'reconfirm_required', generation: 1, node_ref: 0, lanes: lane('ok'), log: rlog(t('15:33:10')), ...o.r1 }),
  RS('run-pl-05', 'crew-ship-02', { status: 'paused', lease_state: 'reconfirm_required', generation: 2, node_ref: 0, log: rlog(t('15:34:10')), ...o.r5 }),
  RS('run-pl-02', 'crew-ship-03', { status: 'paused', lease_state: 'reconfirm_required', generation: 3, node_ref: 0, log: rlog(t('15:34:40')), ...o.r2 }),
  RS('run-pl-04', 'crew-ship-04', { status: 'paused', lease_state: 'reconfirm_required', generation: 4, node_ref: 0, log: rlog(t('15:35:00')), ...o.r4 })
];
const extraSbx = (status, health) => [
  V.sandbox('impl', { status, last: t('15:34:40'), health, id: 'pl-sb-b-impl', addr: 'crew-b-impl', inc: 'inc-pl-b-impl-01' }),
  V.sandbox('impl', { status, last: t('15:35:10'), health, id: 'pl-sb-c-impl', addr: 'crew-c-impl', inc: 'inc-pl-c-impl-01' }),
  V.sandbox('impl', { status, last: t('15:35:30'), health, id: 'pl-sb-d-impl', addr: 'crew-d-impl', inc: 'inc-pl-d-impl-01' })
];
const restartSandboxes = () => [...SBX.offline(t('15:38:45')), ...extraSbx('offline', 'offline')];
const batchRuns = (g1, g5) => [
  { run_id: 'run-pl-01', instance_name: 'crew-ship-01', generation: g1, turns: 8, state_version: 4, last_event_seq: 2 },
  { run_id: 'run-pl-05', instance_name: 'crew-ship-02', generation: g5, turns: 10, state_version: 3, last_event_seq: 2 }
];
const HELD = [{ run_id: 'run-pl-02', reason: 'needs_reconcile', state_version: 2 }, { run_id: 'run-pl-04', reason: 'digest_mismatch', state_version: 2 }];
const resume2 = (o = {}) => P.resumeCard({ id: 'apr-pl-02', runs: batchRuns(7, 8), held: HELD, epoch: E2, expires: t('16:11:30'), ...o });
const R = (o) => ({ sandboxes: restartSandboxes(), inbox: [], restart: true, ...o });
const opPause = { r5: { state_version: 4, log: [...rlog(t('15:34:10')), L(3, t('15:42:40'), 0, 'run_paused', 'ok')] } };
def('pl-restart-paused', null, 300, t('15:42:30'), 1, 'resume card', R({ approvals: [resume2()], runs: restartRuns(), epoch: E2 }));
def('pl-restart-degraded', 'pl-restart-paused', 301, t('15:42:30'), 1, 'STORE_DEGRADED on approve (.coord_degraded); the same card', R({ approvals: [resume2()], runs: restartRuns(), epoch: E2 }));
def('pl-restart-recovered', 'pl-restart-degraded', 302, t('15:43:00'), 1, 'after confirm_recovery(): same card, approvable', R({ approvals: [resume2()], runs: restartRuns(), epoch: E2 }));
def('pl-restart-changed', 'pl-restart-paused', 303, t('15:42:50'), 1, 'the operator paused run-pl-05 after the card was shown', R({ approvals: [resume2()], epoch: E2, runs: restartRuns(opPause) }));
def('pl-restart-reissued', 'pl-restart-changed', 304, t('15:43:30'), 1, 'fresh card N = 1', R({
  approvals: [resume2({ status: 'stale' }), P.resumeCard({ id: 'apr-pl-05', runs: [batchRuns(9, 8)[0]], held: [{ run_id: 'run-pl-05', reason: 'operator_paused', state_version: 4 }, ...HELD], epoch: E2, expires: t('16:13:30') })], epoch: E2, runs: restartRuns(opPause)
}));
const resumedRun = (o, a) => ({ status: 'running', lease_state: 'active', ...o, log: [...rlog(a), L(3, t('15:43:10'), 0, 'run_resumed', 'ok')] });
def('pl-resumed', 'pl-restart-recovered', 305, t('15:44'), 1, 'approved 15:43:10: both running, card consumed', R({
  approvals: [resume2({ status: 'approved' })], epoch: E2,
  sandboxes: restartSandboxes().map((s) => (s.addr === 'crew-impl' || s.addr === 'crew-b-impl' ? { ...s, status: 'running', health: { code: 'on_track' } } : s)),
  runs: restartRuns({ r1: resumedRun({ generation: 7 }, t('15:33:10')), r5: resumedRun({ generation: 8 }, t('15:34:10')) })
}));
def('pl-restart-twice', 'pl-restart-paused', 306, t('15:50'), 1, 'second restart; same runs and limits, fresh generations', R({
  approvals: [resume2({ status: 'stale' }), P.resumeCard({ id: 'apr-pl-03', runs: batchRuns(10, 11), held: HELD, epoch: E3, expires: t('16:18:30') })], epoch: E3,
  runs: restartRuns({ r1: { log: [...rlog(t('15:33:10')), L(3, t('15:48:00'), 0, 'run_paused', 'ok')] }, r5: { log: [...rlog(t('15:34:10')), L(3, t('15:48:00'), 0, 'run_paused', 'ok')] } })
}));

// ---- run-pl-03: the observe_only run that auto-resumes at boot (Wave 2) --------------------------------------
// `user/docs-lint` revision 3 is `observe_only`, so a restart does not pause it (prd_n1 Option A): it is `running` again at the
// first boot after 15:41:00, takes the next generation of its world (6, then 9 after the second restart; crew/generation-log.json),
// and is never on the resume card. Wave 1 compiles `builtin/*` only, so these are Wave 2 variants of the restart scenarios.
const run3 = (generation, resumedAt) => ({
  run_id: 'run-pl-03', instance: 'docs-lint-01', workflow_id: WF_DOCS, digest_key: `${WF_DOCS}/3`, title: 'Docs lint', status_text: 'Linting docs', autonomy: 'observe_only',
  status: 'running', lease_state: 'active', generation, node_ref: 0, links: [], lanes: [],
  log: [L(1, t('15:35:20'), 0, 'run_started', 'ok'), ...resumedAt.map((at, i) => L(i + 2, at, 0, 'run_resumed', 'ok'))]
});
def('pl-restart-observe-only', 'pl-restart-paused', 530, t('15:42:30'), 2, 'run-pl-03 (observe_only) auto-resumed at 15:41:06 and is not on the card', R({
  approvals: [resume2()], runs: [...restartRuns(), run3(6, [t('15:41:06')])], epoch: E2, w2list: true
}), { variant_of: 'pl-restart-paused' });
def('pl-restart-twice-observe-only', 'pl-restart-twice', 531, t('15:50'), 2, 'run-pl-03 auto-resumed again at 15:48:06 (generation 9)', R({
  approvals: [resume2({ status: 'stale' }), P.resumeCard({ id: 'apr-pl-03', runs: batchRuns(10, 11), held: HELD, epoch: E3, expires: t('16:18:30') })], epoch: E3, w2list: true,
  runs: [...restartRuns({ r1: { log: [...rlog(t('15:33:10')), L(3, t('15:48:00'), 0, 'run_paused', 'ok')] }, r5: { log: [...rlog(t('15:34:10')), L(3, t('15:48:00'), 0, 'run_paused', 'ok')] } }), run3(9, [t('15:41:06'), t('15:48:06')])]
}), { variant_of: 'pl-restart-twice' });

// ---- generic states ---------------------------------------------------------------------------
def('empty', null, 400, t('15:30'), 1, 'states sheet: empty', { sandboxes: [], approvals: [], inbox: [], runs: [], noProject: true, noWorkflows: true });
def('stale', null, 401, t('15:34'), 1, 'states sheet: stale ("updated 4 min ago")', { sandboxes: [], approvals: [], inbox: [], runs: [], noProject: true, noWorkflows: true }, { as_of: t('15:30') });
def('denied', null, 402, t('15:30'), 1, 'states sheet: permission denied (error frames)', { denied: true });

// ---- Wave 2 -----------------------------------------------------------------------------------
const ORCH_OFF = { kind: 'orchestrator', status: 'offline', summary_code: 'idle', summary_params: [], last_activity: t('15:30') };
const ORCH = { kind: 'orchestrator', status: 'running', model: model('synthetic-orch', 'fixture'), summary_code: 'coordinating', summary_params: [0, 1], last_activity: t('15:31') };
def('pl-lease-pending-o', null, 500, t('15:32'), 2, 'owner label (-o launched)', { sandboxes: [], approvals: [leaseApr({ role: 'orchestrator' })], inbox: [], runs: [], orchestrator: ORCH, w2list: true, missingRuns: ['run-pl-01'] });
def('pl-gate-open-advisory', 'pl-gate-open', 510, t('15:58'), 2, 'T8, overlays', G1({
  inbox: [P.gateLeaf(), P.advisoryLeaf()], orchestrator: ORCH, w2list: true, overlay: true, runs: [gateRun({ owners: ['workflow_default', 'orchestrator_overlay'], surface_count: 3 })]
}));
const changeCard = () => P.cardOf({
  request_id: 'apr-pl-04', kind: 'config_propose_revision', role: 'orchestrator', operation: 'propose_config_revision', capability: 'config_revision', alias: 'config_store',
  pinRevision: placeholder('crew/change/store_revision', 'PRD L SHA-256 of the store revision string'),
  scope: { workflow_id: WF_DOCS, before_revision: 3, after_revision: 4 },
  intent: 'Propose revision 4 of user/docs-lint', expires_at_ms: t('16:50'),
  body: {
    config_kind: 'workflow', workflow_id: WF_DOCS, before_revision: 3, after_revision: 4, proposer_role: 'orchestrator',
    before_sha256: placeholder('crew/change/before_sha256', 'recomputed from the frame with the 2.4 canonical JSON; the covered object is not named exactly (3.3)'),
    after_sha256: placeholder('crew/change/after_sha256', 'recomputed from the frame with the 2.4 canonical JSON; the covered object is not named exactly (3.3)'),
    trigger_codes: ['workflow_autonomy_widened', 'workflow_blocking_gate_changed', 'workflow_template_changed'],
    effect_diff: ['acquire_lane_lease', 'post_human_gate', 'spawn_lane'],
    changes: [
      { path: [{ kind: 'authored_key', key: authored('fix', 'orchestrator') }], op: 'add', after: authored('Fix findings (ship_lane)', 'orchestrator') },
      { path: [{ kind: 'authored_key', key: authored('review_fixes', 'orchestrator') }], op: 'add', after: authored('Review fixes (human_gate_async)', 'orchestrator') },
      { path: [{ kind: 'authored_key', key: authored('autonomy', 'orchestrator') }], op: 'replace', before: authored('observe_only', 'orchestrator'), after: authored('nudge_bounded', 'orchestrator') },
      { path: [{ kind: 'authored_key', key: authored('nudge_text', 'orchestrator') }], op: 'replace', before: authored('Please check {target_addr}.', 'orchestrator'), after: authored('Please check {target_addr} again.', 'orchestrator') }
    ]
  }
});
def('pl-change-review', null, 520, t('16:20'), 2, 'change review', { sandboxes: [], approvals: [changeCard()], inbox: [], runs: [], w2list: true, noDefinition: true });

// ---- projection -------------------------------------------------------------------------------
function rowDefOf(leaf) {
  if (leaf.gate_kind === undefined) return 'inbox_row_advisory';
  if (leaf.gate_kind === 'decision') return 'inbox_row_decision';
  return { normal: 'inbox_row_normal', anomaly: 'inbox_row_anomaly' }[leaf.pin_state] ?? 'inbox_row_closed';
}

function addWorkspace(F, st, okS) {
  const approvals = st.approvals ?? [], inbox = st.inbox ?? [], sb = st.sandboxes ?? [];
  F['query.workspace.header'] = okS({
    approval_inbox_pending: approvals.filter((a) => a.status === 'pending').length, human_inbox_open: inbox.filter((i) => !['resolved', 'auto_resolved', 'superseded', 'expired'].includes(i.status)).length, // open unless closed: an anomaly row has no status
    health_ribbon: [], quota: [], paid_fallback: { locked: true }, orchestrator: st.orchestrator ?? ORCH_OFF
  });
  F['query.workspace.tree'] = okS(st.noProject ? { projects: [] } : V.treeData(sb));
  F['query.targets.list'] = okS(V.targetsData(sb, Boolean(st.orchestrator)));
  if (st.thread) F['query.thread.events:crew-impl:pl-th-impl'] = G('workflow-entry-body-source', okS(V.crewThreadData()), V.entryGap);
}

function addApprovals(F, st, okS) {
  const approvals = st.approvals ?? [];
  F['query.approvals.list'] = okS({ approvals: approvals.map(approvalPreview) });
  for (const a of approvals) F[`query.approval.get:${a.request_id}`] = okS(a);
}

function addInbox(F, st, okS) {
  const inbox = st.inbox ?? [];
  F['query.inbox.list'] = okS({ items: inbox.map((i) => pick(i, schemaKeys('queries', rowDefOf(i)))) });
  for (const i of inbox) F[`query.inbox.get:${i.item_id}`] = okS(i);
  for (const [item, a] of Object.entries(st.artifacts ?? {})) {
    a.pages.forEach((page, n) => {
      F[`query.inbox.artifact:${item}:${n + 1}`] = okS({ item_id: item, item_revision: 1, blob_sha256: a.descriptor.blob_sha256, page_number: n + 1, total_pages: a.descriptor.total_pages, page: authored(page, 'sandbox') });
    });
  }
}

function addWorkflows(F, st, okS) {
  const runs = st.runs ?? [];
  if (st.noWorkflows) {
    F['query.workflows.list'] = V.listFrame([], [], okS);
    return;
  }
  const pipeline = V.defPipeline();
  const wfDefs = [pipeline];
  if (st.decision) wfDefs.push(V.defDecision());
  if (st.w2list) wfDefs.push(V.defDocs(3));
  F['query.workflows.list'] = V.listFrame(wfDefs, runs, okS);
  if (!st.noDefinition) F[`query.workflow.definition:${WF}`] = V.defFrame(pipeline, okS);
  if (st.decision) F[`query.workflow.definition:${WF_DECISION}`] = V.defFrame(V.defDecision(), okS);
  if (st.w2list) F[`query.workflow.definition:${WF_DOCS}`] = V.defFrame(V.defDocs(3), okS);
}

function addRuns(F, st, okS) {
  for (const id of st.missingRuns ?? []) F[`query.workflow.run:${id}`] = err('UNAUTHORIZED');
  for (const r of st.runs ?? []) {
    F[`query.workflow.run:${r.run_id}`] = V.runFrame(r, okS);
    const text = r.status_text ?? (r.status === 'running' ? 'Lane ship in progress' : `Run ${r.status.replaceAll('_', ' ')}`);
    const count = r.surface_count ?? 2;
    const page = (surface, next) => okS({ run_id: r.run_id, surface_count: count, surface, ...(next ? { next_cursor: pageCursor('surfaces', next) } : {}) });
    F[`query.run.surfaces:${r.run_id}:1`] = page(V.surfaceStatusCard(r, text), count > 1 ? 2 : 0);
    if (count > 1) F[`query.run.surfaces:${r.run_id}:2`] = page(V.surfaceTimeline(r), st.overlay ? 3 : 0);
    if (st.overlay) F[`query.run.surfaces:${r.run_id}:3`] = page(V.surfaceOverlay(), 0);
  }
}

function frames(S) {
  const st = S.state;
  const okS = (data) => ok(data, { seq: S.seq });
  const F = { 'query.contract.describe': describeFrame({ seq: S.seq, epoch: st.epoch ?? E1 }) };
  if (st.denied) {
    for (const name of ['query.workspace.header', 'query.workspace.tree', 'query.workflows.list', 'query.approvals.list', 'query.inbox.list']) F[name] = err('UNAUTHORIZED');
    return F;
  }
  addWorkspace(F, st, okS);
  addApprovals(F, st, okS);
  addInbox(F, st, okS);
  addWorkflows(F, st, okS);
  addRuns(F, st, okS);
  return F;
}

const ALIASES = { 'query.inbox.list|pl-gate-too-large': 'crew/inbox.too-large.json', 'query.approval.get:apr-pl-01|pl-lease-withheld': 'crew/approvals.withheld-field.json' };

/** Split a scenario's frames into the frames that get a file of their own (aliases) and the rest. */
function splitAliases(d) {
  const own = {}, aliased = {};
  for (const [name, frame] of Object.entries(d.frames)) {
    const alias = ALIASES[`${name}|${d.id}`];
    if (alias) aliased[alias] = { [name]: frame };
    else own[name] = frame;
  }
  return { own, aliased };
}

/** One file per scenario (frames are not shared, so each snapshot_seq is the scenario's own point in the sequence). */
export function buildCrew(scenarios) {
  for (const d of defs) d.frames = frames(d);
  for (const d of defs) {
    const { own, aliased } = splitAliases(d);
    const map = {};
    for (const [alias, one] of Object.entries(aliased)) {
      putFile(alias, { scenario: d.id, origin: 'm3.6-new', now: d.now, frames: one });
      for (const name of Object.keys(one)) map[name] = alias;
    }
    const rel = `crew/${d.id}.json`;
    putFile(rel, { scenario: d.id, origin: 'm3.6-new', now: d.now, frames: own });
    for (const name of Object.keys(own)) map[name] = rel;
    scenarios.push({ id: d.id, world: 'crew', origin: 'm3.6-new', wave: d.wave, now: d.now, seq: d.seq, parent: d.parent, feeds: d.feeds, ...(d.variant_of ? { variant_of: d.variant_of } : {}), ...(d.pending ? { pending: d.pending } : {}), ...(d.as_of ? { as_of: d.as_of } : {}), frames: map });
  }
}
