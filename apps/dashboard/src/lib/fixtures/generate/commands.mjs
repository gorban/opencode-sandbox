// Command pairs (request + response) for resolve, decision, decide, start and resume (fixtures.md).
import { createHash } from 'node:crypto';
import { CANARY_TOKEN, CONTRACT, MINOR, SESSION, ok, err, putFile, t } from './lib.mjs';
import { defs } from './crew.mjs';
import * as P from './crew-parts.mjs';

const keyFor = (name) => createHash('sha256').update(`idem/${name}`).digest().toString('base64url').slice(0, 43);
const scn = (id) => defs.find((d) => d.id === id);
const frameOf = (scenario, name) => scn(scenario).frames[name];
const leaf = (scenario, id = 'hi-pl-01') => frameOf(scenario, `query.inbox.get:${id}`).data;
const card = (scenario, id) => frameOf(scenario, `query.approval.get:${id}`).data;
// A digest that is wrong on purpose: not the placeholder prefix (16 zeros), so the sentinel sweep stays clean.
export const WRONG_DIGEST = 'f'.repeat(64);
const TIER_A_PENDING = ['dp-47-payload-change', 'dp-50-controller-decide'];
const PENDING_COLS = 'prdn-item-authority-columns';

function request(op, name, { params, binding, command = true }) {
  const r = { kind: 'request', contract: CONTRACT, minor: MINOR, id: CANARY_TOKEN, op, session: SESSION(1), params };
  if (command) { r.idempotency_key = keyFor(name); r.binding = binding; }
  return r;
}
const okAt = (scenario, data) => ok(data, { seq: scn(scenario).seq + 1 });
const bindNormal = (it, o = {}) => ({
  gate_kind: 'code_review', pin_state: 'normal', item_id: it.item_id, displayed_item_revision: it.item_revision, displayed_content_digest: it.content_digest, expected_lane_seq: it.expected_lane_seq,
  expected_repo_id: it.expected_repo_id, expected_base_commit_sha: it.expected_base_commit_sha, expected_commit_sha: it.expected_commit_sha, expected_tree_oid: it.expected_tree_oid,
  expected_artifact_digest: it.expected_artifact_digest, review_pin_v2_sha256: it.review_pin_v2_sha256, ...o
});
const bindAnomaly = (it) => ({ gate_kind: 'code_review', pin_state: 'anomaly', item_id: it.item_id, displayed_item_revision: it.item_revision, displayed_content_digest: it.content_digest });
const bindDecision = (it) => ({ gate_kind: 'decision', item_id: it.item_id, displayed_item_revision: it.item_revision, displayed_content_digest: it.content_digest, expected_lane_seq: it.expected_lane_seq });
let receipts = 0;
const nextReceipt = () => {
  receipts += 1;
  return `rcpt-pl-${String(receipts).padStart(2, '0')}`;
};
// The schema's inbox_resolve_data is {receipt_id, invalidates}: the design's verified revision, digest and sha are not on the wire (listed in the report).
const resolveOk = (scenario, it) => okAt(scenario, {
  receipt_id: nextReceipt(),
  invalidates: [{ topic: 'human_inbox', key: it.item_id }, ...(it.workflow_run_id ? [{ topic: 'workflow_run', key: it.workflow_run_id }] : []), { topic: 'header' }]
});
// a replay returns the stored result with replayed true in data (S2: optional, const true, absent on a first answer)
const replayed = (f) => ({ ...f, data: { ...f.data, replayed: true } });

export function resolvePairs() {
  const open = leaf('pl-gate-open'), spooled = leaf('pl-gate-evidence-spooled'), big = leaf('pl-gate-too-large'), big17 = leaf('pl-gate-too-large-17');
  const anom = leaf('pl-gate-pin-anomaly'), bad = leaf('pl-gate-pin-anomaly-badid'), norun = leaf('pl-gate-pin-anomaly-norun'), noplan = leaf('pl-gate-pin-anomaly-noplan');
  const paused = leaf('pl-gate-run-paused'), tc = leaf('pl-gate-target-changed');
  const dec = leaf('pl-decision-open', 'hi-pl-03');
  const out = [];
  const add = (name, scenario, action, bind, response, o = {}) => {
    const pending = [...(o.pending ?? []), ...(scenario.startsWith('pl-decision') ? ['design-fixture-workflow-id'] : [])];
    out.push({
      name, scenario, ...(pending.length ? { pending } : {}), ...(o.expect ? { host_expect: o.expect } : {}), ...(o.note ? { note: o.note } : {}), ...(o.invalid ? { request_invalid: o.invalid } : {}),
      request: request('command.inbox.resolve', name, { params: { action_id: action }, binding: bind }), response
    });
  };
  const ZERO = ['zero receipt', 'zero awakeable consumed', 'zero projection event', 'no row mutated'];
  add('resolve.ok', 'pl-gate-open', 'approve', bindNormal(open), resolveOk('pl-gate-open', open), { expect: ['receipt with verified revision, digest and commit sha (host-side; not on the wire)'] });
  add('resolve.STALE_ITEM_REVISION', 'pl-gate-revised', 'approve', bindNormal(open), err('STALE_ITEM_REVISION'), { note: 'displayed revision 1 against the revised item (live revision 2)', expect: ZERO });
  add('resolve.INVALID_ACTION_FOR_REVISION', 'pl-gate-open', 'snooze_30m', bindNormal(open), err('INVALID_ACTION_FOR_REVISION'), { note: 'action_id not in the displayed revision', expect: ZERO });
  add('resolve.STEP_SUPERSEDED', 'pl-gate-open', 'approve', bindNormal(open, { expected_lane_seq: 2 }), err('STEP_SUPERSEDED'), { note: 'expected_lane_seq behind the lane', expect: ZERO });
  add('resolve.AWAKEABLE_EXPIRED', 'pl-gate-open', 'approve', bindNormal(open), err('AWAKEABLE_EXPIRED'), { note: 'awakeable past expires_at (host-side setup)', expect: ZERO });
  add('resolve.TARGET_CHANGED', 'pl-gate-target-changed', 'approve', bindNormal(tc), err('TARGET_CHANGED'), { note: 'C1 pins against live C2', expect: ZERO });
  add('resolve.TARGET_CHANGED.spool', 'pl-gate-open', 'approve', bindNormal(open), err('TARGET_CHANGED'), { note: 'a staged spool with one byte changed after step 3 (host-side setup)', expect: ZERO });
  add('resolve.EVIDENCE_NOT_VIEWED', 'pl-gate-evidence-spooled', 'approve', bindNormal(spooled), err('EVIDENCE_NOT_VIEWED'), { note: 'approve before every page was fetched', expect: ZERO });
  add('resolve.evidence-viewed.ok', 'pl-gate-evidence-spooled', 'approve', bindNormal(spooled), resolveOk('pl-gate-evidence-spooled', spooled), { note: 'after pages 1 to 3 were fetched by this session' });
  add('resolve.CONTENT_TOO_LARGE_NO_APPROVE', 'pl-gate-too-large', 'approve', bindNormal(big), err('CONTENT_TOO_LARGE_NO_APPROVE'), { note: 'the approving action id the item does not offer', expect: ['no ledger write', ...ZERO] });
  add('resolve.CONTENT_TOO_LARGE_NO_APPROVE.17', 'pl-gate-too-large-17', 'approve', bindNormal(big17), err('CONTENT_TOO_LARGE_NO_APPROVE'), { expect: ZERO });
  add('resolve.RUN_PAUSED', 'pl-gate-run-paused', 'approve', bindNormal(paused), err('RUN_PAUSED'), { expect: ['awakeable unconsumed', 'zero receipt'] });
  add('reject.ok', 'pl-gate-open', 'reject', bindNormal(open), resolveOk('pl-gate-open', open), { note: 'no page fetched; reject needs no evidence coverage' });
  add('reject.too-large.ok', 'pl-gate-too-large', 'reject', bindNormal(big), resolveOk('pl-gate-too-large', big));
  add('reject.pin-anomaly.ok', 'pl-gate-pin-anomaly', 'reject', bindAnomaly(anom), resolveOk('pl-gate-pin-anomaly', anom), { pending: [PENDING_COLS], expect: ['receipt carries the live row pin values as observed_* and pin_anomaly true (host-side)', 'settled atomically via consume_gate_in_tx', 'run status cancelled'] });
  add('reject.pin-anomaly-badid.ok', 'pl-gate-pin-anomaly-badid', 'reject', bindAnomaly(bad), resolveOk('pl-gate-pin-anomaly-badid', bad), { pending: [PENDING_COLS], expect: ['the bad repo_id appears only as an observed_* row value, in no frame'] });
  add('reject.actions-tampered.ok', 'pl-gate-pin-anomaly', 'reject', bindAnomaly(anom), resolveOk('pl-gate-pin-anomaly', anom), { pending: [PENDING_COLS], note: 'actions_json-only tamper of pl-gate-open; reject from the pinned plan snapshot', expect: ['no action displayed from actions_json'] });
  add('resolve.actions-tampered.normal-tag', 'pl-gate-open', 'reject', bindNormal(open), err('TARGET_CHANGED'), { pending: [PENDING_COLS], note: 'normal-tagged click after an actions_json-only tamper; an anomaly-tagged mark_reviewed or request_changes is INVALID_ACTION_FOR_REVISION', expect: ZERO });
  for (const [suffix, it, scenario] of [['', anom, 'pl-gate-pin-anomaly'], ['.norun', norun, 'pl-gate-pin-anomaly-norun']]) {
    add(`resolve.pin-anomaly.approve${suffix}`, scenario, 'approve', bindAnomaly(it), err('INVALID_ACTION_FOR_REVISION'), { pending: [PENDING_COLS], expect: ['no workflow_runs column read outside pin_state', 'zero actions_json reads after pin_state', ...ZERO] });
    add(`resolve.pin-anomaly.choose-option${suffix}`, scenario, 'opt-1', bindAnomaly(it), err('INVALID_ACTION_FOR_REVISION'), { pending: [PENDING_COLS], expect: ZERO });
    add(`resolve.pin-anomaly.request-changes${suffix}`, scenario, 'request_changes', bindAnomaly(it), err('INVALID_ACTION_FOR_REVISION'), { pending: [PENDING_COLS], expect: ZERO });
  }
  for (const [code, why] of [['UNAUTHORIZED', 'awakeable missing (6.7 row 1)'], ['STEP_SUPERSEDED', 'awakeable consumed or invalidated (row 2)'], ['AWAKEABLE_EXPIRED', 'awakeable expired (row 3)']]) {
    add(`resolve.pin-anomaly.lane-moved.${code}`, 'pl-gate-pin-anomaly', 'reject', bindAnomaly(anom), err(code), { pending: [PENDING_COLS], note: why, expect: ['zero mutation', 'nothing consumed'] });
  }
  add('resolve.pin-anomaly.origin-mismatch', 'pl-gate-pin-anomaly', 'reject', bindAnomaly(anom), err('UNAUTHORIZED'), { pending: [PENDING_COLS], note: 'awakeable_ref swapped to another run live awakeable', expect: ['both items, both awakeables and both runs byte-identical'] });
  add('resolve.awakeable.host-internal', 'pl-gate-open', 'approve', bindNormal(open), err('UNAUTHORIZED'), { note: 'allowed_resolver_role HOST_INTERNAL; also reject', expect: ['zero step 3', ...ZERO] });
  add('resolve.awakeable.missing', 'pl-gate-open', 'approve', bindNormal(open), err('UNAUTHORIZED'), { note: 'no matching awakeable row; also reject', expect: ['zero step 3', ...ZERO] });
  add('resolve.normal.order-before-paused', 'pl-gate-run-paused', 'approve', bindNormal(paused), err('UNAUTHORIZED'), { pending: [PENDING_COLS], note: 'an earlier ruling 6.7 refusal wins over RUN_PAUSED (UNAUTHORIZED, STEP_SUPERSEDED or AWAKEABLE_EXPIRED)', expect: ['zero spool hash', 'zero safe_run', 'zero row mutation'] });
  add('resolve.audience-role.mismatch', 'pl-gate-open', 'approve', bindNormal(open), err('UNAUTHORIZED'), { pending: [PENDING_COLS], expect: ['zero step 3', ...ZERO] });
  add('resolve.gate-kind.downgrade.a', 'pl-gate-open', 'approve', bindDecision(open), err('UNAUTHORIZED'), { pending: [PENDING_COLS], note: '(a) gate_kind rewritten to decision while pin columns stay non-NULL: unprojectable, UNAUTHORIZED at shape match', expect: ZERO });
  add('resolve.gate-kind.downgrade.b', 'pl-gate-open', 'approve', bindDecision(open), err('TARGET_CHANGED'), { pending: [PENDING_COLS], note: '(b) all seven pin columns cleared: TARGET_CHANGED at apply by the 6.8 plan-derived gate_kind check', expect: ZERO });
  add('resolve.pin-anomaly.norun', 'pl-gate-pin-anomaly-norun', 'reject', bindAnomaly(norun), err('STEP_SUPERSEDED'), { pending: [PENDING_COLS], expect: ['atomic rollback', 'zero row mutation'] });
  add('resolve.pin-anomaly.noplan.a', 'pl-gate-pin-anomaly-noplan', 'reject', bindAnomaly(noplan), err('INTERNAL'), { pending: [PENDING_COLS], note: '(a) snapshot fails require_snapshot_integrity', expect: ['atomic rollback', 'zero row mutation'] });
  add('resolve.pin-anomaly.noplan.b', 'pl-gate-pin-anomaly-noplan', 'reject', bindAnomaly(noplan), err('INVALID_ACTION_FOR_REVISION'), { pending: [PENDING_COLS], note: '(b) a pre-6.6 plan loads without declaring reject', expect: ['atomic rollback', 'zero row mutation'] });
  const nine = { ...bindAnomaly(anom), ...Object.fromEntries(['expected_repo_id', 'expected_base_commit_sha', 'expected_commit_sha', 'expected_tree_oid', 'expected_artifact_digest', 'review_pin_v2_sha256'].map((k) => [k, open[k]])) };
  add('resolve.pin-anomaly.nine-pin-frame', 'pl-gate-pin-anomaly', 'reject', nine, err('FRAME_INVALID'), { invalid: { error: 'FRAME_INVALID', path: '/binding/expected_repo_id', keyword: 'additionalProperties' }, expect: ['zero receipt'] });
  for (const [suffix, it, scenario] of [['', anom, 'pl-gate-pin-anomaly'], ['.norun', norun, 'pl-gate-pin-anomaly-norun'], ['.badid', bad, 'pl-gate-pin-anomaly-badid'], ['.noplan', noplan, 'pl-gate-pin-anomaly-noplan']]) {
    const forged = bindNormal(open, { item_id: it.item_id, displayed_item_revision: it.item_revision, displayed_content_digest: it.content_digest });
    add(`resolve.pin-anomaly.tag-mismatch${suffix}`, scenario, 'reject', forged, err('TARGET_CHANGED'), { pending: [PENDING_COLS], note: 'a frame tagged normal with the six pins against an anomaly row', expect: ZERO });
  }
  add('resolve.shape.decision-frame', 'pl-gate-open', 'reject', bindDecision(open), err('TARGET_CHANGED'), { pending: [PENDING_COLS], note: 'a decision-shaped frame against code_review rows (also pl-gate-pin-anomaly, -norun, pl-gate-run-paused); and a code_review normal frame against pl-decision-open', expect: ['no pause test', ...ZERO] });
  for (const [suffix, action, scenario, it] of [['', 'reject', 'pl-decision-open', dec], ['.mark-reviewed', 'approve', 'pl-decision-open', dec], ['.revised', 'reject', 'pl-decision-revised', leaf('pl-decision-revised', 'hi-pl-03')], ['.reject-variant', 'reject', 'pl-decision-open-reject', leaf('pl-decision-open-reject', 'hi-pl-03')]]) {
    add(`resolve.shape.anomaly-tag-on-decision${suffix}`, scenario, action, bindAnomaly(it), err('TARGET_CHANGED'), { pending: [PENDING_COLS], note: 'an anomaly-tagged frame against a decision row', expect: ZERO });
  }
  add('resolve.shape.missing-item', 'pl-gate-open', 'reject', bindNormal(open, { item_id: 'hi-pl-99' }), err('UNAUTHORIZED'), { note: 'the same code whether or not the item exists (also a decision-shaped frame, an anomaly-tagged frame, and a deleted item)', expect: ['zero workflow_runs reads', 'zero actions_json reads', ...ZERO] });
  add('resolve.shape.o-operator-only', 'pl-gate-open', 'reject', bindNormal(open), err('UNAUTHORIZED'), { pending: [PENDING_COLS], note: 'sent by the -o principal (a transport fact, not a frame field)', expect: ['principal-level refusal before any review_items read'] });
  add('resolve.shape.tag-forged', 'pl-gate-open', 'reject', bindAnomaly(open), err('TARGET_CHANGED'), { pending: [PENDING_COLS], note: 'a normal row, reject then mark_reviewed, each tagged anomaly with the revision and digest', expect: ZERO });
  add('decision.ok', 'pl-decision-open', 'opt-2', bindDecision(dec), resolveOk('pl-decision-open', dec), { pending: [PENDING_COLS] });
  add('decision.STALE_ITEM_REVISION', 'pl-decision-revised', 'opt-2', bindDecision(dec), err('STALE_ITEM_REVISION'), { pending: [PENDING_COLS], note: 'revision 1 displayed against revised hi-pl-03', expect: ZERO });
  out.push({
    name: 'resolve.CONTENT_TOO_LARGE_NO_APPROVE.artifact', scenario: 'pl-gate-too-large', note: 'inbox.artifact on the same item', host_expect: ['no ledger write'],
    request: request('query.inbox.artifact', 'artifact-too-large', { params: { item_id: big.item_id, item_revision: big.item_revision, blob_sha256: big.evidence_artifact.blob_sha256 }, command: false }), response: err('CONTENT_TOO_LARGE_NO_APPROVE')
  });
  return out;
}

export function decidePairs() {
  const lease = card('pl-lease-pending', 'apr-pl-01');
  const bind = (c, o = {}) => ({ request_id: c.request_id, revision: c.revision, digest: c.digest, ...o });
  const mk = (name, decision, response, o = {}) => ({ name, scenario: 'pl-lease-pending', pending: TIER_A_PENDING, ...(o.note ? { note: o.note } : {}), request: request('command.approval.decide', name, { params: { decision }, binding: bind(lease, o.bind) }), response });
  const res = (status, n) => okAt('pl-lease-pending', { status, receipt_id: `rcpt-ap-${n}`, invalidates: [{ topic: 'approvals', key: 'apr-pl-01' }, { topic: 'header' }] });
  return [
    mk('approval.decide.ok', 'approve', res('approved', '01')),
    mk('approval.decide.deny', 'reject', res('rejected', '02'), { note: 'the wire value is reject (oc_controller.Decision); Deny is the button text' }),
    mk('approval.decide.STALE_APPROVAL_REVISION', 'approve', err('STALE_APPROVAL_REVISION'), { bind: { revision: 2 }, note: 'revision moved after display' }),
    mk('approval.decide.DIGEST_MISMATCH', 'approve', err('DIGEST_MISMATCH'), { bind: { digest: WRONG_DIGEST }, note: 'digest differs from live (an intentionally wrong digest, not a placeholder)' }),
    mk('approval.decide.expired', 'approve', res('expired', '03'), { note: 'EXPIRED is a status, not an error' })
  ];
}

const inputsOf = (o = {}) => ({ ...P.LEASE_INPUTS_RAW, ...o });
export function startPairs() {
  const planDigest = frameOf('pl-lease-pending', `query.workflow.definition:${P.WF}`).data.workflow_plan_digest;
  const startReq = (name, inputs, extra = {}) => request('command.workflow.start', name, { params: { workflow_id: P.WF, inputs }, binding: { workflow_plan_digest: extra.plan ?? planDigest } });
  const out = [];
  const add = (name, scenario, inputs, response, o = {}) => out.push({
    name, scenario, ...(o.pending === false ? {} : { pending: TIER_A_PENDING }), ...(o.note ? { note: o.note } : {}), ...(o.expand ? { expand: o.expand } : {}), ...(o.expect ? { host_expect: o.expect } : {}),
    ...(o.invalid ? { request_invalid: o.invalid } : {}), request: startReq(name, inputs, o), response
  });
  const okStart = (id, scenario) => okAt(scenario, { request_id: id, workflow_plan_digest: planDigest, invalidates: [{ topic: 'approvals', key: id }] });
  const bad = (field, reason) => err('START_INPUTS_INVALID', { field, reason });
  const NOTHING = ['nothing stored', 'no dashboard_ops row', 'no workflow_runs row'];
  const ADM = { pending: false, expect: NOTHING };
  add('start.ok', 'pl-idle', inputsOf(), okStart('apr-pl-01', 'pl-idle'), { note: 'yields pl-lease-pending' });
  add('start.replay-same-key', 'pl-lease-pending', inputsOf(), replayed(okStart('apr-pl-01', 'pl-lease-pending')), { note: 'same key, same body: the stored result with replayed true in data' });
  add('start.start-again', 'pl-lease-pending', inputsOf(), err('START_ALREADY_PENDING'), { note: 'same fields, new key' });
  add('start.other-name', 'pl-lease-pending', inputsOf({ instance_name: 'crew-ship-02' }), okStart('apr-pl-07', 'pl-lease-pending'), { note: 'a second card with another digest' });
  add('start.same-name-other-brief', 'pl-lease-pending', inputsOf({ task_brief_md: `${P.TASK_BRIEF}!` }), err('START_ALREADY_PENDING'), { note: 'one byte different brief, same instance_name' });
  add('start.same-name-after-decided', 'pl-ship-running', inputsOf({ task_brief_md: `${P.TASK_BRIEF}!` }), okStart('apr-pl-08', 'pl-ship-running'), { note: 'after apr-pl-01 is decided or expired' });
  const v = inputsOf();
  const missing = Object.fromEntries(Object.entries(v).filter(([key]) => key !== 'task_title'));
  add('start.sixth-field', 'pl-idle', { ...v, extra_field: 'x' }, err('FRAME_INVALID'), { ...ADM, invalid: { error: 'FRAME_INVALID', path: '/params/inputs/extra_field', keyword: 'additionalProperties' } });
  add('start.missing-field', 'pl-idle', missing, err('FRAME_INVALID'), { ...ADM, invalid: { error: 'FRAME_INVALID', path: '/params/inputs/task_title', keyword: 'required' } });
  add('start.over-maxlength', 'pl-idle', inputsOf({ instance_name: 'a'.repeat(64) }), err('FRAME_INVALID'), { ...ADM, note: 'a value over maxLength (63): a broken form', invalid: { error: 'FRAME_INVALID', path: '/params/inputs/instance_name', keyword: 'maxLength' } });
  add('start.bidi-title', 'pl-idle', inputsOf({ task_title: 'Ship \u202egate' }), bad('task_title', 'forbidden_char'), ADM);
  add('start.cr-brief', 'pl-idle', inputsOf({ task_brief_md: 'line one\rline two' }), bad('task_brief_md', 'forbidden_char'), ADM);
  add('start.nbsp-title', 'pl-idle', inputsOf({ task_title: '\u00a0'.repeat(5) }), bad('task_title', 'blank'), ADM);
  add('start.brief-too-long', 'pl-idle', inputsOf({ task_brief_md: '\u20ac'.repeat(2731) }), bad('task_brief_md', 'too_long'), { ...ADM, note: '8,193 bytes in 2,731 three-byte characters (under maxLength in code points)' });
  add('start.title-too-long', 'pl-idle', inputsOf({ task_title: '\u00e9'.repeat(101) }), bad('task_title', 'too_long'), { ...ADM, note: '202 bytes in 101 two-byte characters' });
  add('start.bad-name', 'pl-idle', inputsOf({ instance_name: 'a_b' }), bad('instance_name', 'pattern'), ADM);
  add('start.bad-repo', 'pl-idle', inputsOf({ repo_id: 'a/b' }), bad('repo_id', 'pattern'), ADM);
  add('start.bad-commit', 'pl-idle', inputsOf({ base_commit_sha: 'a'.repeat(39) }), bad('base_commit_sha', 'pattern'), ADM);
  add('start.frame-too-large', 'pl-idle', inputsOf(), err('FRAME_TOO_LARGE'), { ...ADM, expand: { frame_bytes: 20481, pad: 'whitespace outside strings' } });
  add('start.name-in-use', 'pl-ship-running', inputsOf({ task_title: 'Another title' }), err('START_ALREADY_PENDING'), { note: 'an active run holds the name' });
  add('start.stale-plan', 'pl-idle', inputsOf(), err('DIGEST_MISMATCH'), { plan: WRONG_DIGEST, note: 'other workflow_plan_digest (an intentionally wrong digest)' });
  add('start.at-capacity', 'pl-idle', inputsOf(), err('CAPACITY_EXCEEDED'), { note: '16 active runs (host-side setup)' });
  return out;
}

export function resumePairs() {
  const c2 = card('pl-restart-paused', 'apr-pl-02');
  const bind = (c) => ({ request_id: c.request_id, revision: c.revision, digest: c.digest });
  const mk = (name, scenario, c, response, o = {}) => ({
    name, scenario, pending: [...TIER_A_PENDING, 'prdn-resume-reachable-effects', 'prdn-resume-fence-walk', ...(o.pending ?? [])], ...(o.note ? { note: o.note } : {}), ...(o.faults ? { fault_transport: o.faults } : {}),
    request: request('command.approval.decide', name, { params: { decision: 'approve' }, binding: bind(c) }), response
  });
  const okRes = (scenario) => okAt(scenario, { status: 'approved', receipt_id: 'rcpt-rs-01', invalidates: [{ topic: 'approvals', key: 'apr-pl-02' }, { topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'workflow_run', key: 'run-pl-05' }, { topic: 'header' }] });
  return [
    mk('resume.approve.ok', 'pl-restart-recovered', c2, okRes('pl-restart-recovered'), { note: 'resumes exactly the displayed set; one-use' }),
    mk('resume.replay-same-key', 'pl-resumed', c2, replayed(okRes('pl-resumed')), { note: 'the stored result with replayed true in data' }),
    mk('resume.unsettled', 'pl-restart-recovered', c2, err('OPERATION_UNSETTLED', { retry_after_ms: 1000 }), { faults: 'first reply OPERATION_UNSETTLED with retry_after_ms; a same-key retry is the replayed success', note: 'one success shown once; no second key' }),
    mk('resume.second-key', 'pl-resumed', c2, err('APPROVAL_NOT_PENDING'), { note: 'same binding, new idempotency key' }),
    mk('resume.stale-incarnation', 'pl-restart-twice', c2, err('CARD_SUPERSEDED'), { note: 'the apr-pl-02 binding in pl-restart-twice; generations 7 and 8 stay unused; checks the daemon_incarnation fence' }),
    mk('resume.changed', 'pl-restart-changed', c2, err('CARD_SUPERSEDED'), { note: 'run-pl-05 paused by the operator after display; nothing resumed' }),
    mk('resume.held-apart-changed', 'pl-restart-paused', c2, err('CARD_SUPERSEDED'), { pending: ['prdn-held-apart-reread'], note: 'a held-apart run state_version moves after display; skipped until PRD N re-read lands' }),
    mk('resume.degraded', 'pl-restart-degraded', card('pl-restart-degraded', 'apr-pl-02'), err('STORE_DEGRADED'), { note: '.coord_degraded is set: every command is refused before a row is written' })
  ];
}

export function buildCommands() {
  const groups = { 'commands/resolve.pairs.json': resolvePairs(), 'commands/decide.pairs.json': decidePairs(), 'commands/start.pairs.json': startPairs(), 'commands/resume.pairs.json': resumePairs() };
  for (const [rel, pairs] of Object.entries(groups)) putFile(rel, { scenario: 'command-pairs', origin: 'm3.6-new', now: t('15:30'), extra: { pairs } });
  return groups;
}
