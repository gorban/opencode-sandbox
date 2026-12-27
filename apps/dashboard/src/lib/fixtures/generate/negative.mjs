// negative/: one defect per file, with {error, path, stage} and the repair that removes exactly that defect (3.3, 3.6).
import { putFile, ok, err, authored, T0_MS, CANARY_TOKEN, CONTRACT, MINOR, gapPatches } from './lib.mjs';
import { applyPatch } from '../patch.ts';
import { defs } from './crew.mjs';
import { hostileFrames } from './hostile.mjs';
import { miniTree } from './mini.mjs';
import { designTree, designThread, designApprovals, designSurfaces } from './design.mjs';
import { describeFrame, E1, streamCursor } from './common.mjs';

const clone = (v) => structuredClone(v);
const DEL = Symbol('delete');
/** A schema-valid copy of a frame: the frame with its recorded gap patches applied. */
const valid = (frame) => applyPatch(frame, gapPatches(frame)).value;
const frameOf = (scenario, name) => valid(defs.find((d) => d.id === scenario).frames[name]);

function pointerParts(path) { return path.split('/').slice(1).map((x) => x.replaceAll('~1', '/').replaceAll('~0', '~')); }
function walk(frame, path) {
  const parts = pointerParts(path);
  let o = frame;
  for (const p of parts.slice(0, -1)) o = o[p];
  return [o, parts.at(-1)];
}

const out = [];
/** The one op that puts the original back: delete what was added, set what was deleted, relabel what was changed. */
function repairFor({ had, deleted, path, original }) {
  if (!had) return [{ op: 'delete', path }];
  return [{ op: deleted ? 'set' : 'relabel', path, value: original }];
}

/**
 * `mutation` is one change at `path`: DEL deletes the member, any other value sets it. The recorded repair puts the
 * original back, so the repaired frame is the valid base.
 */
function neg(name, op, base, path, mutation, spec, repairOverride) {
  const frame = clone(base);
  const [parent, key] = walk(frame, path);
  const had = Object.hasOwn(parent, key);
  const original = parent[key];
  if (mutation === DEL) delete parent[key];
  else Object.defineProperty(parent, key, { value: mutation, enumerable: true, writable: true, configurable: true });
  const repair = repairOverride ?? repairFor({ had, deleted: mutation === DEL, path, original });
  out.push({ name, op, frame, repair, ...spec });
}
const schema = (error, path, why, extra = {}) => ({ error, path, why, stage: 'schema', ...extra });
const semantic = (error, path, why, extra = {}) => ({ error, path, why, stage: 'semantic', ...extra });

export function annotateSchemaKeywords(negatives, keywords) {
  for (const negative of negatives) {
    if (negative.stage !== 'schema') continue;
    const keyword = keywords[negative.name];
    if (!keyword) throw new Error(`schema negative ${negative.name} has no keyword`);
    if (Array.isArray(keyword)) {
      [negative.path, negative.keyword] = keyword;
    } else {
      negative.keyword = keyword;
    }
  }
}

export function buildNegatives() {
  const mini = ok(miniTree(), { seq: 20 });
  const gate = frameOf('pl-gate-open', 'query.inbox.get:hi-pl-01');
  const anom = frameOf('pl-gate-pin-anomaly', 'query.inbox.get:hi-pl-01');
  const closed = frameOf('pl-completed', 'query.inbox.get:hi-pl-01');
  const lease = frameOf('pl-lease-pending', 'query.approval.get:apr-pl-01');
  const dec = frameOf('pl-decision-open', 'query.inbox.get:hi-pl-03');
  const bigArt = frameOf('pl-gate-too-large', 'query.inbox.get:hi-pl-01');
  const spoolArt = frameOf('pl-gate-evidence-spooled', 'query.inbox.get:hi-pl-01');
  const header = designHeaderFrame();
  const dTree = valid(designTree());
  const dSurf = (n) => valid(designSurfaces()[`query.run.surfaces:wf-0192:${n}`]);
  const planCard = valid(designApprovals()['query.approval.get:apr-a91d']);

  // web-ui spike negatives H18 to H24
  neg('h18-id-with-space', 'query.workspace.tree', mini, '/data/projects/0/id', 'label with space', schema('FRAME_INVALID', '/data/projects/0/id', 'H18: an id with a space is not a HostId'));
  neg('h19-duplicate-project-id', 'query.workspace.tree', mini, '/data/projects/1/id', 'synthetic-project-1', semantic('FRAME_INVALID', '/data/projects/1/id', 'H19: duplicate project id (a uniqueness rule, which the schema subset has no keyword for)'));
  neg('h20-own-key-constructor', 'query.workspace.tree', mini, '/data/projects/0/constructor', 1, schema('FRAME_INVALID', '/data/projects/0/constructor', 'H20: an unknown own key `constructor` (closed object)'));
  neg('h20-own-key-proto', 'query.workspace.tree', mini, '/data/projects/0/__proto__', 1, schema('FRAME_INVALID', '/data/projects/0/__proto__', 'H20: an own key `__proto__` (closed object; also a parse-profile case)'));
  neg('h21-status-self-reported', 'query.workspace.tree', mini, '/data/projects/0/sandboxes/0/status', 'self-reported', schema('FRAME_INVALID', '/data/projects/0/sandboxes/0/status', 'H21: status outside the enum'));
  neg('h22-projects-33kib-string', 'query.workspace.tree', mini, '/data/projects', 'x', schema('FRAME_INVALID', '/data/projects', 'H22: projects is a 33 KiB string (type and size)', { expand: { path: '/data/projects', unit: 'x', count: 33792 } }));
  const sbx = mini.data.projects[0].sandboxes[0];
  neg('h23-seven-sandboxes', 'query.workspace.tree', mini, '/data/projects/0/sandboxes', [0, 1, 2, 3, 4, 5, 6].map((i) => ({ ...clone(sbx), id: `synthetic-sandbox-${i + 10}`, addr: `synthetic-sandbox-${i + 10}`, incarnation_id: `inc-s-${i + 10}` })), schema('FRAME_INVALID', '/data/projects/0/sandboxes', 'H23: more sandboxes in one project than the schema bound of 6 (the spike bound was 16 in total)'), [{ op: 'truncate', path: '/data/projects/0/sandboxes', max: 6 }]);
  neg('h24-contract-mismatch', 'query.workspace.tree', mini, '/contract', 'oc.dashboard@2', schema('CONTRACT_MISMATCH', '/contract', 'H24: the spike `version: unknown` becomes contract oc.dashboard@2'));
  // envelope, error and number rules
  neg('envelope-extra-key', 'query.workspace.tree', mini, '/extra', 1, schema('FRAME_INVALID', '/extra', 'a closed envelope'));
  neg('envelope-error-code-client-state', 'query.workspace.tree', err('UNAUTHORIZED'), '/error/code', 'OUTCOME_UNKNOWN', schema('FRAME_INVALID', '/error/code', 'a client state is never a wire code (1.6)'));
  const si = err('START_INPUTS_INVALID', { field: 'task_title', reason: 'blank' });
  neg('envelope-start-inputs-without-field', 'command.workflow.start', si, '/error/field', DEL, semantic('FRAME_INVALID', '/error', 'START_INPUTS_INVALID needs field and reason (a semantic rule: the schema has no branch for it, L12)'));
  neg('envelope-field-on-other-code', 'command.workflow.start', err('FRAME_INVALID'), '/error/field', 'task_title', semantic('FRAME_INVALID', '/error/field', 'field and reason only with START_INPUTS_INVALID (a semantic rule)'));
  neg('number-float', 'query.workspace.header', header, '/data/health_ribbon/0/percent', 88.5, schema('FRAME_INVALID', '/data/health_ribbon/0/percent', 'no floats (parse profile)'));
  neg('number-unsafe-integer', 'query.workspace.header', header, '/data/health_ribbon/0/percent', 9007199254740992, schema('FRAME_INVALID', '/data/health_ribbon/0/percent', 'integers inside plus or minus 2^53 - 1'));
  // Authored and Withheld
  neg('authored-source-peer', 'query.workspace.tree', dTree, '/data/projects/0/label/source', 'peer', schema('FRAME_INVALID', '/data/projects/0/label/source', 'source has no peer value (4.1)'));
  neg('authored-truncated-missing', 'query.workspace.tree', dTree, '/data/projects/0/label/truncated', DEL, schema('FRAME_INVALID', '/data/projects/0/label', 'Authored needs truncated'));
  const withheld = frameOf('pl-lease-withheld', 'query.approval.get:apr-pl-01');
  neg('withheld-bad-reason', 'query.approval.get:apr-pl-01', withheld, '/data/kind_body/inputs/task_brief_md/reason_code', 'because', schema('FRAME_INVALID', '/data/kind_body/inputs/task_brief_md/reason_code', 'Withheld reason_code is a closed enum'));
  // structure (G12, G13, G15)
  neg('thread-badge-unknown', 'query.thread.events:feat-dashboard:t1', valid(designThread()), '/data/entries/0/badge', 'operator_verified', schema('FRAME_INVALID', '/data/entries/0/badge', 'G15: an unknown badge (closed enum)'));
  neg('thread-badge-fake-verified', 'query.thread.events:feat-dashboard:t1', valid(designThread()), '/data/entries/0/badge', 'Operator \u2714 verified', schema('FRAME_INVALID', '/data/entries/0/badge', 'G12: a badge of Operator + check mark + verified (closed enum)'));
  neg('surface-kind-outside-closed-eight', 'query.run.surfaces:wf-0192:1', dSurf(1), '/data/surface/kind', 'iframe', schema('FRAME_INVALID', '/data/surface/kind', 'G15: an oc-ui component outside the closed eight'));
  neg('surface-title-source-sandbox', 'query.run.surfaces:wf-0192:1', dSurf(1), '/data/surface/title/source', 'sandbox', schema('FRAME_INVALID', '/data/surface/title/source', 'G15: a source outside the position subset'));
  neg('surface-chip-kind-unknown', 'query.run.surfaces:wf-0192:8', dSurf(8), '/data/surface/chips/0/chip_kind', 'approve_controller_request', schema('FRAME_INVALID', '/data/surface/chips/0/chip_kind', 'G13: an unknown chip_kind'));
  neg('surface-chip-own-label', 'query.run.surfaces:wf-0192:8', dSurf(8), '/data/surface/chips/0/label', authored('Approve', 'orchestrator'), schema('FRAME_INVALID', '/data/surface/chips/0/label', 'G13: an overlay chip with its own label (the label comes from the client by chip_kind)'));
  neg('approval-scope-unknown-key', 'query.approval.get:apr-a91d', planCard, '/data/scope/extra_limit', 3, schema('FRAME_INVALID', '/data/scope/extra_limit', 'G15: an unknown approval scope key'));
  neg('approval-kind-unknown', 'query.approval.get:apr-a91d', planCard, '/data/kind', 'PaidFallbackGrant', schema('FRAME_INVALID', '/data/kind', 'a locked display text is never a wire code: the code is paid_fallback_grant'));
  const endpoint = clone(planCard);
  endpoint.data.kind_body.security_delta[0] = { code: 'remote_write_granted', server: 'mcp-docs', endpoint: 'https://example.invalid/mcp' };
  neg('hosturl-javascript-scheme', 'query.approval.get:apr-a91d', endpoint, '/data/kind_body/security_delta/0/endpoint', 'javascript:alert(1)', semantic('FRAME_INVALID', '/data/kind_body/security_delta/0/endpoint', 'G15: javascript: in a HostUrl (the canonical-URL rule is semantic, not a pattern)'));
  // restart, epoch, events
  const resume = frameOf('pl-restart-paused', 'query.approval.get:apr-pl-02');
  neg('epoch-not-hex-body', 'query.approval.get:apr-pl-02', resume, '/data/kind_body/daemon_incarnation', 'dmn-pl-02', schema('FRAME_INVALID', '/data/kind_body/daemon_incarnation', 'resume.epoch-not-hex: daemon_incarnation must be 64 lower-case hex'));
  neg('epoch-not-hex-describe', 'query.contract.describe', describeFrame({ seq: 1 }), '/data/epoch', 'dmn-pl-02', schema('FRAME_INVALID', '/data/epoch', 'DaemonEpoch shape'));
  const ev = (event, delivery, data, extra = {}) => ({ contract: CONTRACT, minor: MINOR, kind: 'event', event, delivery, epoch: E1, seq: 5, session: { read_session_id: CANARY_TOKEN, session_generation: 1 }, ...(delivery === 'control' ? {} : { cursor: streamCursor(E1, 5) }), data, ...extra });
  const inv = ev('invalidate', 'invalidate', { topics: [{ topic: 'header' }] });
  neg('event-epoch-not-hex', 'events', inv, '/epoch', 'dmn-pl-02', schema('FRAME_INVALID', '/epoch', 'an event epoch of the old dmn-pl-0N shape (a cursor that decodes to one gets stream.reset cursor_expired)'));
  neg('event-control-with-cursor', 'events', ev('stream.heartbeat', 'control', {}), '/cursor', streamCursor(E1, 5), schema('FRAME_INVALID', '/cursor', 'cursor appears on non-control events only'));
  neg('event-17-topics', 'events', inv, '/data/topics', Array.from({ length: 17 }, (_, i) => ({ topic: 'workflow_run', key: `run-pl-${String(i + 1).padStart(2, '0')}` })), schema('FRAME_INVALID', '/data/topics', 'at most 16 invalidate entries'), [{ op: 'truncate', path: '/data/topics', max: 16 }]);
  neg('event-topic-unknown', 'events', inv, '/data/topics/0/topic', 'diff', schema('FRAME_INVALID', '/data/topics/0/topic', 'the topic enum is closed'));
  // Tier B leaves (the tagged oneOf)
  const I = (n) => `/data/${n}`;
  neg('inbox-normal-pin-anomaly-true', 'query.inbox.get:hi-pl-01', gate, I('pin_anomaly'), true, schema('FRAME_INVALID', I('pin_anomaly'), 'normal: pin_anomaly is const false'));
  neg('inbox-normal-missing-pin', 'query.inbox.get:hi-pl-01', gate, I('expected_tree_oid'), DEL, schema('FRAME_INVALID', '/data', 'normal needs the six pins'));
  neg('inbox-anomaly-with-pin', 'query.inbox.get:hi-pl-01', anom, I('expected_commit_sha'), 'a'.repeat(40), schema('FRAME_INVALID', I('expected_commit_sha'), 'anomaly: one pin present is invalid'));
  neg('inbox-anomaly-approving-action', 'query.inbox.get:hi-pl-01', anom, I('actions/0'), { kind: 'mark_reviewed', action_id: 'approve', label: null }, schema('FRAME_INVALID', I('actions/0'), 'anomaly: no approving action'));
  neg('inbox-anomaly-reason-unknown', 'query.inbox.get:hi-pl-01', anom, I('anomaly_reason'), 'because', schema('FRAME_INVALID', I('anomaly_reason'), 'anomaly_reason is a closed list'));
  neg('inbox-closed-pin-verified', 'query.inbox.get:hi-pl-01', closed, I('pin_verified'), true, schema('FRAME_INVALID', I('pin_verified'), 'closed: never certified pin_verified true'));
  neg('inbox-closed-with-actions', 'query.inbox.get:hi-pl-01', closed, I('actions/0'), { kind: 'reject', action_id: 'reject', label: null }, schema('FRAME_INVALID', I('actions'), 'closed: actions is const []'), [{ op: 'truncate', path: '/data/actions', max: 0 }]);
  neg('inbox-pin-state-missing', 'query.inbox.get:hi-pl-01', gate, I('pin_state'), DEL, schema('FRAME_INVALID', '/data', 'the tag is required (L12)'));
  neg('inbox-gate-kind-unknown', 'query.inbox.get:hi-pl-01', gate, I('gate_kind'), 'approval', schema('FRAME_INVALID', I('gate_kind'), 'gate_kind is a closed enum'));
  neg('inbox-status-auto-resolved', 'query.inbox.get:hi-pl-01', closed, I('status'), 'auto_resolved', schema('FRAME_INVALID', I('status'), 'auto_resolved is projected as resolved (DP-38)'));
  neg('inbox-status-open', 'query.inbox.get:hi-pl-01', gate, I('status'), 'open', schema('FRAME_INVALID', I('status'), 'prd_n3 open is pending on the wire (DP-38)'));
  neg('inbox-decision-with-pins', 'query.inbox.get:hi-pl-03', dec, I('expected_commit_sha'), 'a'.repeat(40), schema('FRAME_INVALID', I('expected_commit_sha'), 'a decision view carries no pins'));
  neg('inbox-duplicate-action-kind', 'query.inbox.get:hi-pl-01', gate, I('actions/1'), { kind: 'mark_reviewed', action_id: 'approve', label: null }, semantic('FRAME_INVALID', I('actions'), 'two approve/mark_reviewed actions (the leaf holds three const pairs, maxItems 3): only the semantic rule "at most once per kind, distinct action_ids" catches it'));
  const nine = [...Array.from({ length: 8 }, (_, i) => ({ kind: 'choose_option', action_id: `opt-${i + 1}`, ordinal: i + 1, label: authored(`Option ${i + 1}`, 'builtin') })), { kind: 'reject', action_id: 'reject', label: null }];
  neg('inbox-nine-actions', 'query.inbox.get:hi-pl-03', dec, I('actions'), nine, schema('FRAME_INVALID', I('actions'), 'actions[] has maxItems 8'), [{ op: 'truncate', path: '/data/actions', max: 8 }]);
  neg('inbox-choose-option-without-ordinal', 'query.inbox.get:hi-pl-03', dec, I('actions/0/ordinal'), DEL, schema('FRAME_INVALID', I('actions'), 'ordinal is required on choose_option (the action def is tagged by kind)'));
  neg('inbox-advisory-gate-kind', 'query.inbox.get:hi-pl-02', frameOf('pl-gate-open-advisory', 'query.inbox.get:hi-pl-02'), I('kind'), 'captain_hold', schema('FRAME_INVALID', I('kind'), 'an -o advisory never carries a host gate kind (DP-38)'));
  neg('inbox-advisory-approving-action', 'query.inbox.get:hi-pl-02', frameOf('pl-gate-open-advisory', 'query.inbox.get:hi-pl-02'), I('actions/0'), { kind: 'mark_reviewed', action_id: 'approve', label: null }, schema('FRAME_INVALID', I('actions/0'), 'an advisory has only snooze, navigate and dismiss'));
  neg('inbox-advisory-lane-paused', 'query.inbox.get:hi-pl-02', frameOf('pl-gate-open-advisory', 'query.inbox.get:hi-pl-02'), I('lane_paused'), true, schema('FRAME_INVALID', I('lane_paused'), 'an advisory never pauses a lane (lane_paused const false)'));
  // Security audit P2-2: a thread entry shows sandbox text under a verified badge only as an unverified leaf (provenance_anomaly true, a reason, untrusted true)
  const dthread = valid(designThread());
  const EN0 = '/data/entries/0', EN1 = '/data/entries/1', EN3 = '/data/entries/3';
  neg('thread-operator-badge-sandbox-body', 'query.thread.events:feat-dashboard:t1', dthread, `${EN0}/body/source`, 'sandbox', schema('FRAME_INVALID', `${EN0}/body/source`, 'P2-2: an operator badge over sandbox text, untrusted_content false'));
  neg('thread-orchestrator-badge-sandbox-body', 'query.thread.events:feat-dashboard:t1', dthread, `${EN3}/body/source`, 'sandbox', schema('FRAME_INVALID', `${EN3}/body/source`, 'P2-2: an orchestrator badge over sandbox text, untrusted_content false'));
  neg('thread-agent-untrusted-false', 'query.thread.events:feat-dashboard:t1', dthread, `${EN1}/untrusted_content`, false, schema('FRAME_INVALID', `${EN1}/untrusted_content`, 'P2-2: a sandbox badge always has untrusted_content true'));
  // built from the positive unverified entry (hostile thread, entry 11) with its anomaly_reason removed
  neg('thread-anomaly-without-reason', 'query.thread.events:long-name-row:th-long-name-row', valid(hostileFrames().thread), '/data/entries/10/anomaly_reason', DEL, schema('FRAME_INVALID', '/data/entries/10/anomaly_reason', 'P2-2: an unverified entry (provenance_anomaly true, sandbox body, untrusted) must carry an anomaly_reason'));
  neg('thread-reason-without-anomaly', 'query.thread.events:feat-dashboard:t1', dthread, `${EN0}/anomaly_reason`, 'badge_mismatch', schema('FRAME_INVALID', `${EN0}/anomaly_reason`, 'P2-2: an anomaly_reason with provenance_anomaly false'));
  // Security audit P2-3: a code_review gate carries exactly the three const action pairs, labels null
  neg('inbox-approve-sandbox-label', 'query.inbox.get:hi-pl-01', gate, I('actions/0/label'), authored('Approve and push to main', 'sandbox'), schema('FRAME_INVALID', I('actions/0/label'), 'P2-3: the approve button of a code-review gate carries no authored label'));
  neg('inbox-choose-option-approve-id', 'query.inbox.get:hi-pl-01', gate, I('actions/3'), { kind: 'choose_option', action_id: 'approve', ordinal: 1, label: authored('Approve', 'builtin') }, schema('FRAME_INVALID', I('actions/3'), 'P2-3: a choose_option with the action_id approve on a code-review gate'), [{ op: 'truncate', path: '/data/actions', max: 3 }]);
  // evidence descriptor rules (semantic)
  const E = '/data/evidence_artifact';
  neg('artifact-content-too-large-formula', 'query.inbox.get:hi-pl-01', bigArt, `${E}/content_too_large`, false, semantic('FRAME_INVALID', `${E}/content_too_large`, 'differs from size_bytes > 262144 or total_pages > 16'));
  neg('artifact-pages-below-ceiling', 'query.inbox.get:hi-pl-01', spoolArt, `${E}/total_pages`, 2, semantic('FRAME_INVALID', `${E}/total_pages`, 'total_pages below ceil(size_bytes / page_bytes)'));
  neg('artifact-too-large-with-approving-action', 'query.inbox.get:hi-pl-01', bigArt, I('actions/2'), { kind: 'mark_reviewed', action_id: 'approve', label: null }, semantic('FRAME_INVALID', I('actions'), 'a content_too_large item carries no approving action'), [{ op: 'truncate', path: '/data/actions', max: 2 }]);
  neg('artifact-page-bytes-not-const', 'query.inbox.get:hi-pl-01', spoolArt, `${E}/page_bytes`, 8192, schema('FRAME_INVALID', `${E}/page_bytes`, 'page_bytes is the const 16384'));
  // Tier A lease and resume bodies
  const K = '/data/kind_body';
  neg('lease-sixth-input', 'query.approval.get:apr-pl-01', lease, `${K}/inputs/extra`, 'x', schema('FRAME_INVALID', `${K}/inputs/extra`, 'inputs is the closed five-field object'));
  neg('lease-is-resume-batch-true', 'query.approval.get:apr-pl-01', lease, `${K}/is_resume_batch`, true, schema('FRAME_INVALID', `${K}/is_resume_batch`, 'format const: no body validates, so no lease card'));
  neg('lease-semantics-version', 'query.approval.get:apr-pl-01', lease, `${K}/semantics_version`, 'wave2-statechart-v1', schema('FRAME_INVALID', `${K}/semantics_version`, 'format const wave1-statechart-v1'));
  neg('lease-instance-name-upper', 'query.approval.get:apr-pl-01', lease, `${K}/inputs/instance_name`, 'Crew-Ship-01', schema('FRAME_INVALID', `${K}/inputs/instance_name`, 'OperatorIdent is lower case only'));
  neg('lease-instance-name-bidi', 'query.approval.get:apr-pl-01', lease, `${K}/inputs/instance_name`, 'crew\u202e-ship', schema('FRAME_INVALID', `${K}/inputs/instance_name`, 'OperatorIdent is ASCII only'));
  const eff = valid(frameOf('pl-lease-pending', 'query.approval.get:apr-pl-01'));
  neg('lease-effects-unsorted', 'query.approval.get:apr-pl-01', eff, `${K}/reachable_effects/0`, 'terminal_reject', semantic('FRAME_INVALID', `${K}/reachable_effects`, 'sorted and distinct (a semantic rule)'));
  neg('lease-effects-unknown', 'query.approval.get:apr-pl-01', eff, `${K}/reachable_effects/1`, 'rm_rf', schema('FRAME_INVALID', `${K}/reachable_effects/1`, 'effect codes are a closed set'));
  neg('lease-format-version-99', 'query.approval.get:apr-pl-01', lease, '/data/format_version', 99, schema('FRAME_INVALID', '/data/format_version', 'a format_version outside the schema branches'));
  neg('lease-base-commit-short', 'query.approval.get:apr-pl-01', lease, `${K}/inputs/base_commit_sha`, '0123456', schema('FRAME_INVALID', `${K}/inputs/base_commit_sha`, 'git_sha1 is 40 hex'));
  neg('digest-upper-case', 'query.approval.get:apr-pl-01', lease, '/data/digest', 'ABCDEF'.repeat(10) + 'ABCD', schema('FRAME_INVALID', '/data/digest', 'HostDigest is lower-case 64 hex'));
  neg('page-cursor-oversize', 'query.workspace.tree', mini, '/data/next_cursor', `v1.${'a'.repeat(600)}`, schema('FRAME_INVALID', '/data/next_cursor', 'a cursor is at most 512 bytes'));
  // exact (path, keyword) of the schema error each negative is about; a path here overrides the one the neg() call stated
  const KEYWORD = {
    'approval-kind-unknown': 'const', 'approval-scope-unknown-key': 'additionalProperties', 'artifact-page-bytes-not-const': 'const', 'authored-source-peer': 'enum',
    'authored-truncated-missing': ['/data/projects/0/label/truncated', 'required'], 'digest-upper-case': 'pattern', 'envelope-error-code-client-state': 'enum', 'envelope-extra-key': 'additionalProperties',
    'epoch-not-hex-body': 'pattern', 'epoch-not-hex-describe': 'pattern', 'event-17-topics': 'maxItems', 'event-control-with-cursor': 'additionalProperties', 'event-epoch-not-hex': 'pattern', 'event-topic-unknown': 'enum',
    'h18-id-with-space': 'pattern', 'h20-own-key-constructor': 'additionalProperties', 'h20-own-key-proto': 'additionalProperties', 'h21-status-self-reported': 'enum', 'h22-projects-33kib-string': 'type',
    'h23-seven-sandboxes': 'maxItems', 'h24-contract-mismatch': 'const', 'inbox-advisory-approving-action': 'oneOf', 'inbox-advisory-gate-kind': 'enum', 'inbox-advisory-lane-paused': 'const',
    'inbox-anomaly-approving-action': 'oneOf', 'inbox-anomaly-reason-unknown': 'enum', 'inbox-anomaly-with-pin': 'additionalProperties', 'inbox-choose-option-without-ordinal': ['/data/actions/0', 'oneOf'],
    'inbox-closed-pin-verified': 'const', 'inbox-closed-with-actions': 'maxItems', 'inbox-decision-with-pins': 'additionalProperties', 'inbox-gate-kind-unknown': 'const', 'inbox-nine-actions': 'maxItems',
    'inbox-normal-missing-pin': ['/data/expected_tree_oid', 'required'], 'inbox-normal-pin-anomaly-true': 'const', 'inbox-pin-state-missing': ['/data/pin_state', 'required'], 'inbox-status-auto-resolved': 'enum', 'inbox-status-open': 'const',
    'thread-operator-badge-sandbox-body': 'enum', 'thread-orchestrator-badge-sandbox-body': 'enum', 'thread-agent-untrusted-false': 'const', 'thread-anomaly-without-reason': 'required', 'thread-reason-without-anomaly': 'additionalProperties',
    'inbox-approve-sandbox-label': 'type', 'inbox-choose-option-approve-id': 'oneOf',
    'lease-base-commit-short': 'pattern', 'lease-effects-unknown': 'enum', 'lease-format-version-99': 'const', 'lease-instance-name-bidi': 'pattern', 'lease-instance-name-upper': 'pattern', 'lease-is-resume-batch-true': 'const',
    'lease-semantics-version': 'const', 'lease-sixth-input': 'additionalProperties', 'number-float': 'type', 'number-unsafe-integer': 'maximum', 'page-cursor-oversize': 'maxLength', 'surface-chip-kind-unknown': 'enum',
    'surface-chip-own-label': 'additionalProperties', 'surface-kind-outside-closed-eight': 'const', 'surface-title-source-sandbox': 'enum', 'thread-badge-fake-verified': 'const', 'thread-badge-unknown': 'const', 'withheld-bad-reason': 'enum'
  };
  annotateSchemaKeywords(out, KEYWORD);
  const written = [];
  for (const n of out) {
    const rel = `negative/${n.name}.json`;
    putFile(rel, { scenario: 'negative', origin: 'neutral', now: T0_MS, frames: { [n.op]: n.frame }, extra: { expect: { error: n.error, path: n.path, stage: n.stage, ...(n.keyword ? { keyword: n.keyword } : {}) }, defect: n.why, repair: n.repair, ...(n.expand ? { expand: n.expand } : {}) } });
    written.push(rel);
  }
  return written;
}

function designHeaderFrame() {
  return defs && ok({
    approval_inbox_pending: 2, human_inbox_open: 3, health_ribbon: [{ code: 'quota_high', level: 'warning', provider_id: 'claude-max', window: 'five_hour', percent: 88 }],
    quota: [], paid_fallback: { locked: true }, orchestrator: { kind: 'orchestrator', status: 'offline', summary_code: 'idle', summary_params: [], last_activity: 1 }
  }, { seq: 10 });
}
