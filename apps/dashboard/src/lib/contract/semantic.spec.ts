// Tests of the semantic-rule layer (walkthrough 2.4): every rule on its own, every rule through the walk on a real frame, the walk on
// synthetic schemas, and the proof that no position the schema marks as a semantic rule is left without one. The expectations are
// written out here by hand from the walkthrough (and, for `Addr` and the thread id, checked once against `oc_address.py`).
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { frameOf, loadScenarios } from '../fixtures/load';
import index from './schema/index.json';
import {
  DEFAULT_IGNORABLE,
  LABEL_TABLES,
  assertLabelTables,
  combiningClass,
  isNfcQuickYes,
  tableProblem,
  zeroListProblem,
  digitBlock,
  OWN_BYTE_RULE,
  RULE,
  RULE_TABLE,
  approvalPreviewMatches,
  approvalUnsupportedReason,
  validatedApprovalTargets,
  projectApprovalTargets,
  SCHEMA_FILES,
  START_FIELDS,
  UNCHECKED_RULE,
  UNICODE_VERSION,
  validateFrame,
  SEMANTIC,
  SemanticChecker,
  SemanticSchemaError,
  checkActions,
  checkSemanticAfterSchema,
  checkStartInput,
  checkStartInputs,
  REASONS_OF_FIELD,
  decodePunycode,
  encodePunycode,
  escapedByte,
  isEncodedPart,
  inRangeTable,
  isAddr,
  parseAddr,
  RESERVED_INSTANCE_NAMES,
  RESERVED_WORKER_NAMES,
  isGitOid,
  isHostUrl,
  isOperatorIdent,
  isThreadId,
  operatorIdentRule,
  startInputRule,
  type Rule,
  type SchemaFiles,
  type StartField
} from './semantic';

type O = { [key: string]: any };
const RES = index.dispatch.responses as Record<string, string>;
const REQ = index.dispatch.requests as Record<string, string>;
const ERR = index.dispatch.errors;

const scenarios = loadScenarios();
/** A deep copy of one fixture frame, so a test can break it. */
const frame = (scenario: string, name: string): O => structuredClone(frameOf(scenarios.find((s) => s.id === scenario)!, name)) as O;
const gate = (): O => frame('pl-gate-evidence-spooled', 'query.inbox.get:hi-pl-01');
const lease = (): O => frame('pl-lease-pending', 'query.approval.get:apr-pl-01');
const resume = (): O => frame('pl-restart-paused', 'query.approval.get:apr-pl-02');
const decision = (): O => frame('pl-decision-open', 'query.inbox.get:hi-pl-03');
const tree = (): O => frame('design-triage', 'query.workspace.tree');
const workflowDef = (): O => {
  const f = frame('pl-change-review', 'query.workflow.definition:user/docs-lint');
  for (const stage of f['data'].stages) if (stage.kind === 'terminal') stage.kind = 'deterministic';
  return f;
};
const launch = (): O => frame('design-triage', 'query.approval.get:apr-a91d');
/** A whole frame, as the schema requires it: a partial one is `semantic.unchecked`, since the walk checks `required`. */
const SESSION = { read_session_id: `${'s'.repeat(31)}1`, session_generation: 1 };
const HEAD = { contract: 'oc.dashboard@1', minor: 0, id: 'q-0001', session: SESSION };
const COMMAND = { idempotency_key: 'k'.repeat(22) };
const request = (op: string, params: O, more: O = {}): O => ({ kind: 'request', ...HEAD, op, params, ...more });
const reply = (data: O): O => ({ kind: 'response', ...HEAD, ok: true, snapshot_seq: 1, data });
const failure = (error: O): O => ({ kind: 'response', ...HEAD, ok: false, error });
const BINDING: O = {
  gate_kind: 'code_review',
  pin_state: 'normal',
  item_id: 'hi-pl-01',
  displayed_item_revision: 1,
  displayed_content_digest: '0'.repeat(64),
  expected_lane_seq: 3,
  expected_repo_id: 'oc-sandbox',
  expected_base_commit_sha: 'a'.repeat(40),
  expected_commit_sha: 'b'.repeat(40),
  expected_tree_oid: 'c'.repeat(40),
  expected_artifact_digest: '1'.repeat(64),
  review_pin_v2_sha256: '2'.repeat(64)
};
const resolve = (params: O, binding: O = BINDING): O => request('command.inbox.resolve', params, { ...COMMAND, binding });
const start = (inputs: O): O => request('command.workflow.start', { workflow_id: 'builtin/prd-delivery-pipeline', inputs }, { ...COMMAND, binding: { workflow_plan_digest: 'a'.repeat(64) } });
const INPUTS: O = { instance_name: 'crew-ship-01', repo_id: 'oc-sandbox', base_commit_sha: 'a'.repeat(40), task_title: 'Ship it', task_brief_md: 'Line one\n\tline two' };

/** The op of the request that an error reply answers: the rule needs one (`semantic.error_op`). */
const START = 'command.workflow.start';
const utf8Bytes = (text: string): number => new TextEncoder().encode(text).byteLength;
const violation = (rule: string, path: string, code = 'FRAME_INVALID'): O => ({ ok: false, rule, path, code });
const ok = { ok: true };

describe('Tier A projection consistency and support', () => {
  const paid = () => frame('design-triage', 'query.approval.get:apr-7f3c')['data'];
  const config = () => frame('pl-change-review', 'query.approval.get:apr-pl-04')['data'];
  const read = (detail: O) => checkSemanticAfterSchema('queries.schema.json#/$defs/approval_view', detail);
  const broken = (detail: O, path: string) => expect(read(detail)).toEqual(violation(RULE.approval, path));
  const capture = (name: string) => JSON.parse(readFileSync(new URL('./approval-captures.json', import.meta.url), 'utf8'))[name].detail;
  it('registers all seven kinds for both views', () => {
    for (const kind of ['sandbox_launch_plan', 'paid_fallback_grant', 'workflow_run_lease', 'calibration_replay_grant',
      'config_propose_revision', 'input_lease', 'workflow_resume_batch']) {
      for (const prefix of ['approval_', 'approval_head_']) expect(RULE_TABLE.has('queries.schema.json#/$defs/' + prefix + kind)).toBe(true);
    }
  });
  it('compares each copy, including the third spend value and the whole preview', () => {
    for (const [key, value] of [['allowed_models', ['another']], ['max_spend_microusd', 0], ['max_concurrent', 2]] as const) {
      const d = paid();
      d.scope[key] = value;
      broken(d, '/scope/' + key);
    }
    for (const key of ['workflow_id', 'before_revision', 'after_revision']) {
      const d = config();
      d.scope[key] = key === 'workflow_id' ? 'user/other' : 42;
      broken(d, '/scope/' + key);
    }
    const d = paid();
    d.kind_body.security_delta.pop();
    broken(d, '/kind_body/security_delta');
    d.kind_body.security_delta.push({ code: 'spend_cap', max_spend_microusd: 0 });
    broken(d, '/kind_body/security_delta');
    d.kind_body.max_spend_microusd = d.scope.max_spend_microusd = 0;
    expect(read(d)).toEqual(ok);
    expect(approvalUnsupportedReason(d)).toBeNull();
    expect(approvalUnsupportedReason(config())).toBeNull();
    d.kind_body.allowed_models = d.scope.allowed_models = ['a', 'a'];
    broken(d, '/scope/allowed_models');
    const r = resume()['data'];
    const row = structuredClone(r);
    delete row.format_version;
    delete row.kind_body;
    expect(approvalPreviewMatches(row, r)).toBe(true);
    expect(approvalUnsupportedReason(row)).toBe('unsupported_request');
    row.scope.run_ids.pop();
    expect(approvalPreviewMatches(row, r)).toBe(false);
    expect(approvalPreviewMatches(row, row)).toBe(false);
    expect(approvalUnsupportedReason({ ...r, kind: 'unknown' })).toBe('unsupported_request');
    for (const [request, field] of [[lease()['data'], 'run_id'], [resume()['data'], 'card_id']] as const) {
      request.kind_body[field] = 'other';
      broken(request, '/scope/' + field);
    }
  });
  it('ties an input lease to the named connection and the resolved address', () => {
    const d = paid();
    d.kind = d.capability = 'input_lease';
    d.operation = 'take_input_lease';
    d.scope = { connection_id: 'connection-a' };
    d.kind_body = { target_addr: d.pin.target, sandbox_incarnation: 'inc-1', surface_kind: 'pty',
      connection_id: 'connection-a', generation: 3 };
    expect(read(d)).toEqual(ok);
    expect(approvalUnsupportedReason(d)).toBeNull();
    d.kind_body.connection_id = 'connection-b';
    broken(d, '/scope/connection_id');
    d.kind_body.connection_id = d.scope.connection_id;
    d.kind_body.target_addr = 'other';
    broken(d, '/pin/target');
  });
  it('refuses launch authority mismatches and allows distinct servers only', () => {
    const d = launch()['data'];
    expect(approvalUnsupportedReason(d)).toBe('unsupported_launch');
    d.pin.target = 'wrong';
    broken(d, '/pin/target');
    d.pin.target = d.kind_body.addr;
    d.kind_body.security_delta.pop();
    broken(d, '/kind_body/security_delta');
    d.scope.capabilities = ['cap:browser.other'];
    broken(d, '/scope/capabilities');
    d.scope.capabilities = [];
    const remote = { code: 'remote_write_granted', server: 'a', endpoint: 'https://example.invalid/mcp' };
    d.kind_body.security_delta = [remote, { ...remote, server: 'b' }];
    expect(read(d)).toEqual(ok);
    d.kind_body.security_delta.push(remote);
    broken(d, '/kind_body/security_delta');
    d.kind_body.security_delta = [{ code: 'browser_capability' }];
    broken(d, '/kind_body/security_delta');
  });
  it('round-trips local and worker-qualified names with no trimming or relabelling', () => {
    const rows = projectApprovalTargets(['build', 'host / build'])!;
    expect(rows).toEqual([{ kind: 'local', instance: 'build' }, { kind: 'remote', worker: 'host', instance: 'build' }]);
    expect(validatedApprovalTargets(['build', 'other / build'], rows)).toBeNull();
    expect(validatedApprovalTargets(['build'], rows)).toBeNull();
    expect(validatedApprovalTargets(['host / build'], [rows[0]!])).toBeNull();
    expect(validatedApprovalTargets(['build'], [rows[1]!])).toBeNull();
    expect(validatedApprovalTargets(Array(17).fill('build'), Array(17).fill(rows[0]))).toBeNull();
    for (const row of [
      { kind: 'local', instance: 'a b' }, { kind: 'local', worker: 'w', instance: 'build' },
      { kind: 'remote', instance: 'build' }, { kind: 'remote', worker: 'a / b', instance: 'build' },
      { kind: 'peer', instance: 'build' }
    ]) expect(validatedApprovalTargets(['build'], [row as never])).toBeNull();
    for (const raw of [' host / build', 'host / build ', 'host / w / build', '@peer', 'build/host', 'a b', 'local / build']) {
      expect(projectApprovalTargets([raw])).toBeNull();
    }
    expect(projectApprovalTargets(Array(17).fill('build'))).toBeNull();
  });
  it('compares controller principals without treating the restart session as an actor', () => {
    const l = lease()['data'];
    l.kind_body.requested_by = 'other';
    expect(approvalUnsupportedReason(l)).toBe('unsupported_request');
    const r = resume()['data'];
    r.kind_body.operator_session_id = 'different-session';
    expect(approvalUnsupportedReason(r)).toBeNull();
    const other = frame('pl-lease-pending-o', 'query.approval.get:apr-pl-01')['data'];
    other.operator_session = other.kind_body.requested_by;
    expect(read(other)).toEqual(ok);
    expect(approvalUnsupportedReason(other)).toBe('unsupported_request');
    r.requester_role = 'orchestrator';
    expect(approvalUnsupportedReason(r)).toBe('unsupported_request');
    const replay = capture('synthetic');
    for (const role of ['operator', 'orchestrator']) {
      replay.kind_body.owner_role = replay.requester_role = role;
      replay.kind_body.requesting_principal = 'other';
      expect(approvalUnsupportedReason(replay)).toBe('unsupported_request');
      replay.kind_body.requesting_principal = role === 'operator' ? replay.operator_session : 'workflow_orch';
      expect(approvalUnsupportedReason(replay)).toBeNull();
    }
  });
  it('checks the grant, effort, exact route grammar, disclosure, choices and sample limits', () => {
    for (const key of ['grant_id', 'approved_model_effort', 'approved_decisions_route', 'max_spend_microusd'] as const) {
      const d = capture('synthetic');
      d.kind_body[key] = { grant_id: 'crg_12345678', approved_model_effort: 'low',
        approved_decisions_route: 'decisions:another', max_spend_microusd: 1 }[key];
      broken(d, '/scope/' + key);
    }
    for (const route of ['other:hello', 'decisions:-x', 'decisions:abc.def:bad']) {
      const d = capture('synthetic');
      d.scope.approved_decisions_route = d.kind_body.approved_decisions_route = route;
      broken(d, '/scope/approved_decisions_route');
    }
    const d = capture('synthetic');
    const b = d.kind_body;
    b.approved_decisions_route = d.scope.approved_decisions_route = 'decisions:' + 'x'.repeat(64);
    expect(read(d)).toEqual(ok);
    b.max_spend_microusd = d.scope.max_spend_microusd = 1;
    broken(d, '/kind_body/max_spend_microusd');
    b.max_spend_microusd = d.scope.max_spend_microusd = 0;
    b.choices.push(structuredClone(b.choices[1]));
    broken(d, '/kind_body/choices');
    b.choices.pop();
    b.max_calls++;
    broken(d, '/kind_body/max_calls');
    b.max_calls--;
    b.excerpt_disclosure.max_bytes = 1;
    broken(d, '/kind_body/excerpt_disclosure');
    b.excerpt_disclosure.max_bytes = 0;
    b.max_replay_samples++;
    broken(d, '/kind_body/authorized_sample_scope');
    const live = capture('live');
    expect(approvalUnsupportedReason(live)).toBe('unsupported_live_replay');
    live.kind_body.excerpt_disclosure.allowed_routes = [];
    broken(live, '/kind_body/excerpt_disclosure');
  });
  it('requires matching subjects, ordered eligible runs and separate held runs', () => {
    const l = lease()['data'];
    l.requester_role = 'orchestrator';
    broken(l, '/requester_role');
    l.requester_role = 'operator';
    for (const key of ['task_title', 'task_brief_md']) {
      l.kind_body.inputs[key].source = 'orchestrator';
      broken(l, '/kind_body/inputs/' + key + '/source');
      l.kind_body.inputs[key] = { placeholder: 'WITHHELD', reason_code: 'too_large' };
      expect(read(l)).toEqual(ok);
    }
    const stale = resume()['data'];
    stale.pin.revision = '0'.repeat(64);
    broken(stale, '/kind_body/daemon_incarnation');
    const reordered = resume()['data'];
    reordered.scope.run_ids.reverse();
    broken(reordered, '/scope/run_ids');
    const overlap = resume()['data'];
    overlap.kind_body.held_apart[0].run_id = overlap.scope.run_ids[0];
    broken(overlap, '/kind_body/held_apart');
    const held = resume()['data'];
    held.kind_body.held_apart[0].exclusion_reasons = ['operator_paused', 'lease_expired'];
    broken(held, '/kind_body/held_apart/0/exclusion_reasons');
  });
  it('rejects a missing blind-check cap with six distinct limit names', () => {
    const d = resume()['data'];
    const limits = d.kind_body.runs[0].remaining_limits;
    limits.find((row: O) => row.code === 'max_blind_check_spend_microusd').code = 'max_nudges_per_target_per_hour';
    broken(d, '/kind_body/runs/0/remaining_limits');
  });
  it('rejects a second max_spawns row alongside all six required limits', () => {
    const d = resume()['data'];
    const limits = d.kind_body.runs[0].remaining_limits;
    expect(limits).toHaveLength(6);
    expect(read(d)).toEqual(ok);
    limits.push({ code: 'max_spawns', value: 0 });
    expect(limits).toHaveLength(7);
    broken(d, '/kind_body/runs/0/remaining_limits');
  });
  it('checks both micro-USD amounts including on the last resumed run', () => {
    for (const [decisions, blind] of [[0, 0], [1, 0], [0, 1], [1, 1]]) {
      const l = lease()['data'];
      const r = resume()['data'];
      const limits = r.kind_body.runs[1].remaining_limits;
      const amounts = { max_decisions_spend_microusd: decisions, max_blind_check_spend_microusd: blind };
      Object.assign(l.kind_body, amounts);
      for (const [key, amount] of Object.entries(amounts)) limits.find((row: O) => row['code'] === key).value = amount;
      for (const detail of [l, r]) {
        expect(read(detail)).toEqual(ok);
        expect(approvalUnsupportedReason(detail)).toBe(decisions || blind ? 'unsupported_lease_spend' : null);
      }
      limits.push({ code: 'unknown', value: 0 });
      expect(approvalUnsupportedReason(r)).toBe('unsupported_resume_limit');
    }
  });
});

describe('Addr (4.1, host question 8; the grammar of oc_address.py parse_canonical_addr)', () => {
  const accepted = ['a', '0', 'a1', 'crew-impl', 'synthetic-sandbox-1', 'a--b', 'a'.repeat(24), 'local', 'peer', 'fleet-a / crew-impl', `${'r'.repeat(32)} / x`, '@peer-1', '@peer', `@${'a'.repeat(24)}`, 'workstation'];
  const rejected = [
    '', 'A', '-a', 'a-', '--', 'a_b', 'a b', ' a', 'a ', 'a/b', 'a /b', 'a/ b', 'a / b / c', 'a / ', ' / a', '/ a', 'x /  y', 'a.b',
    'a'.repeat(25), `${'r'.repeat(33)} / x`, 'local / a', 'peer / a', 'workstation / a', 'r / home', 'home', 'agent', 'chromium', 'chrome', 'postgres', 'pg', 'dind',
    '@', '@home', '@a/b', '@a b', '@ a', '@@a', '@a-', `@${'a'.repeat(25)}`, '\uff41', 'a\u0661', 'a\u202eb', 'a\u200bb', 'a\n', 'a\r\n', '\u{1f332}'
  ];
  it('accepts the canonical forms', () => {
    for (const text of accepted) expect(isAddr(text), JSON.stringify(text)).toBe(true);
  });
  it('rejects every other form: case, edge hyphens, length, reserved names, separators, non-ASCII, bidi, invisible and control characters', () => {
    for (const text of rejected) expect(isAddr(text), JSON.stringify(text)).toBe(false);
  });
  it('splits an address into its parts, and nothing else', () => {
    expect(parseAddr('crew-impl')).toEqual({ kind: 'local', name: 'crew-impl' });
    expect(parseAddr('fleet-a / crew-impl')).toEqual({ kind: 'remote', host: 'fleet-a', name: 'crew-impl' });
    expect(parseAddr('@peer-1')).toEqual({ kind: 'peer', name: 'peer-1' });
    for (const text of rejected) expect(parseAddr(text), JSON.stringify(text)).toBeNull();
  });
  it('reserves the same names as the host', () => {
    const host = readFileSync(new URL('../../../../../docs/prds/spikes/m/oc_address.py', import.meta.url), 'utf8');
    const names = (list: string): string[] => {
      const found = new RegExp(`^${list}: frozenset\\[str\\] = frozenset\\(\\s*\\{([^}]+)\\}\\s*\\)$`, 'm').exec(host);
      return [...found![1]!.matchAll(/"([^"]+)"/g)].map(([, name]) => name!).sort();
    };
    expect([...RESERVED_INSTANCE_NAMES].sort()).toEqual(names('RESERVED_INSTANCE_NAMES'));
    expect([...RESERVED_WORKER_NAMES].sort()).toEqual(names('RESERVED_WORKER_NAMES'));
  });
});

describe('thread id (4.1; oc_address.py validate_thread_id)', () => {
  it('accepts 1 to 32 lower-case label characters, first and last not a hyphen', () => {
    for (const text of ['main', 'a', '0', 'a-b', 'a'.repeat(32)]) expect(isThreadId(text), text).toBe(true);
  });
  it('rejects an edge hyphen, upper case, other characters and the wrong length', () => {
    for (const text of ['', '-a', 'a-', 'A', 'a_b', 'a.b', '\u00e9', 'a'.repeat(33)]) expect(isThreadId(text), text).toBe(false);
  });
});

describe('GitOid (2.2, 4.1): length 40 or 64', () => {
  const hex = (n: number): string => 'ab01'.repeat(16).slice(0, n).padEnd(n, 'f');
  it('accepts 40 and 64 lower-case hex digits', () => {
    expect(isGitOid(hex(40))).toBe(true);
    expect(isGitOid(hex(64))).toBe(true);
  });
  it('rejects 39, 41, 63 and 65 digits (the schema class would let 41 and 63 through), upper case and a non-hex digit', () => {
    for (const n of [0, 39, 41, 63, 65]) expect(isGitOid(hex(n)), String(n)).toBe(false);
    expect(isGitOid(`A${hex(39)}`)).toBe(false);
    expect(isGitOid(`g${hex(39)}`)).toBe(false);
    expect(isGitOid(`${hex(39)}\n`)).toBe(false);
  });
});

describe('OperatorIdent (4.1, 1.3 table; semantic.operator_ident.<field>)', () => {
  it('instance_name: 1 to 63 of a-z 0-9 -, first not -', () => {
    for (const text of ['a', '0', 'crew-ship-01', 'a-', 'a'.repeat(63)]) expect(isOperatorIdent('instance_name', text), text).toBe(true);
    for (const text of ['', '-a', 'a_b', 'a.b', 'Aa', 'a'.repeat(64), '\uff41', '\u0661a', 'a\u202eb', 'a\u200bb', 'a\n']) expect(isOperatorIdent('instance_name', text), text).toBe(false);
  });
  it('repo_id and expected_repo_id: 1 to 64 of a-z 0-9 . _ -, first in a-z 0-9', () => {
    for (const field of ['repo_id', 'expected_repo_id'] as const) {
      for (const text of ['a', 'repo.name-1', 'a_b', 'oc-sandbox', 'a'.repeat(64)]) expect(isOperatorIdent(field, text), `${field} ${text}`).toBe(true);
      for (const text of ['', '.a', '-a', '_a', 'a/b', 'Repo.Name-1', 'a'.repeat(65), '\u0661', 'a\u202eb', 'a\u200bb']) expect(isOperatorIdent(field, text), `${field} ${text}`).toBe(false);
    }
  });
  it('names the rule per field', () => {
    expect(operatorIdentRule('instance_name')).toBe('semantic.operator_ident.instance_name');
    expect(operatorIdentRule('expected_repo_id')).toBe('semantic.operator_ident.expected_repo_id');
    expect(startInputRule('task_title')).toBe('semantic.start_input.task_title');
  });
});

describe('Punycode (RFC 3492) and the A-label test', () => {
  const cp = (text: string): number[] => [...text].map((c) => c.codePointAt(0)!);
  it('decodes the standard vectors', () => {
    expect(decodePunycode('')).toEqual([]);
    expect(decodePunycode('abc-')).toEqual(cp('abc'));
    expect(decodePunycode('bcher-kva')).toEqual(cp('b\u00fccher'));
    expect(decodePunycode('mnchen-3ya')).toEqual(cp('m\u00fcnchen'));
    expect(decodePunycode('ls8h')).toEqual([0x1f4a9]);
    expect(decodePunycode('80ak6aa92e')).toEqual([0x430, 0x440, 0x440, 0x4cf, 0x435]);
    expect(decodePunycode('wgv71a119e')).toEqual(cp('\u65e5\u672c\u8a9e'));
    expect(decodePunycode('dn32g')).toEqual([0x10ffff]);
    expect(decodePunycode('a-ba')).toEqual([0x61, 0x80]);
  });
  it('refuses a string that is not valid Punycode', () => {
    for (const bad of ['b', 'zz', '-', '-a', 'A', 'a!', '99999999999', 'dn32h', 'ib9b', 'zy0c']) expect(decodePunycode(bad), bad).toBeNull();
  });
});

describe('HostUrl (4.1, host question 8)', () => {
  const accepted = [
    'https://example.invalid/',
    'https://example.invalid/mcp',
    'https://example.invalid',
    'http://localhost:8080/a/b',
    'https://a.b-c.example.invalid:65535/x%2F?q=1&r=a/b?c#'.slice(0, -1),
    'https://example.invalid?x=1',
    'https://example.invalid/%C3%A9',
    'https://example.invalid/%E2%82%AC%F0%9F%8C%B2',
    'https://example.invalid/',
    'https://example.invalid',
    'https://127.0.0.1:8443/mcp',
    'https://localhost/',
    'https://169.254.169.254/',
    'https://10.0.0.1/',
    "https://example.invalid/a:b@c/!$&'()*+,;=-._~",
    'https://xn--80ak6aa92e.com/',
    'https://xn--bcher-kva.example/',
    `https://${'a'.repeat(63)}.example.invalid/`,
    `https://example.invalid/${'a'.repeat(2048 - 'https://example.invalid/'.length)}`,
    'https://127.0.0.1:1/',
    'https://255.255.255.255/',
    'https://0.0.0.0/',
    'https://a.b1/',
    'https://example.invalid/?x',
    'https://example.invalid:8443/',
    'http://example.invalid:443/',
    'https://example.invalid:80/',
    'https://example.invalid/a%2Fb%3F%7C',
    'https://example.invalid/.a/..b/a.b/...'
  ];
  const rejected: [string, string][] = [
    ['empty', ''],
    ['default port of https', 'https://example.invalid:443/'],
    ['default port of http', 'http://example.invalid:80/'],
    ['numeric host (2130706433)', 'https://2130706433/'],
    ['hex quad host', 'https://0x7f.0.0.1/'],
    ['final numeric label', 'https://a.123/'],
    ['final hex label', 'https://a.0x7f/'],
    ['bare 0x label', 'https://0x/'],
    ['three-part quad', 'https://1.2.3/'],
    ['five-part quad', 'https://1.2.3.4.5/'],
    ['quad over 255', 'https://256.1.1.1/'],
    ['quad with a leading zero', 'https://01.1.1.1/'],
    ['quad with a long part', 'https://1.2.3.0004/'],
    ['escaped letter', 'https://example.invalid/%41'],
    ['escaped digit', 'https://example.invalid/a%30'],
    ['escaped tilde', 'https://example.invalid/%7E'],
    ['escaped dot', 'https://example.invalid/a%2Eb'],
    ['escaped letter in the query', 'https://example.invalid/?a=%61'],
    ['dot-dot segment', 'https://example.invalid/a/../b'],
    ['leading dot-dot segment', 'https://example.invalid/../b'],
    ['final dot-dot segment', 'https://example.invalid/a/..'],
    ['dot segment', 'https://example.invalid/./b'],
    ['final dot segment', 'https://example.invalid/a/.'],
    ['escaped bidi override (U+202E)', 'https://example.invalid/%E2%80%AE'],
    ['escaped zero width space (U+200B)', 'https://example.invalid/a%E2%80%8Bb'],
    ['escaped next line (U+0085)', 'https://example.invalid/a%C2%85b'],
    ['escaped line separator (U+2028)', 'https://example.invalid/a%E2%80%A8b'],
    ['escaped byte order mark (U+FEFF)', 'https://example.invalid/%EF%BB%BF'],
    ['escaped Arabic number sign (U+0600, Cf)', 'https://example.invalid/%D8%80'],
    ['escaped grapheme joiner (U+034F)', 'https://example.invalid/%CD%8F'],
    ['escaped tag character (U+E0001)', 'https://example.invalid/%F3%A0%80%81'],
    ['escaped soft hyphen (U+00AD)', 'https://example.invalid/%C2%AD'],
    ['escaped byte that is no UTF-8 (%80)', 'https://example.invalid/%80'],
    ['escaped truncated sequence (%C3)', 'https://example.invalid/%C3'],
    ['escaped lead byte before an ASCII escape', 'https://example.invalid/%C3%28'],
    ['escaped overlong slash', 'https://example.invalid/%C0%AF'],
    ['escaped surrogate', 'https://example.invalid/%ED%A0%80'],
    ['bidi override escaped in the query', 'https://example.invalid/?a=%E2%80%AE'],
    ['escaped CR LF', 'https://example.invalid/a%0D%0Ab'],
    ['escaped NUL', 'https://example.invalid/%00'],
    ['escaped C0 control', 'https://example.invalid/%1F'],
    ['escaped DEL', 'https://example.invalid/%7F'],
    ['escaped NUL in the query', 'https://example.invalid/?a=%00'],
    ['xn-- label of a No character (U+2488)', 'https://xn--a-ecp.example/'],
    ['xn-- label with a bidi override (U+202E)', 'https://xn--a-qin.example/'],
    ['xn-- label of a surrogate', 'https://xn--z9zr41r.example/'],
    ['xn-- label of an upper-case letter', 'https://xn--dca.example/'],
    ['xn-- label that starts with a combining mark', 'https://xn--lsa.example/'],
    ['xn-- label that is not in NFC', 'https://xn--e-xbb.example/'],
    ['xn-- label with a middle dot (Po)', 'https://xn--a-fda.example/'],
    ['xn-- label with a zero width joiner (Cf)', 'https://xn--a-tgn.example/'],
    ['xn-- label with a no-break space (Zs)', 'https://xn--ab-1ca.example/'],
    ['xn-- label with a leading hyphen', 'https://xn---a.example/'],
    ['over 2,048 characters', `https://example.invalid/${'a'.repeat(2048)}`],
    ['javascript scheme (G15)', 'javascript:alert(1)'],
    ['javascript scheme with slashes', 'javascript://example.invalid/%0Aalert(1)'],
    ['data scheme', 'data:text/html,x'],
    ['file scheme', 'file:///etc/passwd'],
    ['upper-case scheme', 'HTTPS://example.invalid/'],
    ['no scheme', '//example.invalid/'],
    ['no colon', 'https'],
    ['empty scheme', '://example.invalid/'],
    ['scheme without slashes', 'https:example.invalid'],
    ['one slash', 'https:/example.invalid'],
    ['empty host', 'https:///x'],
    ['empty host with port', 'https://:80/'],
    ['userinfo', 'https://user@example.invalid/'],
    ['userinfo with password', 'https://user:pw@example.invalid/'],
    ['upper-case host', 'https://Example.invalid/'],
    ['non-ASCII host', 'https://\u0435xample.invalid/'],
    ['non-ASCII path', 'https://example.invalid/\u00e9'],
    ['bidi override in the path', 'https://example.invalid/\u202etxt'],
    ['space', 'https://example.invalid/a b'],
    ['tab', 'https://example.invalid/a\tb'],
    ['DEL', 'https://example.invalid/a\u007fb'],
    ['NUL', 'https://example.invalid/a\u0000b'],
    ['trailing dot', 'https://example.invalid./'],
    ['empty label', 'https://a..b/'],
    ['label over 63', `https://${'a'.repeat(64)}.invalid/`],
    ['host over 253', `https://${'a'.repeat(60)}.${'a'.repeat(60)}.${'a'.repeat(60)}.${'a'.repeat(60)}.${'a'.repeat(20)}.com/`],
    ['hyphen at a label edge', 'https://-a.example/'],
    ['hyphen at the label end', 'https://a-.example/'],
    ['underscore in the host', 'https://a_b.example/'],
    ['reserved -- in positions 3 and 4', 'https://ab--c.example/'],
    ['xn-- label that is not Punycode', 'https://xn--b.example/'],
    ['xn-- label that decodes to ASCII only', 'https://xn--abc-.example/'],
    ['xn-- label with nothing after it', 'https://xn--a-.example/'],
    ['IPv6 literal', 'https://[::1]/'],
    ['port zero', 'https://example.invalid:0/'],
    ['port with a leading zero', 'https://example.invalid:080/'],
    ['port over 65535', 'https://example.invalid:65536/'],
    ['port of six digits', 'https://example.invalid:100000/'],
    ['port that is not a number', 'https://example.invalid:http/'],
    ['empty port', 'https://example.invalid:/'],
    ['fragment', 'https://example.invalid/#x'],
    ['fragment after a query', 'https://example.invalid/?a#x'],
    ['lower-case percent escape', 'https://example.invalid/%c3%a9'],
    ['truncated percent escape', 'https://example.invalid/%4'],
    ['percent escape of a non-hex digit', 'https://example.invalid/%4G'],
    ['percent sign at the end', 'https://example.invalid/%'],
    ['percent escape in the query', 'https://example.invalid/?a=%zz'],
    ['backslash', 'https://example.invalid/a\\b'],
    ['quote', 'https://example.invalid/a"b'],
    ['angle bracket', 'https://example.invalid/a<b'],
    ['caret', 'https://example.invalid/a^b'],
    ['backtick', 'https://example.invalid/a`b'],
    ['brace', 'https://example.invalid/a{b'],
    ['pipe', 'https://example.invalid/a|b'],
    ['question mark inside a path is the query start, and a second # is a fragment', 'https://example.invalid/a?b#c']
  ];
  it('accepts a canonical endpoint URL', () => {
    for (const text of accepted) expect(isHostUrl(text), text.slice(0, 80)).toBe(true);
  });
  it('rejects every other form', () => {
    for (const [why, text] of rejected) expect(isHostUrl(text), why).toBe(false);
  });
});

describe('workflow.start inputs (1.3 table; V16)', () => {
  const rule = (field: StartField, text: string): string | null => checkStartInput(field, text);
  it('instance_name: pattern (including length), after forbidden_char', () => {
    for (const text of ['a', 'crew-ship-01', 'a-', 'a'.repeat(63)]) expect(rule('instance_name', text), text).toBeNull();
    for (const text of ['', '-a', 'a_b', 'a.b', 'Aa', 'a'.repeat(64), '\u0661a', '\uff41a']) expect(rule('instance_name', text), text).toBe('pattern');
    for (const text of ['a\u202eb', 'a\u200bb', 'a\nb', 'a\tb', 'a\rb', 'a\u0000b', 'a\u2028b']) expect(rule('instance_name', text), JSON.stringify(text)).toBe('forbidden_char');
  });
  it('repo_id: pattern, after forbidden_char; the upper-case rows are semantic (PENDING(prdn-repo-id-lowercase) is the host engine)', () => {
    for (const text of ['a', 'a_b', 'repo.name-1', 'a'.repeat(64)]) expect(rule('repo_id', text), text).toBeNull();
    for (const text of ['', '.a', '-a', 'a/b', 'Repo.Name-1', 'a'.repeat(65), '\u0661', '\uff41a']) expect(rule('repo_id', text), text).toBe('pattern');
    expect(rule('repo_id', 'a\u202eb')).toBe('forbidden_char');
  });
  it('base_commit_sha: exactly 40 of 0-9 a-f', () => {
    expect(rule('base_commit_sha', 'a'.repeat(40))).toBeNull();
    for (const n of [0, 39, 41, 64]) expect(rule('base_commit_sha', 'a'.repeat(n)), String(n)).toBe('pattern');
    expect(rule('base_commit_sha', `A${'a'.repeat(39)}`)).toBe('pattern');
    expect(rule('base_commit_sha', `\u0661${'a'.repeat(39)}`)).toBe('pattern');
    expect(rule('base_commit_sha', `${'a'.repeat(39)}\n`)).toBe('forbidden_char');
  });
  it('task_title: one line, not blank, at most 200 bytes; the order is forbidden_char, blank, too_long', () => {
    expect(rule('task_title', 'Ship it')).toBeNull();
    expect(rule('task_title', 'a'.repeat(200))).toBeNull();
    expect(rule('task_title', '\u00e9'.repeat(100))).toBeNull();
    expect(rule('task_title', 'a'.repeat(201))).toBe('too_long');
    expect(rule('task_title', '\u00e9'.repeat(101))).toBe('too_long');
    expect(rule('task_title', `${'a'.repeat(200)}\u202e`)).toBe('forbidden_char');
    expect(rule('task_title', `${'a'.repeat(201)}\u202e`)).toBe('forbidden_char');
    expect(rule('task_title', 'a\nb')).toBe('forbidden_char');
    expect(rule('task_title', '\t')).toBe('forbidden_char');
    expect(rule('task_title', '\u200b')).toBe('forbidden_char');
    for (const blank of ['', ' ', '\u00a0'.repeat(5), '\u3000'.repeat(5), '\u2003 ', '\u1680\u202f\u205f']) expect(rule('task_title', blank), JSON.stringify(blank)).toBe('blank');
    expect(rule('task_title', '\u00a0x')).toBeNull();
    expect(rule('task_title', 'a\u200db\u200c\ufe0f')).toBeNull();
  });
  it('task_brief_md: LF and TAB allowed, CR and the rest of the sanitise set not, at most 8,192 bytes, not blank', () => {
    expect(rule('task_brief_md', 'Line\n\tbullet \u{1f468}\u200d\u{1f469}')).toBeNull();
    expect(rule('task_brief_md', 'a'.repeat(8192))).toBeNull();
    expect(rule('task_brief_md', 'a'.repeat(8193))).toBe('too_long');
    expect(rule('task_brief_md', '\u20ac'.repeat(2730))).toBeNull();
    expect(rule('task_brief_md', '\u20ac'.repeat(2731))).toBe('too_long');
    expect(rule('task_brief_md', 'a\rb')).toBe('forbidden_char');
    expect(rule('task_brief_md', 'a\r\nb')).toBe('forbidden_char');
    expect(rule('task_brief_md', 'a\u2028b')).toBe('forbidden_char');
    expect(rule('task_brief_md', '\u0085')).toBe('forbidden_char');
    expect(rule('task_brief_md', '\n\t ')).toBe('blank');
    expect(rule('task_brief_md', '')).toBe('blank');
  });
  it('reports the first failing field in the table order, and nothing for a clean object', () => {
    expect(START_FIELDS).toEqual(['instance_name', 'repo_id', 'base_commit_sha', 'task_title', 'task_brief_md']);
    expect(checkStartInputs(INPUTS)).toBeNull();
    expect(checkStartInputs({ ...INPUTS, repo_id: 'A', task_title: '' })).toEqual({ field: 'repo_id', reason: 'pattern' });
    expect(checkStartInputs({ ...INPUTS, task_title: '', task_brief_md: '' })).toEqual({ field: 'task_title', reason: 'blank' });
    expect(checkStartInputs({ ...INPUTS, task_brief_md: '\u202e' })).toEqual({ field: 'task_brief_md', reason: 'forbidden_char' });
    expect(checkStartInputs({ ...INPUTS, repo_id: 1, task_title: null })).toBeNull(); // a non-string value is the schema's to refuse
  });
});

describe('actions (1.3 "Actions", L11)', () => {
  const act = (kind: string, id: string, extra: O = {}): O => ({ kind, action_id: id, label: null, ...extra });
  it('accepts distinct once-only kinds, up to eight choose_option with distinct ordinals, and repeated navigate or dismiss with distinct ids', () => {
    expect(checkActions([])).toBeNull();
    expect(checkActions([act('mark_reviewed', 'a'), act('request_changes', 'b'), act('reject', 'c'), act('hold', 'd'), act('snooze', 'e', { minutes: 5 })])).toBeNull();
    expect(checkActions([1, 2, 3, 4, 5, 6, 7, 8].map((n) => act('choose_option', `opt-${n}`, { ordinal: n })))).toBeNull();
    expect(checkActions([act('navigate', 'n1'), act('navigate', 'n2'), act('dismiss', 'd1'), act('dismiss', 'd2')])).toBeNull();
  });
  it('refuses a once-only kind twice, a repeated ordinal and a repeated action_id', () => {
    expect(checkActions([act('mark_reviewed', 'a'), act('mark_reviewed', 'b')])).toBe(RULE.actionsKind);
    for (const kind of ['request_changes', 'reject', 'hold', 'snooze']) expect(checkActions([act(kind, 'a'), act(kind, 'b')]), kind).toBe(RULE.actionsKind);
    expect(checkActions([act('choose_option', 'a', { ordinal: 2 }), act('choose_option', 'b', { ordinal: 2 })])).toBe(RULE.actionsOrdinal);
    expect(checkActions([act('navigate', 'same'), act('dismiss', 'same')])).toBe(RULE.actionsId);
    expect(checkActions([act('navigate', 'x'), act('navigate', 'x')])).toBe(RULE.actionsId);
  });
  it('reports the first violating element, kind before ordinal before action_id', () => {
    expect(checkActions([act('mark_reviewed', 'a'), act('mark_reviewed', 'a')])).toBe(RULE.actionsKind);
    expect(checkActions([act('choose_option', 'a', { ordinal: 1 }), act('choose_option', 'a', { ordinal: 1 })])).toBe(RULE.actionsOrdinal);
  });
});

describe('the walk over a real frame: one defect, the rule, the path and the code', () => {
  it('passes the unbroken frames', () => {
    for (const [ref, f] of [
      [RES['query.inbox.get'], gate()],
      [RES['query.inbox.get'], decision()],
      [RES['query.approval.get'], lease()],
      [RES['query.approval.get'], resume()],
      [RES['query.approval.get'], launch()],
      [RES['query.workspace.tree'], tree()]
    ] as [string, O][]) expect(checkSemanticAfterSchema(ref!, f as never)).toEqual(ok);
  });

  it('Addr in a response, in an array element and in a request', () => {
    const t = tree();
    t['data'].projects[0].sandboxes[0].addr = 'Bad Name';
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, t as never)).toEqual(violation(RULE.addr, '/data/projects/0/sandboxes/0/addr'));
    const r = resume();
    r['data'].kind_body.runs[0].target_scope.bound_targets = [{ kind: 'local', instance: 'crew-impl' }, { kind: 'remote', worker: 'local', instance: 'x' }];
    expect(checkSemanticAfterSchema(RES['query.approval.get']!, r as never)).toEqual(violation(RULE.addr, '/data/kind_body/runs/0/target_scope/bound_targets/1/worker'));
    expect(checkSemanticAfterSchema(REQ['query.sandbox.status']!, request('query.sandbox.status', { sandbox_addr: 'a\u202eb' }))).toEqual(violation(RULE.addr, '/params/sandbox_addr'));
    expect(checkSemanticAfterSchema(REQ['query.sandbox.status']!, request('query.sandbox.status', { sandbox_addr: 'crew-impl' }))).toEqual(ok);
  });

  it('thread id in a request', () => {
    expect(checkSemanticAfterSchema(REQ['query.thread.events']!, request('query.thread.events', { sandbox_addr: 'a', thread_id: '-a' }))).toEqual(violation(RULE.threadId, '/params/thread_id'));
    expect(checkSemanticAfterSchema(REQ['query.thread.events']!, request('query.thread.events', { sandbox_addr: 'a', thread_id: 'main' }))).toEqual(ok);
  });

  it('HostUrl and GitOid', () => {
    const l = launch();
    l['data'].kind_body.security_delta[0] = { code: 'remote_write_granted', server: 'mcp-docs', endpoint: 'https://example.invalid/mcp' };
    expect(checkSemanticAfterSchema(RES['query.approval.get']!, l as never)).toEqual(ok);
    l['data'].kind_body.security_delta[0].endpoint = 'javascript:alert(1)';
    expect(checkSemanticAfterSchema(RES['query.approval.get']!, l as never)).toEqual(violation(RULE.hostUrl, '/data/kind_body/security_delta/0/endpoint'));
    const g = gate();
    g['data'].expected_commit_sha = 'a'.repeat(41);
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never)).toEqual(violation(RULE.gitOid, '/data/expected_commit_sha'));
    g['data'].expected_commit_sha = 'a'.repeat(64);
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never)).toEqual(ok);
  });

  it('OperatorIdent on a card, a response row and a request binding, each named by its own field', () => {
    const l = lease();
    l['data'].kind_body.inputs.instance_name = '-a';
    expect(checkSemanticAfterSchema(RES['query.approval.get']!, l as never)).toEqual(violation(operatorIdentRule('instance_name'), '/data/kind_body/inputs/instance_name'));
    const l2 = lease();
    l2['data'].kind_body.inputs.repo_id = '.a';
    expect(checkSemanticAfterSchema(RES['query.approval.get']!, l2 as never)).toEqual(violation(operatorIdentRule('repo_id'), '/data/kind_body/inputs/repo_id'));
    const g = gate();
    g['data'].expected_repo_id = '.a';
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never)).toEqual(violation(operatorIdentRule('expected_repo_id'), '/data/expected_repo_id'));
    const r = resume();
    r['data'].kind_body.runs[0].instance_name = '-x';
    expect(checkSemanticAfterSchema(RES['query.approval.get']!, r as never)).toEqual(violation(operatorIdentRule('instance_name'), '/data/kind_body/runs/0/instance_name'));
    const binding = BINDING;
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, resolve({ action_id: 'approve' }, binding) as never)).toEqual(ok);
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, resolve({ action_id: 'approve' }, { ...binding, expected_repo_id: '-a' }) as never)).toEqual(
      violation(operatorIdentRule('expected_repo_id'), '/binding/expected_repo_id')
    );
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, resolve({ action_id: 'approve' }, { ...binding, expected_tree_oid: 'c'.repeat(41) }) as never)).toEqual(violation(RULE.gitOid, '/binding/expected_tree_oid'));
  });

  it('START_INPUTS_INVALID names the field and the reason, and carries no value', () => {
    expect(checkSemanticAfterSchema(REQ['command.workflow.start']!, start(INPUTS) as never)).toEqual(ok);
    const bad = checkSemanticAfterSchema(REQ['command.workflow.start']!, start({ ...INPUTS, task_title: 'a\u202eb' }) as never);
    expect(bad).toEqual({ ok: false, rule: 'semantic.start_input.task_title', path: '/params/inputs/task_title', code: 'START_INPUTS_INVALID', start: { field: 'task_title', reason: 'forbidden_char' } });
    expect(JSON.stringify(bad)).not.toContain('\u202e');
    expect(checkSemanticAfterSchema(REQ['command.workflow.start']!, start({ ...INPUTS, instance_name: `${'a'.repeat(62)}-` }) as never)).toEqual(ok);
    // the byte cap of the two text fields is `too_long`, not the generic rule, and a longer title in bytes still reaches START_INPUTS_INVALID
    expect(checkSemanticAfterSchema(REQ['command.workflow.start']!, start({ ...INPUTS, task_title: '\u00e9'.repeat(101) }) as never)).toMatchObject({ code: 'START_INPUTS_INVALID', start: { field: 'task_title', reason: 'too_long' } });
  });

  it('x-oc-max-bytes is checked wherever the schema carries it, on the bytes and not the characters', () => {
    const page = (text: string): O => reply({ item_id: 'hi-pl-01', item_revision: 1, blob_sha256: '0'.repeat(64), page_number: 1, total_pages: 1, page: { text, source: 'sandbox', truncated: false } });
    expect(checkSemanticAfterSchema(RES['query.inbox.artifact']!, page('a'.repeat(16384)) as never)).toEqual(ok);
    expect(checkSemanticAfterSchema(RES['query.inbox.artifact']!, page('\u00e9'.repeat(8192)) as never)).toEqual(ok);
    expect(checkSemanticAfterSchema(RES['query.inbox.artifact']!, page('\u00e9'.repeat(8193)) as never)).toEqual(violation(RULE.maxBytes, '/data/page/text'));
    expect(checkSemanticAfterSchema(RES['query.inbox.artifact']!, page('\u20ac'.repeat(5462)) as never)).toEqual(violation(RULE.maxBytes, '/data/page/text'));
    const l = lease();
    l['data'].kind_body.inputs.task_brief_md.text = '\u20ac'.repeat(2731);
    expect(checkSemanticAfterSchema(RES['query.approval.get']!, l as never)).toEqual(violation(RULE.maxBytes, '/data/kind_body/inputs/task_brief_md/text'));
  });

  it('the resolve note is measured on its sanitised bytes: a control character grows to three, a tag character shrinks to three', () => {
    const note = (text: string): O => resolve({ action_id: 'approve', note: text });
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, note('\u0001'.repeat(682)) as never)).toEqual(ok);
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, note('\u0001'.repeat(683)) as never)).toEqual(violation(RULE.noteBytes, '/params/note'));
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, note('\u{e0001}'.repeat(513)) as never)).toEqual(ok);
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, note('a'.repeat(2048)) as never)).toEqual(ok);
    expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, note('\u00e9'.repeat(1025)) as never)).toEqual(violation(RULE.noteBytes, '/params/note'));
  });

  it('error: field and reason are present if and only if the code is START_INPUTS_INVALID', () => {
    const err = (error: O): O => failure(error);
    expect(checkSemanticAfterSchema(ERR, err({ code: 'FRAME_INVALID' }) as never, START)).toEqual(ok);
    expect(checkSemanticAfterSchema(ERR, err({ code: 'START_INPUTS_INVALID', field: 'task_title', reason: 'blank' }) as never, START)).toEqual(ok);
    expect(checkSemanticAfterSchema(ERR, err({ code: 'START_INPUTS_INVALID', reason: 'blank' }) as never, START)).toEqual(violation(RULE.errorFields, '/error'));
    expect(checkSemanticAfterSchema(ERR, err({ code: 'START_INPUTS_INVALID', field: 'task_title' }) as never, START)).toEqual(violation(RULE.errorFields, '/error'));
    expect(checkSemanticAfterSchema(ERR, err({ code: 'START_INPUTS_INVALID' }) as never, START)).toEqual(violation(RULE.errorFields, '/error'));
    expect(checkSemanticAfterSchema(ERR, err({ code: 'FRAME_INVALID', field: 'task_title' }) as never, START)).toEqual(violation(RULE.errorFields, '/error/field'));
    expect(checkSemanticAfterSchema(ERR, err({ code: 'FRAME_INVALID', reason: 'blank' }) as never, START)).toEqual(violation(RULE.errorFields, '/error/reason'));
    expect(checkSemanticAfterSchema(ERR, err({ code: 'FRAME_INVALID', field: 'task_title', reason: 'blank' }) as never, START)).toEqual(violation(RULE.errorFields, '/error/field'));
  });

  it('workflow.start result: the invalidate key is the request_id', () => {
    const data = (key: string): O => reply({ request_id: 'apr-1', workflow_plan_digest: '0'.repeat(64), invalidates: [{ topic: 'approvals', key }] });
    expect(checkSemanticAfterSchema(RES['command.workflow.start']!, data('apr-1') as never)).toEqual(ok);
    expect(checkSemanticAfterSchema(RES['command.workflow.start']!, data('apr-2') as never)).toEqual(violation(RULE.invalidateKey, '/data/invalidates/0/key'));
  });

  it('actions of a decision gate, an advisory item and a code_review gate', () => {
    const d = decision();
    const first = d['data'].actions[0];
    d['data'].actions.push({ ...first });
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, d as never)).toEqual(violation(RULE.actionsOrdinal, '/data/actions'));
    const d2 = decision();
    d2['data'].actions[1].ordinal = d2['data'].actions[0].ordinal;
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, d2 as never)).toEqual(violation(RULE.actionsOrdinal, '/data/actions'));
    const d3 = decision();
    d3['data'].actions[1].action_id = d3['data'].actions[0].action_id;
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, d3 as never)).toEqual(violation(RULE.actionsId, '/data/actions'));
    const g = gate();
    g['data'].actions[1] = { ...g['data'].actions[0] };
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never)).toEqual(violation(RULE.actionsKind, '/data/actions'));
    const adv = frame('pl-gate-open-advisory', 'query.inbox.get:hi-pl-02');
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, adv as never)).toEqual(ok);
    adv['data'].actions.push({ kind: 'snooze', action_id: 'snooze-1', label: null, minutes: 5 });
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, adv as never)).toEqual(ok);
    adv['data'].actions.push({ kind: 'snooze', action_id: 'snooze-2', label: null });
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, adv as never)).toEqual(violation(RULE.actionsKind, '/data/actions'));
    const a = frame('pl-gate-pin-anomaly', 'query.inbox.get:hi-pl-01');
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, a as never)).toEqual(ok);
    a['data'].actions = [a['data'].actions[0], a['data'].actions[0]];
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, a as never)).toEqual(violation(RULE.actionsKind, '/data/actions'));
  });

  it('evidence descriptor: the formula, the page count and an approving action on a content_too_large item (1.3, V2)', () => {
    const at = (size: number, pages: number, tooLarge: boolean, actions?: O[]): O => {
      const g = gate();
      expect(g['data'].evidence_artifact.page_bytes).toBe(16384);
      g['data'].evidence_artifact = { ...g['data'].evidence_artifact, size_bytes: size, total_pages: pages, content_too_large: tooLarge };
      if (actions !== undefined) g['data'].actions = actions;
      return g;
    };
    const check = (g: O): O => checkSemanticAfterSchema(RES['query.inbox.get']!, g as never);
    expect(check(at(40960, 3, false))).toEqual(ok);
    expect(check(at(262144, 16, false))).toEqual(ok);
    expect(check(at(262145, 17, true, []))).toEqual(ok);
    expect(check(at(40960, 20, true, []))).toEqual(ok); // total_pages 20 at 40960 bytes with content_too_large true and no approving action
    expect(check(at(40960, 16, false))).toEqual(ok); // above the cut's own count, but no upper bound below 17
    expect(check(at(300000, 19, false))).toEqual(violation(RULE.evidenceTooLarge, '/data/evidence_artifact/content_too_large'));
    expect(check(at(40960, 3, true))).toEqual(violation(RULE.evidenceTooLarge, '/data/evidence_artifact/content_too_large'));
    expect(check(at(40960, 20, false))).toEqual(violation(RULE.evidenceTooLarge, '/data/evidence_artifact/content_too_large'));
    expect(check(at(262131, 16, false))).toEqual(ok);
    expect(check(at(40960, 2, false))).toEqual(violation(RULE.evidencePages, '/data/evidence_artifact/total_pages'));
    expect(check(at(16385, 1, false))).toEqual(violation(RULE.evidencePages, '/data/evidence_artifact/total_pages'));
    expect(check(at(16384, 1, false))).toEqual(ok);
    expect(check(at(300000, 19, true))).toEqual(violation(RULE.evidenceApproving, '/data/actions'));
    expect(check(at(300000, 19, true, [{ kind: 'reject', action_id: 'reject', label: null }]))).toEqual(ok);
    const none = gate();
    delete none['data'].evidence_artifact;
    expect(check(none)).toEqual(ok);
  });

  it('unique project ids, and only the second use is reported', () => {
    const t = tree();
    t['data'].projects.push({ ...t['data'].projects[0] }, { ...t['data'].projects[1] });
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, t as never)).toEqual(violation(RULE.uniqueProjectId, `/data/projects/${t['data'].projects.length - 2}/id`));
  });

  it('unique stage node_ref in workflow.definition: empty and non-contiguous accepted, only the second use reported', () => {
    expect(checkSemanticAfterSchema(RES['query.workflow.definition']!, workflowDef() as never)).toEqual(ok);
    const empty = workflowDef();
    empty['data'].stages = [];
    empty['data'].transitions = [];
    expect(checkSemanticAfterSchema(RES['query.workflow.definition']!, empty as never)).toEqual(ok);
    const nonContig = workflowDef();
    nonContig['data'].stages[1].node_ref = 5;
    nonContig['data'].stages[2].node_ref = 10;
    nonContig['data'].transitions[0].to_ref = 5;
    nonContig['data'].transitions[1].to_ref = 10;
    expect(checkSemanticAfterSchema(RES['query.workflow.definition']!, nonContig as never)).toEqual(ok);
    const adj = workflowDef();
    adj['data'].stages[2].node_ref = 1;
    expect(checkSemanticAfterSchema(RES['query.workflow.definition']!, adj as never)).toEqual(violation(RULE.uniqueNodeRef, '/data/stages/2/node_ref'));
    const nonAdj = workflowDef();
    nonAdj['data'].stages[2].node_ref = 0;
    expect(checkSemanticAfterSchema(RES['query.workflow.definition']!, nonAdj as never)).toEqual(violation(RULE.uniqueNodeRef, '/data/stages/2/node_ref'));
    const multi = workflowDef();
    multi['data'].stages.push({ ...multi['data'].stages[0] }, { ...multi['data'].stages[1] });
    expect(validateFrame(multi as never, RES['query.workflow.definition']!, undefined, () => true)).toEqual(violation(RULE.uniqueNodeRef, '/data/stages/3/node_ref'));
  });

  it('reachable_effects is sorted and without a repeat, on a lease card and on a resume entry', () => {
    for (const sorted of [['acquire_lane_lease', 'post_human_gate', 'run_safe_verify'], ['spawn_lane'], []]) {
      const l = lease();
      l['data'].kind_body.reachable_effects = sorted;
      expect(checkSemanticAfterSchema(RES['query.approval.get']!, l as never)).toEqual(ok);
    }
    for (const broken of [['post_human_gate', 'acquire_lane_lease'], ['spawn_lane', 'spawn_lane'], ['acquire_lane_lease', 'spawn_lane', 'run_safe_verify']]) {
      const l = lease();
      l['data'].kind_body.reachable_effects = broken;
      expect(checkSemanticAfterSchema(RES['query.approval.get']!, l as never)).toEqual(violation(RULE.sortedEffects, '/data/kind_body/reachable_effects'));
      const r = resume();
      r['data'].kind_body.runs[0].reachable_effects = broken;
      expect(checkSemanticAfterSchema(RES['query.approval.get']!, r as never)).toEqual(violation(RULE.sortedEffects, '/data/kind_body/runs/0/reachable_effects'));
    }
  });

  it('reports the first violation in schema property order, not the order of the frame\'s keys', () => {
    const t = tree();
    const sandbox = t['data'].projects[0].sandboxes[0];
    sandbox.threads[0].thread_id = '-x';
    sandbox.addr = 'Bad';
    const reordered = { ...sandbox };
    delete sandbox.addr;
    Object.assign(sandbox, { threads: reordered.threads, addr: 'Bad' });
    expect(Object.keys(sandbox).at(-1)).toBe('addr');
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, t as never)).toEqual(violation(RULE.addr, '/data/projects/0/sandboxes/0/addr'));
  });

  it('is deterministic and does not mutate the frame', () => {
    const g = gate();
    const before = JSON.stringify(g);
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never)).toEqual(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never));
    expect(JSON.stringify(g)).toBe(before);
  });
});

describe('the walk on synthetic schemas (the engine, apart from the contract)', () => {
  const failing = (rule: string): Rule => (value, at) => (value === 'bad' ? { rule, path: at.path, code: 'FRAME_INVALID' } : null);
  const files: SchemaFiles = {
    'a.json': {
      $defs: {
        root: {
          type: 'object',
          properties: {
            one: { $ref: '#/$defs/union' },
            list: { type: 'array', items: { $ref: '#/$defs/leaf' } },
            text: { type: 'string', 'x-oc-max-bytes': 3 },
            own: { type: 'string', 'x-oc-max-bytes': 1 },
            nullable: { type: ['object', 'null'], properties: { x: { type: 'string' } } },
            bare: {},
            count: { type: 'integer' },
            ratio: { type: 'number' },
            flag: { type: 'boolean' },
            either: { type: ['integer', 'null'] },
            fixed: { const: 'k' },
            choice: { enum: [1, 2] },
            ref_with_prop: { $ref: '#/$defs/named' },
            named_again: { $ref: '#/$defs/named' }
          }
        },
        leaf: { type: 'object', properties: { v: { type: 'string' } } },
        named: { type: 'string' },
        union: {
          oneOf: [
            { $ref: '#/$defs/tagA' },
            { oneOf: [{ $ref: 'b.json#/$defs/tagB' }, { type: 'object', properties: { tag: { const: 'c' }, nothing: {} } }] },
            { type: 'object', properties: { tag: { const: null }, other: { $ref: 'b.json#/$defs/nullTag' } }, required: ['tag'], additionalProperties: false }
          ]
        },
        tagA: { type: 'object', properties: { tag: { const: 'a' }, v: { type: 'string' } }, required: ['tag'], additionalProperties: false }
      }
    },
    'b.json': {
      $defs: {
        tagB: { type: 'object', properties: { tag: { $ref: '#/$defs/isB' }, v: { type: 'string' } }, required: ['tag'] },
        isB: { const: 'b' },
        nullTag: { type: 'string' }
      }
    }
  };
  const rules = new Map<string, Rule>([
    ['a.json#/$defs/leaf/v', failing('r.leaf')],
    ['a.json#/$defs/tagA/v', failing('r.a')],
    ['b.json#/$defs/tagB/v', failing('r.b')],
    ['a.json#/$defs/root/ref_with_prop', (value, at) => (at.prop === 'ref_with_prop' ? failing('r.prop')(value, at) : null)],
    ['a.json#/$defs/named', (value, at) => (value === 'named' ? { rule: `r.named.${at.prop}`, path: at.path, code: 'FRAME_INVALID' } : null)],
    ['a.json#/$defs/root/nullable/x', failing('r.nullable')]
  ]);
  const checker = new SemanticChecker(files, rules, new Set(['a.json#/$defs/root/own']));
  const run = (value: O): O => checker.check('a.json#/$defs/root', value as never);

  it('runs the rule at an address, passing the property name, in a def reached from a property', () => {
    expect(run({})).toEqual(ok);
    expect(run({ ref_with_prop: 'bad' })).toEqual(violation('r.prop', '/ref_with_prop'));
    expect(run({ ref_with_prop: 'named' })).toEqual(violation('r.named.ref_with_prop', '/ref_with_prop'));
    expect(run({ named_again: 'named' })).toEqual(violation('r.named.named_again', '/named_again'));
    expect(run({ named_again: 'other' })).toEqual(ok);
  });

  it('walks arrays and objects, and takes null where the type allows it', () => {
    expect(run({ list: [{ v: 'fine' }, { v: 'bad' }] })).toEqual(violation('r.leaf', '/list/1/v'));
    expect(run({ list: [{ v: 'fine' }] })).toEqual(ok);
    expect(run({ nullable: null })).toEqual(ok);
    expect(run({ nullable: { x: 'bad' } })).toEqual(violation('r.nullable', '/nullable/x'));
    expect(run({ count: 5, ratio: 1.5, flag: false, either: null, fixed: 'k', choice: 2 })).toEqual(ok);
    expect(run({ ratio: 2 })).toEqual(ok); // an integer is a number
  });

  it('does not say ok to what it could not check: a node that the walk does not follow, a value of the wrong type, a property the node lacks', () => {
    const unchecked = (path: string): O => violation(UNCHECKED_RULE, path);
    expect(UNCHECKED_RULE).toBe('semantic.unchecked');
    for (const value of [5, 'x', true, null, { anything: 1 }, ['x', true], []]) expect(run({ bare: value }), JSON.stringify(value)).toEqual(unchecked('/bare'));
    expect(run({ count: 'x' })).toEqual(unchecked('/count'));
    expect(run({ count: 1.5 })).toEqual(unchecked('/count'));
    expect(run({ count: null })).toEqual(unchecked('/count'));
    expect(run({ flag: 0 })).toEqual(unchecked('/flag'));
    expect(run({ either: 'x' })).toEqual(unchecked('/either'));
    expect(run({ text: 5 })).toEqual(unchecked('/text'));
    expect(run({ list: {} })).toEqual(unchecked('/list'));
    expect(run({ list: [5] })).toEqual(unchecked('/list/0'));
    expect(run({ nullable: 'x' })).toEqual(unchecked('/nullable'));
    expect(run({ nullable: { x: 'fine', y: 1 } })).toEqual(unchecked('/nullable/y'));
    expect(run({ unknown: 1 })).toEqual(unchecked('/unknown'));
    expect(run({ list: [{ v: 'fine', w: 1 }] })).toEqual(unchecked('/list/0/w'));
    expect(run({ fixed: 5 })).toEqual(unchecked('/fixed')); // a const-only node holds its const and nothing else
    expect(run({ fixed: 'j' })).toEqual(unchecked('/fixed'));
    expect(run({ choice: 3 })).toEqual(unchecked('/choice')); // not one of the enum
    expect(run({ choice: '1' })).toEqual(unchecked('/choice'));
    expect(run({ choice: 1 })).toEqual(ok);
    expect(checker.check('a.json#/$defs/root', 'x' as never)).toEqual(unchecked(''));
    expect(checker.check('a.json#/$defs/root', [] as never)).toEqual(unchecked(''));
    expect(checker.check('a.json#/$defs/root', null as never)).toEqual(unchecked(''));
  });

  it('applies x-oc-max-bytes to a string unless the address has its own rule', () => {
    expect(run({ text: 'abc' })).toEqual(ok);
    expect(run({ text: '\u00e9\u00e9' })).toEqual(violation(RULE.maxBytes, '/text'));
    expect(run({ own: 'a long text that the own rule measures' })).toEqual(ok);
  });

  it('selects the branch of a tagged oneOf by its tag, through $ref, a nested oneOf, a const behind a $ref and a null tag', () => {
    expect(run({ one: { tag: 'a', v: 'bad' } })).toEqual(violation('r.a', '/one/v'));
    expect(run({ one: { tag: 'b', v: 'bad' } })).toEqual(violation('r.b', '/one/v'));
    expect(run({ one: { tag: 'b', v: 'ok' } })).toEqual(ok);
    expect(run({ one: { tag: 'c' } })).toEqual(ok);
    expect(run({ one: { tag: null } })).toEqual(ok);
    // a value that fits no branch is a value that cannot be checked, never an ok
    for (const value of [{ tag: 'a', extra: 'bad' }, { v: 'bad' }, 'bad', ['bad'], null, { tag: 'zzz', v: 'bad' }]) expect(run({ one: value }), JSON.stringify(value)).toEqual(violation(UNCHECKED_RULE, '/one'));
  });

  it('a branch without required, properties or items is read as empty, and an array without items cannot be checked', () => {
    const sparse = new SemanticChecker({ 's.json': { $defs: { top: { oneOf: [{ type: 'object' }] }, list: { type: 'array' } } } }, new Map());
    expect(sparse.check('s.json#/$defs/top', {} as never)).toEqual(ok);
    expect(sparse.check('s.json#/$defs/top', { x: 1 } as never)).toEqual(violation(UNCHECKED_RULE, '')); // closed by absence of properties: no branch fits
    expect(sparse.check('s.json#/$defs/list', [1] as never)).toEqual(violation(UNCHECKED_RULE, ''));
    expect(sparse.check('s.json#/$defs/list', [] as never)).toEqual(violation(UNCHECKED_RULE, ''));
  });

  it('refuses a $ref it cannot follow, as a load error and not as an instance verdict', () => {
    const bad = (node: O): SemanticChecker => new SemanticChecker({ 'x.json': { $defs: { top: node, ok: { type: 'string' } } } }, new Map());
    expect(() => bad({ $ref: 'https://example.invalid/x.json' }).check('x.json#/$defs/top', {} as never)).toThrow(SemanticSchemaError);
    expect(() => bad({ $ref: '#/$defs/missing' }).check('x.json#/$defs/top', {} as never)).toThrow(/no def at/);
    expect(() => bad({ $ref: 'nofile.json#/$defs/ok' }).check('x.json#/$defs/top', {} as never)).toThrow(SemanticSchemaError);
    expect(() => bad({}).check('#/$defs/top', {} as never)).toThrow(SemanticSchemaError);
    expect(() => bad({ $ref: '#/$defs/ok' }).check('x.json#/$defs/nope', {} as never)).toThrow(SemanticSchemaError);
    expect(() => bad({}).check('x.json#/properties/top', {} as never)).toThrow(/unsupported/);
  });

  it('follows a $ref from the file that holds it, and caches what it resolved', () => {
    const resolved = checker.resolve('a.json', '#/$defs/leaf');
    expect(resolved.key).toBe('a.json#/$defs/leaf');
    expect(checker.resolve('a.json', '#/$defs/leaf')).toBe(resolved);
    expect(checker.resolve('b.json', 'a.json#/$defs/leaf').key).toBe('a.json#/$defs/leaf');
  });
});

/**
 * What a walk of the schema can reach from the dispatch targets: every address, with the semantic comment found at it (on a def, on a
 * property at any depth, on a `$ref` node) and, for an array, the def of its items.
 */
function reach(files: Record<string, O>, roots: string[]): Map<string, { comment: string | null; items: string | null }> {
  const reached = new Map<string, { comment: string | null; items: string | null }>();
  const resolveRef = (file: string, ref: string): { file: string; key: string; node: O } => {
    const [path, fragment] = ref.split('#') as [string, string];
    const target = path === '' ? file : path;
    const name = fragment.replace('/$defs/', '');
    return { file: target, key: `${target}#/$defs/${name}`, node: files[target]!['$defs'][name] };
  };
  const semanticComment = (node: O): string | null => (typeof node['$comment'] === 'string' && /semantic/i.test(node['$comment']) ? node['$comment'] : null);
  const visited = new Set<string>();
  function walk(file: string, node: O, address: string): void {
    if (typeof node['$ref'] === 'string') {
      const target = resolveRef(file, node['$ref']);
      // a node that is a $ref can carry its own comment too (it is the comment of the position, not of the def it points to)
      reached.set(address, { comment: semanticComment(node), items: null });
      if (!visited.has(`${address}>${target.key}`)) {
        visited.add(`${address}>${target.key}`);
        walk(target.file, target.node, target.key);
      }
      return;
    }
    const entry = reached.get(address) ?? { comment: null, items: null };
    entry.comment = semanticComment(node) ?? entry.comment;
    if (node['type'] === 'array' && typeof node['items']?.['$ref'] === 'string') entry.items = resolveRef(file, node['items']['$ref']).key;
    reached.set(address, entry);
    for (const branch of node['oneOf'] ?? []) walk(file, branch, address);
    for (const [name, child] of Object.entries<O>(node['properties'] ?? {})) walk(file, child, `${address}/${name}`);
    if (node['items'] !== undefined) walk(file, node['items'], `${address}/*`);
  }
  for (const ref of roots) {
    const target = resolveRef('', ref);
    walk(target.file, target.node, target.key);
  }
  return reached;
}

describe('the audit of schema comments sees a comment at any depth', () => {
  it('finds one on a def, on a nested property, on a $ref node, in a oneOf branch and in an array element', () => {
    const synthetic: Record<string, O> = {
      'a.json': {
        $defs: {
          root: {
            type: 'object',
            $comment: 'a semantic rule at the def',
            properties: {
              inner: { type: 'object', properties: { deep: { type: 'string', $comment: 'semantic, nested' } } },
              viaRef: { $ref: '#/$defs/leaf', $comment: 'a semantic rule on the ref node' },
              plain: { $ref: '#/$defs/leaf' },
              list: { type: 'array', items: { type: 'string', $comment: 'semantic, in an element' } },
              either: { oneOf: [{ type: 'string', $comment: 'semantic, in a branch' }] },
              quiet: { type: 'string', $comment: 'a note without the word' }
            }
          },
          leaf: { type: 'string' }
        }
      }
    };
    const reached = reach(synthetic, ['a.json#/$defs/root']);
    const commented = [...reached.entries()].filter(([, e]) => e.comment !== null).map(([address]) => address).sort();
    expect(commented).toEqual(
      ['a.json#/$defs/root', 'a.json#/$defs/root/either', 'a.json#/$defs/root/inner/deep', 'a.json#/$defs/root/list/*', 'a.json#/$defs/root/viaRef'].sort()
    );
  });
});

describe('the default table covers every position that the schema marks as a semantic rule', () => {
  const files = SCHEMA_FILES as Record<string, O>;
  const roots = [...Object.values(index.dispatch.requests), ...Object.values(index.dispatch.responses), ...Object.values(index.dispatch.events), index.dispatch.errors];
  const reached = reach(files, roots);

  /** Positions whose comment names a semantic rule that this layer does not enforce, each with the reason. */
  const NOT_ENFORCED: Record<string, string> = {
    'common.schema.json#/$defs/HostId': 'the grammar of PRD N HostId is not in the walkthrough: the schema class is all there is (open)',
    'common.schema.json#/$defs/OperatorIdent': 'no position references this def; the positions use ident_instance_name and ident_repo_id',
    'common.schema.json#/$defs/cursor': 'cursor decoding belongs to the host codec (projection spike 4.2) and the stream cursor to the host',
    'common.schema.json#/$defs/frame_id': 'a duplicate in-flight id needs the client state, which validation never reads (2.4)'
  };
  /** Positions with a semantic comment whose rule sits on another address, which this says. */
  const COVERED_ELSEWHERE: Record<string, string> = {};
  const ACTION_DEFS = ['queries.schema.json#/$defs/action', 'queries.schema.json#/$defs/advisory_action', 'queries.schema.json#/$defs/code_review_action', 'queries.schema.json#/$defs/reject_action'];

  it('reaches every address that has a rule (none is dead)', () => {
    for (const address of RULE_TABLE.keys()) expect(reached.has(address), `${address} is not reachable from any message`).toBe(true);
    expect(reached.size).toBeGreaterThan(1500);
  });

  it('has a rule for each position, at any depth, whose schema comment names a semantic rule, or lists why it has none', () => {
    const commented = [...reached.entries()].filter(([, e]) => e.comment !== null).map(([address]) => address);
    expect(commented.length).toBeGreaterThan(10);
    const defaults = new Set(['queries.schema.json#/$defs/action', 'queries.schema.json#/$defs/code_review_action']);
    const unaccounted: string[] = [];
    for (const address of commented) {
      if (defaults.has(address)) continue; // the multiplicity rules sit on the arrays of these defs, below
      if (!(RULE_TABLE.has(address) || address in NOT_ENFORCED || address in COVERED_ELSEWHERE)) unaccounted.push(address);
    }
    expect(unaccounted, 'positions whose comment names a semantic rule and that have no rule, no exemption and no covering rule').toEqual([]);
    for (const [address, covering] of Object.entries(COVERED_ELSEWHERE)) {
      expect(reached.get(address)?.comment, `${address} no longer has a semantic comment: drop it from COVERED_ELSEWHERE`).not.toBeNull();
      expect(RULE_TABLE.has(covering) || covering in NOT_ENFORCED, `${address} says ${covering} covers it, and nothing does`).toBe(true);
    }
    for (const address of Object.keys(NOT_ENFORCED)) expect(RULE_TABLE.has(address), `${address} is listed as not enforced but has a rule`).toBe(false);
    for (const address of Object.keys(NOT_ENFORCED)) expect(files[address.split('#')[0]!]!['$defs'][address.split('/$defs/')[1]!]['$comment'], address).toMatch(/semantic/i);
    expect(reached.has('common.schema.json#/$defs/OperatorIdent'), 'a def that is listed as unreferenced now has a position: give it a rule').toBe(false);
  });

  it('has the multiplicity rule on every array of actions', () => {
    const arrays = [...reached.entries()].filter(([, e]) => e.items !== null && ACTION_DEFS.includes(e.items)).map(([address]) => address);
    expect(arrays).toHaveLength(5);
    for (const address of arrays) expect(RULE_TABLE.has(address), address).toBe(true);
  });

  it('measures a string with its own rule only where a rule does (the two operator text fields through the start inputs, the note itself)', () => {
    for (const address of OWN_BYTE_RULE) {
      expect(reached.has(address), address).toBe(true);
      expect(files[address.split('#')[0]!]!['$defs'][address.split('/$defs/')[1]!]['type']).toBe('string');
    }
    expect(RULE_TABLE.has('commands.schema.json#/$defs/workflow_start_inputs')).toBe(true);
    expect(RULE_TABLE.has('common.schema.json#/$defs/inbox_resolve_note')).toBe(true);
    expect([...OWN_BYTE_RULE].sort()).toEqual(['common.schema.json#/$defs/inbox_resolve_note', 'common.schema.json#/$defs/start_task_brief', 'common.schema.json#/$defs/start_task_title']);
  });

  it('keys the default checker by the committed files, and a frame that was not schema-checked is not ok', () => {
    expect(SEMANTIC.check(RES['query.workspace.tree']!, { ...reply({}), data: 5 } as never)).toEqual(violation(UNCHECKED_RULE, '/data'));
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, reply({ gate_kind: 'nothing' }) as never)).toEqual(violation(UNCHECKED_RULE, '/data'));
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, reply({ projects: [], stray: 1 }) as never)).toEqual(violation(UNCHECKED_RULE, '/data/stray'));
    expect(Object.keys(SCHEMA_FILES).sort()).toEqual(['commands.schema.json', 'common.schema.json', 'envelope.schema.json', 'events.schema.json', 'queries.schema.json', 'surface.schema.json']);
  });
});

describe('Punycode against the reference codec (differential vectors, conformance/punycode.json)', () => {
  const doc = JSON.parse(readFileSync(new URL('../fixtures/conformance/punycode.json', import.meta.url), 'utf8')) as { vectors: { encoded: string; decoded: number[] }[]; invalid: string[] };

  it('decodes every vector to the code points that Python gave, and encodes them back to the same text', () => {
    expect(doc.vectors.length).toBeGreaterThanOrEqual(200);
    for (const { encoded, decoded } of doc.vectors) {
      expect(decodePunycode(encoded), encoded).toEqual(decoded);
      expect(encodePunycode(decoded), encoded).toBe(encoded);
    }
    expect(doc.vectors.some(({ decoded }) => decoded.some((c) => c > 0xffff))).toBe(true);
    expect(doc.vectors.some(({ encoded }) => !encoded.includes('-'))).toBe(true);
    expect(doc.vectors.some(({ encoded }) => encoded.includes('-') && !encoded.endsWith('-'))).toBe(true);
  });

  it('refuses every text that Python refused', () => {
    expect(doc.invalid.length).toBeGreaterThanOrEqual(150);
    for (const encoded of doc.invalid) expect(decodePunycode(encoded), encoded).toBeNull();
  });

  it('does not take a leading hyphen as an empty basic part, as Python does (the RFC reads it as an error)', () => {
    expect(decodePunycode('-a')).toBeNull();
    expect(decodePunycode('-')).toBeNull();
  });

  it('encodes the standard strings', () => {
    expect(encodePunycode([])).toBe('');
    expect(encodePunycode([0x61, 0x62, 0x63])).toBe('abc-');
    expect(encodePunycode([0x62, 0xfc, 0x63, 0x68, 0x65, 0x72])).toBe('bcher-kva');
    expect(encodePunycode([0x1f4a9])).toBe('ls8h');
    expect(encodePunycode([0x430, 0x440, 0x440, 0x4cf, 0x435])).toBe('80ak6aa92e');
  });
});

describe('the HostUrl host: the A-label rule (decode, re-encode, category, NFC) and the numeric final label', () => {
  const host = (name: string): boolean => isHostUrl(`https://${name}/`);
  it('admits a label of letters, marks and digits in NFC, and refuses what IDNA2008 would not allow', () => {
    for (const label of ['xn--80ak6aa92e', 'xn--bcher-kva', 'xn--tda', 'xn--zca', 'xn--4xa', 'xn--9hb', 'xn--wgv71a119e', 'xn--0-j05e']) expect(host(`${label}.example`), label).toBe(true);
    for (const label of ['xn--a-ecp', 'xn--a-qin', 'xn--z9zr41r', 'xn--dca', 'xn--lsa', 'xn--e-xbb', 'xn--a-fda', 'xn--a-tgn', 'xn--ab-1ca', 'xn--ls8h', 'xn---a', 'xn--b', 'xn--abc-']) expect(host(`${label}.example`), label).toBe(false);
  });
  it('refuses the invisible, filler and unassigned code points that the category test alone lets through, and a hyphen at either end', () => {
    // each label decodes to the code points in the comment (Python's codec); the marks and letter-modifiers are in admitted categories
    const refused: [string, string][] = [
      ['xn--a-ipu', 'a U+3164 (Hangul filler, in the sanitise set)'],
      ['xn--a-2bh', 'U+115F a (Hangul choseong filler, in the sanitise set)'],
      ['xn--a-fw0i', 'a U+FFA0 (halfwidth Hangul filler, in the sanitise set)'],
      ['xn--a-bga1355q', 'a U+FE0F e-acute (variation selector 16, a joiner kept in Authored but default-ignorable)'],
      ['xn--9ca86164p', 'e-acute U+E0100 (variation selector 17, default-ignorable)'],
      ['xn--9ca24j', 'e-acute U+034F (combining grapheme joiner, default-ignorable)'],
      ['xn--9ca859i', 'e-acute U+180B (Mongolian free variation selector, default-ignorable)'],
      ['xn--9ca74y', 'U+0640 e-acute (Arabic tatweel, an Lm that IDNA2008 disallows)'],
      ['xn--a-std', 'U+0903 a (a spacing mark first: in the admitted and NFC tables, so only the leading-mark test refuses it)'],
      ['xn--a-kzf', 'U+0E31 a (a Thai non-spacing mark first)'],
      ['xn----bga', 'a hyphen, then e-acute'],
      ['xn----9fa', 'e-acute, then a hyphen'],
      [`xn--${encodePunycode([0x378])}`, 'U+0378, unassigned in Unicode 17.0'],
      [`xn--${encodePunycode([0x61, 0x378])}`, 'a U+0378']
    ];
    for (const [label, why] of refused) expect(host(`${label}.example`), `${label}: ${why}`).toBe(false);
    expect(decodePunycode('a-ipu')).toEqual([0x61, 0x3164]);
    expect(decodePunycode('9ca74y')).toEqual([0x640, 0xe9]);
    expect(decodePunycode('--bga')).toEqual([0x2d, 0xe9]);
  });
  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('reads the Unicode version that it pins, and its table of default-ignorable code points is the engine\'s own', () => {
    expect(UNICODE_VERSION).toBe('17.0');
    expect(process.versions.unicode, 'the engine has other category data than the README pins').toBe(UNICODE_VERSION);
    const property = /\p{Default_Ignorable_Code_Point}/u;
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const listed = DEFAULT_IGNORABLE.some(([from, to]) => codePoint >= from && codePoint <= to);
      if (listed !== property.test(String.fromCodePoint(codePoint))) throw new Error(`U+${codePoint.toString(16)}: the table and the engine disagree`);
    }
    expect(DEFAULT_IGNORABLE).toHaveLength(17);
  }, 60_000);
  const tables = JSON.parse(readFileSync(new URL('./unicode17-label-tables.json', import.meta.url), 'utf8')) as { unicode_version: string; idna_label: number[]; mark: number[]; nfc_not_yes: number[]; ccc: number[]; format: number[]; digit_zero: number[] };
  const inTable = (table: number[], codePoint: number): boolean => inRangeTable(table, codePoint);

  it('reads committed Unicode 17.0 tables, never the runtime\'s own data: the module has no property escape and no call of normalize', () => {
    expect(tables.unicode_version).toBe(UNICODE_VERSION);
    expect([LABEL_TABLES.idna_label, LABEL_TABLES.mark, LABEL_TABLES.nfc_not_yes, LABEL_TABLES.ccc, LABEL_TABLES.format, LABEL_TABLES.digit_zero]).toEqual([tables.idna_label, tables.mark, tables.nfc_not_yes, tables.ccc, tables.format, tables.digit_zero]);
    const source = readFileSync(new URL('./semantic.ts', import.meta.url), 'utf8');
    expect(source.includes('\\p{')).toBe(false);
    expect(source.includes('.normalize(')).toBe(false);
    const spy = vi.spyOn(String.prototype, 'normalize').mockImplementation(() => {
      throw new Error('the A-label rule must not ask the engine for NFC');
    });
    try {
      expect(isHostUrl('https://xn--80ak6aa92e.example/')).toBe(true);
      expect(isHostUrl('https://xn--e-xbb.example/')).toBe(false);
    } finally {
      spy.mockRestore();
    }
  });

  it('has well-formed tables, which the module also checks when it loads', () => {
    for (const [name, stride] of [['idna_label', 2], ['mark', 2], ['nfc_not_yes', 2], ['ccc', 3], ['format', 2]] as const) expect(tableProblem(tables[name], stride), name).toBeNull();
    expect(zeroListProblem(tables.digit_zero)).toBeNull();
    expect(assertLabelTables(tables)).toBe(tables);
    expect(new Set(tables.ccc.filter((_, i) => i % 3 === 2)).size).toBe(55);
    expect(tables.ccc.filter((_, i) => i % 3 === 2).every((v) => v >= 1 && v <= 254)).toBe(true);
  });

  it('finds a malformed table at load: odd length, a range out of the code space, backwards, overlapping or touching, a bad class', () => {
    expect(tableProblem([1, 2, 5], 2)).toMatch(/multiple of 2/);
    expect(tableProblem([1, 2, 5, 6, 9], 2)).toMatch(/multiple of 2/);
    expect(tableProblem([1, 2, 5, 6, 9, 10, 0, 0, 0], 3)).toMatch(/class/);
    expect(tableProblem([], 2)).toBeNull();
    expect(tableProblem([0, 0x10ffff], 2)).toBeNull();
    expect(tableProblem([-1, 2], 2)).toMatch(/inside/);
    expect(tableProblem([0, 0x110000], 2)).toMatch(/inside/);
    expect(tableProblem([1.5, 2], 2)).toMatch(/inside/);
    expect(tableProblem([5, 4], 2)).toMatch(/from <= to/);
    expect(tableProblem([1, 5, 5, 8], 2)).toMatch(/ascend apart/);
    expect(tableProblem([1, 5, 3, 8], 2)).toMatch(/ascend apart/);
    expect(tableProblem([1, 5, 6, 8], 2)).toMatch(/ascend apart/);
    expect(tableProblem([1, 5, 7, 8], 2)).toBeNull();
    expect(tableProblem([1, 5, 230], 3)).toBeNull();
    expect(tableProblem([1, 5, 0], 3)).toMatch(/class/);
    expect(tableProblem([1, 5, 255], 3)).toMatch(/class/);
    expect(tableProblem([1, 5, 1.5], 3)).toMatch(/class/);
    expect(tableProblem([1, 5, 230, 6, 8, 230], 3)).toMatch(/ascend apart/); // touching with the same class: one range
    expect(tableProblem([1, 5, 230, 6, 8, 220], 3)).toBeNull(); // touching with another class is two ranges
    expect(tableProblem([1, 5, 230, 5, 8, 220], 3)).toMatch(/ascend apart/);
    const bad = { ...tables, nfc_not_yes: [5, 4] };
    expect(() => assertLabelTables(bad)).toThrow(SemanticSchemaError);
    expect(() => assertLabelTables(bad)).toThrow(/nfc_not_yes/);
    expect(() => assertLabelTables({ ...tables, ccc: [1, 2] })).toThrow(/ccc/);
    expect(() => assertLabelTables({ ...tables, idna_label: [3] })).toThrow(/idna_label/);
    expect(() => assertLabelTables({ ...tables, format: [5, 4] })).toThrow(/format/);
    expect(() => assertLabelTables({ ...tables, digit_zero: [0x30, 0x35] })).toThrow(/digit_zero/);
    expect(zeroListProblem([])).toBeNull();
    expect(zeroListProblem([0x30, 0x40])).toBeNull();
    expect(zeroListProblem([0x30, 0x3a])).toBeNull();
    expect(zeroListProblem([0x30, 0x39])).toMatch(/ten or more/);
    expect(zeroListProblem([0x40, 0x30])).toMatch(/ten or more/);
    expect(zeroListProblem([-1])).toMatch(/room for ten/);
    expect(zeroListProblem([0x10fff7])).toMatch(/room for ten/);
    expect(zeroListProblem([1.5])).toMatch(/room for ten/);
  });

  it('refuses to load with a malformed table: the module throws when it is imported over one', async () => {
    vi.resetModules();
    vi.doMock('./unicode17-label-tables.json', () => ({ default: { ...tables, mark: [5, 4] } }));
    try {
      await expect(import('./semantic')).rejects.toThrow(/mark: range 0 is not inside/);
    } finally {
      vi.doUnmock('./unicode17-label-tables.json');
      vi.resetModules();
    }
    const again = await import('./semantic');
    expect(again.LABEL_TABLES.mark).toEqual(tables.mark);
  });

  it('pins the bytes of the file, as the README says, so that a port reads the same tables', () => {
    const sha256 = createHash('sha256').update(readFileSync(new URL('./unicode17-label-tables.json', import.meta.url))).digest('hex');
    expect(sha256).toBe('8a2f6a935fbed366a90737a25eed674e87a2ed5716a9444072b01b04161692d3');
    expect(readFileSync(new URL('../fixtures/conformance/README.md', import.meta.url), 'utf8')).toContain(`\`${sha256}\``);
  });

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('are the engine\'s own over U+0000 to U+10FFFF: the mark test, and NFC_Quick_Check No or Maybe', () => {
    const mark = /^\p{M}$/u;
    const maybe = new Set<number>();
    const changes = new Set<number>();
    const composites: [number, number][] = []; // NFC-stable code points with a longer NFD form, with the first code point of it
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const text = String.fromCodePoint(codePoint);
      if (text.normalize('NFC') !== text) changes.add(codePoint);
      else {
        const parts = [...text.normalize('NFD')];
        for (const part of parts.slice(1)) maybe.add(part.codePointAt(0)!);
        if (parts.length > 1) composites.push([codePoint, parts[0]!.codePointAt(0)!]);
      }
    }
    // the closure: a stable composite whose decomposition starts with a member is a member, until nothing changes
    const closed = new Set<number>();
    for (let grew = true; grew; ) {
      grew = false;
      for (const [codePoint, first] of composites) {
        if (!closed.has(codePoint) && !maybe.has(codePoint) && (changes.has(first) || maybe.has(first) || closed.has(first))) {
          closed.add(codePoint);
          grew = true;
        }
      }
    }
    expect([...closed].sort((a, b) => a - b)).toEqual([0x113c5, 0x113c7, 0x113c8, 0x16121, 0x16122, 0x16123, 0x16124, 0x16125, 0x16126, 0x16127, 0x16128, 0x16d68]);
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const text = String.fromCodePoint(codePoint);
      const notYes = changes.has(codePoint) || maybe.has(codePoint) || closed.has(codePoint);
      if (inTable(tables.mark, codePoint) !== mark.test(text)) throw new Error(`U+${codePoint.toString(16)}: mark disagrees with the engine`);
      if (inTable(tables.nfc_not_yes, codePoint) !== notYes) throw new Error(`U+${codePoint.toString(16)}: nfc_not_yes disagrees with the engine`);
    }
    expect(maybe.has(0x301) && maybe.has(0x93c) && maybe.has(0x1161) && maybe.has(0x11a8)).toBe(true);
  }, 60_000);

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit (about 2 s).
  it('has combining classes that the engine agrees with: the order that NFD gives two marks, in both directions, and no class where the table has none', () => {
    const stable = (codePoint: number): boolean => String.fromCodePoint(codePoint).normalize('NFD') === String.fromCodePoint(codePoint);
    const representative = new Map<number, number>(); // one NFD-stable code point of each class
    const classOf = (codePoint: number): number => combiningClass(tables.ccc, codePoint);
    for (let i = 0; i < tables.ccc.length; i += 3) {
      for (let codePoint = tables.ccc[i]!; codePoint <= tables.ccc[i + 1]!; codePoint += 1) {
        if (!representative.has(tables.ccc[i + 2]!) && stable(codePoint)) representative.set(tables.ccc[i + 2]!, codePoint);
      }
    }
    expect(representative.size).toBe(55);
    const reorders = (first: number, second: number): boolean => {
      const text = String.fromCodePoint(first, second);
      return text.normalize('NFD') !== text;
    };
    let checked = 0;
    for (let i = 0; i < tables.ccc.length; i += 3) {
      for (let codePoint = tables.ccc[i]!; codePoint <= tables.ccc[i + 1]!; codePoint += 1) {
        if (!stable(codePoint)) continue;
        for (const [value, reference] of representative) {
          // m r reorders when class(m) > class(r); r m reorders when class(r) > class(m); a class is exact only if both agree
          if (reorders(codePoint, reference) !== classOf(codePoint) > value) throw new Error(`U+${codePoint.toString(16)} then U+${reference.toString(16)}`);
          if (reorders(reference, codePoint) !== value > classOf(codePoint)) throw new Error(`U+${reference.toString(16)} then U+${codePoint.toString(16)}`);
          checked += 1;
        }
      }
    }
    expect(checked).toBeGreaterThan(20000);
    // a code point that the table gives class 0 reorders with nothing: a mark of class 240 before it and a mark of class 1 after it stay
    const high = 0x345; // class 240
    const low = 0x334; // class 1
    expect([classOf(high), classOf(low)]).toEqual([240, 1]);
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      if (classOf(codePoint) !== 0 || !stable(codePoint)) continue;
      if (reorders(high, codePoint) || reorders(codePoint, low)) throw new Error(`U+${codePoint.toString(16)} has a combining class that the table lacks`);
    }
  }, 60_000);

  it('refuses combining marks in decreasing class (the reviewer\'s two labels), and accepts equal or rising classes', () => {
    expect(decodePunycode('9ca62ida')).toEqual([0xe9, 0x315, 0x316]);
    expect(decodePunycode('9ca455eca')).toEqual([0xe9, 0xf72, 0xf71]);
    expect(isHostUrl('https://xn--9ca62ida.example/')).toBe(false);
    expect(isHostUrl('https://xn--9ca455eca.example/')).toBe(false);
    expect(String.fromCodePoint(0xe9, 0x315, 0x316).normalize('NFC')).not.toBe(String.fromCodePoint(0xe9, 0x315, 0x316));
    // the same marks in canonical order are in NFC and are admitted
    for (const marks of [[0x316, 0x315], [0xf71, 0xf72]]) {
      const label = [0xe9, ...marks];
      expect(String.fromCodePoint(...label).normalize('NFC')).toBe(String.fromCodePoint(...label));
      expect(isNfcQuickYes(label)).toBe(true);
      expect(isHostUrl(`https://xn--${encodePunycode(label)}.example/`), encodePunycode(label)).toBe(true);
    }
    expect(isNfcQuickYes([0x61, 0x316, 0x316])).toBe(true); // equal classes
    expect(isNfcQuickYes([0x61, 0x316, 0x62, 0x316])).toBe(true); // a starter resets the class
    expect(isNfcQuickYes([0x61, 0x315, 0x62, 0x316])).toBe(true);
    expect(isNfcQuickYes([0x61, 0x315, 0x316])).toBe(false);
    expect(isNfcQuickYes([0x61, 0x301])).toBe(false); // U+0301 can combine: it is not Yes
    expect(isNfcQuickYes([0x212b])).toBe(false); // changes under NFC
    expect(combiningClass(tables.ccc, 0x315)).toBe(232);
    expect(combiningClass(tables.ccc, 0x316)).toBe(220);
    expect(combiningClass(tables.ccc, 0x61)).toBe(0);
    expect(combiningClass([], 0x316)).toBe(0);
  });

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('is closed: every NFC-stable code point whose decomposition starts with a code point of nfc_not_yes is in nfc_not_yes', () => {
    // the NFD and NFC forms are inputs here; the derivation of the table is not used, so a gap in it cannot hide
    let checked = 0;
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const text = String.fromCodePoint(codePoint);
      if (text.normalize('NFC') !== text) continue;
      const parts = [...text.normalize('NFD')];
      if (parts.length > 1 && inTable(tables.nfc_not_yes, parts[0]!.codePointAt(0)!)) {
        checked += 1;
        if (!inTable(tables.nfc_not_yes, codePoint)) throw new Error(`U+${codePoint.toString(16)} begins with U+${parts[0]!.codePointAt(0)!.toString(16)} and is not in nfc_not_yes`);
      }
    }
    expect(checked).toBeGreaterThanOrEqual(12);
    for (const codePoint of [0x113c5, 0x113c7, 0x113c8, 0x16121, 0x16128, 0x16d68]) expect(inTable(tables.nfc_not_yes, codePoint), codePoint.toString(16)).toBe(true);
    for (const codePoint of [0x113c2, 0x1611e, 0x16d67]) expect(inTable(tables.nfc_not_yes, codePoint), `${codePoint.toString(16)} (the code point that they begin with)`).toBe(true);
  }, 60_000);

  it('refuses the five labels of Tulu-Tigalari, Gurung Khema and Kirat Rai that the first derivation let through, and what is composed or decomposed in the same scripts', () => {
    for (const [label, cps] of [
      ['0q1d0d', [0x1138b, 0x113c5]],
      ['0q1d4d', [0x1138b, 0x113c7]],
      ['0q1d6d', [0x1138b, 0x113c8]],
      ['5i0fka', [0x16d63, 0x16d68]],
      ['bj0fb', [0x16d69, 0x16d68]]
    ] as [string, number[]][]) {
      expect(decodePunycode(label), label).toEqual(cps);
      expect(String.fromCodePoint(...cps).normalize('NFC'), label).not.toBe(String.fromCodePoint(...cps));
      expect(isNfcQuickYes(cps), label).toBe(false);
      expect(isHostUrl(`https://xn--${label}.example/`), label).toBe(false);
    }
    // the decomposed forms of the same composites, and a composite alone (a mark, so first in a label it is refused anyway)
    for (const cps of [[0x1138b, 0x113c2, 0x113c2], [0x1138b, 0x113c2, 0x113b8], [0x16d63, 0x16d67, 0x16d67], [0x113c5], [0x16121]]) expect(isHostUrl(`https://xn--${encodePunycode(cps)}.example/`), cps.map((c) => c.toString(16)).join(' ')).toBe(false);
  });

  // Brute force over about a million pairs (4 s under coverage): walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('is sound against the engine for every pair that can combine: a starter that begins a decomposition, or a-z, then any code point that is later in one, or composed', () => {
    const later = new Set<number>();
    const first = new Set<number>();
    const composed = new Set<number>();
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const text = String.fromCodePoint(codePoint);
      const parts = [...text.normalize('NFD')];
      if (text.normalize('NFC') !== text || parts.length < 2) continue;
      first.add(parts[0]!.codePointAt(0)!);
      composed.add(codePoint);
      for (const part of parts.slice(1)) later.add(part.codePointAt(0)!);
    }
    for (let letter = 0x61; letter <= 0x7a; letter += 1) first.add(letter);
    const seconds = [...new Set([...later, ...composed])].filter((c) => inTable(tables.idna_label, c));
    let pairs = 0;
    for (const starter of first) {
      if (!inTable(tables.idna_label, starter)) continue;
      for (const second of seconds) {
        pairs += 1;
        if (isNfcQuickYes([starter, second])) {
          const text = String.fromCodePoint(starter, second);
          if (text.normalize('NFC') !== text) throw new Error(`U+${starter.toString(16)} U+${second.toString(16)} is quick-Yes and not in NFC`);
        }
      }
    }
    expect(pairs).toBeGreaterThan(500000);
  }, 60_000);

  // 200,000 random strings against the engine: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('is sound against the engine: no string is quick-Yes unless NFC leaves it alone, with combining marks drawn often', () => {
    const marks: number[] = [];
    const starters: number[] = [];
    for (let i = 0; i < tables.ccc.length; i += 3) for (let codePoint = tables.ccc[i]!; codePoint <= tables.ccc[i + 1]!; codePoint += 1) if (inTable(tables.idna_label, codePoint)) marks.push(codePoint);
    for (let codePoint = 0x61; codePoint <= 0x10ffff; codePoint += 7) if (inTable(tables.idna_label, codePoint) && combiningClass(tables.ccc, codePoint) === 0) starters.push(codePoint);
    for (const codePoint of [0x65, 0x61, 0x6f, 0x3b1, 0x5d0, 0x915, 0x1100, 0xac00, 0xe9, 0xc5]) starters.push(codePoint);
    // the scripts that Unicode 16 added with composites (Tulu-Tigalari, Gurung Khema, Kirat Rai), drawn often for both positions
    for (const [from, to] of [[0x11380, 0x113ff], [0x16100, 0x1613f], [0x16d40, 0x16d7f]] as const) {
      for (let codePoint = from; codePoint <= to; codePoint += 1) if (inTable(tables.idna_label, codePoint)) for (let i = 0; i < 40; i += 1) (combiningClass(tables.ccc, codePoint) === 0 ? starters : marks).push(codePoint);
    }
    let seed = 20261203;
    const next = (): number => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return seed >>> 8;
    };
    let accepted = 0;
    let refusedByOrderOnly = 0;
    let acceptedWithMarks = 0;
    for (let round = 0; round < 200000; round += 1) {
      const length = 2 + (next() % 5);
      const label = Array.from({ length }, (_, i) => (i > 0 && next() % 2 === 0 ? marks[next() % marks.length]! : starters[next() % starters.length]!));
      const text = String.fromCodePoint(...label);
      const quickYes = isNfcQuickYes(label);
      if (quickYes && text.normalize('NFC') !== text) throw new Error(`${JSON.stringify(text)} is quick-Yes and not in NFC`);
      if (quickYes) {
        accepted += 1;
        if (label.some((c) => combiningClass(tables.ccc, c) !== 0)) acceptedWithMarks += 1;
      } else if (label.every((c) => !inTable(tables.nfc_not_yes, c))) {
        refusedByOrderOnly += 1;
        if (text.normalize('NFC') === text) throw new Error(`${JSON.stringify(text)} is refused for its order and is in NFC`);
      }
    }
    expect(accepted).toBeGreaterThan(5000);
    expect(acceptedWithMarks).toBeGreaterThan(500);
    expect(refusedByOrderOnly).toBeGreaterThan(5000);
  }, 60_000);

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('is exact for text without marks: a string of table-free starters is quick-Yes and its own NFC form', () => {
    const pool: number[] = [];
    for (let codePoint = 0x61; codePoint <= 0x10ffff; codePoint += 1) {
      // a code point of nonzero combining class is a mark: strings of marks in any order are not this test's (the soundness test above draws them)
      if (inTable(tables.idna_label, codePoint) && !inTable(tables.nfc_not_yes, codePoint) && combiningClass(tables.ccc, codePoint) === 0) pool.push(codePoint);
    }
    let seed = 20261202;
    const next = (): number => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return seed >>> 8;
    };
    let checked = 0;
    for (let round = 0; round < 20000; round += 1) {
      const label = Array.from({ length: 1 + (next() % 5) }, () => pool[next() % pool.length]!);
      const text = String.fromCodePoint(...label);
      if (text.normalize('NFC') !== text) throw new Error(`${JSON.stringify(text)} is not in NFC`);
      if (!isNfcQuickYes(label)) throw new Error(`${JSON.stringify(text)} is in NFC, has no mark of nonzero class and is refused`);
      checked += 1;
    }
    expect(checked).toBe(20000);
    expect(pool.length).toBeGreaterThan(100000);
  }, 60_000);

  it('searches a range table at its edges, between ranges and when empty', () => {
    const table = [0x10, 0x12, 0x20, 0x20, 0x30, 0x40];
    for (const codePoint of [0x10, 0x11, 0x12, 0x20, 0x30, 0x35, 0x40]) expect(inRangeTable(table, codePoint), codePoint.toString(16)).toBe(true);
    for (const codePoint of [0, 0x0f, 0x13, 0x1f, 0x21, 0x2f, 0x41, 0x10ffff]) expect(inRangeTable(table, codePoint), codePoint.toString(16)).toBe(false);
    expect(inRangeTable([], 0x41)).toBe(false);
  });

  it('keeps an inner hyphen in an admitted label and refuses one that edges it', () => {
    expect(decodePunycode('a-b--3ra')).toEqual([0x61, 0x2d, 0x62, 0x2d, 0xfc]);
    expect(isHostUrl('https://xn--a-b--3ra.example/')).toBe(true);
  });
  it('refuses a final label that reads as a number unless the whole host is a canonical dotted quad', () => {
    for (const name of ['127.0.0.1', '0.0.0.0', '255.255.255.255', 'a.b1', '1a', 'a.b']) expect(host(name), name).toBe(true);
    for (const name of ['2130706433', '0x7f.0.0.1', 'a.123', 'a.0x7f', '0x', '1.2.3', '1.2.3.4.5', '256.1.1.1', '01.1.1.1', '1.2.3.0004', '1.2.3.-4', '0X7f']) expect(host(name), name).toBe(false);
  });
  it('refuses a default port, a dot segment, an escaped unreserved character and an escaped control character, and keeps the rest', () => {
    for (const url of ['https://example.invalid:443/', 'http://example.invalid:80/', 'https://example.invalid/%41', 'https://example.invalid/a/../b', 'https://example.invalid/./b', 'https://example.invalid/%0D%0A', 'https://example.invalid/%00']) expect(isHostUrl(url), url).toBe(false);
    for (const url of ['https://example.invalid:80/', 'http://example.invalid:443/', 'https://example.invalid/?x', 'https://example.invalid/a%2Fb', 'https://example.invalid/.a/..b/...']) expect(isHostUrl(url), url).toBe(true);
  });
});

describe('error: the field gives only its own reasons, and only a start reply carries START_INPUTS_INVALID', () => {
  const err = (field: string, reason: string): O => failure({ code: 'START_INPUTS_INVALID', field, reason });
  it('accepts every pair of the table and refuses every other pair', () => {
    const reasons = ['forbidden_char', 'blank', 'too_long', 'pattern'];
    for (const field of START_FIELDS) {
      for (const reason of reasons) {
        const allowed = REASONS_OF_FIELD[field].includes(reason as never);
        expect(checkSemanticAfterSchema(ERR, err(field, reason) as never, START), `${field} ${reason}`).toEqual(allowed ? ok : violation(RULE.errorFields, '/error/reason'));
      }
    }
    expect(REASONS_OF_FIELD.task_title).toEqual(['forbidden_char', 'blank', 'too_long']);
    expect(REASONS_OF_FIELD.base_commit_sha).toEqual(['forbidden_char', 'pattern']);
  });
  it('runs on the op that the caller names: only command.workflow.start may carry the code', () => {
    const f = err('task_title', 'blank') as never;
    expect(checkSemanticAfterSchema(ERR, f, 'command.workflow.start')).toEqual(ok);
    expect(checkSemanticAfterSchema(ERR, f, 'command.approval.decide')).toEqual(violation(RULE.errorOp, '/error/code'));
    expect(checkSemanticAfterSchema(ERR, f, 'query.workspace.tree')).toEqual(violation(RULE.errorOp, '/error/code'));
    expect(checkSemanticAfterSchema(ERR, failure({ code: 'FRAME_INVALID' }) as never, 'command.approval.decide')).toEqual(ok);
    expect(checkSemanticAfterSchema(ERR, err('task_title', 'pattern') as never, 'command.approval.decide')).toEqual(violation(RULE.errorFields, '/error/reason'));
    // the op of one call is not kept for the next
    expect(() => checkSemanticAfterSchema(ERR, f)).toThrow(SemanticSchemaError);
  });
  it('refuses to check an error reply without the op of its request, however the reply looks, and checks every other frame without one', () => {
    for (const error of [{ code: 'FRAME_INVALID' }, { code: 'START_INPUTS_INVALID', field: 'task_title', reason: 'blank' }, { code: 'START_INPUTS_INVALID' }]) {
      expect(() => checkSemanticAfterSchema(ERR, failure(error) as never), JSON.stringify(error)).toThrow(/pass `op`/);
      expect(() => checkSemanticAfterSchema(ERR, failure(error) as never, undefined), JSON.stringify(error)).toThrow(SemanticSchemaError);
    }
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, tree() as never)).toEqual(ok);
  });
});

describe('well-known action ids belong to their own kind', () => {
  const act = (kind: string, id: string, extra: O = {}): O => ({ kind, action_id: id, label: null, ...extra });
  it('allows approve on mark_reviewed, request_changes on request_changes and reject on reject only', () => {
    expect(checkActions([act('mark_reviewed', 'approve'), act('request_changes', 'request_changes'), act('reject', 'reject')])).toBeNull();
    expect(checkActions([act('hold', 'approve')])).toBe(RULE.actionsWellKnownId);
    expect(checkActions([act('reject', 'approve')])).toBe(RULE.actionsWellKnownId);
    expect(checkActions([act('mark_reviewed', 'reject')])).toBe(RULE.actionsWellKnownId);
    expect(checkActions([act('choose_option', 'request_changes', { ordinal: 1 })])).toBe(RULE.actionsWellKnownId);
    expect(checkActions([act('choose_option', 'reject', { ordinal: 1 })])).toBe(RULE.actionsWellKnownId);
    expect(checkActions([act('mark_reviewed', 'approve-2'), act('choose_option', 'opt-1', { ordinal: 1 })])).toBeNull();
  });
  it('through the walk, on a decision gate', () => {
    const d = decision();
    d['data'].actions[0].action_id = 'approve';
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, d as never)).toEqual(violation(RULE.actionsWellKnownId, '/data/actions'));
  });
});

describe('order and edge cases that a mutant could slip through', () => {
  it('a def\'s own rule runs before the rules of its children', () => {
    const g = gate();
    g['data'].expected_commit_sha = 'a'.repeat(41); // a child: the GitOid rule
    g['data'].evidence_artifact.content_too_large = true; // the def: the evidence rule (size 40960 and 3 pages are not too large)
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never)).toEqual(violation(RULE.evidenceTooLarge, '/data/evidence_artifact/content_too_large'));
    g['data'].evidence_artifact.content_too_large = false;
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, g as never)).toEqual(violation(RULE.gitOid, '/data/expected_commit_sha'));
  });
  it('blank is decided before the byte cap: 67 ideographic spaces are 201 bytes and blank', () => {
    const title = '\u3000'.repeat(67);
    expect(utf8Bytes(title)).toBe(201);
    expect(checkStartInput('task_title', title)).toBe('blank');
    expect(checkStartInput('task_title', `${title}x`)).toBe('too_long');
  });
  it('the note is sanitised as one line: LF and TAB count three bytes each', () => {
    const note = (text: string): O => resolve({ action_id: 'approve', note: text });
    for (const ch of ['\n', '\t']) {
      expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, note(ch.repeat(682)) as never), JSON.stringify(ch)).toEqual(ok);
      expect(checkSemanticAfterSchema(REQ['command.inbox.resolve']!, note(ch.repeat(683)) as never), JSON.stringify(ch)).toEqual(violation(RULE.noteBytes, '/params/note'));
    }
  });
});

describe('the A-label rule admits only what IDNA2008 allows (RFC 5892 PVALID, Unicode 17.0), and the tables that say so', () => {
  const tables = LABEL_TABLES;
  const inTable = inRangeTable;
  const host = (label: string): boolean => isHostUrl(`https://${label}.example/`);
  const a = (...codePoints: number[]): string => `xn--${encodePunycode(codePoints)}`;
  it('refuses the compatibility characters that the category test let through, each decoded by Python to the code points named', () => {
    const refused: [string, number[], string][] = [
      ['xn--pple-zg0y', [0xff41, 0x70, 0x70, 0x6c, 0x65], 'fullwidth a, then pple'],
      ['xn--ecure-zib', [0x17f, 0x65, 0x63, 0x75, 0x72, 0x65], 'long s'],
      [a(0xb5, 0x61), [0xb5, 0x61], 'the micro sign'],
      [a(0xfb01, 0x61), [0xfb01, 0x61], 'the fi ligature'],
      ['xn--gz1hiaupa', [0x1d41a, 0x1d429, 0x1d429, 0x1d425, 0x1d41e], 'mathematical bold small letters'],
      [a(0x2b0, 0x61), [0x2b0, 0x61], 'a modifier letter h'],
      [a(0xff76, 0xff85), [0xff76, 0xff85], 'halfwidth katakana'],
      [a(0x61, 0x31, 0x661), [0x61, 0x31, 0x661], 'an Arabic-Indic digit beside an ASCII digit'],
      [a(0x661, 0x6f1), [0x661, 0x6f1], 'an Arabic-Indic digit beside an extended Arabic-Indic digit'],
      [a(0x1100, 0x61), [0x1100, 0x61], 'an old Hangul choseong jamo'],
      [a(0x20d0, 0x61), [0x20d0, 0x61], 'a combining mark for symbols (an ignorable block)'],
      [a(0x7fa, 0x61), [0x7fa, 0x61], 'NKO lajanyalan (an RFC 5892 disallowed exception)'],
      [a(0x302e, 0x61), [0x302e, 0x61], 'a Hangul single dot tone mark (an RFC 5892 disallowed exception)']
    ];
    for (const [label, cps, why] of refused) {
      expect(decodePunycode(label.slice(4)), why).toEqual(cps);
      expect(host(label), why).toBe(false);
    }
  });
  it('still admits what IDNA2008 allows: sharp s and final sigma (the RFC exceptions), a label of digits of one script, and ordinary letters', () => {
    for (const cps of [[0x73, 0x74, 0x72, 0x61, 0xdf, 0x65], [0x3c3, 0x3c2], [0x661, 0x662, 0x61], [0x31, 0x32, 0x61, 0xfc], [0x6f1, 0x6f2, 0x628], [0xe9, 0x31]]) {
      expect(host(a(...cps)), cps.map((c) => c.toString(16)).join(' ')).toBe(true);
    }
  });
  it('finds the block of a decimal digit, and none for any other code point', () => {
    const zeros = tables.digit_zero;
    expect(zeros).toHaveLength(77);
    expect(digitBlock(zeros, 0x30)).toBe(0x30);
    expect(digitBlock(zeros, 0x39)).toBe(0x30);
    expect(digitBlock(zeros, 0x3a)).toBe(-1);
    expect(digitBlock(zeros, 0x2f)).toBe(-1);
    expect(digitBlock(zeros, 0x660)).toBe(0x660);
    expect(digitBlock(zeros, 0x669)).toBe(0x660);
    expect(digitBlock(zeros, 0x6f5)).toBe(0x6f0);
    expect(digitBlock(zeros, 0x1d7ff)).toBe(0x1d7f6);
    expect(digitBlock(zeros, 0x10ffff)).toBe(-1);
    expect(digitBlock(zeros, 0)).toBe(-1);
    expect(digitBlock([], 0x30)).toBe(-1);
  });
  // Full-range test: it walks all of U+0000 to U+10FFFF against the engine, which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('has an idna_label table that the engine cannot contradict (every member is stable, assigned and of a letter or digit category, or an RFC exception), and format and digit_zero tables that it agrees with', () => {
    const exceptionsF = new Set([0xdf, 0x3c2, 0x6fd, 0x6fe, 0xf0b, 0x3007]);
    const letterDigit = /^[\p{Ll}\p{Lu}\p{Lo}\p{Nd}\p{Lm}\p{Mn}\p{Mc}]$/u;
    const ignorable = /^[\p{Default_Ignorable_Code_Point}\p{White_Space}\p{Noncharacter_Code_Point}]$/u;
    const unassigned = /^\p{Cn}$/u;
    const disallowed = new Set([0x640, 0x7fa, 0x302e, 0x302f, 0x3031, 0x3032, 0x3033, 0x3034, 0x3035, 0x303b, 0x200c, 0x200d, 0xb7, 0x375, 0x5f3, 0x5f4, 0x30fb]);
    const inRanges = (codePoint: number, ranges: readonly (readonly [number, number])[]): boolean => ranges.some(([from, to]) => codePoint >= from && codePoint <= to);
    const blocks = [[0x20d0, 0x20ff], [0x1d100, 0x1d1ff], [0x1d200, 0x1d24f]] as const;
    const oldHangul = [[0x1100, 0x115f], [0xa960, 0xa97c], [0x1160, 0x11a7], [0xd7b0, 0xd7c6], [0x11a8, 0x11ff], [0xd7cb, 0xd7fb]] as const;
    const format = /^[\p{Cf}\p{Zl}\p{Zp}]$/u;
    const decimal = /^\p{Nd}$/u;
    let members = 0;
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const text = String.fromCodePoint(codePoint);
      if (inTable(tables.idna_label, codePoint)) {
        members += 1;
        const contexto = (codePoint >= 0x660 && codePoint <= 0x669) || (codePoint >= 0x6f0 && codePoint <= 0x6f9);
        const why = `U+${codePoint.toString(16)} is in idna_label`;
        if (unassigned.test(text) || disallowed.has(codePoint) || ignorable.test(text) || inRanges(codePoint, blocks) || inRanges(codePoint, oldHangul)) throw new Error(`${why} and is unassigned, disallowed, ignorable, in an ignorable block or an old Hangul jamo`);
        if (!letterDigit.test(text) && !exceptionsF.has(codePoint) && codePoint !== 0x2d) throw new Error(`${why} and is of no letter or digit category`);
        // stable under NFKC; and under lower-casing, except for the Cherokee capitals, which Unicode's case folding keeps (it folds the small letters to them)
        const cherokee = codePoint >= 0x13a0 && codePoint <= 0x13f5;
        if (text.normalize('NFKC') !== text || (!cherokee && !contexto && text.toLowerCase() !== text)) throw new Error(`${why} and is unstable`);
      }
      if (inTable(tables.format, codePoint) !== format.test(text)) throw new Error(`U+${codePoint.toString(16)}: format disagrees with the engine`);
      if ((digitBlock(tables.digit_zero, codePoint) >= 0) !== decimal.test(text)) throw new Error(`U+${codePoint.toString(16)}: digit blocks disagree with the engine`);
    }
    expect(members).toBe(143228);
    const members_ = (list: number[]): void => list.forEach((codePoint) => expect(inTable(tables.idna_label, codePoint), `U+${codePoint.toString(16)} is in`).toBe(true));
    const absent = (list: number[]): void => list.forEach((codePoint) => expect(inTable(tables.idna_label, codePoint), `U+${codePoint.toString(16)} is out`).toBe(false));
    members_([0x2d, 0x30, 0x39, 0x61, 0x7a, 0xdf, 0x3c2, 0xfc, 0xe9, 0x430, 0x4e00, 0xac00, 0x661, 0x6f1, 0x6fd, 0x6fe, 0xf0b, 0x3007, 0x13a0, 0x13f5]);
    absent([0x41, 0x5a, 0x640, 0x7fa, 0x302e, 0x3031, 0x200c, 0x200d, 0xb7, 0x30fb, 0xff41, 0x17f, 0xb5, 0xfb01, 0x1d41a, 0x2b0, 0xff76, 0x1100, 0x20d0, 0x1d167, 0x34f, 0xfe0f, 0xe0100, 0x13f8, 0xab70]);
    for (let codePoint = 0x13a0; codePoint <= 0x13f5; codePoint += 1) expect(inTable(tables.idna_label, codePoint), `Cherokee capital U+${codePoint.toString(16)}`).toBe(true);
    for (const zero of tables.digit_zero) for (let k = 0; k < 10; k += 1) if (!decimal.test(String.fromCodePoint(zero + k))) throw new Error(`block of U+${zero.toString(16)} holds a code point that is no Nd`);
  }, 60_000);
});

describe('Punycode at the edges (the exported helpers)', () => {
  // Reproductions of the review: both once gave a wrong answer. The first has a delta of 2^31 or more, which `>> 1` read as negative.
  it('encodes and decodes a delta above 2^31 as Python does (the adapt step halves with Math.floor, not a 32-bit shift)', () => {
    const codePoints = [...Array.from({ length: 2000 }, () => 0x61), 0x80, 0x10fffe, 0x10ffff];
    const fromPython = `${'a'.repeat(2000)}-fwb87030314tiwba`; // Python 3.15: ''.join(map(chr, codePoints)).encode('punycode')
    expect(encodePunycode(codePoints)).toBe(fromPython);
    expect(decodePunycode(fromPython)).toEqual(codePoints);
    // the shift of a delta of 2^31 or more is negative (this is what the old code did to the bias); the floor is not
    expect(2 ** 31 >> 1).toBe(-(2 ** 30));
    expect(Math.floor(2 ** 31 / 2)).toBe(2 ** 30);
  });
  it('stops at a value above 2^32 the moment it is added, even on the digit that ends the number', () => {
    // 'bb000000z': digits 1, 1, then 26 six times, then 25: the last digit ends the number with i near 3.5e10. Python, with no bound, decodes it
    // to a valid code point; this contract bounds the value (README), so it is null, not a code point from a number that the limit passed over.
    const text = `${'a'.repeat(35000)}-bb000000z`;
    expect(decodePunycode(text)).toBeNull();
    expect(decodePunycode(`${'a'.repeat(10)}-bb000000z`)).toBeNull();
    expect(decodePunycode('ls8h')).toEqual([0x1f4a9]); // an ordinary label is far below the bound
  });
  it('refuses input that is not ASCII, a surrogate pair included, before it reads a digit (the RFC: a basic code point is ASCII)', () => {
    // the last two would decode (to U+0080 after a non-ASCII basic part) if the ASCII check were not there
    for (const text of ['\u{1f332}', 'a\u{1f332}-b', 'ab-\u{1f332}', '\ud800', 'a-\u00e9', '\u{1f332}-a', '\u00e9-a']) expect(decodePunycode(text), JSON.stringify(text)).toBeNull();
    expect(decodePunycode('a-ba')).toEqual([0x61, 0x80]);
  });
  it('reads every code point of a label by code point: a pair is one code point above U+FFFF, in the encoder and the label tests', () => {
    expect(encodePunycode([0x1f332])).toBe('vh8h');
    expect(decodePunycode(encodePunycode([0x1f332, 0x61]))).toEqual([0x1f332, 0x61]);
    for (const text of ['a\u{1f332}', '\u{1f332}a', 'a\u{1f332}b', '\ud83c', '\udf32a']) {
      expect(isAddr(text), JSON.stringify(text)).toBe(false);
      expect(isThreadId(text), JSON.stringify(text)).toBe(false);
      expect(isOperatorIdent('instance_name', text), JSON.stringify(text)).toBe(false);
      expect(isOperatorIdent('repo_id', text), JSON.stringify(text)).toBe(false);
      expect(isGitOid(text.padEnd(40, 'a')), JSON.stringify(text)).toBe(false);
      expect(checkStartInput('base_commit_sha', text.padEnd(40, 'a')), JSON.stringify(text)).toMatch(/^(pattern|forbidden_char)$/); // a lone surrogate is in the sanitise set
      expect(isHostUrl(`https://${text}.example/`), JSON.stringify(text)).toBe(false);
      expect(isHostUrl(`https://a.example/${text}`), JSON.stringify(text)).toBe(false);
      expect(isHostUrl(`https://a.example:1${text}/`), JSON.stringify(text)).toBe(false);
    }
  });
  it('reads a percent escape without running past the text, and an astral code point beside it as no hex digit', () => {
    expect(escapedByte('%41', 0)).toBe(0x41);
    expect(escapedByte('a%41', 1)).toBe(0x41);
    expect(escapedByte('%41', 1)).toBe(-1);
    expect(escapedByte('%4', 0)).toBe(-1);
    expect(escapedByte('%', 0)).toBe(-1);
    expect(escapedByte('', 0)).toBe(-1);
    expect(escapedByte('%41', 3)).toBe(-1);
    expect(escapedByte('%4G', 0)).toBe(-1);
    expect(escapedByte('%a1', 0)).toBe(-1);
    expect(escapedByte('%\u{1f332}1', 0)).toBe(-1);
    expect(escapedByte('%1\u{1f332}', 0)).toBe(-1);
    expect(escapedByte('%\u{1f332}\u{1f332}', 0)).toBe(-1);
    expect(isEncodedPart('a%C3%A9', false)).toBe(true);
    for (const text of ['\u{1f332}', 'a\u{1f332}', '%\u{1f332}', '%C3%\u{1f332}', '%E2%80%AE', '%C3']) expect(isEncodedPart(text, true), JSON.stringify(text)).toBe(false);
  });
});

describe('an A-label may not hold -- at its third and fourth positions (RFC 5891 4.2.3.1)', () => {
  it('refuses the decoded label, not only the spelling: xn--ab---epa is "ab--" + e-acute', () => {
    expect(decodePunycode('ab---epa')).toEqual([0x61, 0x62, 0x2d, 0x2d, 0xe9]);
    expect(decodePunycode('xn---epa')).toEqual([0x78, 0x6e, 0x2d, 0x2d, 0xe9]);
    expect(isHostUrl('https://xn--ab---epa.example/')).toBe(false);
    expect(isHostUrl('https://xn--xn---epa.example/')).toBe(false);
    // the same labels with one hyphen, or the pair elsewhere, are fine
    expect(isHostUrl(`https://xn--${encodePunycode([0x61, 0x62, 0x2d, 0xe9])}.example/`)).toBe(true);
    expect(isHostUrl(`https://xn--${encodePunycode([0x61, 0x2d, 0x2d, 0xe9])}.example/`)).toBe(true); // -- at positions 2 and 3
    expect(isHostUrl(`https://xn--${encodePunycode([0x61, 0x62, 0x63, 0x2d, 0x2d, 0xe9])}.example/`)).toBe(true); // -- at positions 4 and 5
  });
});

describe('errorRule on a field it does not know', () => {
  const errorRule = RULE_TABLE.get('envelope.schema.json#/$defs/error')!;
  const at = { path: '/error', prop: 'error', op: START };
  it('answers a violation, never a crash, for a field that is no own property of the table: toString, __proto__, constructor and the rest', () => {
    // called on the rule itself: the shape pass of the walk refuses a field outside the closed enum before the rule runs (below)
    for (const field of ['toString', '__proto__', 'constructor', 'hasOwnProperty', 'valueOf', 'task_notes', '', 'TASK_TITLE', 5, null, true, ['task_title'], { task_title: 1 }]) {
      expect(errorRule({ code: 'START_INPUTS_INVALID', field, reason: 'blank' } as never, at), JSON.stringify(field)).toEqual({ rule: RULE.errorFields, path: '/error/field', code: 'FRAME_INVALID' });
    }
    expect(errorRule({ code: 'START_INPUTS_INVALID', field: 'task_title', reason: 'blank' }, at)).toBeNull();
    expect(errorRule({ code: 'START_INPUTS_INVALID', field: '__proto__', reason: 'blank' }, at)).toEqual({ rule: RULE.errorFields, path: '/error/field', code: 'FRAME_INVALID' });
  });
  it('is never reached by a field outside the enum: the walk answers semantic.unchecked first', () => {
    const named = (field: unknown): never => failure({ code: 'START_INPUTS_INVALID', field, reason: 'blank' }) as never;
    for (const field of ['toString', '__proto__', 'constructor', 'task_notes', 5, null]) {
      expect(checkSemanticAfterSchema(ERR, named(field), START), JSON.stringify(field)).toEqual(violation(UNCHECKED_RULE, '/error/field'));
    }
    expect(checkSemanticAfterSchema(ERR, named('task_title'), START)).toEqual(ok);
  });
});

describe('the walk is fail-closed for shape: required properties, enum and const, before any rule runs', () => {
  const unchecked = (path: string): O => violation(UNCHECKED_RULE, path);
  const noSchema = (): boolean => true; // a schema step that checks nothing: the walk must still not call these frames ok
  it('does not call ok an error reply without its error, an error code that is no code, or an empty frame', () => {
    const noError = { ...failure({}) };
    delete noError['error'];
    const wrongCode = failure({ code: 'NOT_A_CODE' });
    for (const [what, frameValue, ref, expected] of [
      ['an error reply without `error`', noError, ERR, unchecked('/error')],
      ['an error code that is no code', wrongCode, ERR, unchecked('/error/code')],
      ['an error reply without `code`', failure({}), ERR, unchecked('/error/code')],
      ['{} as query.workspace.tree', {}, RES['query.workspace.tree']!, unchecked('/kind')],
      ['a response without data', (({ data, ...rest }) => rest)(reply({}) as O), RES['query.workspace.tree']!, unchecked('/data')]
    ] as [string, O, string, O][]) {
      expect(checkSemanticAfterSchema(ref, frameValue as never, START), what).toEqual(expected);
      expect(validateFrame(frameValue as never, ref, START, noSchema), `${what}, through validateFrame with a schema step that says yes`).toEqual(expected);
    }
  });
  it('checks a const and an enum of a leaf, and the closed tags: a wrong contract, a wrong kind, a code outside the table', () => {
    const wrongContract = { ...failure({ code: 'FRAME_INVALID' }), contract: 'oc.dashboard@2' };
    expect(checkSemanticAfterSchema(ERR, wrongContract as never, START)).toEqual(unchecked('/contract'));
    expect(checkSemanticAfterSchema(ERR, { ...failure({ code: 'FRAME_INVALID' }), ok: true } as never, START)).toEqual(unchecked('/ok'));
    expect(checkSemanticAfterSchema(ERR, { ...failure({ code: 'FRAME_INVALID' }), kind: 'request' } as never, START)).toEqual(unchecked('/kind'));
    const t = tree();
    t['data'].projects[0].sandboxes[0].status = 'on_fire';
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, t as never)).toEqual(unchecked('/data/projects/0/sandboxes/0/status'));
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, tree() as never)).toEqual(ok);
  });
  it('answers semantic.unchecked, never a crash, where a rule would have read a property that is missing', () => {
    // the rule of workflow_start_data reads `invalidates`; without the shape pass it would throw on this frame
    const noInvalidates = reply({ request_id: 'apr-1', workflow_plan_digest: '0'.repeat(64) });
    expect(checkSemanticAfterSchema(RES['command.workflow.start']!, noInvalidates as never)).toEqual(unchecked('/data/invalidates'));
    const noActions = gate();
    delete noActions['data'].actions;
    expect(checkSemanticAfterSchema(RES['query.inbox.get']!, noActions as never)).toEqual(unchecked('/data')); // no leaf of the union fits a gate without actions
  });
  it('reports a shape problem before a rule violation, even when the rule violation comes first in the frame', () => {
    const t = tree();
    t['data'].projects[0].sandboxes[0].addr = 'Bad Name'; // a rule violation
    t['data'].projects[1].sandboxes[0].status = 'on_fire'; // a shape problem, later in the frame
    expect(checkSemanticAfterSchema(RES['query.workspace.tree']!, t as never)).toEqual(unchecked('/data/projects/1/sandboxes/0/status'));
  });
  it('checks the required list of a plain object and the enum of a node that has no type', () => {
    const files: SchemaFiles = { 'r.json': { $defs: { top: { type: 'object', properties: { a: { type: 'string' }, b: { type: 'string' } }, required: ['a', 'b'] }, bare: { enum: ['x', 'y'] } } } };
    const checker = new SemanticChecker(files, new Map());
    expect(checker.check('r.json#/$defs/top', { a: 'x', b: 'y' } as never)).toEqual(ok);
    expect(checker.check('r.json#/$defs/top', { a: 'x' } as never)).toEqual(unchecked('/b'));
    expect(checker.check('r.json#/$defs/top', {} as never)).toEqual(unchecked('/a'));
    expect(checker.check('r.json#/$defs/bare', 'x' as never)).toEqual(ok);
    expect(checker.check('r.json#/$defs/bare', 'z' as never)).toEqual(unchecked(''));
    expect(checker.check('r.json#/$defs/bare', ['x'] as never)).toEqual(unchecked(''));
  });
});

describe('what is PVALID is admitted: the Cherokee capitals, the Tibetan tsheg, U+3007, U+06FD and U+06FE', () => {
  const host = (...codePoints: number[]): boolean => isHostUrl(`https://xn--${encodePunycode(codePoints)}.example/`);
  it('admits each of them, in a label as a host gives it', () => {
    expect(isHostUrl('https://xn--58dcd.example/')).toBe(true); // three Cherokee capitals
    expect(decodePunycode('58dcd')).toEqual([0x13a0, 0x13a1, 0x13a2]);
    expect(isHostUrl('https://xn--nbd9he.example/')).toBe(true); // Tibetan KA, tsheg, KHA
    expect(decodePunycode('nbd9he')).toEqual([0xf40, 0xf0b, 0xf41]);
    expect(isHostUrl('https://xn--w6j351g.example/')).toBe(true); // ideographic number zero and one
    expect(decodePunycode('w6j351g')).toEqual([0x3007, 0x4e00]);
    expect(host(0x6fd, 0x61)).toBe(true);
    expect(host(0x6fe, 0x61)).toBe(true);
    expect(host(0x13a0, 0x13f5)).toBe(true);
    expect(host(0x61, 0xf0b, 0x62)).toBe(true);
  });
  it('still refuses what the RFC refuses beside them: the small Cherokee letters (they fold to capitals), the disallowed exceptions, contextual code points', () => {
    for (const codePoint of [0x13f8, 0xab70, 0x640, 0x7fa, 0x302e, 0x3031, 0x303b, 0x200c, 0x200d, 0xb7, 0x375, 0x5f3, 0x30fb, 0xff41, 0xb5]) {
      expect(host(codePoint, 0x61), `U+${codePoint.toString(16)}`).toBe(false);
    }
    expect(host(0x661, 0x6f1)).toBe(false); // two digit scripts
    expect(host(0x661, 0x662)).toBe(true);
  });
});

describe('a percent-escape that decodes to a blank is refused (the 2.2 blank list and the Braille blank)', () => {
  it('refuses every blank code point above U+007F, and keeps the escaped space', () => {
    const blanks = ['%C2%A0', '%E1%9A%80', '%E2%80%80', '%E2%80%8A', '%E2%80%AF', '%E2%81%9F', '%E3%80%80', '%E2%A0%80'];
    for (const escaped of blanks) {
      expect(isEncodedPart(`a${escaped}b`, false), escaped).toBe(false);
      expect(isHostUrl(`https://example.invalid/a${escaped}b`), escaped).toBe(false);
      expect(isHostUrl(`https://example.invalid/?a=${escaped}`), escaped).toBe(false);
    }
    expect(isEncodedPart('a%20b', false)).toBe(true); // a space is escaped as %20, which is needed, and below 0x80
    expect(isEncodedPart('a%C3%A9b', false)).toBe(true);
  });
});

describe('validateFrame: the entry point (the schema step, then the rules)', () => {
  it('runs the caller\'s schema step first, with the ref and the frame, and the rules after it', () => {
    const calls: [string, unknown][] = [];
    const accept = (ref: string, frame: unknown): boolean => {
      calls.push([ref, frame]);
      return true;
    };
    const good = tree();
    expect(validateFrame(good as never, RES['query.workspace.tree']!, undefined, accept as never)).toEqual(ok);
    expect(calls).toEqual([[RES['query.workspace.tree'], good]]);
    const broken = tree();
    broken['data'].projects[0].sandboxes[0].addr = 'Bad Name';
    expect(validateFrame(broken as never, RES['query.workspace.tree']!, undefined, accept as never)).toEqual(violation(RULE.addr, '/data/projects/0/sandboxes/0/addr'));
  });
  it('stops at a schema failure, with the rule `schema`: the rules are not run on a frame that the schema refused', () => {
    const broken = tree();
    broken['data'].projects[0].sandboxes[0].addr = 'Bad Name'; // the addr rule would fire on it
    expect(validateFrame(broken as never, RES['query.workspace.tree']!, undefined, () => false)).toEqual({ ok: false, rule: 'schema', path: '', code: 'FRAME_INVALID' });
  });
  it('gives an error reply its op, and refuses a reply without one', () => {
    const answer = failure({ code: 'FRAME_INVALID' }) as never;
    expect(validateFrame(answer, ERR, 'command.workflow.start', () => true)).toEqual(ok);
    expect(() => validateFrame(answer, ERR, undefined, () => true)).toThrow(SemanticSchemaError);
    expect(validateFrame(answer, ERR, undefined, () => false)).toEqual({ ok: false, rule: 'schema', path: '', code: 'FRAME_INVALID' });
  });
  it('is not fooled by a schema step that says yes to a frame that the walk cannot follow: that is `semantic.unchecked`, never ok', () => {
    expect(validateFrame({ ...reply({}), data: 5 } as never, RES['query.workspace.tree']!, undefined, () => true)).toEqual(violation(UNCHECKED_RULE, '/data'));
  });
});

describe('the schema files use only the keywords that the walk follows (so a keyword added later cannot hide a ruled def)', () => {
  /** What a node may hold: the keywords of the portable subset (2.2). A sub-schema is reached only through `$ref`, `oneOf`, `items` and `properties`. */
  const LEAF = new Set(['type', 'enum', 'const', 'minimum', 'maximum', 'minLength', 'maxLength', 'minItems', 'maxItems', 'pattern', 'required', 'additionalProperties', '$comment', 'title', 'description']);
  const FOLLOWED = new Set(['$ref', 'oneOf', 'items', 'properties']);
  const files = SCHEMA_FILES as Record<string, O>;
  const problems: string[] = [];
  function node(where: string, value: O): void {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      problems.push(`${where}: not a schema object`);
      return;
    }
    for (const key of Object.keys(value)) {
      if (!LEAF.has(key) && !FOLLOWED.has(key) && !key.startsWith('x-oc-')) problems.push(`${where}: keyword ${key} is not one that the walk follows or ignores`);
    }
    if ('additionalProperties' in value && value['additionalProperties'] !== false) problems.push(`${where}: additionalProperties holds a schema or true`);
    if ('$ref' in value && Object.keys(value).some((key) => key !== '$ref' && key !== '$comment')) problems.push(`${where}: a $ref with siblings (the walk follows the $ref and nothing else)`);
    if ('oneOf' in value && Object.keys(value).some((key) => key !== 'oneOf' && key !== '$comment' && key !== 'title' && key !== 'description' && !key.startsWith('x-oc-'))) problems.push(`${where}: a oneOf with siblings that the walk would skip`);
    if ('items' in value) node(`${where}/items`, value['items']);
    for (const [name, child] of Object.entries<O>(value['properties'] ?? {})) node(`${where}/${name}`, child);
    (value['oneOf'] ?? []).forEach((branch: O, i: number) => node(`${where}/oneOf/${i}`, branch));
  }
  it('has no sub-schema under a keyword other than $ref, oneOf, items and properties, in any of the six files', () => {
    expect(Object.keys(files)).toHaveLength(6);
    let defs = 0;
    for (const [file, doc] of Object.entries(files)) {
      expect(Object.keys(doc).every((key) => ['$schema', '$id', '$defs', '$comment', 'title', 'description'].includes(key)), `${file} top-level keywords`).toBe(true);
      for (const [name, def] of Object.entries<O>(doc['$defs'])) {
        node(`${file}#/$defs/${name}`, def);
        defs += 1;
      }
    }
    expect(defs).toBeGreaterThan(300);
    expect(problems).toEqual([]);
  });
  it('would see a hidden sub-schema: the check itself fails on allOf, anyOf, not, if, patternProperties, an open additionalProperties, and a sibling of $ref', () => {
    const before = problems.length;
    for (const hidden of [{ allOf: [{}] }, { anyOf: [{}] }, { not: {} }, { if: {}, then: {} }, { patternProperties: {} }, { additionalProperties: { type: 'string' } }, { $ref: '#/$defs/x', type: 'string' }, { oneOf: [], properties: {} }, { prefixItems: [] }]) {
      node('probe', hidden as O);
    }
    expect(problems.length - before).toBeGreaterThanOrEqual(9);
    problems.length = before;
  });
});

describe('worst-case inputs run in linear time', () => {
  it('a 2,048-character URL of escapes, a 253-character host and a 64-character address are decided at once', () => {
    const started = performance.now();
    const url = `https://example.invalid/${'%2F'.repeat(674)}`;
    expect(url).toHaveLength(2046);
    for (let i = 0; i < 200; i += 1) {
      expect(isHostUrl(url)).toBe(true);
      expect(isHostUrl(`https://${'a-'.repeat(31)}a.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}/`)).toBe(true);
      expect(isAddr(`${'a-'.repeat(32)}`)).toBe(false);
      expect(isThreadId('a-'.repeat(15) + 'a')).toBe(true);
      expect(decodePunycode('9'.repeat(60))).toBeNull();
    }
    expect(performance.now() - started).toBeLessThan(3000);
  });

});
