// Positive and negative instance cases for every def of schema/commands.schema.json
// (WALKTHROUGH 1.3, DP-08 to DP-14, DP-44, DP-47 to DP-50, DP-55), compiled with Ajv 2020 in
// strict mode, plus a check of the portable subset (2.2) over the file itself.
import { readFileSync } from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

const SAFE = 9007199254740991;
const ID = 'https://oc-sandbox.invalid/contract/oc.dashboard/1/commands.schema.json';
const read = (name: string): Json =>
  JSON.parse(readFileSync(new URL(`./schema/${name}`, import.meta.url), 'utf8'));

const common: Json = read('common.schema.json');
const envelope: Json = read('envelope.schema.json');
const commands: Json = read('commands.schema.json');
const defs: Record<string, Json> = commands.$defs;

const ANNOTATIONS = [
  'x-oc-topics', 'x-oc-digest-covers', 'x-oc-must-display', 'x-oc-covered-not-shown',
  'x-oc-deprecated', 'x-oc-authority', 'x-oc-format', 'x-oc-max-bytes'
];
function build(): Ajv2020 {
  const ajv = new Ajv2020({ strict: true, allErrors: false });
  for (const k of ANNOTATIONS) ajv.addKeyword({ keyword: k });
  ajv.addSchema(common);
  ajv.addSchema(envelope);
  ajv.addSchema(commands);
  return ajv;
}
const ajv = build();
const valid = (def: string, x: unknown): boolean => ajv.validate(`${ID}#/$defs/${def}`, x) as boolean;

const FILES: Record<string, Json> = {
  'common.schema.json': common,
  'envelope.schema.json': envelope,
  'commands.schema.json': commands
};
// Follows $ref chains (relative `file#/$defs/name` or local `#/$defs/name`) to the def they name.
function resolveNode(n: Json, file = 'commands.schema.json'): Json {
  let cur = n;
  let f = file;
  while (cur && typeof cur.$ref === 'string') {
    const m = /^([a-z]+\.schema\.json)?#\/\$defs\/([A-Za-z0-9_]+)$/.exec(cur.$ref);
    if (!m) throw new Error(`bad $ref ${cur.$ref}`);
    f = m[1] ?? f;
    cur = FILES[f]!.$defs[m[2]!];
  }
  return cur;
}

// ---- instance builders -------------------------------------------------------------------
const DROP = Symbol('drop');
const clone = <T>(v: T): T => structuredClone(v);
function mut(base: Json, path: (string | number)[], value: unknown): Json {
  const c = clone(base);
  let o = c;
  for (const k of path.slice(0, -1)) o = o[k];
  const last = path[path.length - 1] as string | number;
  if (value === DROP) delete o[last];
  else o[last] = value;
  return c;
}

const H = (c: string): string => c.repeat(64);
const DIGEST = '0123456789abcdef'.repeat(4);
const OID = 'b'.repeat(40);
const sessionOf = (): Json => ({ read_session_id: 'abcdefgh'.repeat(4), session_generation: 1 });
const KEY = 'Zk3_-'.repeat(5);
const head = (op: string): Json => ({
  kind: 'request',
  contract: 'oc.dashboard@1',
  minor: 0,
  id: 'req-1',
  op,
  session: sessionOf(),
  idempotency_key: KEY
});
const responseHead = (): Json => ({
  kind: 'response',
  contract: 'oc.dashboard@1',
  minor: 0,
  id: 'req-1',
  ok: true,
  session: sessionOf(),
  snapshot_seq: 42
});

const decideReq = (): Json => ({
  ...head('command.approval.decide'),
  binding: { request_id: 'apr-pl-01', revision: 1, digest: DIGEST },
  params: { decision: 'approve' }
});
const decideRes = (): Json => ({
  ...responseHead(),
  data: { status: 'approved', receipt_id: 'rcpt-01', invalidates: [{ topic: 'approvals', key: 'apr-pl-01' }] }
});

const decisionBinding = (): Json => ({
  gate_kind: 'decision',
  item_id: 'hi-pl-03',
  displayed_item_revision: 2,
  displayed_content_digest: DIGEST,
  expected_lane_seq: 7
});
const normalBinding = (): Json => ({
  gate_kind: 'code_review',
  pin_state: 'normal',
  item_id: 'hi-pl-01',
  displayed_item_revision: 1,
  displayed_content_digest: DIGEST,
  expected_lane_seq: 3,
  expected_repo_id: 'oc-sandbox',
  expected_base_commit_sha: OID,
  expected_commit_sha: 'c'.repeat(40),
  expected_tree_oid: 'd'.repeat(64),
  expected_artifact_digest: H('e'),
  review_pin_v2_sha256: H('f')
});
const anomalyBinding = (): Json => ({
  gate_kind: 'code_review',
  pin_state: 'anomaly',
  item_id: 'hi-pl-02',
  displayed_item_revision: 1,
  displayed_content_digest: DIGEST
});
const resolveReq = (binding: Json, params: Json = { action_id: 'approve' }): Json => ({
  ...head('command.inbox.resolve'),
  binding,
  params
});
const resolveRes = (): Json => ({
  ...responseHead(),
  data: { receipt_id: 'rcpt-02', invalidates: [{ topic: 'human_inbox', key: 'hi-pl-01' }] }
});

const inputs = (): Json => ({
  instance_name: 'crew-ship-01',
  repo_id: 'oc-sandbox',
  base_commit_sha: OID,
  task_title: 'Ship the dashboard contract',
  task_brief_md: 'Line one.\n\tLine two.'
});
const startReq = (): Json => ({
  ...head('command.workflow.start'),
  binding: { workflow_plan_digest: DIGEST },
  params: { workflow_id: 'builtin/prd-delivery-pipeline', inputs: inputs() }
});
const startRes = (): Json => ({
  ...responseHead(),
  data: {
    request_id: 'apr-pl-01',
    workflow_plan_digest: DIGEST,
    invalidates: [{ topic: 'approvals', key: 'apr-pl-01' }]
  }
});

// ---- one table row per def: values that must pass and values that must fail ---------------
type Row = { ok: Json[]; bad: Json[] };
const long = (n: number, c = 'a'): string => c.repeat(n);
// replayed is optional and, when present, only true (1.3, 788 and 937): never false, never another type.
const replayedBad = (data: Json): Json[] =>
  [false, 'true', 'false', 1, 0, null, [], {}, [true]].map((x) => ({ ...data, replayed: x }));
const defCases: Record<string, Row> = {
  replayed_flag: { ok: [true], bad: [false, 'true', 1, 0, null, [], {}, 'yes'] },
  invalidate_list: {
    ok: [[], [{ topic: 'tree' }], Array.from({ length: 8 }, () => ({ topic: 'tree' }))],
    bad: [Array.from({ length: 9 }, () => ({ topic: 'tree' })), [{}], [null], {}, null]
  },
  approval_decide_decision: {
    ok: ['approve', 'reject'],
    bad: ['Approve', 'approve ', 'dismiss', 'deny', '', 1, null, true]
  },
  approval_decide_status: {
    ok: ['approved', 'rejected', 'stale', 'expired'],
    bad: ['pending', 'succeeded', 'failed', 'uncertain', 'eligible_retry', 'APPROVED', '', null]
  },
  approval_decide_binding: {
    ok: [decideReq().binding, { request_id: 'a', revision: 0, digest: H('0') }],
    bad: [
      {},
      mut(decideReq().binding, ['request_id'], DROP),
      mut(decideReq().binding, ['revision'], DROP),
      mut(decideReq().binding, ['digest'], DROP),
      mut(decideReq().binding, ['request_id'], ''),
      mut(decideReq().binding, ['revision'], '1'),
      mut(decideReq().binding, ['revision'], 1.5),
      mut(decideReq().binding, ['revision'], SAFE + 1),
      mut(decideReq().binding, ['digest'], H('A')),
      mut(decideReq().binding, ['digest'], 'a'.repeat(63)),
      mut(decideReq().binding, ['digest'], 'sha256:' + DIGEST),
      { ...decideReq().binding, kind: 'x_kind' }
    ]
  },
  approval_decide_params: {
    ok: [{ decision: 'approve' }, { decision: 'reject' }],
    bad: [{}, { decision: 'dismiss' }, { decision: 'approve', note: 'x' }, { decision: null }, 'approve', null]
  },
  approval_decide_data: {
    ok: [decideRes().data, { ...decideRes().data, invalidates: [] }, { ...decideRes().data, status: 'expired' },
      { ...decideRes().data, replayed: true }],
    bad: [
      {},
      mut(decideRes().data, ['status'], DROP),
      mut(decideRes().data, ['receipt_id'], DROP),
      mut(decideRes().data, ['invalidates'], DROP),
      mut(decideRes().data, ['status'], 'pending'),
      mut(decideRes().data, ['receipt_id'], ''),
      ...replayedBad(decideRes().data)
    ]
  },
  command_approval_decide_request: {
    ok: [decideReq(), mut(decideReq(), ['params', 'decision'], 'reject'), mut(decideReq(), ['minor'], 99)],
    bad: [
      mut(decideReq(), ['op'], 'command.inbox.resolve'),
      mut(decideReq(), ['op'], 'query.approval.get'),
      mut(decideReq(), ['kind'], 'response'),
      mut(decideReq(), ['contract'], 'oc.dashboard@2'),
      mut(decideReq(), ['minor'], 100),
      mut(decideReq(), ['id'], ''),
      mut(decideReq(), ['idempotency_key'], DROP),
      mut(decideReq(), ['idempotency_key'], long(21)),
      mut(decideReq(), ['binding'], DROP),
      mut(decideReq(), ['params'], DROP),
      mut(decideReq(), ['session'], DROP),
      mut(decideReq(), ['binding'], { ...decisionBinding() }),
      { ...decideReq(), actor: 'operator' },
      { ...decideReq(), role: 'operator' }
    ]
  },
  command_approval_decide_response: {
    ok: [decideRes(), mut(decideRes(), ['data', 'status'], 'stale')],
    bad: [
      mut(decideRes(), ['ok'], false),
      mut(decideRes(), ['ok'], DROP),
      mut(decideRes(), ['kind'], 'request'),
      mut(decideRes(), ['snapshot_seq'], DROP),
      mut(decideRes(), ['snapshot_seq'], 1.5),
      mut(decideRes(), ['snapshot_seq'], '1'),
      mut(decideRes(), ['session'], DROP),
      mut(decideRes(), ['data'], DROP),
      mut(decideRes(), ['data', 'invalidates'], Array.from({ length: 9 }, () => ({ topic: 'tree' }))),
      mut(decideRes(), ['data', 'invalidates', 0, 'topic'], 'nope'),
      { ...decideRes(), error: { code: 'INTERNAL' } }
    ]
  },
  inbox_resolve_binding_decision: {
    ok: [decisionBinding()],
    bad: [
      mut(decisionBinding(), ['gate_kind'], DROP),
      mut(decisionBinding(), ['gate_kind'], 'code_review'),
      mut(decisionBinding(), ['item_id'], DROP),
      mut(decisionBinding(), ['displayed_item_revision'], DROP),
      mut(decisionBinding(), ['displayed_content_digest'], DROP),
      mut(decisionBinding(), ['expected_lane_seq'], DROP),
      { ...decisionBinding(), pin_state: 'normal' },
      { ...decisionBinding(), expected_repo_id: 'oc-sandbox' }
    ]
  },
  inbox_resolve_binding_code_review_normal: {
    ok: [normalBinding()],
    bad: [
      mut(normalBinding(), ['pin_state'], 'anomaly'),
      mut(normalBinding(), ['pin_state'], 'closed'),
      mut(normalBinding(), ['pin_state'], DROP),
      mut(normalBinding(), ['gate_kind'], 'decision'),
      mut(normalBinding(), ['gate_kind'], DROP),
      mut(normalBinding(), ['expected_commit_sha'], 'c'.repeat(39)),
      mut(normalBinding(), ['expected_tree_oid'], 'D'.repeat(40)),
      mut(normalBinding(), ['expected_artifact_digest'], 'e'.repeat(40)),
      mut(normalBinding(), ['review_pin_v2_sha256'], H('F')),
      mut(normalBinding(), ['expected_repo_id'], 'Bad_Repo'),
      mut(normalBinding(), ['expected_repo_id'], null),
      { ...normalBinding(), expected_workflow_seq: 3 },
      { ...normalBinding(), workflow_run_id: 'run-pl-01' }
    ]
  },
  inbox_resolve_binding_code_review_anomaly: {
    ok: [anomalyBinding()],
    bad: [
      mut(anomalyBinding(), ['pin_state'], 'normal'),
      mut(anomalyBinding(), ['pin_state'], 'closed'),
      mut(anomalyBinding(), ['pin_state'], DROP),
      mut(anomalyBinding(), ['gate_kind'], 'decision'),
      mut(anomalyBinding(), ['item_id'], DROP),
      mut(anomalyBinding(), ['displayed_item_revision'], DROP),
      mut(anomalyBinding(), ['displayed_content_digest'], DROP),
      { ...anomalyBinding(), expected_lane_seq: 3 },
      { ...anomalyBinding(), expected_repo_id: 'oc-sandbox' },
      { ...anomalyBinding(), review_pin_v2_sha256: H('f') },
      { ...anomalyBinding(), expected_commit_sha: OID }
    ]
  },
  inbox_resolve_binding_code_review: {
    ok: [normalBinding(), anomalyBinding()],
    bad: [decisionBinding(), mut(anomalyBinding(), ['pin_state'], 'closed'), {}, null]
  },
  inbox_resolve_binding: {
    ok: [decisionBinding(), normalBinding(), anomalyBinding()],
    bad: [
      {},
      null,
      [],
      mut(normalBinding(), ['pin_state'], 'closed'),
      { ...decisionBinding(), pin_state: 'anomaly' },
      mut(decisionBinding(), ['gate_kind'], 'other')
    ]
  },
  inbox_resolve_note: {
    ok: ['', 'looks good', long(2048), 'line\nbreak', '\u00e9'.repeat(2048)],
    bad: [long(2049), 1, null, {}]
  },
  inbox_resolve_params: {
    ok: [{ action_id: 'approve' }, { action_id: 'reject', note: 'because' }, { action_id: 'a', note: '' }],
    bad: [
      {},
      { note: 'x' },
      { action_id: '' },
      { action_id: 1 },
      { action_id: 'approve', note: long(2049) },
      { action_id: 'approve', note: null },
      { action_id: 'approve', item_id: 'hi-pl-01' },
      { action_id: 'approve', kind: 'mark_reviewed' },
      { action_id: 'approve', minutes: 5 }
    ]
  },
  inbox_resolve_data: {
    ok: [resolveRes().data, { ...resolveRes().data, invalidates: [] }, { ...resolveRes().data, replayed: true }],
    bad: [
      {},
      mut(resolveRes().data, ['receipt_id'], DROP),
      mut(resolveRes().data, ['invalidates'], DROP),
      mut(resolveRes().data, ['receipt_id'], ''),
      { ...resolveRes().data, status: 'approved' },
      ...replayedBad(resolveRes().data)
    ]
  },
  command_inbox_resolve_request: {
    ok: [
      resolveReq(decisionBinding()),
      resolveReq(normalBinding()),
      resolveReq(anomalyBinding(), { action_id: 'reject' }),
      resolveReq(normalBinding(), { action_id: 'approve', note: 'ok' })
    ],
    bad: [
      mut(resolveReq(normalBinding()), ['op'], 'command.approval.decide'),
      mut(resolveReq(normalBinding()), ['binding', 'pin_state'], 'closed'),
      mut(resolveReq(normalBinding()), ['binding'], DROP),
      mut(resolveReq(normalBinding()), ['params'], DROP),
      mut(resolveReq(normalBinding()), ['idempotency_key'], DROP),
      mut(resolveReq(normalBinding()), ['kind'], 'event'),
      // the nine-pin frame tagged anomaly (fixtures.md `.pin-anomaly.nine-pin-frame`)
      resolveReq({ ...normalBinding(), pin_state: 'anomaly' }, { action_id: 'reject' }),
      // approval binding on an inbox op
      resolveReq(decideReq().binding),
      { ...resolveReq(normalBinding()), actor: 'operator' }
    ]
  },
  command_inbox_resolve_response: {
    ok: [resolveRes(), mut(resolveRes(), ['data', 'invalidates'], [])],
    bad: [
      mut(resolveRes(), ['ok'], false),
      mut(resolveRes(), ['data'], DROP),
      mut(resolveRes(), ['id'], long(65)),
      mut(resolveRes(), ['minor'], 100),
      mut(resolveRes(), ['contract'], 'oc.dashboard@2'),
      { ...resolveRes(), extra: 1 }
    ]
  },
  workflow_start_inputs: {
    ok: [
      inputs(),
      mut(inputs(), ['instance_name'], 'a_b'),
      mut(inputs(), ['task_title'], '\u00a0'.repeat(5)),
      mut(inputs(), ['instance_name'], '\u202e'),
      // maxLength counts code points: 200 astral characters fit, 201 do not
      mut(inputs(), ['task_title'], '\u{1f332}'.repeat(200)),
      mut(inputs(), ['task_brief_md'], '\u{1f332}'.repeat(8192)),
      { instance_name: '', repo_id: '', base_commit_sha: '', task_title: '', task_brief_md: '' },
      {
        instance_name: long(63),
        repo_id: long(64),
        base_commit_sha: long(40),
        task_title: long(200),
        task_brief_md: long(8192)
      }
    ],
    bad: [
      {},
      ...['instance_name', 'repo_id', 'base_commit_sha', 'task_title', 'task_brief_md'].flatMap((k) => [
        mut(inputs(), [k], DROP),
        mut(inputs(), [k], 1),
        mut(inputs(), [k], null)
      ]),
      { ...inputs(), sixth_field: 'x' },
      mut(inputs(), ['instance_name'], long(64)),
      mut(inputs(), ['repo_id'], long(65)),
      mut(inputs(), ['base_commit_sha'], long(41)),
      mut(inputs(), ['task_title'], long(201)),
      mut(inputs(), ['task_brief_md'], long(8193)),
      mut(inputs(), ['task_title'], '\u{1f332}'.repeat(201)),
      mut(inputs(), ['task_brief_md'], '\u{1f332}'.repeat(8193))
    ]
  },
  workflow_start_binding: {
    ok: [{ workflow_plan_digest: DIGEST }],
    bad: [
      {},
      { workflow_plan_digest: H('A') },
      { workflow_plan_digest: 'a'.repeat(63) },
      { workflow_plan_digest: DIGEST, request_id: 'apr-pl-01' },
      { workflow_plan_digest: null }
    ]
  },
  workflow_start_params: {
    ok: [startReq().params],
    bad: [
      {},
      mut(startReq().params, ['workflow_id'], DROP),
      mut(startReq().params, ['inputs'], DROP),
      mut(startReq().params, ['workflow_id'], ''),
      mut(startReq().params, ['inputs'], {}),
      { ...startReq().params, note: 'x' }
    ]
  },
  workflow_start_invalidate_item: {
    ok: [{ topic: 'approvals', key: 'apr-pl-01' }],
    bad: [
      { topic: 'approvals' },
      { topic: 'human_inbox', key: 'apr-pl-01' },
      { topic: 'approvals', key: '' },
      { key: 'apr-pl-01' },
      { topic: 'approvals', key: 'apr-pl-01', extra: 1 }
    ]
  },
  workflow_start_data: {
    ok: [startRes().data, { ...startRes().data, replayed: true }],
    bad: [
      {},
      mut(startRes().data, ['request_id'], DROP),
      mut(startRes().data, ['workflow_plan_digest'], DROP),
      mut(startRes().data, ['invalidates'], DROP),
      mut(startRes().data, ['invalidates'], []),
      mut(startRes().data, ['invalidates'], [
        { topic: 'approvals', key: 'a' },
        { topic: 'approvals', key: 'b' }
      ]),
      mut(startRes().data, ['workflow_plan_digest'], H('A')),
      { ...startRes().data, run_id: 'run-pl-01' },
      ...replayedBad(startRes().data)
    ]
  },
  command_workflow_start_request: {
    ok: [
      startReq(),
      mut(startReq(), ['params', 'inputs'], {
        instance_name: long(63),
        repo_id: long(64),
        base_commit_sha: long(40),
        task_title: long(200),
        task_brief_md: long(8192)
      })
    ],
    bad: [
      mut(startReq(), ['op'], 'command.approval.decide'),
      mut(startReq(), ['binding'], DROP),
      mut(startReq(), ['params'], DROP),
      mut(startReq(), ['idempotency_key'], DROP),
      mut(startReq(), ['idempotency_key'], long(65)),
      mut(startReq(), ['params', 'inputs', 'sixth'], 'x'),
      mut(startReq(), ['params', 'inputs', 'task_brief_md'], DROP),
      mut(startReq(), ['params', 'inputs'], {}),
      mut(startReq(), ['params', 'inputs', 'task_brief_md'], long(8193)),
      mut(startReq(), ['binding', 'workflow_plan_digest'], 'sha256:' + DIGEST),
      mut(startReq(), ['binding'], { ...anomalyBinding() }),
      { ...startReq(), source: 'operator' }
    ]
  },
  command_workflow_start_response: {
    ok: [startRes()],
    bad: [
      mut(startRes(), ['ok'], false),
      mut(startRes(), ['data', 'invalidates'], []),
      mut(startRes(), ['data'], DROP),
      mut(startRes(), ['snapshot_seq'], DROP),
      mut(startRes(), ['session', 'session_generation'], 0),
      { ...startRes(), error: { code: 'START_INPUTS_INVALID' } }
    ]
  }
};

// op -> request def -> response def, the table the integrator copies into index.json `dispatch`.
const DISPATCH: Record<string, { request: string; response: string }> = {
  'command.approval.decide': { request: 'command_approval_decide_request', response: 'command_approval_decide_response' },
  'command.inbox.resolve': { request: 'command_inbox_resolve_request', response: 'command_inbox_resolve_response' },
  'command.workflow.start': { request: 'command_workflow_start_request', response: 'command_workflow_start_response' }
};

describe('commands.schema.json: compile and wiring', () => {
  it('declares the pinned draft and $id', () => {
    expect(commands.$schema).toBe('https://json-schema.org/draft/2020-12/schema');
    expect(commands.$id).toBe(ID);
    expect(Object.keys(commands).sort()).toEqual(['$defs', '$id', '$schema', 'description', 'title']);
  });

  it('compiles every def in strict mode', () => {
    for (const name of Object.keys(defs)) {
      expect(ajv.getSchema(`${ID}#/$defs/${name}`), name).toBeTypeOf('function');
    }
  });

  it('has no retriever: without the shared files a def that references them fails to compile', () => {
    const fresh = new Ajv2020({ strict: true });
    for (const k of ANNOTATIONS) fresh.addKeyword({ keyword: k });
    fresh.addSchema(commands);
    expect(() => fresh.getSchema(`${ID}#/$defs/inbox_resolve_note`)).toThrow(); // a thin $ref to common
    expect(() => fresh.getSchema(`${ID}#/$defs/approval_decide_decision`)).not.toThrow(); // no reference
    expect(() => fresh.getSchema(`${ID}#/$defs/invalidate_list`)).toThrow();
    expect(() => fresh.getSchema(`${ID}#/$defs/command_approval_decide_request`)).toThrow();
  });

  it('has a case table row for every def and no row for a missing one', () => {
    expect(Object.keys(defCases).sort()).toEqual(Object.keys(defs).sort());
  });

  it('maps every command op to one request def and one response def', () => {
    for (const [op, { request, response }] of Object.entries(DISPATCH)) {
      expect(defs[request], request).toBeDefined();
      expect(defs[response], response).toBeDefined();
      expect(defs[request].properties.op.const).toBe(op);
      expect(defs[request].properties.kind.const).toBe('request');
      expect(defs[response].properties.kind.const).toBe('response');
      expect(defs[response].properties.ok.const).toBe(true);
    }
    const frames = Object.keys(defs).filter((n) => n.startsWith('command_'));
    expect(frames.sort()).toEqual(
      Object.values(DISPATCH).flatMap((d) => [d.request, d.response]).sort()
    );
  });
});

describe.each(Object.entries(defCases))('def %s', (name, row) => {
  it('accepts its positive cases', () => {
    row.ok.forEach((x, i) => expect(valid(name, x), `ok[${i}] ${JSON.stringify(x).slice(0, 120)}`).toBe(true));
  });
  it('rejects its negative cases', () => {
    row.bad.forEach((x, i) => expect(valid(name, x), `bad[${i}] ${JSON.stringify(x).slice(0, 120)}`).toBe(false));
  });
  it('has at least one of each', () => {
    expect(row.ok.length).toBeGreaterThan(0);
    expect(row.bad.length).toBeGreaterThan(0);
  });
});

describe('every object def is closed and required-complete', () => {
  const objectDefs = Object.entries(defs).filter(([, d]) => d.type === 'object');
  it.each(objectDefs)('%s: each required property is needed, any extra key and any null value is refused', (name, d) => {
    const base = defCases[name]!.ok[0];
    expect(valid(name, base)).toBe(true);
    for (const k of d.required as string[]) expect(valid(name, mut(base, [k], DROP)), `drop ${k}`).toBe(false);
    for (const k of Object.keys(d.properties)) {
      expect(valid(name, mut(base, [k], null)), `null ${k}`).toBe(false);
      expect(valid(name, mut(base, [k], { nested: 1 })), `object ${k}`).toBe(false);
      const leaf = resolveNode(d.properties[k]);
      if (leaf.type === 'integer') {
        // Python's 1 == True: a boolean is never an integer
        expect(valid(name, mut(base, [k], true)), `true for ${k}`).toBe(false);
        expect(valid(name, mut(base, [k], false)), `false for ${k}`).toBe(false);
      }
      if (typeof leaf.const === 'boolean') {
        expect(valid(name, mut(base, [k], leaf.const ? 1 : 0)), `number for ${k}`).toBe(false);
        expect(valid(name, mut(base, [k], String(leaf.const))), `string for ${k}`).toBe(false);
      }
    }
    expect(valid(name, { ...base, extra_field: 1 })).toBe(false);
    expect(valid(name, [])).toBe(false);
    expect(valid(name, null)).toBe(false);
  });
});

describe('frame parts come from the envelope, so every command frame rejects what the envelope rejects', () => {
  const requests = Object.values(DISPATCH).map((d) => d.request);
  const responses = Object.values(DISPATCH).map((d) => d.response);
  const base = (n: string): Json => defCases[n]!.ok[0];
  const cases: [string, (string | number)[], Json[], Json[]][] = [
    ['id', ['id'], ['r', long(64), 'A_b-9'], ['', long(65), 'a b', 'a.b', '\u00e9', 1, null, true, 'a\n']],
    ['minor', ['minor'], [0, 1, 99], [-1, 100, 1.5, '1', null, 1e300, true, false]],
    ['contract', ['contract'], ['oc.dashboard@1'], ['oc.dashboard@2', 'oc.dashboard@1 ', '', null, 1]],
    ['session generation', ['session', 'session_generation'], [1, SAFE],
      [0, -1, SAFE + 1, 1.5, '1', true, false, null]],
    ['session alias', ['session', 'read_session_id'], [long(32), 'A_-'.repeat(10) + 'AB'],
      [long(31), long(33), long(31) + ' ', long(31) + '\n', 1, null]],
    ['session extra key', ['session', 'extra'], [DROP], ['x']]
  ];
  it.each([...requests, ...responses])('%s: head fields', (name) => {
    for (const [label, path, ok, bad] of cases) {
      for (const x of ok) expect(valid(name, mut(base(name), path, x)), `${label} ok ${String(x)}`).toBe(true);
      for (const x of bad) expect(valid(name, mut(base(name), path, x)), `${label} bad ${String(x)}`).toBe(false);
    }
    expect(valid(name, mut(base(name), ['session'], DROP))).toBe(false);
  });
  it.each(requests)('%s: idempotency key', (name) => {
    for (const x of [long(22), long(64), KEY, 'A-_'.repeat(8)]) {
      expect(valid(name, mut(base(name), ['idempotency_key'], x)), String(x)).toBe(true);
    }
    for (const x of [long(21), long(65), long(22) + '=', long(21) + '+', long(21) + '/', long(21) + ' ',
      long(21) + '\n', 1, null, '', true, DROP]) {
      expect(valid(name, mut(base(name), ['idempotency_key'], x)), String(x)).toBe(false);
    }
  });
  it.each(responses)('%s: snapshot_seq and ok', (name) => {
    for (const x of [0, 1, SAFE]) expect(valid(name, mut(base(name), ['snapshot_seq'], x)), String(x)).toBe(true);
    for (const x of [-1, 1.5, '1', null, true, SAFE + 1, DROP]) {
      expect(valid(name, mut(base(name), ['snapshot_seq'], x)), String(x)).toBe(false);
    }
    for (const x of [false, 1, 0, 'true', null, DROP]) {
      expect(valid(name, mut(base(name), ['ok'], x)), `ok ${String(x)}`).toBe(false);
    }
  });
  it('workflow_id is a HostId', () => {
    const ok = ['w', 'builtin/prd-delivery-pipeline', 'user/docs-lint', long(128), 'a:b@c+d.e_f-g'];
    const bad = ['', long(129), 'a b', 'a\n', '\u00e9', 'a*', 'a\\b', 1, null, true];
    for (const x of ok) expect(valid('workflow_start_params', mut(startReq().params, ['workflow_id'], x)), String(x)).toBe(true);
    for (const x of bad) expect(valid('workflow_start_params', mut(startReq().params, ['workflow_id'], x)), String(x)).toBe(false);
  });
  it('inputs are request-only strings, never booleans or numbers', () => {
    for (const k of Object.keys(inputs())) {
      for (const x of [true, false, 0, 1, [], {}]) {
        expect(valid('workflow_start_inputs', mut(inputs(), [k], x)), `${k} ${JSON.stringify(x)}`).toBe(false);
      }
    }
  });
});

describe('binding variants (DP-10)', () => {
  const check = (b: Json): boolean => valid('inbox_resolve_binding', b);

  it('code_review binds nine fields beyond the item id and the tags', () => {
    const b = normalBinding();
    const bound = Object.keys(b).filter((k) => !['item_id', 'gate_kind', 'pin_state'].includes(k));
    expect(bound.sort()).toEqual([
      'displayed_content_digest', 'displayed_item_revision', 'expected_artifact_digest',
      'expected_base_commit_sha', 'expected_commit_sha', 'expected_lane_seq', 'expected_repo_id',
      'expected_tree_oid', 'review_pin_v2_sha256'
    ]);
    for (const k of bound) expect(check(mut(b, [k], DROP)), k).toBe(false);
  });

  it('decision binds the first three and no pins', () => {
    const b = decisionBinding();
    expect(Object.keys(b).filter((k) => !['item_id', 'gate_kind'].includes(k)).sort()).toEqual([
      'displayed_content_digest', 'displayed_item_revision', 'expected_lane_seq'
    ]);
    for (const k of Object.keys(normalBinding()).filter((k) => k.startsWith('expected_') && k !== 'expected_lane_seq')) {
      expect(check({ ...b, [k]: normalBinding()[k] }), k).toBe(false);
    }
  });

  it('an anomaly item binds the revision, the digest and the tag only', () => {
    expect(check(anomalyBinding())).toBe(true);
    for (const k of ['expected_lane_seq', 'expected_repo_id', 'expected_base_commit_sha', 'expected_commit_sha',
      'expected_tree_oid', 'expected_artifact_digest', 'review_pin_v2_sha256']) {
      expect(check({ ...anomalyBinding(), [k]: normalBinding()[k] }), k).toBe(false);
    }
  });

  it('accepts only normal and anomaly as pin_state, never the closed leaf', () => {
    expect(check({ ...anomalyBinding(), pin_state: 'closed' })).toBe(false);
    expect(check({ ...normalBinding(), pin_state: 'closed' })).toBe(false);
    expect(check({ ...normalBinding(), pin_state: 'Normal' })).toBe(false);
  });

  it('has no alias for expected_lane_seq', () => {
    const b: Json = normalBinding();
    b.expected_workflow_seq = b.expected_lane_seq;
    delete b.expected_lane_seq;
    expect(check(b)).toBe(false);
    expect(check({ ...normalBinding(), expected_workflow_seq: 3 })).toBe(false);
  });

  it('matches exactly one leaf of the union for each valid binding', () => {
    for (const b of [decisionBinding(), normalBinding(), anomalyBinding()]) {
      const hits = ['inbox_resolve_binding_decision', 'inbox_resolve_binding_code_review_normal',
        'inbox_resolve_binding_code_review_anomaly'].filter((n) => valid(n, b));
      expect(hits).toHaveLength(1);
    }
  });
});

describe('workflow.start (DP-55)', () => {
  it('takes exactly the five inputs', () => {
    expect(Object.keys(defs.workflow_start_inputs.properties).sort()).toEqual(
      ['base_commit_sha', 'instance_name', 'repo_id', 'task_brief_md', 'task_title']
    );
    expect(defs.workflow_start_inputs.required.sort()).toEqual(
      ['base_commit_sha', 'instance_name', 'repo_id', 'task_brief_md', 'task_title']
    );
  });

  it('takes the five request inputs from common.schema.json: structural bounds only, no pattern', () => {
    const refs = Object.fromEntries(
      Object.entries(defs.workflow_start_inputs.properties).map(([k, v]) => [k, (v as Json).$ref])
    );
    expect(refs).toEqual({
      instance_name: 'common.schema.json#/$defs/start_instance_name',
      repo_id: 'common.schema.json#/$defs/start_repo_id',
      base_commit_sha: 'common.schema.json#/$defs/start_commit_sha',
      task_title: 'common.schema.json#/$defs/start_task_title',
      task_brief_md: 'common.schema.json#/$defs/start_task_brief'
    });
    const caps: Record<string, number> = {
      start_instance_name: 63, start_repo_id: 64, start_commit_sha: 40, start_task_title: 200, start_task_brief: 8192
    };
    for (const [n, len] of Object.entries(caps)) {
      const d = common.$defs[n];
      expect(d.maxLength, n).toBe(len);
      expect(d.pattern, n).toBeUndefined();
      expect(d.minLength, n).toBeUndefined();
    }
    // 1.3 (228): x-oc-max-bytes on the two text fields. Whether the three ASCII identifier defs carry it
    // too is the shared defs' choice and recorded, so it is not asserted here.
    expect(common.$defs.start_task_title['x-oc-max-bytes']).toBe(200);
    expect(common.$defs.start_task_brief['x-oc-max-bytes']).toBe(8192);
  });

  it('leaves grammar failures to the semantic step: they are schema-valid', () => {
    for (const bad of [
      mut(startReq(), ['params', 'inputs', 'instance_name'], 'a_b'),
      mut(startReq(), ['params', 'inputs', 'task_title'], '\u00a0'.repeat(5)),
      mut(startReq(), ['params', 'inputs', 'task_title'], 'x\u202ey'),
      mut(startReq(), ['params', 'inputs', 'task_brief_md'], 'a\rb'),
      mut(startReq(), ['params', 'inputs', 'base_commit_sha'], 'Z'.repeat(40))
    ]) {
      expect(valid('command_workflow_start_request', bad)).toBe(true);
    }
  });

  it('has a worst-case request of exactly 17,655 bytes, built from the schema bounds (1.1, DP-03)', () => {
    const req = defs.command_workflow_start_request.properties;
    const sess = envelope.$defs.session.properties;
    const max = (n: Json, file = 'commands.schema.json'): number => resolveNode(n, file).maxLength;
    const inp = defs.workflow_start_inputs.properties;
    const worst = {
      kind: req.kind.const,
      contract: resolveNode(req.contract).const,
      minor: resolveNode(req.minor).maximum,
      id: long(max(req.id)),
      op: req.op.const,
      session: {
        read_session_id: long(max(sess.read_session_id, 'envelope.schema.json')),
        session_generation: resolveNode(sess.session_generation, 'envelope.schema.json').maximum
      },
      idempotency_key: long(max(req.idempotency_key)),
      binding: { workflow_plan_digest: '0'.repeat(max(defs.workflow_start_binding.properties.workflow_plan_digest)) },
      params: {
        workflow_id: long(max(defs.workflow_start_params.properties.workflow_id)),
        inputs: {
          instance_name: long(max(inp.instance_name)),
          repo_id: long(max(inp.repo_id)),
          base_commit_sha: long(max(inp.base_commit_sha)),
          task_title: '"'.repeat(max(inp.task_title)),
          task_brief_md: '"'.repeat(max(inp.task_brief_md))
        }
      }
    };
    expect(valid('command_workflow_start_request', worst)).toBe(true);
    const bytes = Buffer.byteLength(JSON.stringify(worst), 'utf8');
    expect(bytes).toBe(17655);
    expect(20480 - bytes).toBeGreaterThanOrEqual(2048);
  });

  it('answers with request_id, workflow_plan_digest and one approvals invalidate, nothing else', () => {
    // DP-55: {request_id, workflow_plan_digest, invalidates[]}, plus the optional replayed flag
    expect(Object.keys(defs.workflow_start_data.properties).sort()).toEqual(
      ['invalidates', 'replayed', 'request_id', 'workflow_plan_digest']
    );
    expect(defs.workflow_start_data.required.sort()).toEqual(['invalidates', 'request_id', 'workflow_plan_digest']);
    expect(defs.workflow_start_data.properties.invalidates.minItems).toBe(1);
    expect(defs.workflow_start_data.properties.invalidates.maxItems).toBe(1);
  });
});

describe('approval.decide and inbox.resolve answers', () => {
  it('names the controller result as one of the four decided states and a receipt id', () => {
    expect(defs.approval_decide_status.enum).toEqual(['approved', 'rejected', 'stale', 'expired']);
    expect(defs.approval_decide_status['x-oc-authority']).toBe(true);
    expect(defs.approval_decide_decision['x-oc-authority']).toBe(true);
  });

  it('types every enum def as a string with x-oc-authority (L3)', () => {
    const enums = Object.entries(defs).filter(([, d]) => 'enum' in d);
    expect(enums.map(([n]) => n).sort()).toEqual(['approval_decide_decision', 'approval_decide_status']);
    for (const [n, d] of enums) {
      expect(d.type, n).toBe('string');
      expect(d['x-oc-authority'], n).toBe(true);
    }
  });

  it('caps invalidates at 8 entries, as the operation record says (864), and takes the entry from the envelope', () => {
    expect(defs.invalidate_list.items.$ref).toBe('envelope.schema.json#/$defs/invalidate_entry');
  });

  it('caps invalidates at 8 entries', () => {
    expect(defs.invalidate_list.maxItems).toBe(8);
  });

  it('lets a replayed answer say so, in the data of all three responses and nowhere else (1.3, 788 and 937)', () => {
    expect(defs.replayed_flag).toMatchObject({ type: 'boolean', const: true });
    const frames: [string, Json][] = [
      ['command_approval_decide_response', decideRes()],
      ['command_inbox_resolve_response', resolveRes()],
      ['command_workflow_start_response', startRes()]
    ];
    for (const [name, res] of frames) {
      const data = Object.keys(res.data);
      expect(valid(name, res), `${name} plain`).toBe(true);
      expect(valid(name, mut(res, ['data', 'replayed'], true)), `${name} replayed`).toBe(true);
      for (const x of [false, 'true', 1, 0, null]) {
        expect(valid(name, mut(res, ['data', 'replayed'], x)), `${name} ${String(x)}`).toBe(false);
      }
      expect(data).not.toContain('replayed');
      // not a frame-level field, not on a request, and still not required
      expect(valid(name, { ...res, replayed: true }), `${name} frame level`).toBe(false);
    }
    for (const n of ['approval_decide_data', 'inbox_resolve_data', 'workflow_start_data']) {
      expect(defs[n].properties.replayed, n).toEqual({ $ref: '#/$defs/replayed_flag' });
      expect(defs[n].required, n).not.toContain('replayed');
    }
    for (const [req, field] of [[decideReq(), 'params'], [startReq(), 'params'], [resolveReq(decisionBinding()), 'params']] as [Json, string][]) {
      expect(valid(DISPATCH[req.op as string]!.request, mut(req, [field, 'replayed'], true))).toBe(false);
    }
  });
});

describe('inbox action ids and kinds', () => {
  it('echoes a host action id; the kind enum lives in the read schemas, not in a command', () => {
    expect(valid('inbox_resolve_params', { action_id: 'reject' })).toBe(true);
    expect(valid('inbox_resolve_params', { action_id: 'reject', kind: 'reject' })).toBe(false);
  });
});

// ---- the portable subset (2.2) over commands.schema.json itself ---------------------------
describe('portable subset', () => {
  const ALLOWED = new Set([
    '$schema', '$id', '$ref', '$defs', '$comment', 'title', 'description', 'type', 'enum', 'const', 'properties',
    'required', 'additionalProperties', 'items', 'minItems', 'maxItems', 'minLength', 'maxLength', 'pattern',
    'minimum', 'maximum', 'oneOf', ...ANNOTATIONS
  ]);
  const NAME = /^[a-z][a-z0-9_]{0,47}$/;
  // 2.2 (1495): ^[members]{n}$ or ^[members]{m,n}$, members only the ranges A-Z, a-z and 0-9 (plus a-f, which the design's own
  // HostDigest and GitOid classes, 2.1 (1433) and 4.1, use) and the characters _ . : / @ +, then an optional final '-'; nothing else, and m <= n.
  const patternOk = (p: string): boolean => {
    const m = /^\^\[([^\]]+)\]\{(\d+)(?:,(\d+))?\}\$$/.exec(p);
    if (!m) return false;
    const members = m[1]!.endsWith('-') ? m[1]!.slice(0, -1) : m[1]!;
    if (!/^(?:A-Z|a-z|0-9|a-f|[_.:/@+])+$/.test(members)) return false;
    const lo = Number(m[2]);
    const hi = m[3] === undefined ? lo : Number(m[3]);
    return lo <= hi && hi >= 1;
  };

  type Node = { path: string; node: Json };
  function* walk(node: Json, path: string): Generator<Node> {
    if (node === null || typeof node !== 'object' || Array.isArray(node)) return;
    yield { path, node };
    for (const [k, v] of Object.entries(node)) {
      if (k === '$defs' || k === 'properties') {
        for (const [n, child] of Object.entries(v as Record<string, Json>)) yield* walk(child, `${path}/${k}/${n}`);
      } else if (k === 'oneOf') {
        for (const [i, b] of (v as Json[]).entries()) yield* walk(b, `${path}/oneOf/${i}`);
      } else if (k === 'items') {
        yield* walk(v, `${path}/items`);
      }
    }
  }
  const nodes = [...walk(commands, '')];

  it('uses only allowlisted keywords', () => {
    for (const { path, node } of nodes) {
      for (const k of Object.keys(node)) {
        expect(ALLOWED.has(k), `${path}: ${k}`).toBe(true);
      }
    }
  });

  it('has no sibling of $ref, and every $ref is relative with a $defs fragment that resolves', () => {
    const refs = nodes.filter(({ node }) => '$ref' in node);
    expect(refs.length).toBeGreaterThan(0);
    for (const { path, node } of refs) {
      expect(Object.keys(node), path).toEqual(['$ref']);
      const m = /^((?:common|envelope)\.schema\.json)?#\/\$defs\/([A-Za-z0-9_]+)$/.exec(node.$ref);
      expect(m, `${path}: ${node.$ref}`).not.toBeNull();
      const target = m![1] ? FILES[m![1]]!.$defs : defs;
      expect(target[m![2]!], `${path}: ${node.$ref}`).toBeDefined();
    }
  });

  it('references shared defs only by their exact common names, none of them duplicated locally', () => {
    const shared = (file: string): string[] =>
      [...new Set(nodes.filter(({ node }) => typeof node.$ref === 'string' && node.$ref.startsWith(file))
        .map(({ node }) => node.$ref.split('/').pop() as string))].sort();
    expect(shared('common.schema.json')).toEqual([
      'GitOid', 'HostDigest', 'HostId', 'HostNum', 'ident_repo_id', 'inbox_resolve_note', 'start_commit_sha',
      'start_instance_name',
      'start_repo_id', 'start_task_brief', 'start_task_title'
    ]);
    expect(shared('envelope.schema.json')).toEqual([
      'contract_id', 'frame_id', 'idempotency_key', 'invalidate_entry', 'minor', 'session', 'snapshot_seq'
    ]);
    for (const [local, d] of Object.entries(defs)) {
      // the one allowed overlap is a name that is nothing but a $ref to the shared def of the same name
      const alias = d.$ref === `common.schema.json#/$defs/${local}` && Object.keys(d).length === 1;
      if (alias) continue;
      expect(local in common.$defs || local in envelope.$defs, `${local} duplicates a shared def`).toBe(false);
    }
    expect(Object.keys(defs).filter((n) => n in common.$defs)).toEqual(['inbox_resolve_note']);
  });

  it('closes every object, lists only declared properties as required, and names them in snake_case', () => {
    const objects = nodes.filter(({ node }) => node.type === 'object' || 'properties' in node || 'required' in node);
    expect(objects.length).toBeGreaterThan(0);
    for (const { path, node } of objects) {
      expect(node.type, `${path}: an object schema must say type object`).toBe('object');
      expect(node.additionalProperties, path).toBe(false);
      expect(Array.isArray(node.required), path).toBe(true);
      for (const r of node.required) expect(node.properties[r], `${path}: ${r}`).toBeDefined();
      for (const p of Object.keys(node.properties)) expect(NAME.test(p), `${path}: ${p}`).toBe(true);
    }
  });

  it('bounds every array, string and integer; has no float, format, default or banned combinator', () => {
    for (const { path, node } of nodes) {
      for (const banned of ['format', 'default', 'examples', 'allOf', 'anyOf', 'not', 'if', 'patternProperties',
        'propertyNames', 'uniqueItems', 'contains', 'prefixItems', 'multipleOf', 'exclusiveMinimum',
        'exclusiveMaximum', 'unevaluatedProperties', '$anchor', '$dynamicRef']) {
        expect(banned in node, `${path}: ${banned}`).toBe(false);
      }
      if (node.type === 'array') {
        expect(node.items, path).toBeDefined();
        expect(Number.isInteger(node.maxItems), path).toBe(true);
      }
      if (node.type === 'string' && !('enum' in node)) {
        expect(Number.isInteger(node.maxLength), path).toBe(true);
      }
      if (node.type === 'integer') {
        expect(Number.isSafeInteger(node.minimum), path).toBe(true);
        expect(Number.isSafeInteger(node.maximum), path).toBe(true);
        expect(Math.abs(node.minimum) <= SAFE && Math.abs(node.maximum) <= SAFE, path).toBe(true);
      }
      expect(node.type, path).not.toBe('number');
      if ('type' in node) {
        expect(['object', 'array', 'string', 'integer', 'boolean', 'null']).toContain(node.type);
      }
    }
  });

  it('recognises only the one bounded class that 2.2 allows', () => {
    for (const good of ['^[A-Za-z0-9_-]{1,64}$', '^[a-z0-9._-]{1,64}$', '^[0-9a-f]{40,64}$', '^[0-9a-f]{64}$',
      '^[A-Za-z0-9_.:/@+-]{1,128}$', '^[a-z-]{1,3}$']) {
      expect(patternOk(good), good).toBe(true);
    }
    for (const bad of ['^[A-z]{1,4}$', '^[Z-a]{1,4}$', '^[z-a]{1,4}$', '^[9-0]{1,4}$', '^[a-z]{5,2}$',
      '^[a-z]{0,0}$', '^[a-g]{1,4}$', '^[A-f]{1,4}$', '^[a-z-_]{1,4}$', '^[a-z--]{1,4}$', '^[\\w]{1,4}$', '^[a-z.*]{1,4}$',
      '^[a-z]+$', '^[a-z]{2,}$', '^[a-z]{1,4}', '[a-z]{1,4}$', '^[a-z]{1,4}[a-z]{1,4}$', '^(a|b){1,4}$',
      '^[^a-z]{1,4}$', '^[a-z]{1,4}\\n$', '^[\u00e9]{1,4}$', '^[ ]{1,4}$', '^[-]{1,4}$', '^[]{1,4}$']) {
      expect(patternOk(bad), bad).toBe(false);
    }
  });

  it('uses only portable patterns, wholly inside their length bounds, in this file and the files it references', () => {
    for (const [file, doc] of Object.entries(FILES)) {
      const found = [...walk(doc, file)].filter(({ node }) => 'pattern' in node);
      for (const { path, node } of found) {
        expect(patternOk(node.pattern), `${path}: ${node.pattern}`).toBe(true);
        const m = /\{(\d+)(?:,(\d+))?\}\$$/.exec(node.pattern)!;
        const lo = Number(m[1]);
        const hi = Number(m[2] ?? m[1]);
        expect(node.minLength ?? 0, path).toBeGreaterThanOrEqual(lo);
        expect(node.maxLength, path).toBe(hi);
      }
    }
  });

  it('walks nodes that have properties but no type, so the closed-object check cannot skip them', () => {
    const odd = [...walk({ $defs: { x: { properties: { a: { type: 'integer' } } } } }, '')];
    expect(odd.map((n) => n.path)).toEqual(['', '/$defs/x', '/$defs/x/properties/a']);
    expect('properties' in odd[1]!.node && odd[1]!.node.type === undefined).toBe(true);
  });

  it('uses oneOf only as a tagged union with a required const discriminator, nested by the outer tag first', () => {
    const resolve = (n: Json): Json => (n.$ref ? defs[n.$ref.split('/').pop()!] : n);
    const leaves = (n: Json): Json[] => {
      const r = resolve(n);
      return r.oneOf ? r.oneOf.flatMap((b: Json) => leaves(b)) : [r];
    };
    const tagValues = (leaf: Json, prop: string): unknown =>
      leaf.required.includes(prop) && leaf.properties[prop] && 'const' in leaf.properties[prop]
        ? leaf.properties[prop].const
        : undefined;
    const check = (union: Json[], path: string): void => {
      const all = union.flatMap((b) => leaves(b));
      const props = Object.keys(all[0].properties).filter((p) => all.every((l) => tagValues(l, p) !== undefined));
      expect(props.length, `${path}: no discriminator`).toBeGreaterThan(0);
      const tag = props.find((p) => {
        const seen = union.map((b) => new Set(leaves(b).map((l) => tagValues(l, p))));
        const flat = seen.flatMap((s) => [...s]);
        return seen.every((s) => s.size === 1) && new Set(flat).size === flat.length;
      });
      // a nested branch shares its outer tag value across its leaves, so the discriminator of this level
      // is a property whose value is constant inside each branch and distinct between branches
      expect(tag, `${path}: sibling branches share a tag`).toBeDefined();
      for (const b of union) {
        const r = resolve(b);
        if (r.oneOf) check(r.oneOf, `${path}>${b.$ref}`);
      }
    };
    const unions = nodes.filter(({ node }) => node.oneOf);
    expect(unions.map(({ path }) => path).sort()).toEqual([
      '/$defs/inbox_resolve_binding', '/$defs/inbox_resolve_binding_code_review'
    ]);
    for (const { path, node } of unions) {
      expect(Object.keys(node), path).toEqual(['oneOf']);
      check(node.oneOf, path);
    }
    // every leaf carries every ancestor tag
    for (const l of leaves(defs.inbox_resolve_binding_code_review)) {
      expect(tagValues(l, 'gate_kind')).toBe('code_review');
    }
    const pins = leaves(defs.inbox_resolve_binding_code_review).map((l) => tagValues(l, 'pin_state')).sort();
    expect(pins).toEqual(['anomaly', 'normal']);
  });

  it('puts no actor, role, principal, owner, channel, source, secret or value property on a command', () => {
    const banned = new Set(['actor', 'role', 'principal', 'owner', 'channel', 'source', 'secret', 'value']);
    for (const { path, node } of nodes.filter(({ node }) => node.properties)) {
      for (const p of Object.keys(node.properties)) expect(banned.has(p), `${path}: ${p}`).toBe(false);
    }
  });

  it('has no bare string type in this file, and `note` (the only L4 name) is the shared 2 KiB def', () => {
    expect(nodes.filter(({ node }) => node.type === 'string' && !('enum' in node)).map(({ path }) => path)).toEqual([]);
    expect(defs.inbox_resolve_note).toEqual({ $ref: 'common.schema.json#/$defs/inbox_resolve_note' });
    expect(defs.inbox_resolve_params.properties.note).toEqual({ $ref: '#/$defs/inbox_resolve_note' });
    expect(common.$defs.inbox_resolve_note.maxLength).toBe(2048);
    expect(common.$defs.inbox_resolve_note['x-oc-max-bytes']).toBe(2048);
    const names = new Set(['label', 'title', 'name', 'description', 'text', 'summary', 'detail', 'note', 'reason',
      'message', 'body']);
    const hit: string[] = [];
    for (const { node } of nodes.filter(({ node }) => node.properties)) {
      for (const p of Object.keys(node.properties)) if (names.has(p)) hit.push(p);
    }
    expect(hit).toEqual(['note']);
  });
});
