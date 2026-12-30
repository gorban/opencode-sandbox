// Positive and negative instance cases for common, envelope, queries, events and surface
// (WALKTHROUGH 1.1 to 1.6, 2.1, 2.2, 4.1), compiled with Ajv 2020 in strict mode from a registry
// built from the files, with no retriever. Also checks the portable subset (2.2) over those files,
// the bound-view annotations (L10), the size budget (L9) and index.json against the files.
import { readFileSync } from 'node:fs';
import { approvalPreviewMatches, approvalUnsupportedReason, checkSemanticAfterSchema, projectApprovalTargets } from './semantic';
import { parseFrame } from './parse';
import { listJsonFiles, readFixture } from '../fixtures/load';
import Ajv2020 from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

const BASE = 'https://oc-sandbox.invalid/contract/oc.dashboard/1/';
const SAFE = 9007199254740991;
const MINE = ['common', 'envelope', 'queries', 'events', 'surface'].map((n) => `${n}.schema.json`);
const read = (name: string): Json => JSON.parse(readFileSync(new URL(`./schema/${name}`, import.meta.url), 'utf8'));
const ALL = [...MINE, 'commands.schema.json']; // commands.schema.json is compiled and size-checked here, and audited by its own spec
const files: Record<string, Json> = Object.fromEntries(ALL.map((n) => [n, read(n)]));
const index: Json = read('index.json');
const ANNOTATIONS = Object.keys(index.annotations);

function build(): Ajv2020 {
  const ajv = new Ajv2020({ strict: true, allErrors: false }); // no loadSchema: an unknown $ref must fail
  for (const k of ANNOTATIONS) ajv.addKeyword({ keyword: k, metaSchema: index.annotations[k].value }); // a bad annotation value fails the compile
  for (const n of ALL) ajv.addSchema(files[n]);
  return ajv;
}
const ajv = build();
const check = (file: string, def: string, x: unknown): boolean =>
  ajv.validate(`${BASE}${file}.schema.json#/$defs/${def}`, x) as boolean;
const common = (def: string, x: unknown): boolean => check('common', def, x);
const clone = <T>(v: T): T => structuredClone(v);

// ---- registry ---------------------------------------------------------------------------------
describe('registry', () => {
  it('compiles every def of every file in strict mode', () => {
    let n = 0;
    for (const f of ALL) {
      expect(files[f].$id).toBe(BASE + f);
      expect(files[f].$schema).toBe('https://json-schema.org/draft/2020-12/schema');
      for (const d of Object.keys(files[f].$defs)) {
        expect(ajv.getSchema(`${BASE}${f}#/$defs/${d}`), `${f} ${d}`).toBeTypeOf('function');
        n++;
      }
    }
    expect(n).toBeGreaterThan(250);
  });
  it('has no retriever: an unknown $ref is a load error', () => {
    const a = new Ajv2020({ strict: true });
    for (const k of ANNOTATIONS) a.addKeyword({ keyword: k, metaSchema: index.annotations[k].value });
    a.addSchema({ $id: `${BASE}x.schema.json`, $defs: { y: { $ref: 'nowhere.schema.json#/$defs/z' } } });
    expect(() => a.getSchema(`${BASE}x.schema.json#/$defs/y`)).toThrow();
    const b = new Ajv2020({ strict: true });
    for (const k of ANNOTATIONS) b.addKeyword({ keyword: k, metaSchema: index.annotations[k].value });
    b.addSchema(files['envelope.schema.json']); // refs common, which is not in this registry
    expect(() => b.getSchema(`${BASE}envelope.schema.json#/$defs/minor`)).not.toThrow(); // local refs only
    expect(() => b.getSchema(`${BASE}envelope.schema.json#/$defs/invalidate_entry`)).toThrow();
    expect(() => b.getSchema(`${BASE}envelope.schema.json#/$defs/frame_id`)).toThrow();
  });
  it('rejects an unregistered x-oc keyword in strict mode', () => {
    const a = new Ajv2020({ strict: true });
    expect(() => a.compile({ type: 'string', 'x-oc-unknown': true })).toThrow();
  });
});

// ---- portable subset (2.2) over the five files ----------------------------------------------------
const ALLOWED = new Set(['$schema', '$id', '$ref', '$defs', '$comment', 'title', 'description', 'type', 'enum', 'const',
  'properties', 'required', 'additionalProperties', 'items', 'minItems', 'maxItems', 'minLength', 'maxLength', 'pattern',
  'minimum', 'maximum', 'oneOf', ...ANNOTATIONS]);
const PATTERN = /^\^\[((?:A-Z|a-z|0-9|a-f|[_.:/@+])+)(-?)\]\{(\d+)(?:,(\d+))?\}\$$/;
const PROP = /^[a-z][a-z0-9_]{0,47}$/;
const TOKEN = /^[a-z][a-z0-9_]{1,39}$/;

function eachNode(node: Json, fn: (n: Json, path: string) => void, path = '$'): void {
  if (Array.isArray(node)) node.forEach((v, i) => eachNode(v, fn, `${path}/${i}`));
  else if (node !== null && typeof node === 'object') {
    fn(node, path);
    for (const [k, v] of Object.entries(node)) {
      if (k === 'properties' || k === '$defs') for (const [pk, pv] of Object.entries(v as object)) eachNode(pv, fn, `${path}/${k}/${pk}`);
      else if (['items', 'oneOf'].includes(k)) eachNode(v, fn, `${path}/${k}`);
    }
  }
}

function resolveRef(ref: string, from: string): Json {
  const [file, frag] = ref.split('#');
  const f = file === '' ? from : (file as string);
  return files[f]!.$defs[(frag as string).replace('/$defs/', '')];
}

/** The leaf schemas under a node: nested unions and refs to unions are resolved, a Authored | Withheld wrapper (_w) is a leaf. */
function leavesOf(node: Json, from: string, name = ''): { leaf: Json; file: string }[] {
  if (node.$ref) {
    const [file, frag] = (node.$ref as string).split('#') as [string, string];
    const f = file === '' ? from : file;
    const n = frag.replace('/$defs/', '');
    return leavesOf(files[f]!.$defs[n], f, n);
  }
  if (node.oneOf && !name.endsWith('_w')) return node.oneOf.flatMap((b: Json) => leavesOf(b, from));
  return [{ leaf: node, file: from }];
}
const constTags = (leaf: Json): Record<string, unknown> => {
  const t: Record<string, unknown> = {};
  for (const r of leaf.required ?? []) if ('const' in (leaf.properties?.[r] ?? {})) t[r] = leaf.properties[r].const;
  return t;
};

describe('portable subset', () => {
  for (const f of MINE) {
    describe(f, () => {
      const defs = files[f].$defs as Record<string, Json>;
      it('uses only the allowlist, closed objects, bounded arrays and integers', () => {
        eachNode(files[f], (n, path) => {
          const isSchema = 'type' in n || '$ref' in n || 'oneOf' in n || 'enum' in n || 'const' in n;
          if (!isSchema) return;
          for (const k of Object.keys(n)) expect(ALLOWED.has(k), `${f} ${path}: keyword ${k}`).toBe(true);
          if ('$ref' in n) {
            expect(Object.keys(n), `${f} ${path}: sibling of $ref`).toEqual(['$ref']);
            expect(n.$ref, `${f} ${path}: $ref needs a $defs fragment`).toMatch(/^([a-z]+\.schema\.json)?#\/\$defs\/[A-Za-z0-9_]+$/);
          }
          const types = Array.isArray(n.type) ? n.type : [n.type];
          if (types.includes('object') && 'properties' in n) {
            expect(n.additionalProperties, `${f} ${path}: open object`).toBe(false);
            expect(Array.isArray(n.required), `${f} ${path}: required list`).toBe(true);
            for (const k of Object.keys(n.properties)) expect(k, `${f} ${path}`).toMatch(PROP);
            for (const r of n.required) expect(n.properties[r], `${f} ${path}: required ${r}`).toBeDefined();
          }
          if (types.includes('array')) {
            expect(n.items, `${f} ${path}: items`).toBeDefined();
            expect(Number.isInteger(n.maxItems), `${f} ${path}: maxItems`).toBe(true);
          }
          if (types.includes('integer')) {
            expect(n.minimum).toBeGreaterThanOrEqual(-SAFE);
            expect(n.maximum).toBeLessThanOrEqual(SAFE);
          }
          if (types.includes('number')) throw new Error(`${f} ${path}: float type`);
          if (n.type === 'string' && f !== 'common.schema.json')
            expect('enum' in n || 'const' in n || 'pattern' in n, `${f} ${path}: bare string`).toBe(true);
          if (n.type === 'string' && 'enum' in n) {
            expect(typeof n['x-oc-authority'], `${f} ${path}: x-oc-authority`).toBe('boolean');
            const exempt = path.endsWith('/error_code') || path.endsWith('/enabled_op');
            if (!exempt && !('const' in n)) for (const v of n.enum) expect(v).toMatch(TOKEN);
          }
          if ('pattern' in n) {
            const m = PATTERN.exec(n.pattern);
            expect(m, `${f} ${path}: pattern ${n.pattern}`).not.toBeNull();
            expect(Number(m![3]), `${f} ${path}: pattern bound`).toBeLessThanOrEqual(n.maxLength);
            expect(n.maxLength, `${f} ${path}`).toBe(Number(m![4] ?? m![3]));
            expect(n.pattern).not.toMatch(/--/);
            expect(Number.isInteger(n.maxLength) && Number.isInteger(n['x-oc-max-bytes'])).toBe(true);
          }
        });
      });
      it('has no remote or dangling $ref and no floats', () => {
        const text = readFileSync(new URL(`./schema/${f}`, import.meta.url), 'utf8');
        expect(text.endsWith('\n') && !text.includes('\r') && !text.startsWith('\ufeff')).toBe(true);
        expect(text).not.toMatch(/https?:\/\/(?!oc-sandbox\.invalid|json-schema\.org\/draft\/2020-12\/schema)/);
        // Floats: any number token with a fraction or an exponent in the raw text, in any keyword, counts (16.0 and 1e2 included).
        expect(text.replace(/"(?:[^"\\]|\\.)*"/g, '""').match(/-?\d+(?:\.\d+|[eE][+-]?\d+)/g), `${f}: float token`).toBeNull();
        eachNode(files[f], (n) => {
          for (const k of ['minimum', 'maximum', 'minLength', 'maxLength', 'minItems', 'maxItems', 'x-oc-max-bytes'])
            if (k in n) expect(Number.isSafeInteger(n[k]), `${f}: ${k}`).toBe(true);
        });
        eachNode(files[f], (n) => {
          if ('$ref' in n) expect(resolveRef(n.$ref, f), n.$ref).toBeDefined();
        });
        expect(Object.keys(defs)).toEqual(Object.keys(defs).slice().sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))));
      });
    });
  }

  it('uses oneOf only as a tagged union with required const discriminators', () => {
    const leaves = (n: Json, from: string): Json[] => {
      if ('$ref' in n) {
        const tgt = resolveRef(n.$ref, from);
        const file = n.$ref.includes('#') && n.$ref.split('#')[0] !== '' ? n.$ref.split('#')[0] : from;
        return leaves(tgt, file);
      }
      if ('oneOf' in n) return n.oneOf.flatMap((b: Json) => leaves(b, from));
      return [n];
    };
    const tags = (leaf: Json): Record<string, unknown> => {
      const t: Record<string, unknown> = {};
      for (const r of leaf.required ?? []) if ('const' in (leaf.properties[r] ?? {})) t[r] = leaf.properties[r].const;
      return t;
    };
    let unions = 0;
    let exempt = 0;
    for (const f of MINE) {
      for (const [name, d] of Object.entries(files[f].$defs as Record<string, Json>)) {
        if (!('oneOf' in d)) continue;
        unions++;
        const ls = leaves(d, f);
        if (name.endsWith('_w')) {
          // Authored | Withheld: the one documented exception (Authored has no const discriminator).
          exempt++;
          expect(d.oneOf).toHaveLength(2);
          expect(d.oneOf[1].$ref).toBe('#/$defs/Withheld');
          continue;
        }
        for (const l of ls) expect(Object.keys(tags(l)).length, `${f} ${name}: leaf has no tag`).toBeGreaterThan(0);
        for (let i = 0; i < ls.length; i++)
          for (let j = i + 1; j < ls.length; j++) {
            const a = tags(ls[i]);
            const b = tags(ls[j]);
            const split = Object.keys(a).some((k) => k in b && a[k] !== b[k]);
            expect(split, `${f} ${name}: leaves ${i} and ${j} share every tag`).toBe(true);
          }
      }
    }
    expect(unions).toBeGreaterThan(30);
    expect(exempt).toBeGreaterThan(8);
  });

  it('keeps every Authored position in a class of common (L2) and every _md position inert', () => {
    for (const [name, d] of Object.entries(files['common.schema.json'].$defs as Record<string, Json>)) {
      if (!/^authored_|^Authored$/.test(name) || name.endsWith('_w')) continue;
      const t = d.properties.text;
      expect(t.maxLength, name).toBeGreaterThan(0);
      expect(t['x-oc-max-bytes'], name).toBeGreaterThanOrEqual(t.maxLength);
      expect(t['x-oc-format'] === 'md_inert', name).toBe(/_md/.test(name));
      expect(d.properties.source.enum.length).toBeGreaterThan(0);
      expect(d.required).toEqual(['text', 'source', 'truncated']);
    }
  });

  it('names no property that the lint reserves on a command or labels free text', () => {
    // L4 (label, title, name, ... must be Authored or Withheld) and L6 (no actor, role, principal, owner, channel, source on a command)
    // are checked here for the read side: a free-text property is Authored or Withheld, never a bare string.
    const FREE = new Set(['label', 'title', 'name', 'description', 'text', 'summary', 'detail', 'note', 'reason', 'message', 'body']);
    const EXEMPT = new Set(['text']); // Authored.text itself
    for (const f of MINE) {
      eachNode(files[f], (n, path) => {
        if (!n.properties) return;
        for (const [k, v] of Object.entries(n.properties as Record<string, Json>)) {
          if (!FREE.has(k) || EXEMPT.has(k)) continue;
          const ref = v.$ref ?? '';
          // grant.name is a HostId (merge-map keeps {kind, name}); L4 needs a documented exception for it.
          if (k === 'name' && ref === 'common.schema.json#/$defs/HostId') continue;
          const isAuthored = /authored_|Authored/.test(ref) || (v.type === 'array' && /authored_/.test(v.items.$ref ?? ''));
          // reason is an enum code on stream.reset, session.retired, held reasons and withheld: allowed.
          const isCode = '$ref' in v && !isAuthored;
          expect(isAuthored || isCode || 'enum' in v || 'const' in v, `${f} ${path}/${k}`).toBe(true);
          if (isCode) expect(ref, `${f} ${path}/${k}`).toMatch(/#\/\$defs\/(\w*reason\w*|authored_\w+|Authored|surface_\w+)$/);
        }
      });
    }
  });
});

// ---- common defs ----------------------------------------------------------------------------
const H64 = '0123456789abcdef'.repeat(4);
describe('common defs', () => {
  const cases: Record<string, [unknown[], unknown[]]> = {
    topic: [['header', 'workflow_run', 'human_inbox'], ['Header', 'unknown', '', 1, null]],
    frame_id: [['a'.repeat(64), 'req-1_A'], ['', 'a'.repeat(65), 'a b', 'a\n']],
    idempotency_key: [['a'.repeat(22), 'a'.repeat(64)], ['a'.repeat(21), 'a'.repeat(65), `${'a'.repeat(22)}=`]],
    read_session_id: [['s'.repeat(32)], ['s'.repeat(31), `${'s'.repeat(32)}\n`]],
    cursor: [['v1.abc', 'a'.repeat(512)], ['ab', 'a'.repeat(513), 'v1.ab\n']],
    HostId: [['apr-pl-01', 'builtin/prd-delivery-pipeline', 'a'.repeat(128), 'A_b.c:d@e+f-g'],
      ['', 'a'.repeat(129), 'a b', 'a\n', 'caf\u00e9', 'a\\b', 1, null]],
    thread_id: [['main', 't1', 'a'.repeat(32)], ['', 'Main', 'a'.repeat(33), 'a b', 'a\n', 'a_b']],
    Addr: [['feat-dashboard', 'build-host / feat-dashboard', '@gpu-box', 'x'.repeat(64)], ['', 'x'.repeat(65), 1]],
    GitOid: [['0'.repeat(40), 'f'.repeat(64), 'a'.repeat(50)], ['0'.repeat(39), '0'.repeat(65), 'A'.repeat(40), `${'0'.repeat(40)}\n`, 'g'.repeat(40)]],
    git_sha1: [['0123456789abcdef0123456789abcdef01234567'], ['0'.repeat(39), '0'.repeat(41), 'F'.repeat(40), `${'0'.repeat(40)}\n`]],
    HostDigest: [[H64, '0'.repeat(64)], [H64.toUpperCase(), 'sha256:' + H64, H64.slice(1), `${H64}\n`, `${H64}0`, 1]],
    DaemonEpoch: [[H64], [H64.slice(2), 'g'.repeat(64), `${H64}\n`]],
    ControllerInstance: [['0123456789abcdef0123456789abcdef'], [H64, 'a'.repeat(31), 'A'.repeat(32), `${'a'.repeat(32)}\n`]],
    HostNum: [[0, 1, SAFE], [-1, SAFE + 1, 1.5, '1', null, true, 1e300]],
    HostTime: [[0, 1795642200000, SAFE], [-1, SAFE + 1, 1.5, '1']],
    HostUrl: [['https://example.invalid/a%20b', 'x'.repeat(2048)], ['', 'x'.repeat(2049), 1]],
    OperatorIdent: [['crew-ship-01', 'oc-sandbox', 'a.b_c-d', 'a'.repeat(64)], ['', 'A', 'a b', 'a\n', 'a'.repeat(65), 'a/b', 'caf\u00e9']],
    ident_instance_name: [['crew-ship-01', 'a', 'a'.repeat(63)], ['', 'A', 'a_b', 'a.b', 'a'.repeat(64), `a\n`]],
    ident_repo_id: [['oc-sandbox', 'a.b_c-d', 'a'.repeat(64)], ['', 'A', 'a/b', 'a'.repeat(65), 'a\n']],
    source: [['builtin', 'operator', 'orchestrator', 'sandbox'], ['peer', 'Operator', '', 1]],
    withheld_reason: [['source_not_allowed', 'unrecorded_write_path', 'self_check_failed', 'too_large'], ['other', 1]],
    Withheld: [[{ placeholder: 'WITHHELD', reason_code: 'too_large' }],
      [{ placeholder: 'withheld', reason_code: 'too_large' }, { placeholder: 'WITHHELD' }, { reason_code: 'too_large' },
        { placeholder: 'WITHHELD', reason_code: 'other' }, { placeholder: 'WITHHELD', reason_code: 'too_large', extra: 1 }, 'WITHHELD', null]],
    Authored: [[{ text: '', source: 'sandbox', truncated: false }, { text: 'x'.repeat(4000), source: 'builtin', truncated: true }],
      [{ text: 'x'.repeat(4001), source: 'sandbox', truncated: false }, { text: 'a', source: 'peer', truncated: false },
        { text: 'a', source: 'sandbox' }, { source: 'sandbox', truncated: false }, { text: 'a', source: 'sandbox', truncated: 'no' },
        { text: 'a', source: 'sandbox', truncated: false, extra: 1 }, { text: 1, source: 'sandbox', truncated: false }, 'a']],
    start_instance_name: [['', 'any text', 'A'.repeat(63), '\u00e9'.repeat(63)], ['A'.repeat(64), 1, null]],
    start_repo_id: [['', 'Any/Text', 'x'.repeat(64)], ['x'.repeat(65)]],
    start_commit_sha: [['', 'not hex', 'x'.repeat(40)], ['x'.repeat(41)]],
    start_task_title: [['', 'x'.repeat(200)], ['x'.repeat(201)]],
    start_task_brief: [['', 'line\n\tline', 'x'.repeat(8192)], ['x'.repeat(8193)]]
  };
  for (const [def, [ok, bad]] of Object.entries(cases)) {
    it(def, () => {
      for (const x of ok) expect(common(def, x), `${def} accepts ${JSON.stringify(x)?.slice(0, 40)}`).toBe(true);
      for (const x of bad) expect(common(def, x), `${def} rejects ${JSON.stringify(x)?.slice(0, 40)}`).toBe(false);
    });
  }
  it('counts code points, not UTF-16 units, against maxLength', () => {
    const astral = '\u{1F332}'; // one code point, two UTF-16 units
    expect(common('start_task_title', astral.repeat(200))).toBe(true);
    expect(common('start_task_title', astral.repeat(201))).toBe(false);
    expect(common('authored_label_bors_n', { text: astral.repeat(80), source: 'operator', truncated: false })).toBe(true);
    expect(common('authored_label_bors_n', { text: astral.repeat(81), source: 'operator', truncated: false })).toBe(false);
  });
  it('has the Authored variants, their source subsets, Withheld wrappers and nullable form', () => {
    const A = (source: string, text = 'x', truncated = false) => ({ text, source, truncated });
    expect(common('authored_name_bor', A('builtin'))).toBe(true);
    expect(common('authored_name_bor', A('sandbox'))).toBe(false);
    expect(common('authored_name_s', A('sandbox'))).toBe(true);
    expect(common('authored_name_s', A('operator'))).toBe(false);
    expect(common('authored_name_bor_w', A('operator'))).toBe(true);
    expect(common('authored_name_bor_w', { placeholder: 'WITHHELD', reason_code: 'too_large' })).toBe(true);
    expect(common('authored_name_bor_w', A('sandbox'))).toBe(false);
    expect(common('authored_name_bor_w', {})).toBe(false);
    expect(common('authored_label_bors_n', null)).toBe(true);
    expect(common('authored_label_bors_n', A('sandbox'))).toBe(true);
    expect(common('authored_label_bors_n', { text: 'x', source: 'sandbox' })).toBe(false);
    expect(common('authored_label_bors_n', 'x')).toBe(false);
    expect(common('authored_summary_bors_md_w', A('sandbox', 'x'.repeat(4000)))).toBe(true);
    expect(common('authored_summary_bors_md_w', A('sandbox', 'x'.repeat(4001)))).toBe(false);
    expect(common('authored_task_title_or_w', A('operator'))).toBe(true);
    expect(common('authored_task_brief_or_md_w', A('orchestrator', 'x'.repeat(8192)))).toBe(true);
    expect(common('authored_task_brief_or_md_w', A('sandbox'))).toBe(false);
    expect(common('authored_page_s', A('sandbox', 'x'.repeat(16384)))).toBe(true);
    expect(common('authored_page_s', A('sandbox', 'x'.repeat(16385)))).toBe(false);
  });
});

// ---- instance builders ------------------------------------------------------------------------
const SESSION = { read_session_id: 's'.repeat(31) + '1', session_generation: 1 };
const EPOCH = 'e'.repeat(64);
const T = 1795642200000;
const A = (text: string, source = 'operator') => ({ text, source, truncated: false });
const reqFrame = (op: string, params: Json) => ({ kind: 'request', contract: 'oc.dashboard@1', minor: 0, id: 'req-1', op, session: SESSION, params });
const resFrame = (data: Json) => ({ kind: 'response', contract: 'oc.dashboard@1', minor: 0, id: 'req-1', ok: true, session: SESSION, snapshot_seq: 7, data });
const evFrame = (event: string, delivery: string, data: Json, cursor?: string) => ({
  contract: 'oc.dashboard@1', minor: 0, kind: 'event', event, delivery, epoch: EPOCH, seq: 12, session: SESSION, ...(cursor ? { cursor } : {}), data
});
const CURSOR = 'v1.eyJlcG9jaCI6ImUiLCJzZXEiOjEyfQ';
const entry = () => ({ msg_id: 'm1', seq: 1, msg_kind: 'status_report', badge: 'sandbox_local_unverified', authority_rank: 1,
  provenance_anomaly: false, untrusted_content: true, time: T, body: A('hello', 'sandbox') });
const toolEntry = () => ({ msg_id: 'm3', seq: 3, badge: 'tool_call', authority_rank: 1, provenance_anomaly: false, untrusted_content: true, time: T,
  tool: A('edit_file', 'sandbox'), summary: A('src/lib/TreeItem.svelte (+42 \u22128)', 'sandbox'), collapsed: true });
const action = (id: string, kind: string, label: unknown = null) => ({ action_id: id, kind, label });
const advisory = () => ({ item_id: 'hi-5', item_revision: 1, kind: 'advisory', severity: 'normal', status: 'pending', source_kind: 'orchestrator_advisory',
  lane_paused: false, title: A('Note', 'orchestrator'), summary_md: A('Body', 'orchestrator'), evidence: [A('e', 'orchestrator')],
  actions: [{ action_id: 'dismiss', kind: 'dismiss', label: null }, { action_id: 'later', kind: 'snooze', minutes: 30, label: A('Later', 'orchestrator') }] });
const baseItem = () => ({ item_id: 'hi-1', item_revision: 3, kind: 'prd_human_review', severity: 'normal', status: 'pending', lane_paused: true,
  source_kind: 'host_workflow_engine', workflow_run_id: 'run-pl-01', target_addr: 'review-auth', target_incarnation_id: 'inc-9',
  owner_role: 'operator', expected_lane_seq: 4 });
const itemText = () => ({ title: A('Review the diff', 'sandbox'), summary_md: A('Summary', 'sandbox'), evidence: [A('Evidence', 'sandbox')],
  actions: [action('approve', 'mark_reviewed'), action('request_changes', 'request_changes'), action('reject', 'reject')] });
const inboxDecision = () => ({ ...baseItem(), ...itemText(), gate_kind: 'decision', content_digest: H64 });
const inboxNormal = () => ({ ...baseItem(), ...itemText(), gate_kind: 'code_review', pin_state: 'normal', pin_anomaly: false, pin_verified: true,
  review_ready: true, anomaly_reason: null, content_digest: H64, lane_key: 'lane-a', step_id: 'review', spec_digest: H64,
  workflow_plan_digest: H64, expected_repo_id: 'oc-sandbox', expected_base_commit_sha: '0'.repeat(40), expected_commit_sha: '1'.repeat(40),
  expected_tree_oid: '2'.repeat(40), expected_artifact_digest: H64, review_pin_v2_sha256: H64,
  evidence_artifact: { blob_sha256: H64, size_bytes: 20000, media_type: 'text_plain', page_bytes: 16384, total_pages: 2, content_too_large: false } });
const inboxAnomaly = () => ({ item_id: 'hi-1', item_revision: 3, content_digest: H64, source_kind: 'host_workflow_engine', gate_kind: 'code_review', pin_state: 'anomaly', pin_anomaly: true,
  pin_verified: false, review_ready: false, anomaly_reason: 'review_pin_mismatch', severity: 'high', title: A('t', 'sandbox'),
  summary_md: A('s', 'sandbox'), actions: [action('reject', 'reject')] });
const inboxClosed = () => ({ item_id: 'hi-1', item_revision: 3, source_kind: 'host_workflow_engine', gate_kind: 'code_review', pin_state: 'closed', status: 'resolved', pin_anomaly: false,
  pin_verified: false, review_ready: false, title: A('t', 'sandbox'), summary_md: A('s', 'sandbox'), actions: [] });
const draft = (kind: string, operation: string, capability: string, scope: Json) => ({
  request_id: 'apr-pl-01', revision: 1, digest: H64, kind, status: 'pending', format_version: 2,
  subject: { worker_enrollment: 'we-1', job_incarnation: 'ji-1', channel: 'operator' }, intent: A('Request'),
  alias: 'feat-dashboard', pin: { target: 'feat-dashboard', revision: 1, alias_generation: 0 }, reference: 'ref-1',
  operation, capability, scope, expires_at_ms: T, expires_at: 99, incarnation: 'a'.repeat(32), operator_session: 'op-1', requester_role: 'operator'
});
const workflowHead = (kind: string, operation: string, capability: string, scope: Json) => ({
  ...draft(kind, operation, capability, scope), request_id: H64, body_digest: H64,
  subject: { worker_enrollment: 'workflow_host', job_incarnation: 'workflow_job_1', channel: 'workflow_proposer' },
  controller_operation: 'apply', controller_capability: 'cap_workflow_apply', intent: 'apply_once', alias: 'workflow_lease_engine',
  pin: { target: 'workflow_lease_engine', revision: EPOCH, alias_generation: 1 }, reference: 'ref_workflow_apply'
});
const head = () => workflowHead('workflow_run_lease', 'start_workflow', 'workflow_run',
  { controller_scope: 'workflow_run_lease:run-pl-01', run_id: 'run-pl-01' });
const targets = () => ({ target_selector: 'launched_targets', allow_remote_workers: false, bound_targets: [] });
const batchId = 'wfbatch_0123456789abcdef0123456789abcdef';
const remaining = () => ['max_turns', 'max_review_rounds', 'max_spawns', 'max_total_nudges_per_run',
  'max_decisions_spend_microusd', 'max_blind_check_spend_microusd'].map((code) => ({ code, value: 0 }));
const replayScope = () => ({ grant_id: 'crg_12345678', approved_decisions_route: 'decisions:local', approved_model_effort: 'low', max_spend_microusd: 0 });
const replayCard = () => ({
  ...workflowHead('calibration_replay_grant', 'replay_calibration', 'calibration_replay',
    { controller_scope: 'calibration_replay_grant:crg_12345678', ...replayScope() }),
  kind_body: { ...replayScope(), semantics_version: 'wave3-calibration-replay-v1', requesting_principal: 'op-1', owner_role: 'operator',
    run_id: 'run-pl-01', workflow_id: 'user/docs-lint', active_spec_digest: H64, active_rubric_digest: H64,
    candidate_spec_digest: H64, candidate_rubric_digest: H64, authorized_sample_scope: { sample_ids: ['sample-1'], sample_set_digest: H64 },
    route_kind: 'synthetic', excerpt_disclosure: { mode: 'none', sources: [], allowed_routes: [], permitted_uses: [], max_bytes: 0 },
    max_calls: 1, max_replay_samples: 1, grant_expires_at_ms: T, rubric: A('Check the selected sample'), decision_type: 'choice',
    choices: [{ choice: 'ok', choice_class: 'none' }, { choice: 'inspect', choice_class: 'check' }], healthy_choice: 'ok',
    framing_template_id: 'blind_lane_health_v1', max_output_tokens: 32, canary_enabled: false,
    diff_flags: { rubric_changed: true, choices_changed: false, choice_class_changed: false, healthy_choice_changed: false,
      canary_changed: false, excerpt_disclosure_changed: false }, display_summary: A('Summary'), display_summary_sha256: H64 }
});
const lease = () => ({ ...head(), kind_body: { requested_by: 'op-1',
  inputs: { instance_name: 'crew-ship-01', repo_id: 'oc-sandbox', base_commit_sha: '0'.repeat(40), task_title: A('Ship Wave 1 gate'), task_brief_md: A('Brief') },
  run_id: 'run-pl-01', workflow_id: 'builtin/prd-delivery-pipeline', spec_digest: H64, workflow_plan_digest: H64, route_kind: 'synthetic',
  owner_role: 'operator', autonomy: 'nudge_bounded', target_scope: targets(), allowed_orchestrator_signals: [], reachable_effects: ['spawn_lane'],
  lane_caps: { max_turns: 8, max_review_rounds: 2, max_spawns: 3 }, max_nudges: 0, max_decisions_spend_microusd: 0, max_blind_check_spend_microusd: 0, lease_expires_at_ms: T,
  semantics_version: 'wave1-statechart-v1', is_resume_batch: false, resume_from_run_id: null } });
const runEntry = () => ({ run_id: 'run-pl-01', workflow_id: 'builtin/prd-delivery-pipeline', instance_name: 'crew-ship-01', spec_digest: H64,
  workflow_plan_digest: H64, route_kind: 'synthetic', reachable_effects: [], owner_role: 'operator', autonomy: 'nudge_bounded',
  remaining_limits: remaining(), usage: [], grant_generation: 2, target_scope: targets(), allowed_orchestrator_signals: [],
  fresh_lease_expires_at_us: T * 1000, state_version: 5, last_event_seq: 9, head_hash: H64 });
const surfaceDefault = () => ({ surface_id: 's1', owner_kind: 'workflow_default', priority: 1, title: A('Pipeline', 'builtin'), kind: 'status_card',
  status: 'running', detail: A('Lane 2 of 3', 'builtin') });

const VALID: Record<string, Json> = {
  'queries/req_contract_describe': reqFrame('query.contract.describe', {}),
  'queries/res_contract_describe': resFrame({ contract: 'oc.dashboard@1', minor: 0, schema_sha256: H64, epoch: EPOCH, host: 'daemon',
    enabled_ops: ['command.workflow.start'], limits: { request_bytes: 20480, response_bytes: 262144, event_bytes: 65536, cursor_bytes: 512 } }),
  'queries/req_workspace_header': reqFrame('query.workspace.header', {}),
  'queries/res_workspace_header': resFrame({ approval_inbox_pending: 2, human_inbox_open: 3,
    health_ribbon: [{ code: 'quota_high', level: 'warning', provider_id: 'claude-max', window: 'five_hour', percent: 88 },
      { code: 'auto_nudged', level: 'info', subject: 'review-auth', count: 1, cap: 2 }, { code: 'worker_reconnecting', level: 'warning', subject: 'gpu-box' },
      { code: 'inbox_unprojectable', level: 'warning', count: 1 }, { code: 'operations_unsettled', level: 'warning', retired_sessions: 1, parked: 0 }],
    quota: [{ provider_id: 'claude-max', label: A('Claude Max'), window_5h_pct: 88, window_7d_pct: 52, resets_5h: T, resets_7d: T }],
    paid_fallback: { locked: true },
    orchestrator: { kind: 'orchestrator', status: 'running', model: { alias: 'gpt-sol', variant: 'high' }, summary_code: 'coordinating', summary_params: [7, 3], last_activity: T } }),
  'queries/req_workspace_tree': reqFrame('query.workspace.tree', { include_revoked: false }),
  'queries/res_workspace_tree': resFrame({ projects: [{ id: 'p1', label: A('Workshop'), sandboxes: [{ id: 'sb-1', addr: 'feat-dashboard', worker_ref: 'local',
    incarnation_id: 'inc-1', status: 'running', attention: 1, grants: [{ kind: 'llm', name: 'claude-max' }], health: { code: 'possible_stall', minutes: 38 },
    last_meaningful_change: T, branch: A('wt/feat', 'sandbox'), threads: [{ thread_id: 'main', kind: 'main', unread: 4 },
      { thread_id: 't1a', kind: 'task', unread: 0, parent_id: 'main', title: A('task', 'sandbox') }] }] }], next_cursor: CURSOR }),
  'queries/req_sandbox_status': reqFrame('query.sandbox.status', { sandbox_addr: 'feat-dashboard' }),
  'queries/res_sandbox_status': resFrame({ sandbox_addr: 'feat-dashboard', incarnation_id: 'inc-1', grants: [{ kind: 'fs', name: 'worktree' }],
    edges: [{ peer: '@gpu-box', state: 'open' }], edges_truncated: false, plan_digest: H64, max_spend_microusd: 15000000, spent_microusd: 0, max_concurrent: 2 }),
  'queries/req_thread_events': reqFrame('query.thread.events', { sandbox_addr: 'feat-dashboard', thread_id: 'main', limit: 10 }),
  'queries/res_thread_events': resFrame({ sandbox_addr: 'feat-dashboard', thread_id: 'main', incarnation_id: 'inc-1', entries: [entry(), toolEntry()], next_cursor: CURSOR }),
  'queries/req_sandbox_mailbox': reqFrame('query.sandbox.mailbox', { sandbox_addr: 'feat-dashboard', statuses: ['queued'] }),
  'queries/res_sandbox_mailbox': resFrame({ sandbox_addr: 'feat-dashboard', grant_state: 'active', rows: [{ msg_id: 'm1', seq: 1, msg_kind: 'prompt',
    status: 'queued', target: 'feat-dashboard', created_at: T, body: A('go') }] }),
  'queries/req_targets_list': reqFrame('query.targets.list', {}),
  'queries/res_targets_list': resFrame({ targets: [{ id: 't-1', kind: 'local', addr: 'feat-dashboard' }, { id: 't-2', kind: 'orchestrator' }] }),
  'queries/req_approvals_list': reqFrame('query.approvals.list', { status: 'pending' }),
  'queries/res_approvals_list': resFrame({ approvals: [(() => { const h: Json = head(); delete h.format_version; return h; })()] }),
  'queries/req_approval_get': reqFrame('query.approval.get', { request_id: 'apr-pl-01' }),
  'queries/res_approval_get': resFrame(lease()),
  'queries/req_inbox_list': reqFrame('query.inbox.list', {}),
  'queries/res_inbox_list': resFrame({ items: [
    { item_id: 'hi-1', item_revision: 1, title: A('t', 'sandbox'), gate_kind: 'decision', kind: 'captain_hold', severity: 'normal', status: 'pending', lane_paused: true, source_kind: 'host_workflow_engine', workflow_run_id: 'run-pl-01' },
    { item_id: 'hi-2', item_revision: 1, title: A('t', 'sandbox'), gate_kind: 'code_review', pin_state: 'normal', kind: 'prd_human_review', severity: 'normal', status: 'pending', lane_paused: true, source_kind: 'host_workflow_engine', workflow_run_id: 'run-pl-01', pin_anomaly: false, pin_verified: true, review_ready: true },
    { item_id: 'hi-3', item_revision: 1, title: A('t', 'sandbox'), source_kind: 'host_workflow_engine', gate_kind: 'code_review', pin_state: 'anomaly', severity: 'high', anomaly_reason: 'workflow_run_missing', pin_anomaly: true, pin_verified: false, review_ready: false },
    { item_id: 'hi-4', item_revision: 1, title: A('t', 'sandbox'), source_kind: 'host_workflow_engine', gate_kind: 'code_review', pin_state: 'closed', status: 'expired', pin_anomaly: false, pin_verified: false, review_ready: false },
    { item_id: 'hi-5', item_revision: 1, title: A('t', 'orchestrator'), kind: 'advisory', severity: 'normal', status: 'pending', source_kind: 'orchestrator_advisory', lane_paused: false }] }),
  'queries/req_inbox_get': reqFrame('query.inbox.get', { item_id: 'hi-1' }),
  'queries/res_inbox_get': resFrame(inboxNormal()),
  'queries/req_inbox_artifact': reqFrame('query.inbox.artifact', { item_id: 'hi-1', item_revision: 3, blob_sha256: H64 }),
  'queries/res_inbox_artifact': resFrame({ item_id: 'hi-1', item_revision: 3, blob_sha256: H64, page_number: 1, total_pages: 2, page: A('page', 'sandbox'), next_cursor: CURSOR }),
  'queries/req_workflows_list': reqFrame('query.workflows.list', {}),
  'queries/res_workflows_list': resFrame({ workflows: [{ workflow_id: 'builtin/prd-delivery-pipeline', origin: 'builtin', workflow_rev: 1, spec_digest: H64,
    workflow_plan_digest: H64, mode: 'statechart', autonomy: 'nudge_bounded', name: A('PRD delivery pipeline', 'builtin') }],
    runs: [{ run_id: 'run-pl-01', workflow_id: 'builtin/prd-delivery-pipeline', instance_name: 'crew-ship-01', started_by_role: 'operator', owner_role: 'operator',
      mode: 'statechart', autonomy: 'nudge_bounded', status: 'running', lease_state: 'active' }] }),
  'queries/req_workflow_definition': reqFrame('query.workflow.definition', { workflow_id: 'builtin/prd-delivery-pipeline', workflow_plan_digest: H64 }),
  'queries/res_workflow_definition': resFrame({ workflow_id: 'builtin/prd-delivery-pipeline', origin: 'builtin', workflow_rev: 1, name: A('PRD', 'builtin'),
    description: A('d', 'builtin'), spec_digest: H64, workflow_plan_digest: H64, skill_sha256: H64, mode: 'statechart', autonomy: 'nudge_bounded',
    stages: [{ node_ref: 0, kind: 'ship_lane', name: A('implement', 'builtin'), authored_key: A('impl', 'builtin'), guard: A('ok', 'builtin') }],
    transitions: [{ from_ref: 0, to_ref: 1, guard_present: true }], effects: [{ code: 'spawn_lane', scope: 'crew-ship-01' }],
    limits: [{ code: 'max_turns', value: 8 }], triggers: ['workflow_template_changed'] }),
  'queries/req_workflow_run': reqFrame('query.workflow.run', { run_id: 'run-pl-01' }),
  'queries/res_workflow_run': resFrame({ run_id: 'run-pl-01', workflow_id: 'builtin/prd-delivery-pipeline', instance_name: 'crew-ship-01', started_by_role: 'operator',
    owner_role: 'operator', status: 'running', lease_state: 'active', autonomy: 'nudge_bounded', mode: 'statechart', spec_digest: H64, workflow_plan_digest: H64,
    grant_generation: 1, current_node_ref: 0, lanes: [{ lane_key: 'lane-a', state: 'ok', target_addr: 'feat-dashboard' }],
    step_log: [{ seq: 1, at: T, node_ref: 0, event_code: 'stage_entered', outcome_code: 'ok', params: [{ kind: 'num', value: 3 }, { kind: 'addr', value: 'feat-dashboard' }], detail: A('d', 'sandbox') }],
    next_log_cursor: CURSOR, links: [{ kind: 'sandbox', id: 'sb-1' }], surface_count: 2, surface_owners: ['workflow_default'] }),
  'queries/req_run_surfaces': reqFrame('query.run.surfaces', { run_id: 'run-pl-01' }),
  'queries/res_run_surfaces': resFrame({ run_id: 'run-pl-01', surface_count: 2, surface: surfaceDefault(), next_cursor: CURSOR }),
  'events/req_events_subscribe': reqFrame('events.subscribe', { cursor: CURSOR }),
  'events/ev_stream_open': evFrame('stream.open', 'control', { epoch: EPOCH, seq: 12, resumed: true }),
  'events/ev_stream_reset': evFrame('stream.reset', 'control', { reason: 'overflow' }),
  'events/ev_stream_heartbeat': evFrame('stream.heartbeat', 'control', {}),
  'events/ev_session_expiring': evFrame('session.expiring', 'control', { in_ms: 30000 }),
  'events/ev_session_retired': evFrame('session.retired', 'control', { reason: 'superseded' }),
  'events/ev_invalidate': evFrame('invalidate', 'invalidate', { topics: [{ topic: 'approvals', key: 'apr-pl-01' }, { topic: 'header' }] }, CURSOR),
  'events/ev_thread_entries': evFrame('thread.entries', 'payload', { sandbox_addr: 'feat-dashboard', thread_id: 'main', incarnation_id: 'inc-1', first_entry_seq: 5, entries: [entry()] }, CURSOR),
  'envelope/error_response': { kind: 'response', contract: 'oc.dashboard@1', minor: 0, id: 'req-1', ok: false, session: SESSION, error: { code: 'START_INPUTS_INVALID', field: 'task_title', reason: 'blank' } },
  'queries/approval_workflow_run_lease': lease(),
  'queries/approval_workflow_resume_batch': {
    ...workflowHead('workflow_resume_batch', 'resume_workflows', 'workflow_resume',
      { controller_scope: 'workflow_resume_batch:' + batchId, card_id: batchId, run_ids: ['run-pl-01'] }),
    kind_body: { daemon_incarnation: EPOCH, card_id: batchId, card_digest: H64, operator_session_id: 'session-1', card_expires_at_us: T * 1000,
      runs: [runEntry()], held_apart: [{ run_id: 'run-pl-05', workflow_id: 'builtin/prd-delivery-pipeline', exclusion_reasons: ['operator_paused'], state_version: 1 }] }
  },
  'queries/approval_sandbox_launch_plan': { ...draft('sandbox_launch_plan', 'launch_sandbox', 'sandbox_launch',
    { capabilities: ['cap:postgres'], model: { alias: 'test', variant: 'low' } }), kind_body: { plan_digest: H64, addr: 'feat-dashboard',
    security_delta: [{ code: 'remote_write_granted', server: 'git-remote', endpoint: 'https://example.invalid/mcp' }, { code: 'new_sandbox' },
      { code: 'service_image_changed', image_digest: H64 }, { code: 'credential_route', route: 'r1', mode: 'raw_container_mount' }] } },
  'queries/approval_paid_fallback_grant': { ...draft('paid_fallback_grant', 'grant_paid_fallback', 'llm_paid_route',
    { allowed_models: ['claude-fable'], max_spend_microusd: 15000000, max_concurrent: 2 }), kind_body: { grant_id: 'g1', source_bucket_id: 'b1', target_api_route_id: 'r1', api_key_id: 'k1',
    allowed_models: ['claude-fable'], max_spend_microusd: 15000000, max_concurrent: 2, grant_expires_at_ms: T,
    security_delta: [{ code: 'new_paid_route' }, { code: 'spend_cap', max_spend_microusd: 15000000 }] } },
  'queries/approval_calibration_replay_grant': replayCard(),
  'queries/approval_config_propose_revision': { ...draft('config_propose_revision', 'propose_config_revision', 'config_revision',
    { workflow_id: 'user/docs-lint', before_revision: 3, after_revision: 4 }), requester_role: 'orchestrator',
    alias: 'config_store', reference: 'config_store_apply', pin: { target: 'config_store_target', revision: H64, alias_generation: 1 }, kind_body: { config_kind: 'workflow', workflow_id: 'user/docs-lint', before_revision: 3, after_revision: 4,
    proposer_role: 'orchestrator', before_sha256: H64, after_sha256: H64, trigger_codes: ['workflow_autonomy_widened'], effect_diff: ['spawn_lane'],
    changes: [{ path: [{ kind: 'schema_field', code: 'spawn_lane' }, { kind: 'authored_key', key: A('stage', 'operator') }], op: 'add', after: A('x', 'orchestrator') }] } },
  'queries/approval_input_lease': { ...draft('input_lease', 'take_input_lease', 'input_lease', { connection_id: 'c1' }), kind_body: { target_addr: 'feat-dashboard', sandbox_incarnation: 'inc-1', surface_kind: 'pty', connection_id: 'c1', generation: 3 } },
  'queries/approval_head_v1': { format_version: 1, request_id: 'apr-1', revision: 1, digest: H64, status: 'pending' },
  'queries/inbox_get_decision': inboxDecision(),
  'queries/inbox_get_code_review_normal': inboxNormal(),
  'queries/inbox_get_code_review_anomaly': inboxAnomaly(),
  'queries/inbox_get_code_review_closed': inboxClosed(),
  'queries/inbox_get_advisory': advisory(),
  'surface/surface': surfaceDefault()
};

function walkObjects(x: Json, fn: (o: Json, path: (string | number)[]) => void, path: (string | number)[] = []): void {
  if (Array.isArray(x)) x.forEach((v, i) => walkObjects(v, fn, [...path, i]));
  else if (x !== null && typeof x === 'object') {
    fn(x, path);
    for (const [k, v] of Object.entries(x)) walkObjects(v, fn, [...path, k]);
  }
}
const at = (root: Json, path: (string | number)[]): Json => path.reduce((o, k) => o[k], root);
const isValid = (key: string, x: unknown): boolean => {
  const [file, def] = key.split('/') as [string, string];
  return check(file, def, x);
};

describe('frames', () => {
  for (const [key, inst] of Object.entries(VALID)) {
    it(`${key}: accepts the valid instance, refuses an extra key anywhere and any missing required key`, () => {
      expect(isValid(key, inst), JSON.stringify(ajv.errors?.[0])).toBe(true);
      const optional: string[] = [];
      walkObjects(inst, (o, path) => {
        const withExtra = clone(inst);
        at(withExtra, path)['zz_extra'] = 1;
        expect(isValid(key, withExtra), `${key} extra key at /${path.join('/')}`).toBe(false);
        for (const k of Object.keys(o)) {
          const dropped = clone(inst);
          delete at(dropped, path)[k];
          if (isValid(key, dropped)) optional.push([...path, k].join('/'));
        }
      });
      // Only these paths may be dropped; they are the optional properties of the schema.
      for (const p of optional) expect(p, `${key}: ${p} is not optional`).toMatch(OPTIONAL);
    });
  }
});
const OPTIONAL = new RegExp('(' + [
  'next_cursor', 'next_log_cursor', 'cursor', 'limit', 'statuses', 'status$', 'include_revoked', 'include_historical', 'incarnation_id$', 'workflow_plan_digest$',
  'branch', 'model$', 'parent_id', 'anomaly_reason$', 'sender', 'workflow_id$', 'addr$', 'minutes', 'description', 'guard', 'scope$', 'detail$', 'current_node_ref',
  'surface$', 'snooze_until', 'ordinal', 'title$', 'collapsed', 'evidence_artifact$', 'before', 'after', 'plan_digest$', 'max_spend_microusd$', 'spent_microusd', 'max_concurrent$', 'allowed_models', 'retry_after_ms', 'field',
  'reason$', 'key$'
].join('|') + ')');

describe('frame heads and ops', () => {
  it('pins contract, minor, kind, ok and op as consts', () => {
    const base = clone(VALID['queries/req_workspace_header']);
    const ok = (x: unknown) => check('queries', 'req_workspace_header', x);
    expect(ok(base)).toBe(true);
    for (const [k, v] of [['contract', 'oc.dashboard@2'], ['minor', 100], ['minor', -1], ['minor', 1.5], ['kind', 'response'], ['op', 'query.workspace.tree'],
      ['id', ''], ['id', 'a'.repeat(65)], ['id', 'a b'], ['session', { read_session_id: 'short', session_generation: 1 }],
      ['session', { read_session_id: SESSION.read_session_id, session_generation: 0 }], ['params', { x: 1 }]] as [string, unknown][])
      expect(ok({ ...base, [k]: v }), k).toBe(false);
    const res = clone(VALID['queries/res_workspace_header']);
    expect(check('queries', 'res_workspace_header', { ...res, ok: false })).toBe(false);
    expect(check('queries', 'res_workspace_header', { ...res, snapshot_seq: -1 })).toBe(false);
    const { snapshot_seq: _s, ...noSeq } = res;
    expect(check('queries', 'res_workspace_header', noSeq)).toBe(false);
  });
  it('accepts an error response only with ok false and a wire code', () => {
    const e = VALID['envelope/error_response'];
    expect(check('envelope', 'error_response', { ...e, ok: true })).toBe(false);
    for (const code of ['UNAUTHORIZED', 'INTERNAL', 'HOST_UNAVAILABLE', 'OPERATION_UNSETTLED', 'CONTENT_TOO_LARGE_NO_APPROVE', 'CURSOR_INVALID'])
      expect(check('envelope', 'error_response', { ...e, error: { code } })).toBe(true);
    for (const code of ['OUTCOME_UNKNOWN', 'PROTOCOL_ERROR', 'stream_failed', 'host_unavailable', 'host_mismatch', 'fixture_in_release', 'HOST_REFUSED', 'unauthorized', ''])
      expect(check('envelope', 'error_response', { ...e, error: { code } }), code).toBe(false);
    expect(check('envelope', 'error_response', { ...e, error: { code: 'OPERATION_UNSETTLED', retry_after_ms: 500 } })).toBe(true);
    expect(check('envelope', 'error_response', { ...e, error: { code: 'OPERATION_UNSETTLED', retry_after_ms: -1 } })).toBe(false);
    expect(check('envelope', 'error_response', { ...e, error: { code: 'START_INPUTS_INVALID', field: 'task_title', reason: 'echoed text' } })).toBe(false);
    expect(check('envelope', 'error_response', { ...e, error: { code: 'START_INPUTS_INVALID', field: 'secret', reason: 'blank' } })).toBe(false);
    for (const f of ['instance_name', 'repo_id', 'base_commit_sha', 'task_title', 'task_brief_md'])
      for (const r of ['forbidden_char', 'blank', 'too_long', 'pattern'])
        expect(check('envelope', 'error_response', { ...e, error: { code: 'START_INPUTS_INVALID', field: f, reason: r } })).toBe(true);
  });
  it('has the error codes of 1.6 and no client state', () => {
    const codes = files['envelope.schema.json'].$defs.error_code.enum as string[];
    expect(new Set(codes).size).toBe(codes.length);
    expect(codes).toHaveLength(33);
    for (const c of codes) expect(c).toMatch(/^[A-Z][A-Z_]+$/);
    for (const c of ['UNAUTHORIZED', 'SESSION_RETIRED', 'CONTRACT_MISMATCH', 'FRAME_TOO_LARGE', 'FRAME_INVALID', 'START_INPUTS_INVALID', 'OP_DISABLED', 'CURSOR_INVALID',
      'STALE_APPROVAL_REVISION', 'DIGEST_MISMATCH', 'IDEMPOTENCY_CONFLICT', 'APPROVAL_NOT_PENDING', 'CARD_SUPERSEDED', 'STALE_ITEM_REVISION',
      'INVALID_ACTION_FOR_REVISION', 'STEP_SUPERSEDED', 'AWAKEABLE_EXPIRED', 'TARGET_CHANGED', 'STORE_DEGRADED', 'WORKER_UNAVAILABLE', 'CONTRACT_UNAVAILABLE',
      'EVIDENCE_NOT_VIEWED', 'CONTENT_TOO_LARGE_NO_APPROVE', 'RUN_PAUSED', 'REGISTRY_BUSY', 'READ_DEADLINE_EXCEEDED', 'IDEMPOTENCY_TABLE_FULL', 'HOST_UNAVAILABLE',
      'OPERATION_UNSETTLED', 'START_ALREADY_PENDING', 'CAPACITY_EXCEEDED', 'CONTROLLER_UNAVAILABLE', 'INTERNAL'])
      expect(codes).toContain(c);
  });
  it('bounds ids, keys, cursors, session and invalidate entries', () => {
    const env = (d: string, x: unknown) => check('envelope', d, x);
    expect(env('frame_id', 'a'.repeat(64))).toBe(true);
    expect(env('frame_id', 'a'.repeat(65))).toBe(false);
    expect(env('frame_id', 'a\n')).toBe(false);
    expect(env('idempotency_key', 'a'.repeat(22))).toBe(true);
    expect(env('idempotency_key', 'a'.repeat(21))).toBe(false);
    expect(env('idempotency_key', 'a'.repeat(65))).toBe(false);
    expect(env('idempotency_key', `${'a'.repeat(22)}=`)).toBe(false);
    expect(env('cursor', 'v1.abc')).toBe(true);
    expect(env('cursor', 'a'.repeat(512))).toBe(true);
    expect(env('cursor', 'a'.repeat(513))).toBe(false);
    expect(env('cursor', 'ab')).toBe(false);
    expect(env('cursor', 'v1.ab\n')).toBe(false);
    expect(env('page_limit', 0)).toBe(false);
    expect(env('page_limit', 100)).toBe(true);
    expect(env('page_limit', 101)).toBe(false);
    expect(env('read_session_id', 's'.repeat(32))).toBe(true);
    expect(env('read_session_id', `${'s'.repeat(32)}\n`)).toBe(false);
    expect(env('invalidates', Array.from({ length: 16 }, () => ({ topic: 'header' })))).toBe(true);
    expect(env('invalidates', Array.from({ length: 17 }, () => ({ topic: 'header' })))).toBe(false);
    expect(env('invalidate_entry', { topic: 'approvals', key: 'k'.repeat(128) })).toBe(true);
    expect(env('invalidate_entry', { topic: 'approvals', key: 'k'.repeat(129) })).toBe(false);
    expect(env('invalidate_entry', { topic: 'nope' })).toBe(false);
    expect(env('snapshot_seq', SAFE)).toBe(true);
    expect(env('snapshot_seq', SAFE + 1)).toBe(false);
    expect(env('session_generation', 0)).toBe(false);
  });
});

describe('events (1.4)', () => {
  it('gives control frames no cursor and the other deliveries a required one', () => {
    for (const k of ['stream_open', 'stream_reset', 'stream_heartbeat', 'session_expiring', 'session_retired']) {
      const v = VALID[`events/ev_${k}`];
      expect(check('events', `ev_${k}`, { ...v, cursor: CURSOR }), k).toBe(false);
    }
    for (const k of ['invalidate', 'thread_entries']) {
      const { cursor: _c, ...rest } = VALID[`events/ev_${k}`];
      expect(check('events', `ev_${k}`, rest), k).toBe(false);
    }
  });
  it('is closed over reasons, topics and the thread.entries limits', () => {
    const ev = (d: string, x: unknown) => check('events', d, x);
    for (const r of ['cursor_expired', 'epoch_changed', 'overflow', 'host_restarted']) expect(ev('ev_stream_reset', evFrame('stream.reset', 'control', { reason: r }))).toBe(true);
    expect(ev('ev_stream_reset', evFrame('stream.reset', 'control', { reason: 'other' }))).toBe(false);
    for (const r of ['logout', 'expired', 'superseded', 'revoked']) expect(ev('ev_session_retired', evFrame('session.retired', 'control', { reason: r }))).toBe(true);
    expect(ev('ev_session_retired', evFrame('session.retired', 'control', { reason: 'other' }))).toBe(false);
    const topics = ['header', 'tree', 'sandbox', 'thread', 'mailbox', 'approvals', 'human_inbox', 'workflows', 'workflow_run'];
    for (const t of topics) expect(ev('ev_invalidate', evFrame('invalidate', 'invalidate', { topics: [{ topic: t }] }, CURSOR))).toBe(true);
    expect(ev('ev_invalidate', evFrame('invalidate', 'invalidate', { topics: [] }, CURSOR))).toBe(false);
    expect(ev('ev_invalidate', evFrame('invalidate', 'invalidate', { topics: Array.from({ length: 17 }, () => ({ topic: 'header' })) }, CURSOR))).toBe(false);
    const d = (n: number) => ({ sandbox_addr: 'a', thread_id: 'main', incarnation_id: 'i', first_entry_seq: 1, entries: Array.from({ length: n }, entry) });
    expect(ev('ev_thread_entries', evFrame('thread.entries', 'payload', d(4), CURSOR))).toBe(true);
    expect(ev('ev_thread_entries', evFrame('thread.entries', 'payload', d(5), CURSOR))).toBe(false);
    expect(ev('ev_thread_entries', evFrame('thread.entries', 'payload', d(0), CURSOR))).toBe(false);
    const e = VALID['events/ev_stream_open'];
    for (const [k, v] of [['event', 'stream.reset'], ['delivery', 'invalidate'], ['kind', 'response'], ['epoch', 'x'], ['seq', -1], ['contract', 'x']] as [string, unknown][])
      expect(ev('ev_stream_open', { ...e, [k]: v }), k).toBe(false);
    expect(ev('ev_stream_open', evFrame('stream.open', 'control', { epoch: EPOCH.toUpperCase(), seq: 1, resumed: true }))).toBe(false);
    expect(ev('ev_stream_heartbeat', evFrame('stream.heartbeat', 'control', { x: 1 }))).toBe(false);
  });
});

describe('queries (1.2)', () => {
  it('has one request and one response def per op, with topics', () => {
    const ops = Object.keys(index.dispatch.requests).filter((o) => o.startsWith('query.'));
    expect(ops).toHaveLength(16);
    for (const op of ops) {
      const k = op.replace('query.', '').replace(/\./g, '_');
      expect(index.dispatch.requests[op]).toBe(`queries.schema.json#/$defs/req_${k}`);
      expect(index.dispatch.responses[op]).toBe(`queries.schema.json#/$defs/res_${k}`);
      const topics = files['queries.schema.json'].$defs[`req_${k}`]['x-oc-topics'];
      expect(Array.isArray(topics), op).toBe(true);
      expect(op === 'query.contract.describe' ? topics.length === 0 : topics.length >= 1, op).toBe(true);
    }
  });
  it('declares the topics of 1.2', () => {
    const t = (op: string) => files['queries.schema.json'].$defs[`req_${op}`]['x-oc-topics'];
    expect(t('workspace_header')).toEqual(['header']);
    expect(t('workspace_tree')).toEqual(['tree']);
    expect(t('targets_list')).toEqual(['tree']);
    expect(t('approval_get')).toEqual(['approvals']);
    expect(t('inbox_artifact')).toEqual(['human_inbox']);
    expect(t('run_surfaces')).toEqual(['workflow_run']);
    expect(t('workflow_definition')).toEqual(['workflows']);
  });
  it('takes the params of 1.2', () => {
    const p = (op: string, x: unknown) => check('queries', `params_${op}`, x);
    expect(p('workspace_tree', {})).toBe(true);
    expect(p('workspace_tree', { cursor: CURSOR, include_revoked: true, include_historical: false })).toBe(true);
    expect(p('workspace_tree', { include_revoked: 'yes' })).toBe(false);
    expect(p('sandbox_status', {})).toBe(false);
    expect(p('thread_events', { sandbox_addr: 'a', thread_id: 'main' })).toBe(true);
    expect(p('thread_events', { sandbox_addr: 'a', thread_id: 'main', limit: 0 })).toBe(false);
    expect(p('thread_events', { sandbox_addr: 'a' })).toBe(false);
    expect(p('sandbox_mailbox', { sandbox_addr: 'a', statuses: ['queued', 'queued', 'queued', 'queued', 'queued'] })).toBe(false);
    expect(p('approvals_list', { status: 'weird' })).toBe(false);
    expect(p('inbox_list', { status: 'open' })).toBe(false);
    for (const s of ['pending', 'resolved', 'superseded', 'expired']) expect(p('inbox_list', { status: s })).toBe(true);
    expect(p('inbox_artifact', { item_id: 'i', item_revision: 1, blob_sha256: H64 })).toBe(true);
    expect(p('inbox_artifact', { item_id: 'i', item_revision: 1 })).toBe(false);
    expect(p('inbox_artifact', { item_id: 'i', item_revision: 1, blob_sha256: 'x' })).toBe(false);
    expect(p('workflow_definition', { workflow_id: 'builtin/x' })).toBe(true);
    expect(p('workflow_run', { run_id: 'r', log_cursor: CURSOR })).toBe(true);
    expect(p('run_surfaces', { run_id: 'r', cursor: 'x' })).toBe(false);
  });
  it('refuses unknown enum values in results (exact match: unknown values are invalid frames)', () => {
    const bad = (key: string, edit: (d: Json) => void) => {
      const x = clone(VALID[key]);
      edit(x.data);
      expect(isValid(key, x), key).toBe(false);
    };
    bad('queries/res_workspace_header', (d) => { d.health_ribbon[0].code = 'new_code'; });
    bad('queries/res_workspace_header', (d) => { delete d.health_ribbon[0].percent; });
    bad('queries/res_workspace_header', (d) => { d.health_ribbon[1].percent = 1; });
    bad('queries/res_workspace_tree', (d) => { d.projects[0].sandboxes[0].status = 'weird'; });
    bad('queries/res_workspace_tree', (d) => { d.projects[0].label = 'bare string'; });
    bad('queries/res_workspace_tree', (d) => { d.projects[0].label = A('x', 'builtin'); });
    bad('queries/res_workspace_tree', (d) => { d.projects[0].sandboxes[0].branch = A('x', 'operator'); });
    bad('queries/res_thread_events', (d) => { d.entries[0].body = A('x', 'builtin'); });
    bad('queries/res_thread_events', (d) => { d.entries[0].badge = 'operator '; });
    bad('queries/res_inbox_artifact', (d) => { d.page = A('x', 'operator'); });
    bad('queries/res_inbox_artifact', (d) => { d.page = { placeholder: 'WITHHELD', reason_code: 'too_large' }; });
    bad('queries/res_workflow_definition', (d) => { d.stages[0].kind = 'weird'; });
    bad('queries/res_workflow_definition', (d) => { d.stages[0].node_ref = 'impl'; });
    bad('queries/res_workflow_run', (d) => { d.step_log[0].params[0] = { kind: 'num', value: 1, extra: 1 }; });
    bad('queries/res_workflow_run', (d) => { d.step_log[0].params[0] = { kind: 'text', value: 'free' }; });
    bad('queries/res_workflow_run', (d) => { d.surface_owners = ['workflow_default', 'orchestrator_overlay', 'workflow_default']; });
    bad('queries/res_contract_describe', (d) => { d.host = 'other'; });
    bad('queries/res_contract_describe', (d) => { d.enabled_ops = ['command.thread.send']; });
    bad('queries/res_contract_describe', (d) => { d.epoch = 'x'; });
    bad('queries/res_targets_list', (d) => { d.targets[0].kind = 'cloud'; });
  });
});

describe('bound views: Tier A (1.3, 4.1)', () => {
  const approval = (x: unknown) => check('queries', 'approval_view', x);
  it('is a tagged union on format_version, then kind', () => {
    expect(approval(VALID['queries/approval_head_v1'])).toBe(true);
    for (const k of ['workflow_run_lease', 'workflow_resume_batch', 'sandbox_launch_plan', 'paid_fallback_grant', 'calibration_replay_grant', 'config_propose_revision', 'input_lease'])
      expect(approval(VALID[`queries/approval_${k}`]), k).toBe(true);
    const l = VALID['queries/approval_workflow_run_lease'];
    expect(approval({ ...l, format_version: 3 })).toBe(false);
    expect(approval({ ...l, kind: 'input_lease' })).toBe(false);
    const { format_version: _f, ...noTag } = l;
    expect(approval(noTag)).toBe(false);
    const { kind: _k, ...noKind } = l;
    expect(approval(noKind)).toBe(false);
    expect(approval({ ...VALID['queries/approval_head_v1'], kind: 'workflow_run_lease' })).toBe(false);
  });
  it('fixes the lease body consts, the five OperatorIdent and GitOid positions and the Authored inputs', () => {
    const l = VALID['queries/approval_workflow_run_lease'];
    const withBody = (edit: (b: Json) => void) => { const x = clone(l); edit(x.kind_body); return x; };
    expect(approval(withBody((b) => { b.is_resume_batch = true; }))).toBe(false);
    expect(approval(withBody((b) => { b.resume_from_run_id = 'run-1'; }))).toBe(false);
    expect(approval(withBody((b) => { b.semantics_version = 'wave2'; }))).toBe(false);
    expect(approval(withBody((b) => { b.inputs.instance_name = 'Crew'; }))).toBe(false);
    expect(approval(withBody((b) => { b.inputs.repo_id = 'a/b'; }))).toBe(false);
    expect(approval(withBody((b) => { b.inputs.base_commit_sha = '0'.repeat(64); }))).toBe(false);
    expect(approval(withBody((b) => { b.inputs.task_title = 'bare'; }))).toBe(false);
    expect(approval(withBody((b) => { b.inputs.task_title = A('x', 'sandbox'); }))).toBe(false);
    expect(approval(withBody((b) => { b.inputs.task_title = { placeholder: 'WITHHELD', reason_code: 'self_check_failed' }; }))).toBe(true);
    expect(approval(withBody((b) => { b.inputs.task_brief_md = A('x'.repeat(8193)); }))).toBe(false);
    expect(approval(withBody((b) => { b.inputs.sixth = A('x'); }))).toBe(false);
    expect(approval(withBody((b) => { b.reachable_effects = Array(17).fill('spawn_lane'); }))).toBe(false);
    expect(approval(withBody((b) => { b.route_kind = 'both'; }))).toBe(false);
  });
  it('bounds a resume batch at 16 runs and refuses an empty one', () => {
    const r = VALID['queries/approval_workflow_resume_batch'];
    const runs = (n: number) => ({ ...clone(r), kind_body: { ...clone(r.kind_body), runs: Array.from({ length: n }, runEntry) } });
    expect(approval(runs(16))).toBe(true);
    expect(approval(runs(17))).toBe(false);
    expect(approval(runs(0))).toBe(false);
  });
  it('refuses a ControllerInstance or DaemonEpoch of the wrong type in the head', () => {
    const l = clone(VALID['queries/approval_workflow_run_lease']);
    expect(approval({ ...l, incarnation: EPOCH })).toBe(false);
    expect(approval({ ...l, incarnation: 'A'.repeat(32) })).toBe(false);
    const r = clone(VALID['queries/approval_workflow_resume_batch']);
    r.kind_body.daemon_incarnation = 'a'.repeat(32);
    expect(approval(r)).toBe(false);
  });
});

describe('bound views: Tier B (1.3)', () => {
  const inbox = (x: unknown) => check('queries', 'inbox_view', x);
  it('is a tagged union on gate_kind, then pin_state', () => {
    for (const k of ['decision', 'code_review_normal', 'code_review_anomaly', 'code_review_closed']) expect(inbox(VALID[`queries/inbox_get_${k}`]), k).toBe(true);
    expect(inbox({ ...inboxNormal(), pin_state: 'anomaly' })).toBe(false);
    expect(inbox({ ...inboxNormal(), gate_kind: 'decision' })).toBe(false);
    expect(inbox({ ...inboxDecision(), pin_state: 'normal' })).toBe(false);
    const { pin_state: _p, ...noTag } = inboxNormal();
    expect(inbox(noTag)).toBe(false);
    const { gate_kind: _g, ...noGate } = inboxNormal();
    expect(inbox(noGate)).toBe(false);
  });
  it('refuses any pin or pin input on a decision, anomaly or closed leaf', () => {
    for (const k of ['expected_repo_id', 'expected_base_commit_sha', 'expected_commit_sha', 'expected_tree_oid', 'expected_artifact_digest', 'review_pin_v2_sha256',
      'lane_key', 'step_id', 'spec_digest', 'workflow_plan_digest', 'evidence_artifact', 'expected_lane_seq', 'workflow_run_id', 'target_addr', 'owner_role', 'target_incarnation_id']) {
      const n = inboxNormal() as Json;
      for (const leaf of [inboxDecision(), inboxAnomaly(), inboxClosed()] as Json[]) {
        if (k in leaf) continue;
        expect(inbox({ ...leaf, [k]: n[k] }), `${leaf.pin_state ?? leaf.gate_kind} ${k}`).toBe(false);
      }
    }
  });
  it('requires all nine bound values and every pin on a normal code_review leaf, and the pin_state consts', () => {
    for (const k of ['expected_repo_id', 'expected_base_commit_sha', 'expected_commit_sha', 'expected_tree_oid', 'expected_artifact_digest', 'review_pin_v2_sha256',
      'expected_lane_seq', 'item_revision', 'content_digest', 'lane_key']) {
      const n = inboxNormal() as Json;
      delete n[k];
      expect(inbox(n), k).toBe(false);
    }
    expect(inbox({ ...inboxNormal(), pin_anomaly: true })).toBe(false);
    expect(inbox({ ...inboxNormal(), pin_verified: false })).toBe(false);
    expect(inbox({ ...inboxNormal(), anomaly_reason: 'review_pin_mismatch' })).toBe(false);
    expect(inbox({ ...inboxAnomaly(), pin_anomaly: false })).toBe(false);
    expect(inbox({ ...inboxAnomaly(), pin_verified: true })).toBe(false);
    expect(inbox({ ...inboxAnomaly(), review_ready: true })).toBe(false);
    expect(inbox({ ...inboxClosed(), pin_verified: true })).toBe(false);
    expect(inbox({ ...inboxClosed(), review_ready: true })).toBe(false);
    expect(inbox({ ...inboxClosed(), pin_anomaly: true })).toBe(false);
  });
  it('types the pins: OperatorIdent repo id, GitOid commits, HostDigest digests', () => {
    const n = (k: string, v: unknown) => inbox({ ...inboxNormal(), [k]: v });
    expect(n('expected_repo_id', 'Oc-Sandbox')).toBe(false);
    expect(n('expected_repo_id', { placeholder: 'WITHHELD', reason_code: 'too_large' })).toBe(false);
    expect(n('expected_commit_sha', '1'.repeat(41))).toBe(true); // the 40-or-64 rule is semantic
    expect(n('expected_commit_sha', '1'.repeat(65))).toBe(false);
    expect(n('expected_commit_sha', '1'.repeat(64))).toBe(true);
    expect(n('expected_tree_oid', 'G'.repeat(40))).toBe(false);
    expect(n('review_pin_v2_sha256', 'x')).toBe(false);
    expect(n('expected_lane_seq', -1)).toBe(false);
  });
  it('allows only reject in an anomaly leaf and no action in a closed leaf', () => {
    expect(inbox({ ...inboxAnomaly(), actions: [] })).toBe(true);
    expect(inbox({ ...inboxAnomaly(), actions: [action('approve', 'mark_reviewed')] })).toBe(false);
    expect(inbox({ ...inboxAnomaly(), actions: [action('reject', 'reject', A('x', 'sandbox'))] })).toBe(false);
    expect(inbox({ ...inboxAnomaly(), actions: [action('reject', 'reject'), action('reject', 'reject')] })).toBe(false);
    expect(inbox({ ...inboxClosed(), actions: [action('reject', 'reject')] })).toBe(false);
    expect(inbox({ ...inboxClosed(), status: 'pending' })).toBe(false);
    for (const s of ['resolved', 'superseded', 'expired']) expect(inbox({ ...inboxClosed(), status: s })).toBe(true);
    for (const r of ['tampered_storage_class', 'malformed_pin_input', 'review_pin_mismatch', 'workflow_run_missing', 'policy_digest_mismatch', 'primary_artifact_missing',
      'ambiguous_primary_artifact', 'artifact_digest_mismatch', 'malformed_item_metadata']) expect(inbox({ ...inboxAnomaly(), anomaly_reason: r })).toBe(true);
    expect(inbox({ ...inboxAnomaly(), anomaly_reason: 'other' })).toBe(false);
  });
  it('bounds actions at 8 with a closed kind enum, evidence at 8, and a nullable label', () => {
    const acts = (n: number) => Array.from({ length: n }, (_, i) => ({ action_id: `a${i}`, kind: 'choose_option', ordinal: i + 1, label: A(`o${i}`, 'orchestrator') }));
    expect(inbox({ ...inboxDecision(), actions: acts(8) })).toBe(true);
    expect(inbox({ ...inboxDecision(), actions: acts(9) })).toBe(false);
    expect(inbox({ ...inboxDecision(), actions: [action('x', 'approve')] })).toBe(false);
    const ok = (a: Json) => inbox({ ...inboxDecision(), actions: [a] });
    for (const k of ['mark_reviewed', 'request_changes', 'reject', 'hold', 'navigate', 'dismiss']) expect(ok(action('x', k)), k).toBe(true);
    expect(ok({ action_id: 'x', kind: 'choose_option', ordinal: 1, label: null })).toBe(true);
    expect(ok({ action_id: 'x', kind: 'snooze', minutes: 1440, label: null })).toBe(true);
    expect(ok({ action_id: 'x', kind: 'snooze', minutes: 1441, label: null })).toBe(false);
    expect(ok({ action_id: 'x', kind: 'snooze', minutes: 0, label: null })).toBe(false);
    expect(ok({ action_id: 'x', kind: 'snooze', label: null })).toBe(true); // a bare Snooze (merge-map hi-1); minutes? in 1.3 line 659
    expect(ok(action('x', 'dismiss', 'bare label'))).toBe(false);
    expect(ok(action('x', 'dismiss', { placeholder: 'WITHHELD', reason_code: 'too_large' }))).toBe(false);
    expect(inbox({ ...inboxDecision(), evidence: Array(8).fill(A('e', 'sandbox')) })).toBe(true);
    expect(inbox({ ...inboxDecision(), evidence: Array(9).fill(A('e', 'sandbox')) })).toBe(false);
  });
  it('tags the action by kind: ordinal required on choose_option and forbidden elsewhere, minutes only on snooze (L12)', () => {
    const ok = (a: Json) => inbox({ ...inboxDecision(), actions: [a] });
    expect(ok(action('x', 'choose_option'))).toBe(false); // ordinal missing
    for (const o of [0, 9, 1.5, '1', null]) expect(ok({ ...action('x', 'choose_option'), ordinal: o }), String(o)).toBe(false);
    for (const o of [1, 8]) expect(ok({ ...action('x', 'choose_option'), ordinal: o })).toBe(true);
    for (const k of ['mark_reviewed', 'request_changes', 'reject', 'hold', 'navigate', 'dismiss', 'snooze']) {
      expect(ok({ ...action('x', k), ordinal: 1, ...(k === 'snooze' ? { minutes: 5 } : {}) }), `ordinal on ${k}`).toBe(false);
      if (k !== 'snooze') expect(ok({ ...action('x', k), minutes: 5 }), `minutes on ${k}`).toBe(false);
    }
    expect(ok({ ...action('x', 'choose_option'), ordinal: 1, minutes: 5 })).toBe(false);
    // The union kinds are the action_kind vocabulary, one leaf each.
    const leaves = qdefs['action']!.oneOf as Json[];
    expect(leaves.map((l) => l.properties.kind.const).sort()).toEqual([...qdefs['action_kind']!.enum].sort());
    for (const l of leaves) expect(l.required).toContain('kind');
  });
  it('leaves distinct ordinals and at-most-once kinds to the semantic layer (no uniqueness keyword in the subset)', () => {
    // uniqueItems is banned (2.2) and would not compare objects with differing labels anyway, so Ajv accepts these; the host and
    // all three validators reject them as semantic rules (action multiplicity, 1.3 lines 666-669).
    const two = [{ action_id: 'a', kind: 'choose_option', ordinal: 1, label: A('x', 'orchestrator') }, { action_id: 'b', kind: 'choose_option', ordinal: 1, label: A('y', 'orchestrator') }];
    expect(inbox({ ...inboxDecision(), actions: two })).toBe(true);
    expect(inbox({ ...inboxDecision(), actions: [action('a', 'reject'), action('b', 'reject')] })).toBe(true);
    expect(JSON.stringify(qdefs['action'])).not.toContain('uniqueItems');
  });
  it('gives an advisory its own non-gate kind and refuses the host gate kinds', () => {
    const adv = (e: Json) => inbox({ ...advisory(), ...e });
    expect(adv({})).toBe(true);
    for (const k of ['captain_hold', 'prd_human_review', 'stuck_lane_escalation', 'human_gate_async', 'gate'])
      expect(adv({ kind: k }), k).toBe(false);
    expect(inbox({ ...inboxDecision(), kind: 'advisory' })).toBe(false);
    expect(inbox({ ...inboxNormal(), kind: 'advisory' })).toBe(false);
    expect(adv({ source_kind: 'host_workflow_engine' })).toBe(false);
    expect(adv({ lane_paused: true })).toBe(false);
    expect(adv({ gate_kind: 'decision' })).toBe(false);
    for (const k of ['mark_reviewed', 'choose_option', 'reject', 'request_changes', 'hold'])
      expect(adv({ actions: [{ ...action('x', k), ...(k === 'choose_option' ? { ordinal: 1 } : {}) }] }), k).toBe(false);
    for (const k of ['navigate', 'dismiss']) expect(adv({ actions: [action('x', k)] }), k).toBe(true);
    expect(adv({ actions: [{ ...action('x', 'snooze'), minutes: 5 }] })).toBe(true);
    expect(adv({ actions: [action('x', 'snooze')] })).toBe(true);
    expect(adv({ actions: [{ ...action('x', 'snooze'), minutes: 0 }] })).toBe(false);
    expect(check('queries', 'inbox_row_advisory', { ...VALID['queries/res_inbox_list'].data.items[4], kind: 'captain_hold' })).toBe(false);
    expect(check('queries', 'inbox_row_advisory', VALID['queries/res_inbox_list'].data.items[4])).toBe(true);
  });
  it('checks the evidence descriptor shape: page_bytes const, sizes at least 1, closed media type', () => {
    const ea = (e: Json) => inbox({ ...inboxNormal(), evidence_artifact: { ...inboxNormal().evidence_artifact, ...e } });
    expect(ea({})).toBe(true);
    expect(ea({ page_bytes: 8192 })).toBe(false);
    expect(ea({ size_bytes: 0 })).toBe(false);
    expect(ea({ total_pages: 0 })).toBe(false);
    expect(ea({ total_pages: 17, content_too_large: true })).toBe(true); // no upper bound on total_pages
    expect(ea({ media_type: 'image_png' })).toBe(false);
    expect(ea({ content_too_large: 'no' })).toBe(false);
  });
});

describe('oc-ui@1 surfaces (prd_n3 section 2)', () => {
  const surf = (x: unknown) => check('surface', 'surface', x);
  const comps = (owner: string, src: string): Record<string, Json> => ({
    // prd_n3 section 2 (lines 213-218): an overlay carries no host authority code; its status and lane state are Authored.
    status_card: { status: owner === 'workflow_default' ? 'running' : A('running', src), detail: A('d', src) },
    metric_kpi: { label: A('Tests passing', src), value: 214, of: 220 },
    kv_table: { rows: [{ key: A('Run', src), value: A('wf-0192', src) }] },
    lane_health_matrix: { lanes: [{ lane_ref: 'implement', state: owner === 'workflow_default' ? 'ok' : A('ok', src) }] },
    timeline_log: { events: [{ at: T, text: A('Run started', src) }] },
    checklist_progress: { items: [{ text: A('Design brief', src), done: true }] },
    sparkline_series: { label: A('Tokens', src), values: [120, 180] },
    action_chips: { chips: [{ chip_kind: 'open_thread', target_id: 't1' }] }
  });
  const KINDS = Object.keys(comps('workflow_default', 'builtin'));
  const mk = (owner: string, kind: string, src: string, extra: Json = comps(owner, src)[kind]) =>
    ({ surface_id: 's1', owner_kind: owner, priority: 1, title: A('t', src), kind, ...extra });
  it('accepts each of the 8 components on both owner kinds with the right sources', () => {
    for (const k of KINDS) {
      expect(surf(mk('workflow_default', k, 'builtin')), k).toBe(true);
      expect(surf(mk('workflow_default', k, 'operator')), k).toBe(true);
      expect(surf(mk('orchestrator_overlay', k, 'orchestrator')), k).toBe(true);
      expect(surf(mk('orchestrator_overlay', k, 'builtin')), k).toBe(false);
      expect(surf(mk('workflow_default', k, 'orchestrator')), k).toBe(false);
      expect(surf(mk('workflow_default', k, 'sandbox')), k).toBe(false);
      expect(surf(mk('orchestrator_overlay', k, 'sandbox')), k).toBe(false);
    }
  });
  it('gives an overlay no host authority code for status or lane state (P2-2)', () => {
    // A host enum on an overlay would be drawn as the client's own host text from an orchestrator's choice.
    expect(surf(mk('orchestrator_overlay', 'status_card', 'orchestrator', { status: 'completed', detail: A('d', 'orchestrator') }))).toBe(false);
    expect(surf(mk('orchestrator_overlay', 'lane_health_matrix', 'orchestrator', { lanes: [{ lane_ref: 'a', state: 'ok' }] }))).toBe(false);
    expect(surf(mk('workflow_default', 'status_card', 'builtin', { status: A('completed', 'builtin'), detail: A('d', 'builtin') }))).toBe(false);
    expect(surf(mk('workflow_default', 'status_card', 'builtin', { status: 'weird', detail: A('d', 'builtin') }))).toBe(false);
    const defs = files['surface.schema.json'].$defs;
    for (const k of ['status_card', 'lane_health_matrix']) {
      const ov = JSON.stringify(defs[`surface_orchestrator_overlay_${k}`]) + JSON.stringify(defs.lane_orchestrator_overlay);
      expect(ov).not.toContain('run_status');
      expect(ov).not.toContain('lane_state');
    }
  });
  it('allows state-changing chips on workflow_default only, never approval or input-lease chips', () => {
    const chip = (owner: string, kind: string) => mk(owner, 'action_chips', owner === 'workflow_default' ? 'builtin' : 'orchestrator', { chips: [{ chip_kind: kind, target_id: 't' }] });
    for (const k of ['open_thread', 'open_pty_observe', 'open_diff', 'open_inbox_item']) {
      expect(surf(chip('workflow_default', k)), k).toBe(true);
      expect(surf(chip('orchestrator_overlay', k)), k).toBe(true);
    }
    for (const k of ['workflow_signal', 'trigger_calibration_review']) {
      expect(surf(chip('workflow_default', k)), k).toBe(true);
      expect(surf(chip('orchestrator_overlay', k)), k).toBe(false);
    }
    for (const k of ['approve_controller_request', 'take_input_lease'])
      for (const o of ['workflow_default', 'orchestrator_overlay']) expect(surf(chip(o, k)), `${o} ${k}`).toBe(false);
  });
  it('is closed: unknown kind, owner, extra field, missing tag, wrong component fields, bounds', () => {
    const ok = mk('workflow_default', 'status_card', 'builtin');
    expect(surf({ ...ok, kind: 'html' })).toBe(false);
    expect(surf({ ...ok, owner_kind: 'user' })).toBe(false);
    expect(surf({ ...ok, extra: 1 })).toBe(false);
    const { kind: _k, ...noKind } = ok;
    expect(surf(noKind)).toBe(false);
    const { owner_kind: _o, ...noOwner } = ok;
    expect(surf(noOwner)).toBe(false);
    expect(surf({ ...ok, chips: [] })).toBe(false);
    expect(surf({ ...mk('workflow_default', 'sparkline_series', 'builtin'), values: Array(121).fill(1) })).toBe(false);
    expect(surf({ ...mk('workflow_default', 'kv_table', 'builtin'), rows: Array(33).fill({ key: A('k', 'builtin'), value: A('v', 'builtin') }) })).toBe(false);
    expect(surf({ ...mk('workflow_default', 'action_chips', 'builtin'), chips: Array(9).fill({ chip_kind: 'open_diff', target_id: 't' }) })).toBe(false);
    expect(surf({ ...ok, status: 'weird' })).toBe(false);
    expect(surf({ ...ok, title: 'bare' })).toBe(false);
    expect(surf({ ...ok, priority: -1 })).toBe(false);
    expect(surf({ ...mk('workflow_default', 'metric_kpi', 'builtin'), value: 1.5 })).toBe(false);
  });
});

// ---- bound-view annotations (L10 shape) ---------------------------------------------------------
// Element notation (index.json path_notation): '*' stands for any array index; an array of objects is expanded into one path per
// element property, an array of scalars or of Authored values is named by the array path alone.
const qdefs = files['queries.schema.json'].$defs as Record<string, Json>;
const isLeafDef = (name: string): boolean => /^(authored_|Authored$|Withheld$)/.test(name) || /^authored_/.test(name);
function expand(node: Json, prefix: string): string[] {
  if (node.$ref) {
    const name = (node.$ref as string).replace(/^.*#\/\$defs\//, '');
    if (isLeafDef(name) || (node.$ref as string).startsWith('common.schema.json')) return [prefix];
    return expand(qdefs[name], prefix);
  }
  if (node.oneOf) {
    const out = new Set<string>();
    for (const b of node.oneOf) for (const p of expand(b, prefix)) out.add(p);
    return [...out];
  }
  if (node.type === 'object' && node.properties) return Object.entries(node.properties).flatMap(([k, v]) => expand(v as Json, `${prefix}/${k}`));
  if (node.type === 'array') {
    const it = node.items.$ref ? (isLeafDef((node.items.$ref as string).replace(/^.*#\/\$defs\//, '')) || (node.items.$ref as string).startsWith('common.schema.json') ? null : qdefs[(node.items.$ref as string).replace(/^.*#\/\$defs\//, '')]) : node.items;
    const objectish = it && (it.properties || it.oneOf || (it.type === 'object'));
    return objectish ? expand(node.items, `${prefix}/*`) : [prefix];
  }
  return [prefix];
}
const projected = (d: Json): string[] => Object.entries(d.properties).flatMap(([k, v]) => expand(v as Json, `/${k}`));

describe('bound-view annotations (L10 shape)', () => {
  const bound = Object.entries(qdefs).filter(([, d]) => 'x-oc-must-display' in d);
  const REASONS = ['format', 'fence', 'viewer', 'indirection'];
  // Projected fields that are in no digest input. They are covered only through the item_revision bump (2.4) or the controller's
  // state (status): the self-check cannot prove them (open question, DP-30).
  const TIER_A_UNCOVERED = ['/requester_role', '/status'];
  const UNCOVERED: Record<string, string[]> = {
    approval_head_v1: ['/status'],
    inbox_get_decision: ['/expected_lane_seq', '/gate_kind', '/kind', '/lane_paused', '/owner_role', '/snooze_until', '/source_kind', '/status'],
    inbox_get_code_review_normal: ['/anomaly_reason', '/gate_kind', '/kind', '/lane_paused', '/owner_role', '/pin_anomaly', '/pin_state', '/pin_verified', '/review_ready', '/source_kind', '/status'],
    inbox_get_code_review_anomaly: ['/gate_kind', '/pin_anomaly', '/pin_verified', '/review_ready', '/source_kind']
  };
  it('finds the bound views: seven kinds, v1 head, Tier B leaves and the advisory leaf', () => {
    expect(bound.map(([n]) => n).sort()).toEqual([
      'approval_calibration_replay_grant', 'approval_config_propose_revision', 'approval_head_v1', 'approval_input_lease', 'approval_paid_fallback_grant',
      'approval_sandbox_launch_plan', 'approval_workflow_resume_batch', 'approval_workflow_run_lease', 'inbox_get_advisory', 'inbox_get_code_review_anomaly',
      'inbox_get_code_review_closed', 'inbox_get_code_review_normal', 'inbox_get_decision'
    ]);
  });
  for (const [name, d] of bound) {
    it(`${name}: every projected path, per array element, is displayed or omitted with a closed reason`, () => {
      const digestPaths = Object.keys(d['x-oc-digest-covers']);
      const digestFields = [...(name.startsWith('approval_') ? ['/digest'] : []), ...(/inbox_get_(decision|code_review_normal|code_review_anomaly)/.test(name) ? ['/content_digest'] : []),
        ...(name === 'inbox_get_code_review_normal' ? ['/review_pin_v2_sha256'] : [])];
      expect(digestPaths.sort()).toEqual(digestFields.sort());
      const must: string[] = d['x-oc-must-display'];
      const cns: Json[] = d['x-oc-covered-not-shown'];
      const all = projected(d);
      const omitted = cns.map((e) => e.path as string);
      expect([...all].sort(), name).toEqual([...new Set([...digestFields, ...must, ...omitted])].sort());
      for (const p of must) expect(omitted, `${name}: ${p}`).not.toContain(p);
      for (const e of cns) {
        expect(Object.keys(e).sort()).toEqual(e.reason === 'indirection' ? ['path', 'reason', 'resolves_to'] : ['path', 'reason']);
        expect(REASONS).toContain(e.reason);
        if (e.reason === 'indirection') expect(must).toContain(e.resolves_to);
        if (e.reason === 'format') {
          const segs = (e.path as string).split('/').slice(1);
          let o: Json = d;
          for (const s of segs.slice(0, -1)) o = o.properties[s];
          expect('const' in o.properties[segs[segs.length - 1]!], `${name}: format path ${e.path} must be a const`).toBe(true);
        }
      }
      for (const p of all) expect(p === '*' || /^(\/[a-z][a-z0-9_]*|\/\*)+$/.test(p), p).toBe(true);
      const covered = new Set<string>();
      for (const [dp, list] of Object.entries(d['x-oc-digest-covers'] as Record<string, string[]>)) {
        expect(dp.startsWith('/')).toBe(true);
        for (const p of list) { expect(all, `${name}: ${dp} covers ${p}`).toContain(p); covered.add(p); }
      }
      if (digestPaths.length > 0) {
        const uncovered = all.filter((p) => !digestPaths.includes(p) && !covered.has(p)).sort();
        expect(uncovered, `${name}: projected fields in no digest`).toEqual(name.startsWith('approval_') ? (name === 'approval_head_v1' ? UNCOVERED.approval_head_v1 : TIER_A_UNCOVERED) : UNCOVERED[name]);
      }
    });
  }
  it('covers exactly the Payload fields with the Tier A digest (P2-6): never status or requester_role', () => {
    for (const n of ['approval_workflow_run_lease', 'approval_workflow_resume_batch', 'approval_sandbox_launch_plan', 'approval_paid_fallback_grant', 'approval_calibration_replay_grant', 'approval_config_propose_revision', 'approval_input_lease', 'approval_head_v1']) {
      const c = qdefs[n]!['x-oc-digest-covers']['/digest'] as string[];
      expect(c).not.toContain('/status');
      expect(c).not.toContain('/requester_role');
      expect(c).toContain('/revision');
      expect(qdefs[n]!['x-oc-must-display']).toContain('/status');
    }
    expect(qdefs['approval_workflow_run_lease']!['x-oc-must-display']).toContain('/requester_role');
  });
  it('covers review_pin_v2_sha256 with exactly the list of 1.3 lines 403-407 (P2-7)', () => {
    const c = qdefs['inbox_get_code_review_normal']!['x-oc-digest-covers'] as Record<string, string[]>;
    const actions = ['action_id', 'kind', 'label'].map((e) => `/actions/*/${e}`);
    expect([...c['/review_pin_v2_sha256']!].sort()).toEqual([
      '/expected_lane_seq', '/expected_repo_id', '/expected_base_commit_sha', '/expected_commit_sha', '/expected_tree_oid', '/expected_artifact_digest',
      '/content_digest', '/item_id', '/item_revision', '/workflow_run_id', '/lane_key', '/step_id', '/spec_digest', '/workflow_plan_digest',
      '/evidence_artifact/blob_sha256', '/target_addr', '/target_incarnation_id', ...actions].sort());
    expect(c['/review_pin_v2_sha256']).not.toContain('/owner_role');
    for (const k of Object.values(c)) expect(k).not.toContain('/owner_role');
    expect(c['/content_digest']).not.toContain('/workflow_run_id');
    expect(c['/content_digest']).not.toContain('/target_addr');
    const dec = qdefs['inbox_get_decision']!['x-oc-digest-covers'] as Record<string, string[]>;
    expect(dec['/content_digest']).not.toContain('/owner_role');
    // Maintainer ruling (PR #218 review P2-1): a decision gate's content_digest covers what the gate applies to.
    for (const p of ['/workflow_run_id', '/target_addr', '/target_incarnation_id']) {
      expect(dec['/content_digest'], p).toContain(p);
      expect(qdefs['inbox_get_decision']!['x-oc-must-display'], p).toContain(p);
    }
    for (const p of ['/status', '/snooze_until', '/kind', '/lane_paused', '/source_kind', '/gate_kind', '/expected_lane_seq']) expect(dec['/content_digest'], p).not.toContain(p);
  });
  it('lists the Tier A omissions of 1.3 and the per-element resume fences (DP-12)', () => {
    const cns = (n: string) => Object.fromEntries((qdefs[n]!['x-oc-covered-not-shown'] as Json[]).map((e) => [e.path, e.reason]));
    const lease = cns('approval_workflow_run_lease');
    expect(lease).toMatchObject({ '/format_version': 'format', '/incarnation': 'fence', '/pin/alias_generation': 'fence', '/operator_session': 'viewer', '/reference': 'indirection',
      '/expires_at': 'fence', '/kind_body/semantics_version': 'format', '/kind_body/is_resume_batch': 'format', '/kind_body/resume_from_run_id': 'format' });
    const controlled = ['workflow_run_lease', 'workflow_resume_batch', 'calibration_replay_grant'];
    for (const kind of qdefs['approval_kind']!.enum as string[]) {
      const omitted = qdefs['approval_' + kind]!['x-oc-covered-not-shown'];
      const resolves = omitted.find((e: Json) => e.path === '/reference').resolves_to;
      expect(resolves).toBe(controlled.includes(kind) ? '/controller_capability' : '/capability');
    }
    const resume = cns('approval_workflow_resume_batch');
    expect(resume).toMatchObject({ '/kind_body/runs/*/state_version': 'fence', '/kind_body/runs/*/last_event_seq': 'fence', '/kind_body/runs/*/head_hash': 'fence', '/kind_body/held_apart/*/state_version': 'fence' });
    const must = qdefs['approval_workflow_resume_batch']!['x-oc-must-display'] as string[];
    for (const p of ['run_id', 'workflow_id', 'instance_name', 'spec_digest', 'workflow_plan_digest', 'route_kind', 'reachable_effects', 'owner_role', 'autonomy', 'remaining_limits/*/code',
       'grant_generation', 'target_scope/bound_targets/*/kind', 'target_scope/bound_targets/*/worker', 'target_scope/bound_targets/*/instance', 'allowed_orchestrator_signals', 'fresh_lease_expires_at_us']) expect(must).toContain(`/kind_body/runs/*/${p}`);
    expect(must).toContain('/kind_body/held_apart/*/exclusion_reasons');
    const sd = qdefs['approval_sandbox_launch_plan']!['x-oc-must-display'] as string[];
    for (const p of ['code', 'server', 'endpoint', 'image_digest', 'route', 'mode']) expect(sd).toContain(`/kind_body/security_delta/*/${p}`);
    expect(sd).not.toContain('/kind_body/security_delta');
    const normal = cns('inbox_get_code_review_normal');
    expect(normal).toEqual({ '/expected_lane_seq': 'fence', '/evidence_artifact/page_bytes': 'format' });
    expect(Object.keys(qdefs['inbox_get_code_review_normal']!['x-oc-digest-covers']).sort()).toEqual(['/content_digest', '/review_pin_v2_sha256']);
    expect(Object.keys(qdefs['inbox_get_code_review_closed']!['x-oc-digest-covers'])).toEqual([]);
    expect(Object.keys(qdefs['inbox_get_advisory']!['x-oc-digest-covers'])).toEqual([]);
  });
  it('registers the element notation and every annotation descriptor as a schema', () => {
    expect(index.path_notation).toMatchObject({ pointer: 'RFC 6901', element_token: '*', applies_to: ['x-oc-covered-not-shown', 'x-oc-digest-covers', 'x-oc-must-display'] });
    for (const [n, a] of Object.entries(index.annotations) as [string, Json][]) {
      expect(Object.keys(a), n).toEqual(['where', 'value']);
      expect(typeof a.value.type, n).toBe('string');
      expect(() => ajv.compile(a.value), n).not.toThrow();
    }
  });
  it('refuses a bad annotation value when a schema is compiled (P3-8)', () => {
    const bad = (kw: string, v: unknown) => () => new Ajv2020({ strict: true }).addKeyword({ keyword: kw, metaSchema: index.annotations[kw].value }).compile({ type: 'string', [kw]: v });
    const good: Record<string, unknown> = { 'x-oc-authority': true, 'x-oc-format': 'md_inert', 'x-oc-max-bytes': 8 };
    for (const [kw, v] of Object.entries(good)) expect(bad(kw, v), kw).not.toThrow();
    for (const [kw, v] of [['x-oc-authority', 'yes'], ['x-oc-authority', 1], ['x-oc-max-bytes', -5], ['x-oc-max-bytes', 0], ['x-oc-max-bytes', 1.5], ['x-oc-max-bytes', '8'], ['x-oc-format', 'html']] as [string, unknown][])
      expect(bad(kw, v), `${kw}=${String(v)}`).toThrow();
    const o = (kw: string, v: unknown) => () => new Ajv2020({ strict: true }).addKeyword({ keyword: kw, metaSchema: index.annotations[kw].value }).compile({ type: 'object', [kw]: v });
    expect(o('x-oc-must-display', ['/a'])).not.toThrow();
    expect(o('x-oc-must-display', 7)).toThrow();
    expect(o('x-oc-must-display', ['a'])).toThrow();
    expect(o('x-oc-must-display', ['/a b'])).toThrow();
    expect(o('x-oc-covered-not-shown', [{ path: '/a', reason: 'fence' }])).not.toThrow();
    expect(o('x-oc-covered-not-shown', [{ path: '/a', reason: 'indirection', resolves_to: '/b' }])).not.toThrow();
    expect(o('x-oc-covered-not-shown', [{ path: '/a', reason: 'because I said so' }])).toThrow();
    expect(o('x-oc-covered-not-shown', [{ path: '/a' }])).toThrow();
    expect(o('x-oc-covered-not-shown', [{ path: '/a', reason: 'fence', extra: 1 }])).toThrow();
    expect(o('x-oc-digest-covers', { '/d': ['/a'] })).not.toThrow();
    expect(o('x-oc-digest-covers', { '/d': 'x' })).toThrow();
    expect(o('x-oc-digest-covers', { '/a': [], '/b': [], '/c': [] })).toThrow();
    expect(o('x-oc-deprecated', { since_minor: 1, removal: 2 })).not.toThrow();
    expect(o('x-oc-deprecated', { since_minor: 1 })).toThrow();
    expect(o('x-oc-topics', ['header'])).not.toThrow();
    expect(o('x-oc-topics', ['nope'])).toThrow();
  });
});

// ---- authority, sources, L6 -----------------------------------------------------------------------
// ---- nested unions (L12, lines 1526-1531 and 2524-2527) -------------------------------------------------
describe('nested oneOf unions', () => {
  const unions = (): { file: string; name: string; node: Json }[] => {
    const out: { file: string; name: string; node: Json }[] = [];
    for (const f of ALL) for (const [name, d] of Object.entries(files[f]!.$defs as Record<string, Json>)) if (d.oneOf && !name.endsWith('_w')) out.push({ file: f, name, node: d });
    return out;
  };
  it('gives the direct branches of every oneOf one shared required const property with distinct values, and every leaf under a branch the same value', () => {
    const all = unions();
    expect(all.length).toBeGreaterThan(20);
    for (const { file, name, node } of all) {
      const branches = (node.oneOf as Json[]).map((b) => leavesOf(b, file).map(({ leaf }) => constTags(leaf)));
      const first = branches[0]![0]!;
      const shared = Object.keys(first).filter((p) => branches.every((leaves) => leaves.every((t) => p in t)));
      // one property that is a required const in every leaf, constant within a branch and distinct across branches
      const good = shared.filter((p) => {
        const vals = branches.map((leaves) => new Set(leaves.map((t) => JSON.stringify(t[p]))));
        if (vals.some((v) => v.size !== 1)) return false;
        const flat = vals.map((v) => [...v][0]);
        return new Set(flat).size === flat.length;
      });
      expect(good.length, `${file} ${name}: no shared required const property that splits the direct branches`).toBeGreaterThan(0);
    }
  });
  it('nests the multi-tag unions: approval_view, inbox_view, inbox_row and thread_entry select by their outer tag first', () => {
    const outer = (name: string, tag: string, values: unknown[]) => {
      const node = qdefs[name]!;
      const branches = (node.oneOf as Json[]).map((b) => new Set(leavesOf(b, 'queries.schema.json').map(({ leaf }) => JSON.stringify(constTags(leaf)[tag]))));
      expect(branches.every((v) => v.size === 1), `${name} by ${tag}`).toBe(true);
      expect(branches.map((v) => JSON.parse([...v][0]!))).toEqual(values);
    };
    outer('approval_view', 'format_version', [1, 2]);
    outer('inbox_view', 'source_kind', ['host_workflow_engine', 'orchestrator_advisory']);
    outer('inbox_row', 'source_kind', ['host_workflow_engine', 'orchestrator_advisory']);
    outer('inbox_view_host', 'gate_kind', ['decision', 'code_review']);
    outer('inbox_row_host', 'gate_kind', ['decision', 'code_review']);
    outer('inbox_get_code_review', 'pin_state', ['normal', 'anomaly', 'closed']);
    outer('inbox_row_code_review', 'pin_state', ['normal', 'anomaly', 'closed']);
    outer('approval_view_v2', 'kind', ['workflow_run_lease', 'workflow_resume_batch', 'sandbox_launch_plan', 'paid_fallback_grant', 'calibration_replay_grant', 'config_propose_revision', 'input_lease']);
    const badges = (qdefs['thread_entry']!.oneOf as Json[]).map((b) => leavesOf(b, 'queries.schema.json').map(({ leaf }) => constTags(leaf)['provenance_anomaly']));
    for (const b of badges) expect(b.sort()).toEqual([false, true]);
    outer('thread_entry', 'badge', badges.map((_, i) => leavesOf((qdefs['thread_entry']!.oneOf as Json[])[i], 'queries.schema.json')[0]!.leaf.properties.badge.const));
  });

  // The flat reference: every nested union rewritten as one flat oneOf over its leaves. A nested union must give the same verdict.
  const absolutize = (x: Json, from: string): Json => {
    if (Array.isArray(x)) return x.map((v) => absolutize(v, from));
    if (x === null || typeof x !== 'object') return x;
    return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, k === '$ref' && (v as string).startsWith('#') ? `${from}${v as string}` : absolutize(v, from)]));
  };
  const flatBranches = (b: Json, from: string): Json[] => {
    if (b.$ref) {
      const [file, frag] = (b.$ref as string).split('#') as [string, string];
      const f = file === '' ? from : file;
      const n = frag.replace('/$defs/', '');
      const t = files[f]!.$defs[n];
      if (t.oneOf && !n.endsWith('_w')) return (t.oneOf as Json[]).flatMap((x) => flatBranches(x, f));
      return [{ $ref: `${f}#${frag}` }];
    }
    if (b.oneOf) return (b.oneOf as Json[]).flatMap((x) => flatBranches(x, from));
    return [absolutize(b, from)];
  };
  const flatFilesExpanded = (): Record<string, Json> => {
    const out: Record<string, Json> = {};
    for (const f of ALL) {
      const copy: Json = structuredClone(files[f]);
      for (const [name, d] of Object.entries(copy.$defs as Record<string, Json>))
        if (d.oneOf && !name.endsWith('_w')) d.oneOf = (files[f]!.$defs[name].oneOf as Json[]).flatMap((x) => flatBranches(x, f));
      out[f] = copy;
    }
    return out;
  };
  it('flattens to the same leaves: the flat form of each union lists exactly the leaves of the nested one', () => {
    const ff = flatFilesExpanded();
    for (const { file, name, node } of unions()) {
      const nestedLeaves = leavesOf(node, file).length;
      expect(ff[file].$defs[name].oneOf.length, `${file} ${name}`).toBe(nestedLeaves);
    }
  });
  it('gives the same verdict as the flat form on every fixture frame and every dispatched schema', () => {
    const flat = new Ajv2020({ strict: true });
    for (const k of ANNOTATIONS) flat.addKeyword({ keyword: k, metaSchema: index.annotations[k].value });
    const ff = flatFilesExpanded();
    for (const f of ALL) flat.addSchema(ff[f]);
    const nested = ajv;
    const refs = [...Object.values(index.dispatch.requests), ...Object.values(index.dispatch.responses), ...Object.values(index.dispatch.events), index.dispatch.errors] as string[];
    const frames: unknown[] = [];
    const collect = (x: unknown): void => {
      if (Array.isArray(x)) x.forEach(collect);
      else if (x !== null && typeof x === 'object') {
        const o = x as Json;
        if (['request', 'response', 'event'].includes(o.kind) && o.contract === 'oc.dashboard@1') frames.push(o);
        Object.values(o).forEach(collect);
      }
    };
    for (const rel of listJsonFiles()) collect(readFixture(rel));
    expect(frames.length).toBeGreaterThan(500);
    let agree = 0;
    let valid = 0;
    for (const fr of frames)
      for (const ref of refs) {
        const a = nested.getSchema(`${BASE}${ref}`)!(fr) as boolean;
        const b = flat.getSchema(`${BASE}${ref}`)!(fr) as boolean;
        expect(a, `${JSON.stringify(fr).slice(0, 80)} vs ${ref}`).toBe(b);
        agree += 1;
        if (a) valid += 1;
      }
    expect(agree).toBe(frames.length * refs.length);
    expect(valid).toBeGreaterThan(400); // the proof is not vacuous: most frames are valid under their own schema
  });
  it('gives the same verdict as the flat form on 4,096 generated thread_entry combinations', () => {
    const flat = new Ajv2020({ strict: true });
    for (const k of ANNOTATIONS) flat.addKeyword({ keyword: k, metaSchema: index.annotations[k].value });
    const ff = flatFilesExpanded();
    for (const f of ALL) flat.addSchema(ff[f]);
    const a = ajv.getSchema(`${BASE}queries.schema.json#/$defs/thread_entry`)!;
    const b = flat.getSchema(`${BASE}queries.schema.json#/$defs/thread_entry`)!;
    let n = 0;
    let ok = 0;
    for (const badge of qdefs['badge']!.enum as string[])
      for (const shape of ['message', 'tool'])
        for (const source of ['builtin', 'operator', 'orchestrator', 'sandbox'])
          for (const untrusted of [true, false])
            for (const anomaly of [true, false])
              for (const reason of [undefined, 'unverified_badge', 'badge_mismatch', 'malformed_metadata'])
                for (const collapsed of [true, undefined])
                  for (const sender of [true, undefined]) {
                    const e: Json = { msg_id: 'm1', seq: 1, badge, authority_rank: 1, provenance_anomaly: anomaly, untrusted_content: untrusted, time: T };
                    if (shape === 'message') Object.assign(e, { msg_kind: 'prompt', body: A('x', source) });
                    else Object.assign(e, { tool: A('t', source), summary: A('s', source) });
                    if (reason) e.anomaly_reason = reason;
                    if (collapsed) e.collapsed = true;
                    if (sender) e.sender = 'gpu-box';
                    const va = a(e) as boolean;
                    expect(va, JSON.stringify(e)).toBe(b(e) as boolean);
                    n += 1;
                    if (va) ok += 1;
                  }
    expect(n).toBe(4096);
    expect(ok).toBeGreaterThan(100);
    expect(ok).toBeLessThan(n);
  });
});

describe('design vocabularies the fixtures need (schema-gaps)', () => {
  const en = (n: string): string[] => qdefs[n]!.enum;
  it('uses the Wave 1 effect codes of 3.4 (a): eight, terminal_cancel included', () => {
    expect(en('effect_code')).toEqual(['acquire_lane_lease', 'post_human_gate', 'run_safe_verify', 'spawn_lane', 'terminal_complete', 'terminal_fail', 'terminal_reject', 'terminal_cancel', 'read_metrics', 'update_health_projection', 'post_advisory_inbox']);
    expect(qdefs['effect_code']!['x-oc-authority']).toBe(true);
  });
  it('holds revoked as a run status but not needs_reconcile, which is a pause reason (prd_n1 line 241)', () => {
    expect(en('run_status')).toContain('revoked');
    expect(en('run_status')).not.toContain('needs_reconcile');
    expect(en('held_reason')).toContain('needs_reconcile');
    expect(qdefs['run_status']!['x-oc-authority']).toBe(true);
  });
  it('has human_gate_async among the inbox kinds, the kind of every host gate item', () => {
    expect(en('inbox_kind')).toContain('human_gate_async');
    expect(en('advisory_kind')).not.toContain('human_gate_async');
    expect(check('queries', 'inbox_get_decision', { ...inboxDecision(), kind: 'human_gate_async' })).toBe(true);
    expect(check('queries', 'inbox_get_advisory', { ...advisory(), kind: 'human_gate_async' })).toBe(false);
    expect(qdefs['inbox_kind']!['x-oc-authority']).toBe(true);
  });
  it('uses the locked design values for severity and sandbox status', () => {
    expect(en('severity')).toEqual(['normal', 'high']);
    expect(en('sandbox_status')).toEqual(['running', 'stalled', 'reconnecting', 'idle', 'offline', 'error', 'revoked', 'exited']);
    expect(qdefs['sandbox_status']!['x-oc-authority']).toBe(true);
  });
  it('projects a revoked sandbox when workspace.tree is asked include_revoked (1.2 line 188)', () => {
    expect(check('queries', 'params_workspace_tree', { include_revoked: true, include_historical: true })).toBe(true);
    const tree = clone(VALID['queries/res_workspace_tree']);
    for (const st of ['revoked', 'exited', 'stalled', 'reconnecting', 'idle', 'offline', 'error']) {
      tree.data.projects[0].sandboxes[0].status = st;
      expect(isValid('queries/res_workspace_tree', tree), st).toBe(true);
    }
    tree.data.projects[0].sandboxes[0].status = 'revoked';
    tree.data.projects[0].sandboxes[1] = { ...clone(tree.data.projects[0].sandboxes[0]), id: 'sb-2', addr: 'old-box', status: 'exited' };
    expect(isValid('queries/res_workspace_tree', tree)).toBe(true);
    tree.data.projects[0].sandboxes[0].status = 'retired';
    expect(isValid('queries/res_workspace_tree', tree)).toBe(false);
  });
  it('ties badge, body source, untrusted_content, provenance_anomaly and anomaly_reason together (4.1 line 2472; P2-2)', () => {
    const e = (badge: string, source: string, untrusted: boolean, anomaly: boolean, reason?: string) => {
      const { anomaly_reason: _r, ...base } = entry() as Json;
      return { ...base, badge, body: A('x', source), untrusted_content: untrusted, provenance_anomaly: anomaly, ...(reason ? { anomaly_reason: reason } : {}) };
    };
    const ok = (x: Json) => check('queries', 'thread_entry', x);
    // verified: the badge's own source, trusted, no anomaly
    expect(ok(e('operator', 'operator', false, false))).toBe(true);
    expect(ok(e('orchestrator', 'orchestrator', false, false))).toBe(true);
    // unverified: sandbox body, untrusted, anomaly with a reason
    expect(ok(e('operator', 'sandbox', true, true, 'unverified_badge'))).toBe(true);
    expect(ok(e('orchestrator', 'sandbox', true, true, 'badge_mismatch'))).toBe(true);
    // the five cases of the review: sandbox text under a verified badge marked trusted, and the mismatched anomaly pairs
    expect(ok(e('operator', 'sandbox', false, false)), 'operator, sandbox body, trusted').toBe(false);
    expect(ok(e('orchestrator', 'sandbox', false, false)), 'orchestrator, sandbox body, trusted').toBe(false);
    expect(ok(e('agent', 'sandbox', false, false)), 'agent, trusted').toBe(false);
    expect(ok(e('operator', 'sandbox', true, true)), 'anomaly without a reason').toBe(false);
    expect(ok(e('operator', 'operator', false, false, 'unverified_badge')), 'reason without an anomaly').toBe(false);
    // cross-source and half-set combinations
    expect(ok(e('operator', 'orchestrator', false, false))).toBe(false);
    expect(ok(e('orchestrator', 'operator', false, false))).toBe(false);
    expect(ok(e('operator', 'operator', true, false))).toBe(false);
    expect(ok(e('operator', 'operator', false, true, 'unverified_badge'))).toBe(false);
    expect(ok(e('operator', 'sandbox', true, false))).toBe(false);
    expect(ok(e('operator', 'sandbox', false, true, 'unverified_badge'))).toBe(false);
    expect(ok(e('operator', 'builtin', false, false))).toBe(false);
    // sandbox badges: always untrusted, with or without an anomaly
    for (const b of ['agent', 'tui_input', 'sandbox_local_unverified', 'peer']) {
      expect(ok(e(b, 'sandbox', true, false)), b).toBe(true);
      expect(ok(e(b, 'sandbox', true, true, 'malformed_metadata')), b).toBe(true);
      expect(ok(e(b, 'sandbox', false, false)), `${b} trusted`).toBe(false);
      expect(ok(e(b, 'sandbox', false, true, 'malformed_metadata')), `${b} trusted anomaly`).toBe(false);
      expect(ok(e(b, 'operator', true, false)), `${b} operator body`).toBe(false);
      expect(ok(e(b, 'orchestrator', true, false)), `${b} orchestrator body`).toBe(false);
      expect(ok(e(b, 'sandbox', true, true)), `${b} anomaly without reason`).toBe(false);
      expect(ok(e(b, 'sandbox', true, false, 'malformed_metadata')), `${b} reason without anomaly`).toBe(false);
    }
    // workflow badge: pending its gap, operator or orchestrator when trusted, sandbox when not
    expect(ok(e('workflow', 'operator', false, false))).toBe(true);
    expect(ok(e('workflow', 'orchestrator', false, false))).toBe(true);
    expect(ok(e('workflow', 'sandbox', true, true, 'unverified_badge'))).toBe(true);
    expect(ok(e('workflow', 'sandbox', false, false))).toBe(false);
    expect(ok(e('workflow', 'builtin', false, false))).toBe(false);
    // the union carries badge and provenance_anomaly as required consts on every leaf
    for (const { leaf: l } of leavesOf({ $ref: '#/$defs/thread_entry' }, 'queries.schema.json')) {
      expect(l.required).toEqual(expect.arrayContaining(['badge', 'provenance_anomaly', 'untrusted_content']));
      expect('const' in l.properties.badge && 'const' in l.properties.provenance_anomaly).toBe(true);
      expect(l.required.includes('anomaly_reason')).toBe(l.properties.provenance_anomaly.const === true);
      expect('anomaly_reason' in l.properties).toBe(l.properties.provenance_anomaly.const === true);
    }
    expect(new Set(leavesOf({ $ref: '#/$defs/thread_entry' }, 'queries.schema.json').map(({ leaf: l }) => l.properties.badge.const))).toEqual(new Set(en('badge')));
  });
  it('makes a tool call untrusted content: const true, with the same anomaly pairing', () => {
    expect(check('queries', 'thread_entry', toolEntry())).toBe(true);
    expect(check('queries', 'thread_entry', { ...toolEntry(), untrusted_content: false })).toBe(false);
    expect(check('queries', 'thread_entry', { ...toolEntry(), provenance_anomaly: true })).toBe(false);
    expect(check('queries', 'thread_entry', { ...toolEntry(), provenance_anomaly: true, anomaly_reason: 'malformed_metadata' })).toBe(true);
    expect(check('queries', 'thread_entry', { ...toolEntry(), anomaly_reason: 'malformed_metadata' })).toBe(false);
  });
  it('closes the actions of a code_review normal leaf to the three fixed pairs with a null label (P2-3)', () => {
    const acts = (a: Json[]) => check('queries', 'inbox_view', { ...inboxNormal(), actions: a });
    const A3 = [action('approve', 'mark_reviewed'), action('request_changes', 'request_changes'), action('reject', 'reject')];
    expect(acts(A3)).toBe(true);
    expect(acts([action('request_changes', 'request_changes'), action('reject', 'reject')])).toBe(true); // content_too_large: no approving action
    expect(acts([])).toBe(true);
    expect(acts([{ ...A3[0], label: A('Reject', 'sandbox') }]), 'sandbox label on approve').toBe(false);
    expect(acts([{ ...A3[2], label: A('x', 'builtin') }]), 'authored label on reject').toBe(false);
    expect(acts([{ action_id: 'approve', kind: 'choose_option', ordinal: 1, label: null }]), 'approve id on choose_option').toBe(false);
    expect(acts([action('approve', 'reject')]), 'approve id on reject').toBe(false);
    expect(acts([action('reject', 'mark_reviewed')]), 'reject id on mark_reviewed').toBe(false);
    expect(acts([action('go', 'mark_reviewed')]), 'other id').toBe(false);
    for (const k of ['hold', 'snooze', 'navigate', 'dismiss', 'choose_option']) expect(acts([action(k, k)]), k).toBe(false);
    expect(acts([...A3, action('reject', 'reject')]), 'four actions').toBe(false);
    expect(acts([{ ...A3[0], minutes: 5 }])).toBe(false);
    // the decision gate keeps the general union
    expect(check('queries', 'inbox_view', { ...inboxDecision(), actions: [action('approve', 'mark_reviewed', A('Go', 'sandbox')), { action_id: 'o1', kind: 'choose_option', ordinal: 1, label: A('Light', 'orchestrator') }] })).toBe(true);
    // the anomaly leaf keeps its one reject
    expect(check('queries', 'inbox_view', { ...inboxAnomaly(), actions: [action('reject', 'reject')] })).toBe(true);
    expect(JSON.stringify(qdefs['action']!.$comment)).toContain('distinct within a leaf');
    expect(JSON.stringify(qdefs['code_review_action']!.$comment)).toContain('distinct within a leaf');
  });
  it('makes evidence_artifact optional on a normal leaf: absent unless the evidence is spooled (1.3 lines 681-683)', () => {
    const n = inboxNormal() as Json;
    delete n.evidence_artifact;
    expect(check('queries', 'inbox_view', n)).toBe(true);
    expect(check('queries', 'inbox_view', { ...n, evidence_artifact: { blob_sha256: H64 } })).toBe(false);
    // The binding fields stay required (DP-10: no optional fields).
    for (const k of ['expected_repo_id', 'expected_base_commit_sha', 'expected_commit_sha', 'expected_tree_oid', 'expected_artifact_digest', 'review_pin_v2_sha256', 'expected_lane_seq', 'item_revision', 'content_digest']) {
      const m = inboxNormal() as Json;
      delete m[k];
      expect(check('queries', 'inbox_view', m), k).toBe(false);
    }
    expect(qdefs['inbox_get_code_review_normal']!.required).not.toContain('evidence_artifact');
  });
  it('lets the main thread have no title and a tool call have a tool, a summary and collapsed but no body', () => {
    const node = { thread_id: 'main', kind: 'main', unread: 0 };
    expect(check('queries', 'thread_node', node)).toBe(true);
    expect(check('queries', 'thread_node', { ...node, title: A('t', 'sandbox') })).toBe(true);
    expect(check('queries', 'thread_node', { ...node, title: 'bare' })).toBe(false);
    const t = toolEntry();
    expect(check('queries', 'thread_entry', t)).toBe(true);
    expect(check('queries', 'thread_entry', { ...t, body: A('x', 'sandbox') })).toBe(false);
    expect(check('queries', 'thread_entry', { ...t, msg_kind: 'prompt' })).toBe(false);
    const { tool: _t, ...noTool } = t;
    expect(check('queries', 'thread_entry', noTool)).toBe(false);
    expect(check('queries', 'thread_entry', { ...t, tool: A('x', 'operator') })).toBe(false);
    expect(check('queries', 'thread_entry', { ...t, tool: 'edit_file' })).toBe(false);
    const { collapsed: _c, ...noCollapsed } = t;
    expect(check('queries', 'thread_entry', noCollapsed)).toBe(true);
    // A message badge keeps msg_kind and body, and refuses tool fields.
    const m = entry();
    expect(check('queries', 'thread_entry', m)).toBe(true);
    expect(check('queries', 'thread_entry', { ...m, tool: A('x', 'sandbox') })).toBe(false);
    const { body: _b, ...noBody } = m;
    expect(check('queries', 'thread_entry', noBody)).toBe(false);
    expect(check('queries', 'thread_entry', { ...m, badge: 'tool_call' })).toBe(false);
    expect(check('queries', 'thread_entry', { ...m, collapsed: false })).toBe(true);
    const kinds = leavesOf({ $ref: '#/$defs/thread_entry' }, 'queries.schema.json').map(({ leaf: l }) => l.properties.badge.const);
    expect([...new Set(kinds)].sort()).toEqual([...en('badge')].sort());
  });
  it('types scope keys capabilities and model, and gives the paid grant a security_delta', () => {
    const scope = (x: Json) => check('queries', 'approval_view', { ...VALID['queries/approval_sandbox_launch_plan'], scope: x });
    expect(scope({ capabilities: ['cap:postgres', 'cap:browser.chromium@1.0'], model: { alias: 'claude-fable', variant: 'medium' } })).toBe(true);
    expect(scope({ capabilities: Array(9).fill('cap:x') })).toBe(false);
    expect(scope({ model: 'claude-fable' })).toBe(false);
    expect(scope({ model: { alias: 'a' } })).toBe(false);
    expect(scope({ cap: 1 })).toBe(false);
    const paid = clone(VALID['queries/approval_paid_fallback_grant']);
    expect(check('queries', 'approval_view', paid)).toBe(true);
    delete paid.kind_body.security_delta;
    expect(check('queries', 'approval_view', paid)).toBe(false);
    const paidBad = clone(VALID['queries/approval_paid_fallback_grant']);
    paidBad.kind_body.security_delta = [{ code: 'weird' }];
    expect(check('queries', 'approval_view', paidBad)).toBe(false);
  });
});

describe('authority flags and source subsets (4.1)', () => {
  const enums = (): [string, string, Json][] => {
    const out: [string, string, Json][] = [];
    for (const f of ALL) for (const [n, d] of Object.entries(files[f].$defs as Record<string, Json>)) if (d.type === 'string' && d.enum) out.push([f, n, d]);
    return out;
  };
  it('flags every authority vocabulary of lines 2403-2405 and the invalidate topic as x-oc-authority true (P2-3)', () => {
    const must = ['trigger_code', 'stage_kind', 'thread_kind', 'msg_kind', 'grant_kind', 'host_kind', 'config_kind', 'surface_kind', 'link_kind', 'effect_code', 'topic',
      'action_kind', 'gate_kind', 'inbox_kind', 'approval_kind', 'approval_status', 'badge', 'source', 'owner_kind', 'role', 'autonomy', 'run_status', 'lane_state', 'lease_state', 'route_kind',
      'inbox_status', 'inbox_closed_status', 'anomaly_reason', 'held_reason', 'security_delta_code', 'health_code', 'advisory_action_kind', 'chip_kind_default', 'chip_kind_overlay',
      'sandbox_status', 'error_code', 'withheld_reason', 'stream_reset_reason', 'session_retired_reason'];
    const byName = new Map(enums().map(([, n, d]) => [n, d]));
    for (const n of must) expect(byName.get(n)?.['x-oc-authority'], n).toBe(true);
    // Any *_kind enum and any *_code enum is an authority enum unless it is on this short, reasoned list.
    const NOT_AUTHORITY = new Set(['start_field', 'start_reason', 'window', 'workflow_mode', 'media_type', 'sample_scope', 'change_op', 'credential_mode', 'disclosure_policy', 'severity', 'ribbon_level', 'event_code',
      'outcome_code', 'limit_code', 'orch_summary_code', 'host_state', 'anomaly_reason_thread', 'chip_owner', 'mailbox_status', 'edge_state', 'grant_state', 'orch_status', 'approval_operation', 'approval_channel',
      'approval_capability', 'stage_kind_unused']);
    for (const [, n, d] of enums())
      if (/(_kind|_code)$|^topic$/.test(n) && !NOT_AUTHORITY.has(n)) expect(d['x-oc-authority'], `${n} is a kind or code enum`).toBe(true);
  });
  it('matches the oc_controller State vocabulary for approval_status and the commands subset (conflict check)', () => {
    const states = ['pending', 'approved', 'eligible_retry', 'rejected', 'stale', 'expired', 'succeeded', 'failed', 'uncertain'];
    expect(qdefs['approval_status']!.enum).toEqual(states);
    const decide = files['commands.schema.json'].$defs.approval_decide_status.enum as string[];
    for (const s of decide) expect(states).toContain(s);
  });
  it('gives each Authored position the source subset of the 4.1 field table (P2-8)', () => {
    const letters = (ref: string): string => {
      const m = /#\/\$defs\/authored_[a-z_]+?_([bors]+)(?:_md)?(?:_w|_n)?$/.exec(ref);
      return m![1]!;
    };
    const table: [string, string, string][] = [
      ['step_line', 'detail', 'brs'], ['quota_row', 'label', 'o'], ['project', 'label', 'or'], ['sandbox_summary', 'branch', 's'], ['thread_node', 'title', 'ors'],
      ['mailbox_row', 'body', 'ors'], ['workflow_summary', 'name', 'bor'], ['stage', 'name', 'bor'], ['stage', 'authored_key', 'bor'], ['stage', 'guard', 'bor'],
      ['approval_head_sandbox_launch_plan', 'intent', 'ors'], ['inbox_get_decision', 'title', 'bors'], ['inbox_get_decision', 'summary_md', 'bors'], ['inbox_get_advisory', 'title', 'r'],
      ['inbox_get_advisory', 'summary_md', 'r'], ['inbox_row_advisory', 'title', 'r']];
    for (const [def, prop, want] of table) expect(letters((qdefs[def]!.properties ? qdefs[def]! : qdefs[def]!.oneOf[0]).properties[prop].$ref), `${def}.${prop}`).toBe(want);
    const lease = qdefs['approval_workflow_run_lease']!.properties.kind_body.properties.inputs.properties;
    expect(letters(lease.task_title.$ref)).toBe('or');
    expect(letters(lease.task_brief_md.$ref)).toBe('or');
    // every authored def lists its sources in the fixed order b o r s
    for (const [n, d] of Object.entries(files['common.schema.json'].$defs as Record<string, Json>)) {
      if (!/^authored_/.test(n) || n.endsWith('_w')) continue;
      const m = /_([bors]+)(?:_md)?(?:_n)?$/.exec(n)!;
      const names: Record<string, string> = { b: 'builtin', o: 'operator', r: 'orchestrator', s: 'sandbox' };
      expect(d.properties.source.enum, n).toEqual([...m[1]!].map((c) => names[c]));
    }
  });
  it('names no secret or value, and no actor, role, principal, owner, channel or source, on a command (L6)', () => {
    const FORBIDDEN = new Set(['actor', 'role', 'principal', 'owner', 'channel', 'source', 'secret', 'value']);
    let seen = 0;
    eachNode(files['commands.schema.json'], (n) => {
      for (const k of Object.keys(n.properties ?? {})) { seen++; expect(FORBIDDEN.has(k), `commands property ${k}`).toBe(false); }
    });
    expect(seen).toBeGreaterThan(40);
    // the guard bites: a read-side file does use some of these names, so it is the commands file that is held to it
    const readSide = JSON.stringify(files['queries.schema.json']);
    expect(readSide).toContain('"role"');
  });
});

// Offline controller captures from 6000f886. Reconstruct the body in the opposite direction
// from the capture script so an omitted, invented or renamed field cannot pass unnoticed.
const captures: Record<string, Json> = JSON.parse(readFileSync(new URL('./approval-captures.json', import.meta.url), 'utf8'));
function restoreTargets(scope: Json, original: Json) {
  expect(scope.bound_targets).toEqual(projectApprovalTargets(original.bound_targets));
  return { ...scope, bound_targets: scope.bound_targets.map((t: Json) => t.kind === 'remote' ? t.worker + ' / ' + t.instance : t.instance) };
}
function restoreLease(body: Json, source: Json) {
  const { inputs, target_scope, max_nudges, max_nudges_per_target_per_hour, max_decisions_spend_microusd,
    max_blind_check_spend_microusd, lease_expires_at_ms, ...rest } = body;
  return { ...rest, inputs: { ...inputs, task_title: inputs.task_title.text, task_brief_md: inputs.task_brief_md.text },
    target_scope: restoreTargets(target_scope, source.target_scope), expires_at_ms: lease_expires_at_ms,
    nudge_caps: { max_total: max_nudges, ...(max_nudges_per_target_per_hour === undefined ? {} : { max_per_target_per_hour: max_nudges_per_target_per_hour }) },
    decisions_caps: { max_spend_microusd: max_decisions_spend_microusd }, blind_check_caps: { max_spend_microusd: max_blind_check_spend_microusd } };
}
function restoreResume(body: Json, source: Json) {
  const { runs, held_apart, ...rest } = body;
  const unpack = (rows: Json[]) => Object.fromEntries(rows.map(({ code, value }) => [code, value]));
  const eligible_entries = runs.map((entry: Json, i: number) => {
    const { remaining_limits, usage, grant_generation, owner_role, target_scope, ...fields } = entry;
    const raw = source.eligible_entries[i];
    const text = raw.remaining_limits_json;
    const parsed = parseFrame(new TextEncoder().encode(text), index.limits.response_bytes);
    expect(parsed).toEqual({ ok: true, value: { remaining: unpack(remaining_limits), usage: unpack(usage) } });
    return { ...fields, remaining_limits_json: text, target_scope: restoreTargets(target_scope, raw.target_scope),
      started_by_role: owner_role, reserved_grant_generation: grant_generation };
  });
  return { ...rest, eligible_entries, excluded_runs_with_reasons: held_apart };
}
function restoreReplay(body: Json) {
  const { max_calls, max_spend_microusd, grant_expires_at_ms, display_summary, rubric, choices, decision_type, healthy_choice,
    framing_template_id, max_output_tokens, canary_enabled, ...rest } = body;
  return { ...rest, max_replay_calls: max_calls, max_replay_spend_microusd: max_spend_microusd, expires_at_ms: grant_expires_at_ms,
    display_summary: display_summary.text, outbound_rubric_params: { rubric: rubric.text, decision_type, healthy_choice, framing_template_id,
      max_output_tokens, canary_enabled, choices: choices.map((c: Json) => c.choice),
      choice_class: Object.fromEntries(choices.map((c: Json) => [c.choice, c.choice_class])) } };
}
describe('controller proposal captures', () => {
  for (const name of ['lease', 'resume', 'synthetic', 'live']) {
    it(name + ' reproduces the original controller payload and body', () => {
      const { detail, preview, source } = captures[name];
      const { kind_body, digest, status, scope, requester_role, operation, capability, controller_operation, controller_capability, ...payload } = detail;
      expect(source.status.request_id).toBe(payload.request_id);
      expect(source.status.target).toBe(payload.pin.target);
      expect(payload.request_id).toMatch(/^[0-9a-f]{64}$/);
      expect(status).toBe(source.status.state);
      expect(digest).toBe(source.digest);
      expect(requester_role).toBe(source.body.owner_role ?? 'operator');
      expect({ ...payload, operation: controller_operation, capability: controller_capability, scope: scope.controller_scope }).toEqual(source.payload);
      const restored = name === 'lease' ? restoreLease(kind_body, source.body) :
        name === 'resume' ? restoreResume(kind_body, source.body) : restoreReplay(kind_body);
      expect(restored).toEqual(source.body);
      expect(approvalPreviewMatches(preview, detail)).toBe(true);
      expect(approvalUnsupportedReason(detail)).toBe(name === 'live' ? 'unsupported_live_replay' : null);
      for (const [def, data] of [['approval_view', detail], ['approval_head', preview]] as const) {
        expect(check('queries', def, data)).toBe(true);
        expect(checkSemanticAfterSchema('queries.schema.json#/$defs/' + def, data)).toEqual({ ok: true });
        expect(check('queries', def, { ...data, pin: { ...data.pin, revision: 3 } })).toBe(false);
        const wrong = { ...data, scope: { ...data.scope, controller_scope: 'workflow_run_lease:other' } };
        expect(checkSemanticAfterSchema('queries.schema.json#/$defs/' + def, wrong).ok).toBe(false);
      }
      for (const key of ['request_id', 'requester_role', 'operator_session', 'operation', 'capability']) {
        expect(approvalPreviewMatches({ ...preview, [key]: 'other' }, detail)).toBe(false);
      }
      expect(operation).toBe(preview.operation);
      expect(capability).toBe(preview.capability);
      expect(approvalPreviewMatches({ ...preview, pin: { ...preview.pin, revision: H64 } }, detail)).toBe(false);
    });
  }
});

// Start from a valid projection. Each negative must still pass the schema, then fail at the named semantic check alone.
describe('isolated approval guards', () => {
  const read = (value: Json, def = 'approval_view') => {
    expect(check('queries', def, value)).toBe(true);
    return checkSemanticAfterSchema('queries.schema.json#/$defs/' + def, value);
  };
  const detail = (name: string) => {
    const value = clone(captures[name].detail);
    expect(read(value)).toEqual({ ok: true });
    return value;
  };
  const reject = (value: Json, path: string, def = 'approval_view') => {
    expect(read(value, def)).toEqual({ ok: false, rule: 'semantic.approval', path, code: 'FRAME_INVALID' });
  };

  it('rejects a second decisions amount even with all six required names present', () => {
    const d = detail('resume');
    const limits = d.kind_body.runs[0].remaining_limits;
    const code = 'max_decisions_spend_microusd';
    expect(limits).toHaveLength(6);
    limits.find((row: Json) => row.code === code).value = 5;
    expect(read(d)).toEqual({ ok: true });
    expect(approvalUnsupportedReason(d)).toBe('unsupported_lease_spend');
    limits.push({ code, value: 0 });
    reject(d, '/kind_body/runs/0/remaining_limits');
  });
  it('rejects a missing required limit even with six distinct names', () => {
    const d = detail('resume');
    const limits = d.kind_body.runs[0].remaining_limits;
    limits.find((row: Json) => row.code === 'max_turns').code = 'max_nudges_per_target_per_hour';
    reject(d, '/kind_body/runs/0/remaining_limits');
  });
  it('rejects a repeated usage name', () => {
    const d = detail('resume');
    d.kind_body.runs[0].usage = [{ code: 'turns_used', value: 2 }, { code: 'turns_used', value: 0 }];
    reject(d, '/kind_body/runs/0/usage/1/code');
  });
  for (const name of ['resume', 'lease']) {
    it('rejects out-of-order signals on ' + name, () => {
      const d = detail(name);
      const run = name === 'resume' ? d.kind_body.runs[0] : d.kind_body;
      run.allowed_orchestrator_signals = ['wake_broker_fault', 'wake_lane_stalled'];
      expect(read(d)).toEqual({ ok: true });
      run.allowed_orchestrator_signals.reverse();
      reject(d, name === 'resume' ? '/kind_body/runs/0/allowed_orchestrator_signals' : '/kind_body/allowed_orchestrator_signals');
    });
  }
  it('rejects reversed sample ids with the original count', () => {
    const d = detail('synthetic');
    d.kind_body.authorized_sample_scope.sample_ids.reverse();
    reject(d, '/kind_body/authorized_sample_scope');
  });

  it('rejects an incorrect sample count with the original order', () => {
    const d = detail('synthetic');
    d.kind_body.max_replay_samples = 1;
    reject(d, '/kind_body/authorized_sample_scope');
  });

  const disclosures = [
    ['synthetic', 'sources', ['broker_error_body']],
    ['synthetic', 'allowed_routes', ['decisions:local-rules-v1']],
    ['synthetic', 'permitted_uses', ['replay']],
    ['synthetic', 'max_bytes', 1],
    ['live', 'sources', []],
    ['live', 'allowed_routes', ['decisions:other']],
    ['live', 'permitted_uses', ['live']],
    ['live', 'max_bytes', 0]
  ] as const;
  for (const [name, field, value] of disclosures) {
    it('rejects invalid ' + field + ' for ' + name + ' disclosure', () => {
      const d = detail(name);
      d.kind_body.excerpt_disclosure[field] = value;
      reject(d, '/kind_body/excerpt_disclosure');
    });
  }
  for (const field of ['sources', 'allowed_routes', 'permitted_uses']) {
    it('rejects unordered excerpt ' + field, () => {
      const d = detail('live');
      const disc = d.kind_body.excerpt_disclosure;
      disc.allowed_routes.push('decisions:other');
      expect(read(d)).toEqual({ ok: true });
      disc[field].reverse();
      reject(d, '/kind_body/excerpt_disclosure');
    });
  }

  it('rejects a duplicate non-healthy choice with its class unchanged', () => {
    const d = detail('synthetic');
    d.kind_body.choices.push(clone(d.kind_body.choices[1]));
    reject(d, '/kind_body/choices');
  });
  it('requires the healthy label to occur even when every listed choice has a non-healthy class', () => {
    const d = detail('synthetic');
    d.kind_body.choices[0] = { choice: 'unwell', choice_class: 'check' };
    reject(d, '/kind_body/choices');
  });
  it('requires the healthy choice to have class none', () => {
    const d = detail('synthetic');
    d.kind_body.choices[0].choice_class = 'check';
    reject(d, '/kind_body/choices');
  });
  it('forbids class none on any other choice', () => {
    const d = detail('synthetic');
    d.kind_body.choices[1].choice_class = 'none';
    reject(d, '/kind_body/choices');
  });

  it('rejects repeated launch capabilities', () => {
    const d = clone(VALID['queries/approval_sandbox_launch_plan']);
    expect(read(d)).toEqual({ ok: true });
    d.scope.capabilities.push(d.scope.capabilities[0]);
    reject(d, '/scope/capabilities');
  });
  it('rejects repeated run ids in a preview without the detail', () => {
    const row = clone(captures['resume'].preview);
    expect(read(row, 'approval_head')).toEqual({ ok: true });
    row.scope.run_ids.push(row.scope.run_ids[0]);
    reject(row, '/scope/run_ids', 'approval_head');
  });
});

describe('approval projections', () => {
  const valid = (def: string, value: Json) => check('queries', def, value);
  const card = (kind: string) => clone(VALID['queries/approval_' + kind]);
  const preview = (detail: Json) => {
    const row = clone(detail);
    delete row.format_version;
    delete row.kind_body;
    return row;
  };
  for (const kind of files['queries.schema.json'].$defs.approval_kind.enum as string[]) {
    it(kind + ' binds the same scope, pin and authority in the preview and detail', () => {
      const detail = card(kind);
      const row = preview(detail);
      expect(approvalPreviewMatches(row, detail)).toBe(true);
      const changed = clone(row);
      changed.scope[Object.keys(row.scope)[0]!] = null;
      expect(approvalPreviewMatches(changed, detail)).toBe(false);
      for (const [def, x] of [['approval_head', row], ['approval_view', detail]] as const) {
        expect(valid(def, x)).toBe(true);
        expect(checkSemanticAfterSchema('queries.schema.json#/$defs/' + def, x)).toEqual({ ok: true });
        for (const key of Object.keys(x.scope)) {
          const changed = clone(x);
          delete changed.scope[key];
          expect(valid(def, changed), key).toBe(false);
        }
        expect(valid(def, { ...x, scope: { ...x.scope, unused: 1 } })).toBe(false);
        expect(valid(def, { ...x, operation: x.operation === 'launch_sandbox' ? 'start_workflow' : 'launch_sandbox' })).toBe(false);
        expect(valid(def, { ...x, capability: x.capability === 'workflow_run' ? 'input_lease' : 'workflow_run' })).toBe(false);
        const revision = typeof x.pin.revision === 'string' ? 1 : H64;
        expect(valid(def, { ...x, pin: { ...x.pin, revision } })).toBe(false);
        if (typeof x.pin.revision === 'string') {
          for (const target of ['run-pl-01', x.request_id, 'crg_12345678']) {
            expect(valid(def, { ...x, pin: { ...x.pin, target } })).toBe(false);
          }
        }
      }
    });
  }
  it('keeps paid, launch and config fields disjoint and change operands exact', () => {
    const paid = card('paid_fallback_grant');
    const launch = card('sandbox_launch_plan');
    const cfg = card('config_propose_revision');
    for (const side of [paid.scope, paid.kind_body]) {
      for (const models of [[], Array(5).fill('a')]) {
        side.allowed_models = models;
        expect(valid('approval_view', paid)).toBe(false);
      }
      side.allowed_models = ['claude-fable'];
      side.max_concurrent = 0;
      expect(valid('approval_view', paid)).toBe(false);
      side.max_concurrent = 2;
    }
    for (const delta of paid.kind_body.security_delta) {
      launch.kind_body.security_delta = [delta];
      expect(valid('approval_view', launch)).toBe(false);
    }
    const path = cfg.kind_body.changes[0].path;
    for (const op of ['add', 'remove', 'replace']) {
      for (const before of [false, true]) for (const after of [false, true]) {
        cfg.kind_body.changes = [{ path, op, ...(before && { before: A('old') }), ...(after && { after: A('new') }) }];
        expect(valid('approval_view', cfg)).toBe(before === (op !== 'add') && after === (op !== 'remove'));
      }
    }
    for (const n of [0, 8, 9]) {
      cfg.kind_body.changes = Array(n).fill({ path, op: 'add', after: A('new') });
      expect(valid('approval_view', cfg)).toBe(n === 8);
    }
  });
  it('preserves the full card id in the controller scope and separates deadlines from it', () => {
    const d = card('workflow_resume_batch');
    const body = d.kind_body;
    for (const n of [128, 129]) {
      body.card_id = d.scope.card_id = 'wfbatch_' + 'x'.repeat(n - 8);
      d.scope.controller_scope = 'workflow_resume_batch:' + body.card_id;
      for (const [def, value] of [['approval_view', d], ['approval_head', preview(d)]] as const) {
        expect(valid(def, value)).toBe(n === 128);
        if (n === 128) expect(checkSemanticAfterSchema('queries.schema.json#/$defs/' + def, value)).toEqual({ ok: true });
      }
    }
    for (const key of ['card_expires_at_us', 'fresh_lease_expires_at_us']) {
      const x = card('workflow_resume_batch');
      const row = key === 'card_expires_at_us' ? x.kind_body : x.kind_body.runs[0];
      for (const bad of [0, -1, 0.5, Number.MAX_SAFE_INTEGER + 1]) {
        row[key] = bad;
        expect(valid('approval_view', x)).toBe(false);
      }
      row[key.replace('_us', '_ms')] = T;
      delete row[key];
      expect(valid('approval_view', x)).toBe(false);
    }
  });
  it('requires integer spend, complete resume terms and known effect, signal and reason codes', () => {
    for (const key of ['max_decisions_spend_microusd', 'max_blind_check_spend_microusd']) {
      const d = card('workflow_run_lease');
      for (const bad of [-1, 0.5, null, '0', Number.MAX_SAFE_INTEGER + 1]) {
        d.kind_body[key] = bad;
        expect(valid('approval_view', d)).toBe(false);
      }
      delete d.kind_body[key];
      expect(valid('approval_view', d)).toBe(false);
    }
    for (const key of ['reachable_effects', 'allowed_orchestrator_signals']) {
      const d = card('workflow_run_lease');
      d.kind_body[key] = ['unknown'];
      expect(valid('approval_view', d)).toBe(false);
    }
    const d = card('workflow_resume_batch');
    const body = d.kind_body;
    const limits = body.runs[0].remaining_limits;
    for (const row of [{ code: 'unknown', value: 0 }, { code: 'max_turns', value: -1 }]) {
      limits[0] = row;
      expect(valid('approval_view', d)).toBe(false);
    }
    limits[0] = { code: 'max_turns', value: 0 };
    expect(valid('approval_view', d)).toBe(true);
    for (const reasons of [[], ['unknown'], Array(9).fill('lease_expired')]) {
      body.held_apart[0].exclusion_reasons = reasons;
      expect(valid('approval_view', d)).toBe(false);
    }
  });
  it('uses the exact replay effort and decisions route on both surfaces', () => {
    const d = card('calibration_replay_grant');
    for (const effort of ['none', 'low', 'medium', 'high', 'max', 'auto', 'MAX', '']) {
      d.kind_body.approved_model_effort = d.scope.approved_model_effort = effort;
      const allowed = ['none', 'low', 'medium', 'high', 'max'].includes(effort);
      expect(valid('approval_view', d)).toBe(allowed);
      expect(valid('approval_head', preview(d))).toBe(allowed);
    }
    for (const route of ['decisions:', 'decisions:A', 'decisions:a b', 'decisions:' + 'a'.repeat(65)]) {
      expect(valid('decisions_route', route)).toBe(false);
    }
    for (const n of [0, 1, 200, 201]) {
      const x = card('calibration_replay_grant');
      x.kind_body.authorized_sample_scope.sample_ids = Array.from({ length: n }, (_, i) => 's' + String(i).padStart(3, '0'));
      x.kind_body.max_calls = x.kind_body.max_replay_samples = n;
      expect(valid('approval_view', x)).toBe(n === 1 || n === 200);
    }
  });
  it('retains every exclusion reason, all targets and full-length remote atoms under L9', () => {
    const d = card('workflow_resume_batch');
    const b = d.kind_body;
    const held = b.held_apart[0];
    held.exclusion_reasons = ['digest_mismatch', 'lease_expired'];
    for (const n of [0, 9, 16, 17]) {
      b.held_apart = Array.from({ length: n }, (_, i) => ({ ...held, run_id: 'excluded-' + i }));
      expect(valid('approval_view', d)).toBe(n <= 16);
    }
    b.held_apart.pop();
    const local = { kind: 'local', instance: 'build' };
    const remote = { kind: 'remote', worker: 'host', instance: 'build' };
    for (const target of [local, remote]) {
      expect(valid('workflow_target', target)).toBe(true);
      const changed = { ...target, kind: target.kind === 'local' ? 'remote' : 'local' };
      expect(valid('workflow_target', changed)).toBe(false);
    }
    const targets = Array.from({ length: 16 }, (_, i) => ({
      kind: 'remote', worker: 'w'.repeat(32), instance: String(i).padStart(24, 'i')
    }));
    b.runs = Array.from({ length: 16 }, (_, i) => ({ ...runEntry(), run_id: 'run-' + i,
      target_scope: { target_selector: 'bound_targets', allow_remote_workers: true, bound_targets: targets } }));
    d.scope.run_ids = b.runs.map((r: Json) => r.run_id);
    // Compact ASCII JSON. One 32-character worker and 24-character instance occupy 99 bytes with their tags.
    const targetBytes = worst({ $ref: '#/$defs/workflow_target' }, 'queries.schema.json');
    expect(targetBytes).toBe(43 + 32 + 24);
    expect(JSON.stringify(targets).length).toBe(16 * targetBytes + 15 + 2);
    expect(projectApprovalTargets(targets.map((t) => t.worker + ' / ' + t.instance))).toEqual(targets);
    expect(valid('approval_view', d)).toBe(true);
    expect(checkSemanticAfterSchema('queries.schema.json#/$defs/approval_view', d)).toEqual({ ok: true });
    expect(worst({ $ref: '#/$defs/approval_workflow_resume_batch' }, 'queries.schema.json')).toBeLessThanOrEqual(index.limits.bound_view_bytes);
    targets.push(targets[0]!);
    expect(valid('approval_view', d)).toBe(false);
    for (const n of [16, 17]) {
      const entry: Json = runEntry();
      entry.allowed_orchestrator_signals = Array(n).fill('wake_broker_fault');
      expect(valid('resume_run', entry)).toBe(n === 16);
    }
    for (const bad of [{ kind: 'remote', worker: 'x / y', instance: 'a' }, { kind: 'local', instance: 'a b' },
      { kind: 'local', worker: 'w', instance: 'a' }, { kind: 'remote', instance: 'a' }]) {
      expect(valid('workflow_target', bad)).toBe(false);
    }
  });
});

// ---- size budget (L9) -----------------------------------------------------------------------------
// One rule (2.2 lines 2503-2515 and 147, as the design's own 17,655-byte figure applies it):
//  - a string whose def is a single-class `pattern` costs 1 byte per character, because the schema itself admits only the class
//    members, and every member is written unescaped by json.dumps(ensure_ascii=False), JSON.stringify and serde_json;
//  - an OperatorInput text def (start_task_title, start_task_brief) costs 2 bytes per byte of its x-oc-max-bytes; the three
//    identifier defs (start_instance_name, start_repo_id, start_commit_sha) cost 1 byte per character, by name;
//  - every other string (Authored text, Addr, HostUrl) costs 6 bytes per code point.
const START_ID = new Set(['start_instance_name', 'start_repo_id', 'start_commit_sha']);
const START_TEXT = new Set(['start_task_title', 'start_task_brief']);
function worst(node: Json, from: string, name = ''): number {
  if (node.$ref) {
    const [file, frag] = (node.$ref as string).split('#') as [string, string];
    const f = file === '' ? from : file;
    const n = frag.replace('/$defs/', '');
    return worst(files[f]!.$defs[n], f, n);
  }
  if (node.oneOf) return Math.max(...node.oneOf.map((b: Json) => worst(b, from)));
  if ('const' in node) return JSON.stringify(node.const).length;
  if (node.enum) return Math.max(...node.enum.map((v: string) => JSON.stringify(v).length));
  const types = Array.isArray(node.type) ? node.type : [node.type];
  let n = types.includes('null') ? 4 : 0;
  if (types.includes('string')) {
    let bytes = 2 + node.maxLength * 6;
    if ('pattern' in node || START_ID.has(name)) bytes = 2 + node.maxLength;
    else if (START_TEXT.has(name)) bytes = 2 + 2 * node['x-oc-max-bytes'];
    n = Math.max(n, bytes);
  }
  if (types.includes('integer')) n = Math.max(n, String(node.maximum).length, String(node.minimum).length);
  if (types.includes('boolean')) n = Math.max(n, 5);
  // Compact separators: one comma between members, one colon per key.
  if (types.includes('array')) n = Math.max(n, node.maxItems === 0 ? 2 : 2 + node.maxItems * worst(node.items, from) + (node.maxItems - 1));
  if (types.includes('object')) {
    const props = Object.entries(node.properties ?? {});
    let o = 2 + Math.max(props.length - 1, 0);
    for (const [k, v] of props) o += k.length + 3 + worst(v as Json, from);
    n = Math.max(n, o);
  }
  return n;
}
const wire = (ref: string): number => worst({ $ref: ref }, '');
describe('size budget (L9, 1.1 limits)', () => {
  const CAP = index.limits;
  const refs = (m: 'requests' | 'responses' | 'events'): [string, string][] => Object.entries(index.dispatch[m] as Record<string, string>);
  it('keeps every request, response and event frame under its cap at the L9 rate', () => {
    for (const [op, ref] of refs('requests')) expect(wire(ref), op).toBeLessThanOrEqual(CAP.request_bytes);
    for (const [op, ref] of refs('responses')) expect(wire(ref), op).toBeLessThanOrEqual(CAP.response_bytes);
    for (const [ev, ref] of refs('events')) expect(wire(ref), ev).toBeLessThanOrEqual(CAP.event_bytes);
    expect(wire(index.dispatch.errors)).toBeLessThanOrEqual(CAP.response_bytes);
  });
  it('makes the command.workflow.start worst case exactly the 17,655 bytes of 1.1, with at least 2 KiB spare', () => {
    const w = wire(index.dispatch.requests['command.workflow.start']);
    expect(w).toBe(17655);
    expect(CAP.request_bytes - w).toBe(2825);
    expect(CAP.request_bytes - w).toBeGreaterThanOrEqual(2048);
  });
  it('keeps every bound view under 128 KiB unpaged', () => {
    let seen = 0;
    for (const [name, d] of Object.entries(qdefs)) {
      if (!('x-oc-must-display' in d)) continue;
      seen++;
      expect(worst({ $ref: `#/$defs/${name}` }, 'queries.schema.json', name), name).toBeLessThanOrEqual(CAP.bound_view_bytes);
    }
    expect(seen).toBe(13);
    // The margin of the two largest assumes compact JSON separators: a request to the host owners (json.dumps separators=(",", ":")).
    expect(CAP.bound_view_bytes - worst({ $ref: '#/$defs/inbox_get_code_review_normal' }, 'queries.schema.json')).toBe(6556);
    expect(CAP.bound_view_bytes - worst({ $ref: '#/$defs/inbox_get_decision' }, 'queries.schema.json')).toBe(2297);
  });
  it('prices only single-class pattern strings, and the named defs, below 6 bytes per code point', () => {
    expect(wire('common.schema.json#/$defs/start_instance_name')).toBe(2 + 63);
    expect(wire('common.schema.json#/$defs/start_task_title')).toBe(2 + 2 * 200);
    expect(wire('common.schema.json#/$defs/start_task_brief')).toBe(2 + 2 * 8192);
    expect(wire('common.schema.json#/$defs/HostId')).toBe(2 + 128);
    expect(wire('common.schema.json#/$defs/Addr')).toBe(2 + 64 * 6);
    expect(wire('common.schema.json#/$defs/HostUrl')).toBe(2 + 2048 * 6);
    expect(wire('common.schema.json#/$defs/Authored')).toBeGreaterThanOrEqual(2 + 4000 * 6);
    for (const f of ALL)
      eachNode(files[f], (n, path) => {
        if (n.type === 'string' && !('pattern' in n) && !('enum' in n) && !('const' in n) && f === 'common.schema.json') {
          const name = path.split('/').pop()!;
          const named = START_ID.has(name) || START_TEXT.has(name);
          const isText = path.endsWith('/text');
          const unclassed = ['inbox_resolve_note', 'Addr', 'HostUrl', 'start_instance_name', 'start_repo_id', 'start_commit_sha', 'start_task_title', 'start_task_brief'].includes(name);
          expect(named || isText || unclassed, `${path} is a bare string priced at 6 bytes per code point`).toBe(true);
        }
      });
  });
  it('has no `"`, `\\` or control character in any single-class pattern (what makes 1 byte per character sound)', () => {
    let seen = 0;
    for (const f of ALL)
      eachNode(files[f], (n, path) => {
        if (typeof n.pattern !== 'string') return;
        seen++;
        const m = /^\^\[(.+?)\]\{\d+(?:,\d+)?\}\$$/.exec(n.pattern);
        expect(m, `${f} ${path}: ${n.pattern}`).not.toBeNull();
        const cls = m![1]!;
        expect(cls.includes('"') || cls.includes('\\'), `${f} ${path}: escaped character in class ${cls}`).toBe(false);
        // eslint-disable-next-line no-control-regex
        expect(/[\u0000-\u001f\u007f]/.test(cls), `${f} ${path}`).toBe(false);
        expect(/^(?:A-Z|a-z|0-9|a-f|[_.:/@+])+-?$/.test(cls), `${f} ${path}: class ${cls}`).toBe(true);
      });
    expect(seen).toBeGreaterThan(10);
  });
  it('lists each self-chosen list bound', () => {
    const b = (def: string, prop: string) => qdefs[def]!.properties[prop].maxItems;
    expect(b('data_workspace_tree', 'projects')).toBe(3);
    expect(b('project', 'sandboxes')).toBe(6);
    expect(b('sandbox_summary', 'threads')).toBe(4);
    expect(b('data_approvals_list', 'approvals')).toBe(16);
    expect(b('paid_fallback_grant_scope', 'allowed_models')).toBe(4);
    expect(b('workflow_target_scope', 'bound_targets')).toBe(16);
    expect(b('resume_run', 'allowed_orchestrator_signals')).toBe(16);
    expect(qdefs['approval_workflow_resume_batch']!.properties.kind_body.properties.held_apart.maxItems).toBe(16);
    expect(qdefs['approval_sandbox_launch_plan']!.properties.kind_body.properties.security_delta.maxItems).toBe(4);
    expect(qdefs['inbox_get_advisory']!.properties.evidence.maxItems).toBe(4);
  });
});

// ---- index.json -----------------------------------------------------------------------------------
describe('index.json', () => {
  it('names the contract, dialect, limits and the annotation registry of 2.2', () => {
    expect(index.contract).toBe('oc.dashboard@1');
    expect(index.minor).toBe(0);
    expect(index.dialect).toBe('https://json-schema.org/draft/2020-12/schema');
    expect(index.limits).toEqual({ request_bytes: 20480, response_bytes: 262144, event_bytes: 65536, cursor_bytes: 512, bound_view_bytes: 131072, max_depth: 16, safe_integer_max: SAFE });
    expect(Object.keys(index.annotations)).toEqual(['x-oc-authority', 'x-oc-covered-not-shown', 'x-oc-deprecated', 'x-oc-digest-covers', 'x-oc-format', 'x-oc-max-bytes', 'x-oc-must-display', 'x-oc-topics']);
    for (const a of Object.values(index.annotations) as Json[]) expect(a.where.length).toBeGreaterThan(0);
    expect(index.annotations['x-oc-topics'].value.items.enum).toEqual(files['common.schema.json'].$defs.topic.enum);
  });
  it('uses only registered x-oc annotations in the files', () => {
    for (const f of ALL) {
      const text = readFileSync(new URL(`./schema/${f}`, import.meta.url), 'utf8');
      for (const m of text.matchAll(/"(x-oc-[a-z-]+)"/g)) expect(ANNOTATIONS, `${f}: ${m[1]}`).toContain(m[1]);
    }
  });
  it('dispatches every op and event kind to an existing def, commands included, and the error response', () => {
    const resolves = (ref: string) => {
      const [file, frag] = ref.split('#') as [string, string];
      expect(files[file]?.$defs[frag.replace('/$defs/', '')], ref).toBeDefined();
    };
    for (const m of ['requests', 'responses', 'events'] as const) {
      const keys = Object.keys(index.dispatch[m]);
      expect(keys).toEqual([...keys].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))));
      for (const ref of Object.values(index.dispatch[m]) as string[]) resolves(ref);
    }
    resolves(index.dispatch.errors);
    expect(index.dispatch.errors).toBe('envelope.schema.json#/$defs/error_response');
    expect(Object.keys(index.dispatch.events)).toEqual(['invalidate', 'session.expiring', 'session.retired', 'stream.heartbeat', 'stream.open', 'stream.reset', 'thread.entries']);
    for (const c of ['approval.decide', 'inbox.resolve', 'workflow.start']) {
      const k = c.replace('.', '_');
      expect(index.dispatch.requests[`command.${c}`]).toBe(`commands.schema.json#/$defs/command_${k}_request`);
      expect(index.dispatch.responses[`command.${c}`]).toBe(`commands.schema.json#/$defs/command_${k}_response`);
    }
    expect(Object.keys(index.dispatch.requests)).toHaveLength(20);
    expect(Object.keys(index.dispatch.responses)).toHaveLength(19);
    expect(index.dispatch.requests['events.subscribe']).toBe('events.schema.json#/$defs/req_events_subscribe');
    expect(index.dispatch.responses['events.subscribe']).toBeUndefined();
  });
  it('has a fixture instance for every query and event frame it dispatches', () => {
    const key = (ref: string) => { const [file, frag] = ref.split('#') as [string, string]; return `${file.replace('.schema.json', '')}/${frag.replace('/$defs/', '')}`; };
    for (const m of ['requests', 'responses', 'events'] as const)
      for (const ref of Object.values(index.dispatch[m]) as string[]) if (!ref.startsWith('commands.')) expect(VALID[key(ref)], ref).toBeDefined();
  });
  it('lists the files recorded in index.json with canonical hashes (the CLI regenerates them)', () => {
    const paths = (index.files as Json[]).map((e) => e.path);
    for (const f of ALL) expect(paths).toContain(f);
  });
});
