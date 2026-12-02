// Schema conformance of the whole fixture set (permanent; owned by the fixtures lane). Every response frame of every scenario,
// every command pair, every event and every negative fixture is dispatched by op through contract/schema/index.json and
// validated with Ajv 2020 in strict mode, a registry built from the files, no retriever (2.1, 2.3).
//
// A frame that follows the design where the schema cannot hold it is listed in schema-gaps.json with the patch that makes it
// valid. The spec proves each use is still needed (the frame is invalid without it, op by op) and sufficient (valid with it), that a
// set only adds a member and a relabel is declared by its gap, and that a gap outlives no schema fix (a gapped frame that turns valid
// fails). Each gap also declares the operations and paths it may touch (`touches`, with the rewrites of a `map` and the length of a
// `truncate`), and applyPatch refuses any step outside that declaration, so a second defect cannot hide inside a `relabel`, `delete`
// or `map`; the spec proves every use stays inside its gap's declaration and every declaration is used.
//
// The semantic layer (contract/semantic.ts) runs over every valid frame and request, and over the nine semantic-stage negatives, which it
// rejects at the stated path. The conformance corpus is conformance.spec.ts.
import { readdirSync, readFileSync } from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import { checkSemanticAfterSchema, type SemanticResult } from '../contract/semantic';
import { applyPatch, checkDeclared, type PatchOp, type Touch } from './patch';
import { listJsonFiles, loadScenarios, pointer, readFixture } from './load';

type O = { [key: string]: any };
const BASE = 'https://oc-sandbox.invalid/contract/oc.dashboard/1/';
const read = (name: string): O => JSON.parse(readFileSync(new URL(`../contract/schema/${name}`, import.meta.url), 'utf8'));
const index = read('index.json');
const SCHEMA_FILES = (index.files as O[]).filter((f) => f['id'] !== null).map((f) => f['path'] as string);

function build(allErrors: boolean): Ajv2020 {
  const ajv = new Ajv2020({ strict: true, allErrors });
  for (const [name, desc] of Object.entries(index.annotations as O)) ajv.addKeyword({ keyword: name, metaSchema: desc['value'] });
  for (const f of SCHEMA_FILES) ajv.addSchema(read(f));
  return ajv;
}
const first = build(false);
const all = build(true);
const run = (ajv: Ajv2020, ref: string, instance: unknown): { valid: boolean; errors: O[] } => {
  const fn = ajv.getSchema(`${BASE}${ref}`);
  if (!fn) throw new Error(`no schema at ${ref}`);
  const valid = fn(instance) as boolean;
  return { valid, errors: valid ? [] : [...(fn.errors ?? [])] };
};
const valid = (ref: string, instance: unknown): boolean => run(first, ref, instance).valid;

const TAG_FIELDS = new Set(['kind', 'gate_kind', 'pin_state', 'badge', 'source_kind', 'owner_kind', 'code', 'format_version', 'op', 'event', 'delivery']);
const errorPath = (e: O): string => `${e['instancePath']}${e['params']?.missingProperty ? `/${e['params'].missingProperty}` : ''}${e['params']?.additionalProperty ? `/${e['params'].additionalProperty}` : ''}`;
/**
 * The errors that belong to the defect, not to the other branches of a tagged oneOf: a const error on a tag field is the other
 * branches saying "not me", so it is dropped unless it is the stated error. What is left must hold the stated path and keyword exactly.
 */
const attributable = (errors: O[], path: string, keyword: string): O[] => errors.filter((e) => !(e['keyword'] === 'const' && TAG_FIELDS.has(String(e['instancePath']).split('/').pop()!) && !(errorPath(e) === path && keyword === 'const')));
const hasExact = (errors: O[], path: string, keyword: string): boolean => attributable(errors, path, keyword).some((e) => errorPath(e) === path && e['keyword'] === keyword);

const errorPaths = (errors: O[]): string[] => errors.map(errorPath);
/** A truncate repair removes exactly one element: the stated one, or the one over the cap. */
const truncateRemovesOne = (frame: unknown, op: PatchOp): boolean => {
  if (op.op !== 'truncate') return false;
  const list = pointer(frame as never, op.path);
  return Array.isArray(list) && list.length - op.max === 1;
};
const refForResponse = (op: string, frame: O): string => (frame['ok'] === false ? index.dispatch.errors : index.dispatch.responses[op]);

// ---- gaps ------------------------------------------------------------------------------------------------------------
const gaps = readFixture('schema-gaps.json') as O;
const uses: O[] = gaps['uses'];
const usesOf = (file: string, frame: string): O[] => uses.filter((u) => u['file'] === file && u['frame'] === frame);
const touchesOf = (gap: string): Touch[] => (gaps['gaps'] as O[]).find((g) => g['id'] === gap)!['touches'] as Touch[];
/** Whether a declared touch covers a step (same op, a declared path, a declared rewrite or length). */
const declares = (touch: Touch, step: PatchOp): boolean => {
  try { checkDeclared([step], [touch]); return true; } catch { return false; }
};
/** The uses applied in order, each inside the declaration of its own gap. */
const patched = (frame: unknown, list: O[]): unknown => list.reduce<unknown>((value, u) => applyPatch(value as never, u['patch'] as PatchOp[], touchesOf(u['gap'])).value, frame);

interface Item { id: string; file: string; ref: string; frame: any; ref_in_file: string; op: string; kind: 'response' | 'request' | 'event' }
const items: Item[] = [];
const seen = new Set<string>();
const add = (item: Item): void => { const k = `${item.file}|${item.ref_in_file}`; if (!seen.has(k)) { seen.add(k); items.push(item); } };

const scenarios = loadScenarios();
for (const s of scenarios) {
  for (const [name, file] of Object.entries(s.frames)) {
    const frames = (readFixture(file) as O)['frames'] as O;
    add({ id: `${s.id} ${name}`, file, ref_in_file: name, frame: frames[name], op: name.split(':')[0]!, kind: 'response', ref: '' });
  }
}
for (const rel of listJsonFiles().filter((r) => r.startsWith('commands/'))) {
  ((readFixture(rel) as O)['pairs'] as O[]).forEach((p, i) => {
    add({ id: `${p['name']} request`, file: rel, ref_in_file: `pair:${i}:request`, frame: p['request'], op: p['request'].op, kind: 'request', ref: '' });
    add({ id: `${p['name']} response`, file: rel, ref_in_file: `pair:${i}:response`, frame: p['response'], op: p['request'].op, kind: 'response', ref: '' });
  });
}
for (const rel of ['events/pl-happy-path.json', 'events/pl-restart.json']) {
  ((readFixture(rel) as O)['script'] as O[]).forEach((item, i) => {
    if (item['frame']) add({ id: `${rel} #${i} ${item['frame'].event}`, file: rel, ref_in_file: `script:${i}`, frame: item['frame'], op: item['frame'].event, kind: 'event', ref: '' });
  });
}
const refOf = (it: Item): string => (it.kind === 'request' ? index.dispatch.requests[it.op] : it.kind === 'event' ? index.dispatch.events[it.op] : refForResponse(it.op, it.frame));
const pairOf = (it: Item): O => ((readFixture(it.file) as O)['pairs'] as O[])[Number(it.ref_in_file.split(':')[1])]!;
/** The op of the request that a response answers: an error reply is checked with it (semantic.error_op). */
const opOf = (it: Item): string | undefined => (it.kind === 'response' ? it.op : undefined);
const requestInvalid = (it: Item): boolean => it.kind === 'request' && pairOf(it)['request_invalid'] !== undefined;
/** A start request that the pair answers with START_INPUTS_INVALID: schema-valid, refused by the semantic layer (1.3). */
const startInputsRefused = (it: Item): boolean => it.kind === 'request' && pairOf(it)['response'].error?.code === 'START_INPUTS_INVALID';

describe('registry', () => {
  it('compiles every def of every schema file in strict mode, no retriever', () => {
    let n = 0;
    for (const f of SCHEMA_FILES) for (const d of Object.keys(read(f)['$defs'])) { expect(first.getSchema(`${BASE}${f}#/$defs/${d}`), `${f} ${d}`).toBeTypeOf('function'); n += 1; }
    expect(n).toBeGreaterThan(250);
  });

  it('dispatches every op that a fixture uses', () => {
    for (const it of items) expect(refOf(it), `${it.id}`).toBeTypeOf('string');
  });
});

describe('every frame validates against the schema its op dispatches to', () => {
  it('is valid as written, or listed in schema-gaps.json and valid with exactly that patch', () => {
    const counts: { [op: string]: { frames: number; gapped: number } } = {};
    for (const it of items) {
      if (requestInvalid(it)) continue;
      const ref = refOf(it);
      const key = `${it.kind}:${it.op}`;
      counts[key] ??= { frames: 0, gapped: 0 };
      counts[key]!.frames += 1;
      const list = usesOf(it.file, it.ref_in_file);
      const raw = run(all, ref, it.frame);
      if (list.length === 0) {
        expect(raw.valid, `${it.id} (${it.file}): ${JSON.stringify(raw.errors.slice(0, 3).map((e) => [e['instancePath'], e['keyword'], e['message']]))}`).toBe(true);
      } else {
        counts[key]!.gapped += 1;
        expect(raw.valid, `${it.id} is listed in schema-gaps.json but already valid`).toBe(false);
        const fixed = run(all, ref, patched(it.frame, list));
        expect(fixed.valid, `${it.id} with its gap patch: ${JSON.stringify(fixed.errors.slice(0, 3).map((e) => [e['instancePath'], e['keyword'], e['message']]))}`).toBe(true);
      }
    }
    console.info(`conformance counts (frames / listed gaps) per kind:op\n${Object.entries(counts).sort().map(([k, v]) => `  ${k}  ${v.frames}  ${v.gapped}`).join('\n')}`);
    expect(Object.keys(counts).length).toBeGreaterThan(20);
  });

  // A frame that follows the design where the semantic layer cannot accept it. The approval `pin.target` is typed `Addr`, but a
  // config-revision approval pins a workflow id (`user/docs-lint`), which is no address. The schema owner decides the type; until then the frame is valid in shape and fails `semantic.addr` at exactly this path, and the patch
  // proves that it is the only defect. A use that starts to pass fails the spec.
  const SEMANTIC_GAPS = [
    { gap: 'approval-pin-target-addr', file: 'crew/pl-change-review.json', frame: 'query.approvals.list', path: '/data/approvals/0/pin/target' },
    { gap: 'approval-pin-target-addr', file: 'crew/pl-change-review.json', frame: 'query.approval.get:apr-pl-04', path: '/data/pin/target' }
  ];

  it('passes the semantic layer as written, or with its gap patch (a start request that its pair refuses for its inputs is checked below)', () => {
    let n = 0;
    let gapped = 0;
    for (const it of items) {
      if (requestInvalid(it) || startInputsRefused(it)) continue;
      const list = usesOf(it.file, it.ref_in_file);
      const frame = (list.length === 0 ? it.frame : patched(it.frame, list)) as never;
      const gap = SEMANTIC_GAPS.find((g) => g.file === it.file && g.frame === it.ref_in_file);
      if (gap === undefined) {
        expect(checkSemanticAfterSchema(refOf(it), frame, opOf(it)), `${it.id} (${it.file})`).toEqual({ ok: true });
      } else {
        expect(checkSemanticAfterSchema(refOf(it), frame, opOf(it)), `${gap.gap} on ${it.id} is not needed`).toEqual({ ok: false, rule: 'semantic.addr', path: gap.path, code: 'FRAME_INVALID' });
        const fixed = applyPatch(frame, [{ op: 'relabel', path: gap.path, value: 'docs-lint' }]).value;
        expect(checkSemanticAfterSchema(refOf(it), fixed as never, opOf(it)), `${gap.gap} on ${it.id} with its patch`).toEqual({ ok: true });
        gapped += 1;
      }
      n += 1;
    }
    expect(n).toBeGreaterThan(300);
    expect(gapped).toBe(SEMANTIC_GAPS.length);
  });

  it('needs every gap use: each frame is invalid without any one of its uses', () => {
    for (const u of uses) {
      const it = items.find((i) => i.file === u['file'] && i.ref_in_file === u['frame']);
      expect(it, `${u['gap']} names a frame that exists: ${u['file']} ${u['frame']}`).toBeDefined();
      const others = usesOf(u['file'], u['frame']).filter((x) => x !== u);
      expect(valid(refOf(it!), patched(it!.frame, others)), `${u['gap']} on ${u['file']} ${u['frame']} is not needed`).toBe(false);
    }
  });

  it('needs every op of every use, and an op never overwrites silently: a set only adds, a relabel is declared by the gap', () => {
    for (const u of uses) {
      const it = items.find((i) => i.file === u['file'] && i.ref_in_file === u['frame'])!;
      const ops = u['patch'] as PatchOp[];
      const others = usesOf(u['file'], u['frame']).filter((x) => x !== u).flatMap((x) => x['patch'] as PatchOp[]);
      ops.forEach((op, i) => {
        const rest = [...others, ...ops.filter((_, j) => j !== i)];
        const declared = usesOf(u['file'], u['frame']).flatMap((x) => touchesOf(x['gap']));
        expect(valid(refOf(it), applyPatch(it.frame as never, rest, declared).value), `${u['gap']} on ${u['file']} ${u['frame']}: op ${i} (${op.op} ${op.path}) is not needed`).toBe(false);
        if (op.op === 'relabel') {
          const info = (gaps['gaps'] as O[]).find((g) => g['id'] === u['gap'])!;
          expect(info['schema'], `${u['gap']} relabels ${op.path}, so its entry must declare relabels`).toMatch(/relabels/);
        }
      });
    }
  });

  it('declares what every gap may touch, and every use stays inside its gap declaration', () => {
    for (const g of gaps['gaps'] as O[]) {
      expect(Array.isArray(g['touches']) && g['touches'].length > 0, `${g['id']} declares no touches`).toBe(true);
      for (const u of uses.filter((x) => x['gap'] === g['id'])) {
        expect(() => checkDeclared(u['patch'] as PatchOp[], g['touches']), `${g['id']} on ${u['file']} ${u['frame']}`).not.toThrow();
      }
    }
  });

  it('leaves no declared touch unused: each declared op and path, and each declared map rewrite, is used by some use of its gap', () => {
    for (const g of gaps['gaps'] as O[]) {
      const steps = uses.filter((u) => u['gap'] === g['id']).flatMap((u) => u['patch'] as PatchOp[]);
      for (const touch of g['touches'] as Touch[]) {
        const covering = steps.filter((step) => declares(touch, step));
        expect(covering.length, `${g['id']} declares ${touch.op} ${touch.path} and no use needs it`).toBeGreaterThan(0);
        if (touch.op === 'set' || touch.op === 'default') {
          for (const value of touch.values) {
            expect(covering.some((step) => declares({ ...touch, values: [value] }, step)), `${g['id']} declares ${touch.op} ${touch.path} = ${JSON.stringify(value)} and no use needs it`).toBe(true);
          }
        }
        if (touch.op === 'map') {
          for (const [from, to] of Object.entries(touch.table)) {
            expect(covering.some((step) => step.op === 'map' && step.table[from] === to), `${g['id']} declares map ${from} -> ${to} at ${touch.path} and no use needs it`).toBe(true);
          }
        }
      }
    }
  });

  it('refuses a second defect hidden in a use: an undeclared relabel, delete, map value or path added to any real use throws', () => {
    for (const g of gaps['gaps'] as O[]) {
      const real = uses.find((u) => u['gap'] === g['id'])!['patch'] as PatchOp[];
      const extras: PatchOp[] = [
        { op: 'relabel', path: '/data/hidden', value: 1 }, { op: 'delete', path: '/data/hidden' }, { op: 'set', path: '/data/hidden', value: 1 },
        { op: 'map', path: '/data/hidden', table: { x: 'y' } }, { op: 'truncate', path: '/data/hidden', max: 0 }, { op: 'default', path: '/data/hidden', value: 1 }
      ];
      for (const extra of extras) expect(() => applyPatch({}, [...real, extra], g['touches']), `${g['id']} + ${extra.op}`).toThrow('is not declared by its gap');
    }
  });

  it('refuses a use whose frame hides a second defect in what a relabel overwrites, a delete drops or a truncate cuts off (P3-1)', () => {
    const hit: { [op: string]: number } = { relabel: 0, delete: 0, truncate: 0 };
    for (const u of uses) {
      const it = items.find((i) => i.file === u['file'] && i.ref_in_file === u['frame'])!;
      for (const step of u['patch'] as PatchOp[]) {
        if (step.op !== 'relabel' && step.op !== 'delete' && step.op !== 'truncate') continue;
        const frame = structuredClone(it.frame) as O;
        let parent: O = frame;
        const tokens = step.path.split('/').slice(1);
        for (const token of tokens.slice(0, -1)) parent = parent[token];
        const key = tokens.at(-1)!;
        if (!Object.hasOwn(parent, key)) continue; // the member is not there in this frame
        if (step.op === 'truncate') parent[key].push({ hidden: 'a second defect' });
        else parent[key] = step.op === 'relabel' ? 42 : { hidden: 'a second defect' };
        expect(() => applyPatch(frame as never, u['patch'] as PatchOp[], touchesOf(u['gap'])), `${u['gap']} on ${u['file']} ${u['frame']}: ${step.op} ${step.path}`).toThrow('which its gap does not declare');
        hit[step.op]! += 1;
      }
    }
    expect(hit['relabel']).toBeGreaterThanOrEqual(4);
    expect(hit['delete']).toBeGreaterThanOrEqual(2);
    expect(hit['truncate']).toBeGreaterThanOrEqual(1);
  });

  it('refuses a use whose set writes a value its gap does not declare (Note 2)', () => {
    let n = 0;
    for (const u of uses) {
      for (const [i, step] of (u['patch'] as PatchOp[]).entries()) {
        if (step.op !== 'set') continue;
        const patch = (u['patch'] as PatchOp[]).map((s, j) => (j === i ? { ...step, value: 'a second defect' } : s));
        expect(() => applyPatch({}, patch, touchesOf(u['gap'])), `${u['gap']} on ${u['file']} ${u['frame']}: set ${step.path}`).toThrow('writes "a second defect", which its gap does not declare');
        n += 1;
      }
    }
    expect(n).toBeGreaterThan(10);
  });

  it('describes every gap that is used, and uses every gap that is described', () => {
    const described = new Set((gaps['gaps'] as O[]).map((g) => g['id']));
    expect([...new Set(uses.map((u) => u['gap']))].sort()).toEqual([...described].sort());
    for (const g of gaps['gaps'] as O[]) { expect(g['design'].length).toBeGreaterThan(20); expect(g['schema'].length).toBeGreaterThan(20); }
  });
});

describe('command pairs', () => {
  const pairs = listJsonFiles().filter((r) => r.startsWith('commands/')).flatMap((rel) => ((readFixture(rel) as O)['pairs'] as O[]).map((p) => ({ rel, p })));

  it('echoes the request id and session in each response, and the idempotency key rule is the schema own', () => {
    for (const { p } of pairs) { expect(p['response'].id, p['name']).toBe(p['request'].id); expect(p['response'].session, p['name']).toEqual(p['request'].session); }
  });

  it('marks a request that the schema refuses on purpose, and the schema refuses it', () => {
    let n = 0;
    for (const { p } of pairs) {
      if (!p['request_invalid']) continue;
      const ref = index.dispatch.requests[p['request'].op];
      const r = run(all, ref, p['request']);
      expect(r.valid, `${p['name']} should be schema-invalid`).toBe(false);
      expect(p['request_invalid'].error).toBe('FRAME_INVALID');
      expect(hasExact(r.errors, p['request_invalid'].path, p['request_invalid'].keyword), `${p['name']}: no ${p['request_invalid'].keyword} error at exactly ${p['request_invalid'].path}: ${JSON.stringify(errorPaths(r.errors).slice(0, 6))}`).toBe(true);
      n += 1;
    }
    expect(n).toBeGreaterThanOrEqual(4);
  });

  it('refuses each start request that its pair answers with START_INPUTS_INVALID, naming the pair\'s field and reason, and passes every other request', () => {
    let refused = 0;
    for (const { p } of pairs) {
      if (p['request_invalid']) continue;
      const result = checkSemanticAfterSchema(index.dispatch.requests[p['request'].op], p['request']);
      const error = p['response'].error;
      if (error?.code === 'START_INPUTS_INVALID') {
        expect(result, p['name']).toMatchObject({ ok: false, code: 'START_INPUTS_INVALID', rule: `semantic.start_input.${error.field}`, start: { field: error.field, reason: error.reason } });
        refused += 1;
      } else {
        expect(result, p['name']).toEqual({ ok: true });
      }
    }
    expect(refused).toBe(8);
  });

  it('holds the oversize request as a request that is valid in shape and only too large', () => {
    const big = pairs.find(({ p }) => p['name'] === 'start.frame-too-large')!.p;
    expect(valid(index.dispatch.requests['command.workflow.start'], big['request'])).toBe(true);
    // expand the frame the way its metadata says: the compact frame, then whitespace outside every string, to frame_bytes
    expect(big['expand'].pad).toBe('whitespace outside strings');
    const compact = JSON.stringify(big['request']);
    const compactBytes = Buffer.byteLength(compact, 'utf8');
    expect(compactBytes, 'the unpadded request is inside the cap, so the padding is the only reason it is too large').toBeLessThanOrEqual(index.limits.request_bytes);
    const expanded = compact + ' '.repeat(big['expand'].frame_bytes - compactBytes);
    const measured = Buffer.byteLength(expanded, 'utf8');
    expect(measured).toBe(big['expand'].frame_bytes);
    expect(measured).toBe(index.limits.request_bytes + 1);
    expect(measured).toBeGreaterThan(index.limits.request_bytes);
    expect(JSON.parse(expanded)).toEqual(big['request']);
  });

  it('keeps every response frame inside the response cap', () => {
    for (const it of items) expect(Buffer.byteLength(JSON.stringify(it.frame)), it.id).toBeLessThan(it.kind === 'event' ? index.limits.event_bytes : it.kind === 'request' ? index.limits.request_bytes : index.limits.response_bytes);
  });
});

describe('negative fixtures fail for the stated reason, and only that one', () => {
  const negatives = listJsonFiles().filter((r) => r.startsWith('negative/'));
  const refFor = (op: string, frame: O): string => (op === 'events' ? index.dispatch.events[frame['event']] : refForResponse(op.split(':')[0]!, frame));
  const docs = negatives.map((rel) => ({ rel, doc: readFixture(rel) as O }));
  const semantic = docs.filter(({ doc }) => doc['expect'].stage === 'semantic');

  it('has at least 50 and states stage, error, path and keyword in each', () => {
    expect(negatives.length).toBeGreaterThanOrEqual(50);
    for (const { rel, doc } of docs) {
      expect(['schema', 'semantic']).toContain(doc['expect'].stage);
      expect(doc['expect'].path).toMatch(/^\//);
      expect((doc['repair'] as O[]).length, rel).toBe(1);
      if (doc['expect'].stage === 'schema') expect(doc['expect'].keyword, rel).toBeTypeOf('string');
    }
  });

  it('is invalid at exactly the stated path with the stated keyword (schema stage)', () => {
    let n = 0;
    for (const { rel, doc } of docs.filter(({ doc: d }) => d['expect'].stage === 'schema')) {
      const [op, frame] = Object.entries(doc['frames'] as O)[0]! as [string, O];
      const result = run(all, refFor(op, frame), frame);
      expect(result.valid, `${rel} must be schema-invalid`).toBe(false);
      expect(hasExact(result.errors, doc['expect'].path, doc['expect'].keyword), `${rel}: no ${doc['expect'].keyword} error at exactly ${doc['expect'].path}; saw ${JSON.stringify(attributable(result.errors, doc['expect'].path, doc['expect'].keyword).slice(0, 8).map((e) => `${errorPath(e)}:${e['keyword']}`))}`).toBe(true);
      n += 1;
    }
    expect(n).toBeGreaterThan(50);
  });

  it('has a minimal repair: one op, at or below the stated path, and no whole array or object swapped in for one element', () => {
    for (const { rel, doc } of docs) {
      const [op, frame] = Object.entries(doc['frames'] as O)[0]! as [string, O];
      const [step] = doc['repair'] as PatchOp[];
      expect(step!.path === doc['expect'].path || step!.path.startsWith(`${doc['expect'].path}/`) || (step!.op === 'truncate' && String(doc['expect'].path).startsWith(`${step!.path}/`)), `${rel}: repair at ${step!.path} is not at or below ${doc['expect'].path} (a truncate may sit on the array that holds the stated element)`).toBe(true);
      if (step!.op === 'relabel' && Array.isArray(step!.value) && !/^h22-/.test(rel.slice(9))) throw new Error(`${rel}: a whole array is swapped in; repair the one element or truncate`);
      if (step!.op === 'truncate') expect(truncateRemovesOne(frame, step!), `${rel}: a truncate must remove exactly one element`).toBe(true);
      const fixed = applyPatch(frame as never, [step!]);
      expect(fixed.changed, `${rel}: the repair changes nothing`).toBe(true);
      const result = run(all, refFor(op, fixed.value as O), fixed.value);
      expect(result.valid, `${rel} repaired: ${JSON.stringify(errorPaths(result.errors).slice(0, 4))}`).toBe(true);
    }
  });

  it('rejects a truncate that removes two elements, or none, or a non-array (the rule behind the minimal repair)', () => {
    const op = (max: number): PatchOp => ({ op: 'truncate', path: '/data/list', max });
    expect(truncateRemovesOne({ data: { list: [1, 2, 3, 4] } }, op(3))).toBe(true);
    expect(truncateRemovesOne({ data: { list: [1, 2, 3, 4, 5] } }, op(3))).toBe(false);
    expect(truncateRemovesOne({ data: { list: [1, 2, 3] } }, op(3))).toBe(false);
    expect(truncateRemovesOne({ data: { list: 'x' } }, op(3))).toBe(false);
    expect(truncateRemovesOne({ data: { list: [1] } }, { op: 'delete', path: '/data/list' })).toBe(false);
  });

  // The nine semantic-stage negatives (schema-valid, rejected by contract/semantic.ts). The rule is written out here, by hand, from
  // the walkthrough, so a rule that fires for the wrong reason fails.
  const SEMANTIC_NEGATIVES: { [name: string]: string } = {
    'artifact-content-too-large-formula': 'semantic.evidence.content_too_large',
    'artifact-pages-below-ceiling': 'semantic.evidence.total_pages',
    'artifact-too-large-with-approving-action': 'semantic.evidence.approving_action',
    'envelope-field-on-other-code': 'semantic.error_fields',
    'envelope-start-inputs-without-field': 'semantic.error_fields',
    'h19-duplicate-project-id': 'semantic.unique.project_id',
    'hosturl-javascript-scheme': 'semantic.host_url',
    'inbox-duplicate-action-kind': 'semantic.actions.kind',
    'lease-effects-unsorted': 'semantic.sorted.reachable_effects'
  };
  const semanticResult = (doc: O, frame: unknown): SemanticResult => checkSemanticAfterSchema(refFor(Object.keys(doc['frames'])[0]!, frame as O), frame as never, Object.keys(doc['frames'])[0]!.split(':')[0]);

  it('lists exactly the nine semantic-stage negatives, none marked pending', () => {
    expect(semantic.map(({ rel }) => rel.slice(9, -5)).sort()).toEqual(Object.keys(SEMANTIC_NEGATIVES).sort());
    for (const { rel, doc } of semantic) expect(doc['expect'].pending, rel).toBeUndefined();
  });

  it('is schema-valid, and rejected by the semantic layer at exactly the stated path with the stated rule and code', () => {
    for (const { rel, doc } of semantic) {
      const [op, frame] = Object.entries(doc['frames'] as O)[0]! as [string, O];
      expect(valid(refFor(op, frame), frame), `${rel} is a semantic negative and must pass the schema`).toBe(true);
      const result = semanticResult(doc, frame);
      expect(result, rel).toEqual({ ok: false, rule: SEMANTIC_NEGATIVES[rel.slice(9, -5)], path: doc['expect'].path, code: doc['expect'].error });
    }
  });

  it('passes the semantic layer once its one-op repair is applied (the rule fires for that defect only)', () => {
    for (const { rel, doc } of semantic) {
      const [, frame] = Object.entries(doc['frames'] as O)[0]! as [string, O];
      const fixed = applyPatch(frame as never, doc['repair'] as PatchOp[]).value;
      expect(semanticResult(doc, fixed), `${rel} repaired`).toEqual({ ok: true });
    }
  });
});
