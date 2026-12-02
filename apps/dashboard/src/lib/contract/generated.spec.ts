// The committed generated/ files (WALKTHROUGH 2.3). Three things, all read-only against the real schema/ and generated/:
//   1. drift: the committed validators.ts and types.ts are exactly what the generators give (what `run.sh write-validators --check` and
//      `write-types --check` report), so a schema change that is not followed by a regeneration fails the normal test run;
//   2. the generated validators agree with the schema as Ajv's interpreter reads it, on every fixture frame and command pair the
//      conformance spec validates, on the known negatives, and on boundary mutations of all of them: the same accept or reject;
//   3. the module is the shape the walkthrough asks for: no require, eval or Function, one vendored import, 12 whole-string patterns.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import { ALL_GENERATED, GENERATED, MAX_GENERATED_BYTES, checkGenerated } from './codegen';
import identifierList from './generated-identifiers.json';
import { GROUPS, VALIDATOR_FILES, emittedProblems, exportName, identifierProblems, reachablePatterns } from './codegen-validators';
import { loadContract, parseRef } from './codegen-model';
import { typesProblems } from './codegen-types';
import { applyPatch, type PatchOp } from '../fixtures/patch';
import { listJsonFiles, loadScenarios, readFixture } from '../fixtures/load';
import type { Authored, ErrorFrame, RequestFrames } from './generated/types';
import * as events from './generated/validators-events';
import * as requests from './generated/validators-requests';
import * as responses from './generated/validators-responses';

type O = { [key: string]: any };
const SCHEMA_DIR = fileURLToPath(new URL('./schema/', import.meta.url));
const GENERATED_DIR = fileURLToPath(new URL('./generated/', import.meta.url));
const BASE = 'https://oc-sandbox.invalid/contract/oc.dashboard/1/';
const read = (name: string): O => JSON.parse(readFileSync(`${SCHEMA_DIR}${name}`, 'utf8'));
const index = read('index.json');

describe('drift', () => {
  it('the three validators modules are exactly what the generator gives for the committed schema/', { timeout: 60_000 }, () => {
    expect(checkGenerated('validators', SCHEMA_DIR, GENERATED_DIR)).toEqual([]);
  });
  it('types.ts is exactly what the generator gives for the committed schema/', () => {
    expect(checkGenerated('types', SCHEMA_DIR, GENERATED_DIR)).toEqual([]);
  });
  it('generated/ holds exactly the generator names and nothing else, and ucs2length.ts sits beside it', () => {
    expect(readdirSync(GENERATED_DIR).sort()).toEqual(['manifest.json', 'types.ts', 'validators-events.ts', 'validators-requests.ts', 'validators-responses.ts']);
    expect(readdirSync(GENERATED_DIR).sort()).toEqual([...ALL_GENERATED]);
    expect(JSON.parse(readFileSync(`${GENERATED_DIR}manifest.json`, 'utf8')).files).toEqual([...GENERATED.types, ...GENERATED.validators].sort());
    expect(statSync(new URL('./ucs2length.ts', import.meta.url)).isFile()).toBe(true);
  });
  it('every generated file is within the byte budget a per-file consumer cap needs (Sonar refuses a tree with a file over 2,000,000 bytes)', () => {
    expect(MAX_GENERATED_BYTES).toBeLessThanOrEqual(1_800_000);
    for (const name of readdirSync(GENERATED_DIR)) {
      const size = statSync(`${GENERATED_DIR}${name}`).size;
      console.info(`generated/${name}: ${size} bytes`);
      expect(size, `${name} is ${size} bytes`).toBeLessThanOrEqual(1_800_000);
    }
  });
  it('every file carries the DIGEST of the schema/ it was made from', () => {
    const digest = readFileSync(`${SCHEMA_DIR}DIGEST`, 'utf8').trim();
    for (const m of [requests, responses, events]) expect(m.SCHEMA_DIGEST).toBe(digest);
    for (const name of [...GENERATED.types, ...GENERATED.validators]) expect(readFileSync(`${GENERATED_DIR}${name}`, 'utf8')).toContain(`(DIGEST ${digest})`);
  });
});

describe('the committed types module', () => {
  // These are checked by `run.sh typecheck`, not at run time: a @ts-expect-error that stops erroring fails the typecheck.
  it('types a value as the schema does: closed objects, enum members, optional properties as absent', () => {
    const ok: Authored = { text: 'x', source: 'sandbox', truncated: false };
    // @ts-expect-error source is an enum of four members
    const badSource: Authored = { text: 'x', source: 'nobody', truncated: false };
    // @ts-expect-error a closed object has no other property
    const extra: Authored = { text: 'x', source: 'sandbox', truncated: false, other: 1 };
    // @ts-expect-error every required property is required
    const missing: Authored = { text: 'x', source: 'sandbox' };
    const op: keyof RequestFrames = 'command.workflow.start';
    // @ts-expect-error only the dispatched wire names are keys
    const notAnOp: keyof RequestFrames = 'command.nothing';
    const failed = (frame: ErrorFrame): false => frame.ok;
    expect([ok, badSource, extra, missing, op, notAnOp, failed]).toHaveLength(7);
  });

  it('is only comments and type or interface declarations, by the generator own check', () => {
    const text = readFileSync(`${GENERATED_DIR}types.ts`, 'utf8');
    const names = [...text.matchAll(/^export (?:type|interface) ([A-Za-z0-9]+) /gm)].map((m) => m[1]!);
    expect(names.length).toBeGreaterThan(370);
    expect(typesProblems(text, new Set(names))).toEqual([]);
    // the manifest pins the declared names, so neither a hand-added declaration nor a removed one goes unseen
    expect([...names].sort()).toEqual(JSON.parse(readFileSync(`${GENERATED_DIR}manifest.json`, 'utf8')).type_names);
    expect(text).not.toMatch(/\u2028|\u2029|\r/);
  });
});

describe('the committed validators modules', () => {
  const contract = loadContract(SCHEMA_DIR);

  it('hold no require, eval, Function, import call, constructor gadget or timer, whole-string patterns with the flag "u" only, and the one vendored import', () => {
    let sites = 0;
    let importing = 0;
    const used = new Set<string>();
    let bareAll = '';
    const derivedNames = new Set([...Object.values(contract.dispatch.requests), ...Object.values(contract.dispatch.responses), ...Object.values(contract.dispatch.events), contract.dispatch.errors].map((r) => exportName(parseRef(r, null))));
    for (const group of GROUPS) {
      const text = readFileSync(`${GENERATED_DIR}${VALIDATOR_FILES[group]}`, 'utf8');
      const refs = [...new Set(group === 'responses' ? [...Object.values(contract.dispatch.responses), contract.dispatch.errors] : Object.values(contract.dispatch[group]))];
      const patterns = reachablePatterns(contract, refs.map((r) => parseRef(r, null)));
      // the body is everything after the three comment header lines, without the one import the generator adds
      const body = text.split('\n').slice(3).join('\n').replace(/^import func\d+ from "\.\.\/ucs2length";\n/m, '');
      expect(text.split('\n').slice(0, 3).every((line) => line.startsWith('// ')), group).toBe(true);
      expect(emittedProblems(body, patterns), group).toEqual([]);
      expect(identifierProblems(body, derivedNames), group).toEqual([]);
      bareAll += body.replace(/"(?:[^"\\\n]|\\.)*"/g, ' 0 ');
      for (const m of body.replace(/"(?:[^"\\\n]|\\.)*"/g, ' 0 ').matchAll(/(?<![A-Za-z0-9_$.])[A-Za-z_$][A-Za-z0-9_$]*(?![A-Za-z0-9_$:])/g)) used.add(m[0]);
      expect(text.match(/new RegExp\(/g) ?? [], group).toHaveLength(patterns.size);
      sites += patterns.size;
      // the one vendored import, in the one form, in each module that has a length limit
      const imports = text.match(/^import .*$/gm) ?? [];
      expect(imports.length, group).toBeLessThanOrEqual(1);
      for (const line of imports) expect(line).toMatch(/^import func\d+ from "\.\.\/ucs2length";$/);
      importing += imports.length;
      expect(text).not.toContain('ajv/dist');
      expect(text).not.toMatch(/\r|\u2028|\u2029/);
    }
    expect(sites).toBeGreaterThanOrEqual(12);
    expect(importing).toBeGreaterThanOrEqual(2);
    // the list is what the real modules contain and no more: every entry is used by at least one of them
    for (const pattern of identifierList.locals) expect([...used].some((n) => new RegExp(`^(?:${pattern})$`).test(n)), pattern).toBe(true);
    for (const group of ['names', 'globals', 'keywords'] as const) expect(identifierList[group].filter((n) => !used.has(n)), group).toEqual([]);
    expect(identifierList.members.filter((m) => !bareAll.includes(m)), 'members').toEqual([]);
    expect([...derivedNames].filter((n) => !used.has(n))).toEqual([]);
  });

  it('export a validator for each of the 47 entry schemas, in tables that are index.json dispatch', () => {
    expect(Object.keys(requests.requestValidators)).toEqual(Object.keys(index.dispatch.requests));
    expect(Object.keys(responses.responseValidators)).toEqual(Object.keys(index.dispatch.responses));
    expect(Object.keys(events.eventValidators)).toEqual(Object.keys(index.dispatch.events));
    const all = [...Object.values(requests.requestValidators), ...Object.values(responses.responseValidators), ...Object.values(events.eventValidators), responses.errorValidator];
    expect(all).toHaveLength(Object.keys(index.dispatch.requests).length + Object.keys(index.dispatch.responses).length + Object.keys(index.dispatch.events).length + 1);
    for (const fn of all) expect(fn).toBeTypeOf('function');
  });
});

// ---- agreement with the interpreter ------------------------------------------------------------------------------------------
type Validator = ((data: unknown) => boolean) & { errors?: unknown };
const tables: { [kind: string]: { [op: string]: Validator } } = {
  requests: requests.requestValidators, responses: responses.responseValidators, events: events.eventValidators
};
/** The generated validator for a dispatch reference. */
const generatedFor = (ref: string): Validator => {
  for (const kind of ['requests', 'responses', 'events'] as const) {
    for (const [op, r] of Object.entries(index.dispatch[kind] as { [op: string]: string })) if (r === ref) return tables[kind]![op]!;
  }
  return responses.errorValidator;
};

const ajv = new Ajv2020({ strict: true, allErrors: true, ownProperties: true }); // the generator options that change a verdict, with the interpreter
for (const [name, desc] of Object.entries(index.annotations as O)) ajv.addKeyword({ keyword: name, metaSchema: desc['value'] });
for (const f of index.files.filter((x: O) => x['id'] !== null)) ajv.addSchema(read(f['path']));
const reference = (ref: string): Validator => {
  const fn = ajv.getSchema(`${BASE}${ref}`);
  if (!fn) throw new Error(`no schema at ${ref}`);
  return fn as Validator;
};

interface Instance { id: string; ref: string; frame: unknown }
const refForResponse = (op: string, frame: O): string => (frame['ok'] === false ? index.dispatch.errors : index.dispatch.responses[op]);
const instances: Instance[] = []; // every frame the conformance spec validates, as written (a gapped frame is rejected by both)
const patched: Instance[] = []; // the gapped frames with their gap patch, which the conformance spec requires to be valid
const gaps = readFixture('schema-gaps.json') as O;
const patchOf = (file: string, frame: string): PatchOp[] => (gaps['uses'] as O[]).filter((u) => u['file'] === file && u['frame'] === frame).flatMap((u) => u['patch'] as PatchOp[]);
const add = (id: string, ref: string, frame: unknown, file: string, name: string): void => {
  instances.push({ id, ref, frame });
  const ops = patchOf(file, name);
  if (ops.length > 0) patched.push({ id: `${id} (gap patch)`, ref, frame: applyPatch(frame as never, ops).value });
};
for (const s of loadScenarios()) {
  for (const [name, file] of Object.entries(s.frames)) {
    const frame = ((readFixture(file) as O)['frames'] as O)[name];
    add(`${s.id} ${name}`, refForResponse(name.split(':')[0]!, frame), frame, file, name);
  }
}
for (const rel of listJsonFiles().filter((r) => r.startsWith('commands/'))) {
  ((readFixture(rel) as O)['pairs'] as O[]).forEach((p, i) => {
    const op = p['request'].op;
    add(`${p['name']} request`, index.dispatch.requests[op], p['request'], rel, `pair:${i}:request`);
    add(`${p['name']} response`, refForResponse(op, p['response']), p['response'], rel, `pair:${i}:response`);
  });
}
for (const rel of ['events/pl-happy-path.json', 'events/pl-restart.json']) {
  ((readFixture(rel) as O)['script'] as O[]).forEach((item, i) => {
    if (item['frame']) add(`${rel} #${i} ${item['frame'].event}`, index.dispatch.events[item['frame'].event], item['frame'], rel, `script:${i}`);
  });
}
const negatives: Instance[] = []; // the known negatives, each as written (invalid) and with its one repair (valid)
const repaired: Instance[] = [];
for (const rel of listJsonFiles().filter((r) => r.startsWith('negative/'))) {
  const doc = readFixture(rel) as O;
  const [op, frame] = Object.entries(doc['frames'] as O)[0]! as [string, O];
  const refFor = (f: O): string => (op === 'events' ? index.dispatch.events[f['event']] : refForResponse(op.split(':')[0]!, f));
  negatives.push({ id: rel, ref: refFor(frame), frame });
  const fixed = applyPatch(frame as never, doc['repair'] as PatchOp[]).value as O;
  repaired.push({ id: `${rel} (repaired)`, ref: refFor(fixed), frame: fixed });
}

// ---- one witness per entry schema ---------------------------------------------------------------------------------------------
// The fixtures hold no frame for most query requests, so each entry schema also gets the smallest instance its own keywords allow:
// required properties only, the first branch of a oneOf, the first enum member, the minimum of an integer, and for a pattern the
// first member of its one character class repeated to its lower bound. It is only a witness that both validators accept something
// from every entry, and a base for the mutations below.
const docs = new Map<string, O>(index.files.filter((x: O) => x['id'] !== null).map((x: O) => [x['path'], read(x['path'])] as const));
function resolve(ref: string, file: string): { file: string; schema: O } {
  const [path, fragment] = ref.split('#') as [string, string];
  const target = path === '' ? file : path;
  return { file: target, schema: docs.get(target)!['$defs'][fragment.replace('/$defs/', '')] };
}
function witness(schema: O, file: string): unknown {
  if (schema['$ref'] !== undefined) {
    const r = resolve(schema['$ref'], file);
    return witness(r.schema, r.file);
  }
  if ('const' in schema) return schema['const'];
  if (schema['enum'] !== undefined) return schema['enum'][0];
  if (schema['oneOf'] !== undefined) return witness(schema['oneOf'][0], file);
  const type = (Array.isArray(schema['type']) ? schema['type'][0] : schema['type']) as string;
  switch (type) {
    case 'object':
      return Object.fromEntries((schema['required'] as string[]).map((k) => [k, witness(schema['properties'][k], file)]));
    case 'array':
      return Array.from({ length: schema['minItems'] ?? 0 }, () => witness(schema['items'], file));
    case 'integer':
      return schema['minimum'] ?? 0;
    case 'boolean':
      return false;
    case 'null':
      return null;
    default: {
      const cls = /^\^\[(.+)\]\{(\d+)(?:,\d+)?\}\$$/.exec(schema['pattern'] ?? '');
      return (cls ? cls[1]![0]! : 'a').repeat(Math.max(schema['minLength'] ?? 0, cls ? Number(cls[2]) : 0));
    }
  }
}
const witnesses: Instance[] = [];
for (const ref of new Set([...Object.values(index.dispatch.requests), ...Object.values(index.dispatch.responses), ...Object.values(index.dispatch.events), index.dispatch.errors] as string[])) {
  const r = resolve(ref, '');
  witnesses.push({ id: `witness ${ref}`, ref, frame: witness(r.schema, r.file) });
}

/** Both verdicts on one instance; a difference fails the test with the instance named. */
function agree(set: readonly Instance[]): { accepted: number; rejected: number } {
  let accepted = 0;
  let rejected = 0;
  for (const it of set) {
    const a = reference(it.ref)(it.frame);
    const b = generatedFor(it.ref)(it.frame);
    expect(b, `${it.id}: the interpreter says ${a}, the generated validator says ${b}`).toBe(a);
    if (a) accepted += 1;
    else rejected += 1;
  }
  return { accepted, rejected };
}

describe('the generated validators agree with the schema as the interpreter reads it', () => {
  it('on every fixture frame and command pair the conformance spec validates, as written', () => {
    const { accepted, rejected } = agree(instances);
    console.info(`agreement, fixture frames as written: ${instances.length} frames, ${accepted} accepted, ${rejected} rejected by both`);
    expect(instances.length).toBeGreaterThan(400);
    const intentional = listJsonFiles().filter((r) => r.startsWith('commands/')).flatMap((rel) => (readFixture(rel)['pairs'] as O[]).filter((p) => p['request_invalid'] !== undefined)).length;
    expect(intentional).toBeGreaterThanOrEqual(4);
    expect(rejected, 'rejected by both: the gapped frames and the requests the fixtures mark as schema-invalid on purpose').toBe(patched.length + intentional);
    expect(accepted + rejected).toBe(instances.length);
  });

  it('on the gapped frames with their gap patch: accepted by both', () => {
    const { accepted, rejected } = agree(patched);
    console.info(`agreement, gapped frames with their patch: ${patched.length} frames, ${accepted} accepted, ${rejected} rejected`);
    expect(patched.length).toBeGreaterThan(10);
    expect(rejected).toBe(0);
  });

  it('on the known negatives (rejected by both, or schema-valid for a semantic stage) and on each one repaired (accepted by both)', () => {
    const neg = agree(negatives);
    const fixed = agree(repaired);
    const semantic = negatives.filter((n) => (readFixture(n.id) as O)['expect'].stage === 'semantic').length;
    console.info(`agreement, negatives as written: ${negatives.length}, ${neg.accepted} accepted (the ${semantic} semantic-stage ones), ${neg.rejected} rejected; repaired: ${fixed.accepted} accepted, ${fixed.rejected} rejected`);
    expect(negatives.length).toBeGreaterThanOrEqual(50);
    expect(neg.accepted).toBe(semantic);
    expect(neg.rejected).toBe(negatives.length - semantic);
    expect(fixed.rejected).toBe(0);
  });

  it('on a minimal witness of each of the 47 entry schemas: accepted by both', () => {
    const { accepted, rejected } = agree(witnesses);
    console.info(`agreement, witnesses: ${witnesses.length} entry schemas, ${accepted} accepted, ${rejected} rejected`);
    expect(witnesses).toHaveLength(47);
    expect(rejected).toBe(0);
  });

  it('on a frame that is not an object at all, for every entry schema: rejected by both', () => {
    let n = 0;
    for (const ref of new Set([...Object.values(index.dispatch.requests), ...Object.values(index.dispatch.responses), ...Object.values(index.dispatch.events), index.dispatch.errors] as string[])) {
      for (const junk of [null, 0, '', 'x', [], {}, true]) {
        expect(generatedFor(ref)(junk), `${ref} ${JSON.stringify(junk)}`).toBe(false);
        expect(reference(ref)(junk)).toBe(false);
        n += 1;
      }
    }
    expect(n).toBe(47 * 7);
  });

  it('on boundary mutations of every frame: delete, null, wrong type, extra key, long and astral strings, integer edges, array lengths', { timeout: 300_000 }, () => {
    const lengths = new Set<number>();
    const counts = new Set<number>();
    const sizes = (node: unknown): void => {
      if (node === null || typeof node !== 'object') return;
      for (const [k, v] of Object.entries(node as O)) {
        if (typeof v === 'number' && ['minLength', 'maxLength'].includes(k)) [v - 1, v, v + 1].forEach((x) => x >= 0 && lengths.add(x));
        if (typeof v === 'number' && ['minItems', 'maxItems'].includes(k)) [v - 1, v, v + 1].forEach((x) => x >= 0 && counts.add(x));
        sizes(v);
      }
    };
    for (const f of index.files.filter((x: O) => x['id'] !== null)) sizes(read(f['path']));
    const safe = [0, 1, -1, 2, 9007199254740991, 9007199254740992, -9007199254740991, -9007199254740992, 1.5, 1e300];
    const stringsFor = (): string[] => [...lengths].flatMap((k) => ['a'.repeat(k), '\u{1F600}'.repeat(k), `${'a'.repeat(Math.max(k - 1, 0))}\n`]);
    // the characters a string check could mishandle: lone surrogates, CR, LF, the line separators, NUL, and a pair broken by a neighbour
    const awkward = ['\ud800', '\udc00', '\ud83d', 'a\ud800b', '\udc00\ud800', '\ud83d\ud83d\ude00', '\r', 'a\r', '\r\n', '\n', '\u2028', 'a\u2028', '\u2029', '\u0000', 'a\u0000', '\u007f', '\u0085', '\ufeff'];
    const strings = [...stringsFor(), ...awkward];
    expect(lengths.size).toBeGreaterThan(15);
    expect(counts.size).toBeGreaterThan(3);

    /** Every mutant of FRAME: at most LIMIT nodes (depth first), each with its mutations. */
    function* mutants(frame: unknown, limit: number): Generator<unknown> {
      let seen = 0;
      const nodes: { path: (string | number)[]; value: unknown }[] = [];
      const walk = (value: unknown, path: (string | number)[]): void => {
        if (seen >= limit) return;
        seen += 1;
        nodes.push({ path, value });
        if (Array.isArray(value)) value.slice(0, 3).forEach((v, i) => walk(v, [...path, i]));
        else if (value !== null && typeof value === 'object') for (const [k, v] of Object.entries(value)) walk(v, [...path, k]);
      };
      walk(frame, []);
      const withAt = (path: (string | number)[], make: (old: unknown) => unknown): unknown => {
        const copy = structuredClone(frame) as O;
        if (path.length === 0) return make(copy);
        let parent: O = copy;
        for (const step of path.slice(0, -1)) parent = parent[step];
        const last = path[path.length - 1]!;
        const next = make(parent[last]);
        if (next === undefined) delete parent[last];
        else parent[last] = next;
        return copy;
      };
      for (const { path, value } of nodes) {
        yield withAt(path, () => undefined);
        for (const other of [null, [], {}, 0, '', true, 'x']) yield withAt(path, () => other);
        if (typeof value === 'string') for (const s of strings) yield withAt(path, () => s);
        else if (typeof value === 'number') for (const n of safe) yield withAt(path, () => n);
        else if (Array.isArray(value)) {
          for (const k of counts) yield withAt(path, (old) => Array.from({ length: k }, (_, i) => structuredClone((old as unknown[])[i % Math.max((old as unknown[]).length, 1)] ?? null)));
        } else if (value !== null && typeof value === 'object') yield withAt(path, (old) => ({ ...(old as O), zz_extra: 1 }));
      }
    }

    // each distinct (ref, kind of frame) gets the full budget; a frame that repeats a shape gets a smaller one
    const budgetSeen = new Map<string, number>();
    let total = 0;
    let accepted = 0;
    let rejected = 0;
    for (const it of [...witnesses, ...instances, ...patched]) {
      const times = budgetSeen.get(it.ref) ?? 0;
      budgetSeen.set(it.ref, times + 1);
      const limit = times === 0 ? 40 : times < 4 ? 12 : 4;
      const a = reference(it.ref);
      const b = generatedFor(it.ref);
      for (const mutant of mutants(it.frame, limit)) {
        const left = a(mutant);
        const right = b(mutant);
        if (left !== right) expect(right, `${it.id}: ${JSON.stringify(mutant).slice(0, 300)}`).toBe(left);
        total += 1;
        if (left) accepted += 1;
        else rejected += 1;
      }
    }
    console.info(`agreement, boundary mutations: ${total} mutants over ${budgetSeen.size} of 47 entry schemas, ${accepted} accepted, ${rejected} rejected, identical`);
    expect(total).toBeGreaterThan(20000);
    expect(budgetSeen.size).toBe(47);
    expect(accepted).toBeGreaterThan(1000);
    expect(rejected).toBeGreaterThan(1000);
  });
});
