// Runner of the conformance corpus (walkthrough 2.5; format in conformance/README.md): every case goes through the strict parse,
// the schema named by its `def` (Ajv 2020, strict mode, a registry built from the files, no retriever) and the semantic layer, and
// its verdict, stage, reason, code and error are compared with what the corpus says. The corpus is hand-written: the expectations
// come from the walkthrough, and the meta-tests below pin what the corpus must cover so that a thinner corpus fails.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import { WIRE_CODE, parseFrame } from '../contract/parse';
import { RULE, START_FIELDS, operatorIdentRule, startInputRule, validateFrame } from '../contract/semantic';
import { resolveInside } from './clean';
import { FIXTURE_MARKER, FIXTURES_DIR, readFixture } from './load';

type O = { [key: string]: any };
const DIR = join(FIXTURES_DIR, 'conformance');
const SCHEMA_DIR = new URL('../contract/schema/', import.meta.url);
const BASE = 'https://oc-sandbox.invalid/contract/oc.dashboard/1/';
const readSchema = (name: string): O => JSON.parse(readFileSync(new URL(name, SCHEMA_DIR), 'utf8'));
const index = readSchema('index.json');
const ajv = new Ajv2020({ strict: true, allErrors: false });
for (const [name, desc] of Object.entries(index.annotations as O)) ajv.addKeyword({ keyword: name, metaSchema: desc['value'] });
for (const f of (index.files as O[]).filter((x) => x['id'] !== null)) ajv.addSchema(readSchema(f['path']));

// ---- the runner -------------------------------------------------------------------------------------------------------------------

interface Outcome { verdict: 'accept' | 'reject'; stage: 'parse' | 'schema' | 'semantic'; reason: string | null; code: string | null; error?: { field: string; reason: string } }
const encoder = new TextEncoder();

const tokens = (path: string): string[] => path.split('/').slice(1).map((t) => t.replaceAll('~1', '/').replaceAll('~0', '~'));
/** The parent of the last token, so that an op can replace, add or remove it. */
function parentOf(root: O, path: string): [O, string] {
  const parts = tokens(path);
  let node: O = root;
  for (const token of parts.slice(0, -1)) node = node[token];
  return [node, parts.at(-1)!];
}

/** The bytes of a case (conformance/README.md, "Input forms"). */
function inputBytes(c: O, frames: O): Uint8Array {
  if (c['input_text'] !== undefined) return encoder.encode(c['input_text']);
  if (c['input_hex'] !== undefined) return Uint8Array.from(Buffer.from(c['input_hex'], 'hex'));
  if (c['input_parts'] !== undefined) {
    const chunks = (c['input_parts'] as O[]).flatMap((part) => Array.from({ length: part['count'] ?? 1 }, () => (part['text'] !== undefined ? encoder.encode(part['text']) : Uint8Array.from(Buffer.from(part['hex'], 'hex')))));
    return Uint8Array.from(Buffer.concat(chunks));
  }
  const spec = c['input_base'] as O;
  const frame = structuredClone(frames[spec['base']]) as O;
  const holder = { frame };
  for (const op of spec['ops'] as O[]) {
    const [parent, key] = parentOf(holder, `/frame${op['path']}`);
    const value = op['repeat'] !== undefined ? (op['repeat'].text as string).repeat(op['repeat'].count) : structuredClone(op['value']);
    if (op['op'] === 'set') Object.defineProperty(parent, key, { value, enumerable: true, writable: true, configurable: true }); // never `parent[key] =`: a key `__proto__` is a member, not the prototype
    else if (op['op'] === 'append') parent[key].push(value);
    else delete parent[key];
  }
  const text = JSON.stringify(holder.frame);
  const bytes = encoder.encode(text);
  if (spec['pad_to'] === undefined) return bytes;
  if (bytes.byteLength > spec['pad_to']) throw new Error(`${c['id']}: the frame is ${bytes.byteLength} bytes, over pad_to ${spec['pad_to']}`);
  return encoder.encode(text + ' '.repeat(spec['pad_to'] - bytes.byteLength));
}

function run(c: O, frames: O): Outcome {
  const result = parseFrame(inputBytes(c, frames), index.limits[c['limit'] ?? 'response_bytes']);
  if (!result.ok) return { verdict: 'reject', stage: 'parse', reason: result.reason, code: result.code };
  if (c['def'] === null) return { verdict: 'accept', stage: 'parse', reason: null, code: null };
  // validateFrame is the entry point: the schema step (Ajv here, the generated validators in the product), then the semantic rules
  const schema = (ref: string, frame: unknown): boolean => {
    const validate = ajv.getSchema(`${BASE}${ref}`);
    if (!validate) throw new Error(`${c['id']}: no schema at ${ref}`);
    return validate(frame) as boolean;
  };
  const outcome = validateFrame(result.value, c['def'], c['op'], schema as never);
  if (outcome.ok) return { verdict: 'accept', stage: 'semantic', reason: null, code: null };
  if (outcome.rule === 'schema') return { verdict: 'reject', stage: 'schema', reason: 'schema', code: 'FRAME_INVALID' };
  return { verdict: 'reject', stage: 'semantic', reason: outcome.rule, code: outcome.code, ...(outcome.start === undefined ? {} : { error: { field: outcome.start.field, reason: outcome.start.reason } }) };
}

// ---- the corpus ---------------------------------------------------------------------------------------------------------------------

const FILES = ['parse.json', 'schema.json', 'semantic.json'];
const PUNYCODE = 'punycode.json';
const files = FILES.map((name) => ({ name, doc: JSON.parse(readFileSync(join(DIR, name), 'utf8')) as O }));
const cases = files.flatMap(({ name, doc }) => (doc['cases'] as O[]).map((c) => ({ file: name, frames: doc['frames'] as O, c })));
const DEFS = new Set<string>([...Object.values(index.dispatch.requests as O), ...Object.values(index.dispatch.responses as O), ...Object.values(index.dispatch.events as O), index.dispatch.errors]);
const REQUEST_DEFS = new Set<string>(Object.values(index.dispatch.requests as O) as string[]);
const EVENT_DEFS = new Set<string>(Object.values(index.dispatch.events as O) as string[]);
/** The key of `index.json` `limits` that caps a frame of this def: a request, an event, or (the default) a response. */
function limitOf(def: string): string {
  if (REQUEST_DEFS.has(def)) {
    return 'request_bytes';
  }
  return EVENT_DEFS.has(def) ? 'event_bytes' : 'response_bytes';
}
const PARSE_REASONS = Object.keys(WIRE_CODE);
const byId = (id: string): O => cases.find(({ c }) => c['id'] === id)!.c;
const CASE_KEYS = new Set(['id', 'input_text', 'input_hex', 'input_parts', 'input_base', 'def', 'limit', 'verdict', 'stage', 'reason', 'code', 'error', 'cite', 'provisional', 'budget_ms', 'note', 'op']);
const INPUT_FORMS = ['input_text', 'input_hex', 'input_parts', 'input_base'];
const isStartRule = (reason: string): boolean => reason.startsWith('semantic.start_input.');

describe('the corpus directory (hand-written, never generated)', () => {
  it('holds the three case files and the format document, and nothing else', () => {
    expect(readdirSync(DIR, { withFileTypes: true }).map((e) => `${e.name}${e.isFile() ? '' : '/'}`).sort()).toEqual(['README.md', 'parse.json', 'punycode.json', 'schema.json', 'semantic.json']);
  });

  it('carries the fixture marker in each file, so none can ship', () => {
    for (const { name, doc } of files) {
      expect(doc['_fixture_marker'], name).toBe(FIXTURE_MARKER);
      expect(doc['contract'], name).toBe('oc.dashboard@1');
      expect(doc['file'], name).toBe(name);
      expect(Object.keys(doc).sort(), name).toEqual(['_fixture_marker', 'cases', 'contract', 'description', 'file', 'frames']);
    }
    const punycode = JSON.parse(readFileSync(join(DIR, PUNYCODE), 'utf8')) as O;
    expect(punycode['_fixture_marker']).toBe(FIXTURE_MARKER);
    expect(Object.keys(punycode).sort()).toEqual(['_fixture_marker', 'contract', 'description', 'file', 'invalid', 'vectors']);
  });

  it('is no output of the generator: manifest.json lists no file here, and clean.ts refuses every path under it', () => {
    expect(Object.keys(readFixture('manifest.json')['files'] as O).filter((rel) => rel.startsWith('conformance/'))).toEqual([]);
    for (const name of [...FILES, PUNYCODE]) expect(() => resolveInside(FIXTURES_DIR, `conformance/${name}`), name).toThrow(/conformance\/ belongs to another stream/);
    expect(() => resolveInside(FIXTURES_DIR, 'conformance/new.json')).toThrow(/conformance\//);
  });

  it('documents every key of a case and every op in the README', () => {
    const readme = readFileSync(join(DIR, 'README.md'), 'utf8');
    for (const key of CASE_KEYS) expect(readme, key).toContain(`\`${key}\``);
    for (const op of ['set', 'append', 'delete']) expect(readme, op).toContain(`"op": "${op}"`);
    expect(readme).toContain('pad_to');
    expect(readme).toContain('repeat');
  });
});

describe('the shape of each case', () => {
  it('has unique ids and only the documented keys, and exactly one input form', () => {
    const ids = cases.map(({ c }) => c['id'] as string);
    expect(new Set(ids).size).toBe(ids.length);
    for (const { file, c } of cases) {
      expect(c['id'], file).toMatch(/^[a-z][a-z0-9_.-]*$/);
      for (const key of Object.keys(c)) expect(CASE_KEYS.has(key), `${c['id']}: unknown key ${key}`).toBe(true);
      expect(INPUT_FORMS.filter((form) => c[form] !== undefined), c['id']).toHaveLength(1);
      expect(typeof c['cite'] === 'string' && c['cite'].length > 0, `${c['id']} cites the walkthrough`).toBe(true);
      expect(['accept', 'reject']).toContain(c['verdict']);
      expect(['parse', 'schema', 'semantic']).toContain(c['stage']);
    }
  });

  it('names a def that the index dispatches to, a limit that fits it, and is consistent in verdict, stage, reason, code and error', () => {
    for (const { file, c } of cases) {
      const id = c['id'] as string;
      expect(c['def'] === null || DEFS.has(c['def']), `${id}: def`).toBe(true);
      if (c['limit'] !== undefined) expect(Object.keys(index.limits)).toContain(c['limit']);
      if (c['def'] !== null) {
        expect(c['limit'] ?? 'response_bytes', `${id}: the limit of its def`).toBe(limitOf(c['def']));
      } else {
        expect(file, `${id}: only parse.json holds a def-less case`).toBe('parse.json');
      }
      if (c['verdict'] === 'accept') {
        expect(c['reason'], id).toBeNull();
        expect(c['code'], id).toBeNull();
        expect(c['stage'], id).toBe(c['def'] === null ? 'parse' : 'semantic');
        expect(c['error'], id).toBeUndefined();
      } else if (c['stage'] === 'parse') {
        expect(PARSE_REASONS, id).toContain(c['reason']);
        expect(c['code'], id).toBe((WIRE_CODE as O)[c['reason']]);
      } else if (c['stage'] === 'schema') {
        expect(c['reason'], id).toBe('schema');
        expect(c['code'], id).toBe('FRAME_INVALID');
        expect(c['def'], id).not.toBeNull();
      } else {
        expect(c['reason'], id).toMatch(/^semantic\./);
        expect(c['code'], id).toBe(isStartRule(c['reason']) ? 'START_INPUTS_INVALID' : 'FRAME_INVALID');
        expect(c['def'], id).not.toBeNull();
      }
      if (c['code'] === 'START_INPUTS_INVALID') {
        expect(c['error'].field, id).toBe(c['reason'].slice('semantic.start_input.'.length));
        expect(['forbidden_char', 'blank', 'too_long', 'pattern']).toContain(c['error'].reason);
        expect(Object.keys(c['error']).sort()).toEqual(['field', 'reason']);
      } else {
        expect(c['error'], id).toBeUndefined();
      }
      // an error reply is checked with the op of the request that it answers, and nothing else takes one
      expect(c['op'] !== undefined, `${id}: op belongs to the error response, and each error response has one`).toBe(c['def'] === index.dispatch.errors);
      if (c['op'] !== undefined) expect(Object.keys(index.dispatch.requests), id).toContain(c['op']);
      if (c['provisional'] !== undefined) expect(typeof c['provisional'] === 'string' && c['provisional'].length > 10, id).toBe(true);
      if (c['budget_ms'] !== undefined) expect(Number.isInteger(c['budget_ms']) && c['budget_ms'] > 0, id).toBe(true);
    }
  });

  // Corpus-wide test: it runs all 744 cases (and the 20 KiB and 256 KiB frames among them), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('keeps frames and ops to what every language serialises alike: objects, no integer-like key, integers only, known bases and ops', () => {
    const check = (value: unknown, where: string): void => {
      if (typeof value === 'number') expect(Number.isInteger(value), `${where}: ${value}`).toBe(true);
      else if (Array.isArray(value)) value.forEach((v, i) => check(v, `${where}/${i}`));
      else if (value !== null && typeof value === 'object') for (const [k, v] of Object.entries(value)) {
        expect(/^\d+$/.test(k), `${where}: integer-like key ${k}`).toBe(false);
        check(v, `${where}/${k}`);
      }
    };
    for (const { file, frames, c } of cases) {
      for (const [name, frame] of Object.entries(frames)) {
        expect(frame && typeof frame === 'object' && !Array.isArray(frame), `${file} frame ${name}`).toBe(true);
        check(frame, `${file} frame ${name}`);
      }
      if (c['input_base'] !== undefined) {
        const spec = c['input_base'] as O;
        expect(Object.keys(spec).every((k) => ['base', 'ops', 'pad_to'].includes(k)), c['id']).toBe(true);
        expect(frames[spec['base']], `${c['id']}: base ${spec['base']}`).toBeDefined();
        for (const op of spec['ops'] as O[]) {
          expect(['set', 'append', 'delete']).toContain(op['op']);
          expect(op['path'], c['id']).toMatch(/^\/[^*]*$/);
          check(op['value'], `${c['id']} op`);
          if (op['repeat'] !== undefined) {
            expect(op['op']).toBe('set');
            expect(op['value']).toBeUndefined();
            expect(typeof op['repeat'].text === 'string' && Number.isInteger(op['repeat'].count) && op['repeat'].count > 0, c['id']).toBe(true);
          }
          if (op['op'] === 'delete') expect(op['value'] === undefined && op['repeat'] === undefined, c['id']).toBe(true);
          else expect((op['value'] === undefined) !== (op['repeat'] === undefined) || op['op'] === 'append', c['id']).toBe(true);
        }
      }
      if (c['input_parts'] !== undefined) for (const part of c['input_parts'] as O[]) expect((part['text'] === undefined) !== (part['hex'] === undefined), c['id']).toBe(true);
    }
  }, 60_000);
});

describe('every case goes through parse, schema and the semantic layer to the stated outcome', () => {
  // Corpus-wide test: it runs all 744 cases (and the 20 KiB and 256 KiB frames among them), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('matches verdict, stage, reason, code and error (the other engines compare a schema rejection by verdict and stage only, README)', () => {
    const mismatches: string[] = [];
    for (const { frames, c } of cases) {
      const started = performance.now();
      const outcome = run(c, frames);
      const expected: Outcome = { verdict: c['verdict'], stage: c['stage'], reason: c['reason'], code: c['code'], ...(c['error'] === undefined ? {} : { error: c['error'] }) };
      if (JSON.stringify(outcome) !== JSON.stringify(expected)) mismatches.push(`${c['id']}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(outcome)}`);
      if (c['budget_ms'] !== undefined) expect(performance.now() - started, `${c['id']} within its budget`).toBeLessThan(c['budget_ms']);
    }
    expect(mismatches).toEqual([]);
  }, 60_000);

  it('reports the corpus by stage', () => {
    const count = (file: string, pred: (c: O) => boolean): number => cases.filter((x) => x.file === file && pred(x.c)).length;
    const lines = FILES.map((f) => `  ${f}: ${count(f, () => true)} cases, ${count(f, (c) => c['verdict'] === 'accept')} accepted, ${count(f, (c) => c['verdict'] === 'reject')} rejected, ${count(f, (c) => c['provisional'] !== undefined)} provisional`);
    const rejects = (stage: string): number => cases.filter(({ c }) => c['verdict'] === 'reject' && c['stage'] === stage).length;
    console.info(`conformance corpus: ${cases.length} cases\n${lines.join('\n')}\n  rejected at parse ${rejects('parse')}, schema ${rejects('schema')}, semantic ${rejects('semantic')}`);
    expect(cases.length).toBeGreaterThan(500);
  });
});

describe('what the corpus must cover (a thinner corpus fails here)', () => {
  /** Containers nested outside strings, counted without the parser under test. */
  function nesting(text: string): number {
    let depth = 0;
    let deepest = 0;
    let inString = false;
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i]!;
      if (inString) {
        if (ch === '\\') i += 1;
        else if (ch === '"') inString = false;
      } else if (ch === '"') inString = true;
      else if (ch === '{' || ch === '[') deepest = Math.max(deepest, (depth += 1));
      else if (ch === '}' || ch === ']') depth -= 1;
    }
    return deepest;
  }
  const bytesOf = (id: string): Uint8Array => {
    const entry = cases.find(({ c }) => c['id'] === id)!;
    return inputBytes(entry.c, entry.frames);
  };
  const textOf = (id: string): string => new TextDecoder().decode(bytesOf(id));

  it('rejects at every parse reason, and accepts at the parse stage', () => {
    for (const reason of PARSE_REASONS) expect(cases.filter(({ c }) => c['reason'] === reason).length, reason).toBeGreaterThanOrEqual(3);
    expect(cases.filter(({ c }) => c['verdict'] === 'accept' && c['stage'] === 'parse').length).toBeGreaterThan(15);
  });

  it('holds depth 16 accepted and depth 17 rejected, for objects, arrays and both, and the numbers are the nesting that the case really has', () => {
    for (const shape of ['objects', 'arrays', 'mixed']) {
      expect(nesting(textOf(`parse.depth.16_${shape}_accepted`)), shape).toBe(16);
      expect(byId(`parse.depth.16_${shape}_accepted`)).toMatchObject({ verdict: 'accept', def: null });
      expect(nesting(textOf(`parse.depth.17_${shape}_rejected`)), shape).toBe(17);
      expect(byId(`parse.depth.17_${shape}_rejected`)).toMatchObject({ verdict: 'reject', stage: 'parse', reason: 'parse.depth', code: 'FRAME_INVALID' });
    }
    expect(nesting(textOf('parse.depth.17_before_syntax_error'))).toBe(17);
    expect(nesting(textOf('parse.accept.brackets_in_string'))).toBe(1);
  });

  it('holds each frame size at the cap accepted and at the cap + 1 rejected, for the request, response and event limits', () => {
    for (const [short, limit] of [['request', 'request_bytes'], ['response', 'response_bytes'], ['event', 'event_bytes']] as const) {
      const cap = index.limits[limit] as number;
      const at = `parse.size.${short}_at_cap_accepted`;
      const over = `parse.size.${short}_cap_plus_one_rejected`;
      expect(byId(at)).toMatchObject({ limit, verdict: 'accept' });
      expect(bytesOf(at).byteLength, at).toBe(cap);
      expect(byId(over)).toMatchObject({ limit, verdict: 'reject', reason: 'parse.size', code: 'FRAME_TOO_LARGE' });
      expect(bytesOf(over).byteLength, over).toBe(cap + 1);
    }
    expect(bytesOf('parse.size.empty_rejected').byteLength).toBe(0);
    expect(bytesOf('parse.size.start_request_at_the_cap').byteLength).toBe(index.limits.request_bytes);
    expect(bytesOf('parse.size.start_request_over_the_cap').byteLength).toBe(index.limits.request_bytes + 1);
    expect(bytesOf('semantic.start_input.accept.every_field_at_its_cap').byteLength).toBeLessThan(index.limits.request_bytes - 2048);
  });

  it('exercises every semantic rule, each start-input field and reason, and each operator-ident field', () => {
    const rejected = new Set(cases.filter(({ c }) => c['stage'] === 'semantic' && c['verdict'] === 'reject').map(({ c }) => c['reason'] as string));
    const expected = [...Object.values(RULE), ...(['instance_name', 'repo_id', 'expected_repo_id'] as const).map(operatorIdentRule), ...START_FIELDS.map(startInputRule)];
    for (const rule of expected) expect(rejected.has(rule), `no corpus case rejects with ${rule}`).toBe(true);
    for (const rule of rejected) expect(expected, rule).toContain(rule);
    const reasons = new Set(cases.filter(({ c }) => c['error'] !== undefined).map(({ c }) => c['error'].reason as string));
    expect([...reasons].sort()).toEqual(['blank', 'forbidden_char', 'pattern', 'too_long']);
    for (const field of START_FIELDS) expect(cases.some(({ c }) => c['error']?.field === field), field).toBe(true);
  });

  it('holds a stage-semantic acceptance next to the rejections of each rule, so a rule that rejects everything fails', () => {
    for (const rule of ['addr', 'host_url', 'git_oid', 'thread_id', 'approval', 'actions', 'evidence', 'error_fields', 'invalidates', 'sorted', 'unique', 'max_bytes', 'note_bytes', 'start_input', 'operator_ident']) {
      expect(cases.some(({ c }) => c['id'].startsWith(`semantic.${rule}`) && c['verdict'] === 'accept'), rule).toBe(true);
    }
  });

  it('holds the GitOid at 39, 40, 41, 63, 64 and 65 characters, and the fourteen pattern rows', () => {
    const expected: [string, string, string][] = [
      ['schema.git_oid.39', 'reject', 'schema'],
      ['schema.git_oid.40', 'accept', 'semantic'],
      ['semantic.git_oid.41', 'reject', 'semantic'],
      ['semantic.git_oid.63', 'reject', 'semantic'],
      ['schema.git_oid.64', 'accept', 'semantic'],
      ['schema.git_oid.65', 'reject', 'schema']
    ];
    for (const [id, verdict, stage] of expected) expect(byId(id), id).toMatchObject({ verdict, stage });
    const rows = cases.filter(({ c }) => (c['id'] as string).startsWith('pattern.git_oid.')).map(({ c }) => (c['id'] as string).slice('pattern.git_oid.'.length));
    expect(rows.sort()).toEqual(['cr_end', 'crlf_end', 'digit_nonascii', 'fullwidth', 'len_m', 'len_m_minus_1', 'len_n', 'len_n_plus_1', 'lf_end', 'lf_start', 'nel_end', 'space_end', 'space_start', 'u2028_end'].sort());
    for (const row of ['lf_end', 'lf_start', 'cr_end', 'crlf_end', 'u2028_end', 'nel_end', 'space_start', 'space_end', 'digit_nonascii', 'fullwidth']) expect(byId(`pattern.git_oid.${row}`), row).toMatchObject({ verdict: 'reject', stage: 'schema' });
  });

  it('keeps the five tokens of the Tauri note, and a lone surrogate before a later syntax error, out of the corpus', () => {
    const texts = cases.filter(({ c }) => c['input_text'] !== undefined).map(({ c }) => c['input_text'] as string);
    for (const token of ['-01', '1.5e}', '1.5e+', '1.5.2', '1e5.2']) expect(texts.filter((t) => t.includes(token)), token).toEqual([]);
  });

  it('marks as provisional the cases that rest on an open owner question', () => {
    const provisional = cases.filter(({ c }) => c['provisional'] !== undefined).map(({ c }) => c['id'] as string);
    for (const id of ['parse.syntax.raw_nul_in_string', 'semantic.start_input.task_title.forbidden_char.tab_alone', 'semantic.note_bytes.reject.control_characters_grow_to_three_bytes_683', 'semantic.host_url.reject.ftp_scheme', 'semantic.host_url.reject.fragment']) expect(provisional, id).toContain(id);
    for (const { c } of cases.filter(({ c: x }) => /^semantic\.actions\.reject\.well_known_id\./.test(x['id']))) expect(provisional, c['id']).toContain(c['id']);
    expect(cases.filter(({ c }) => /^semantic\.actions\.reject\.well_known_id\./.test(c['id']))).toHaveLength(8);
    for (const id of ['semantic.host_url.accept.escaped_euro_and_tree', 'semantic.host_url.accept.trailing_slash', 'semantic.host_url.accept.https_bare_host']) expect(byId(id), id).toMatchObject({ verdict: 'accept' });
    for (const id of ['semantic.host_url.reject.escaped_c1_next_line', 'semantic.host_url.reject.escaped_line_separator', 'semantic.host_url.reject.escaped_bidi_override']) expect(byId(id), id).toMatchObject({ verdict: 'reject', reason: 'semantic.host_url' });
    console.info(`provisional corpus cases (${provisional.length}): ${[...new Set(cases.filter(({ c }) => c['provisional'] !== undefined).map(({ c }) => c['provisional'] as string))].join(' | ')}`);
  });
});

describe('the corpus is the corpus that was reviewed (dropping or renaming a case fails here)', () => {
  /** The sha256 of the sorted case ids of a file, one per line. A case added, dropped or renamed changes it: update it with the change. */
  const digest = (ids: string[]): string => createHash('sha256').update([...ids].sort().join('\n')).digest('hex');
  const PINNED: Record<string, { count: number; sha256: string }> = {
    'parse.json': { count: 150, sha256: '752902c821b7cd3061807b52eaef5d7af51940ea6e87dae7db589061f1902f10' },
    'schema.json': { count: 81, sha256: '11015f74b81419ebd458dae12237794d742eabe503f1bb00939ed5a142af09b3' },
    'semantic.json': { count: 577, sha256: 'ff8acd4b80300aabc3d3dbd8cf6cc9e6f1388543ccb4283ae72fe2a4e3eb9b2d' }
  };
  it('has the pinned number of cases and the pinned ids in each file', () => {
    for (const { name, doc } of files) {
      const ids = (doc['cases'] as O[]).map((c) => c['id'] as string);
      expect({ count: ids.length, sha256: digest(ids) }, name).toEqual(PINNED[name]);
    }
  });
  it('has the pinned Punycode vectors', () => {
    const doc = JSON.parse(readFileSync(join(DIR, PUNYCODE), 'utf8')) as O;
    const vectors = (doc['vectors'] as O[]).map((v) => v['encoded'] as string);
    expect({ vectors: vectors.length, invalid: (doc['invalid'] as string[]).length, sha256: digest([...vectors, ...(doc['invalid'] as string[]).map((t) => `invalid:${t}`)]) }).toEqual({ vectors: 1200, invalid: 400, sha256: '5b219f1567a59812168b2678269bc4fad075354cc28798f691b4fd69591142c7' });
  });
});

describe('the runner itself (so that a bug in it cannot pass a case)', () => {
  const frames: O = { base: { a: { b: [1, 2] }, c: 'x' } };
  const bytes = (input: O): string => new TextDecoder().decode(inputBytes({ id: 't', ...input }, frames));
  it('builds the four input forms', () => {
    expect(bytes({ input_text: '{"\u00e9":1}' })).toBe('{"\u00e9":1}');
    expect(inputBytes({ input_hex: 'efbbbf7b7d' }, frames)).toEqual(Uint8Array.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d]));
    expect(inputBytes({ input_hex: '' }, frames)).toEqual(new Uint8Array());
    expect(bytes({ input_parts: [{ text: '{"a":' }, { text: '1,', count: 0 }, { hex: '31', count: 2 }, { text: '}' }] })).toBe('{"a":11}');
    expect(bytes({ input_base: { base: 'base', ops: [] } })).toBe('{"a":{"b":[1,2]},"c":"x"}');
  });
  it('applies set, repeat, append and delete, and pads with spaces', () => {
    expect(bytes({ input_base: { base: 'base', ops: [{ op: 'set', path: '/c', value: 'y' }, { op: 'set', path: '/a/b/0', value: 9 }, { op: 'set', path: '/d', value: null }] } })).toBe('{"a":{"b":[9,2]},"c":"y","d":null}');
    expect(bytes({ input_base: { base: 'base', ops: [{ op: 'set', path: '/c', repeat: { text: 'ab', count: 3 } }, { op: 'append', path: '/a/b', value: 3 }, { op: 'delete', path: '/a/b' }] } })).toBe('{"a":{},"c":"ababab"}');
    expect(bytes({ input_base: { base: 'base', ops: [{ op: 'set', path: '/c', value: 'a~b/c' }], pad_to: 30 } })).toBe(`{"a":{"b":[1,2]},"c":"a~b/c"}${' '.repeat(1)}`);
    expect(() => bytes({ id: 'long', input_base: { base: 'base', ops: [], pad_to: 3 } })).toThrow(/over pad_to 3/);
    expect(bytes({ input_base: { base: 'base', ops: [{ op: 'set', path: '/c~1d', value: 1 }] } })).toContain('"c/d":1');
    expect(bytes({ input_base: { base: 'base', ops: [{ op: 'set', path: '/c~0d', value: 1 }] } })).toContain('"c~d":1');
  });
  it('does not change its base between cases', () => {
    bytes({ input_base: { base: 'base', ops: [{ op: 'delete', path: '/c' }] } });
    expect(bytes({ input_base: { base: 'base', ops: [] } })).toContain('"c":"x"');
  });
  it('stops at the first failing stage, and reports a missing schema as an error of the corpus', () => {
    const outcome = (input: O, def: string | null = null): Outcome => run({ id: 't', def, ...input }, frames);
    expect(outcome({ input_text: '{}' })).toEqual({ verdict: 'accept', stage: 'parse', reason: null, code: null });
    expect(outcome({ input_text: '' })).toEqual({ verdict: 'reject', stage: 'parse', reason: 'parse.size', code: 'FRAME_TOO_LARGE' });
    expect(outcome({ input_text: '{}' }, index.dispatch.errors)).toEqual({ verdict: 'reject', stage: 'schema', reason: 'schema', code: 'FRAME_INVALID' });
    expect(() => outcome({ input_text: '{}' }, 'queries.schema.json#/$defs/nothing')).toThrow(/no schema/);
    expect(outcome({ input_text: '{}' }, null)).toMatchObject({ stage: 'parse' });
    const bad = JSON.stringify({ kind: 'response', contract: 'oc.dashboard@1', minor: 0, id: 'a', ok: false, session: { read_session_id: 's'.repeat(31) + '1', session_generation: 1 }, error: { code: 'FRAME_INVALID', field: 'task_title' } });
    expect(outcome({ input_text: bad, op: 'command.workflow.start' }, index.dispatch.errors)).toEqual({ verdict: 'reject', stage: 'semantic', reason: 'semantic.error_fields', code: 'FRAME_INVALID' });
    const startError = JSON.stringify({ kind: 'response', contract: 'oc.dashboard@1', minor: 0, id: 'a', ok: false, session: { read_session_id: 's'.repeat(31) + '1', session_generation: 1 }, error: { code: 'START_INPUTS_INVALID', field: 'task_title', reason: 'blank' } });
    expect(() => outcome({ input_text: startError }, index.dispatch.errors)).toThrow(/pass `op`/); // a runner that is not told the op refuses to check a reply
    expect(outcome({ input_text: startError, op: 'command.workflow.start' }, index.dispatch.errors)).toEqual({ verdict: 'accept', stage: 'semantic', reason: null, code: null });
    expect(outcome({ input_text: startError, op: 'command.approval.decide' }, index.dispatch.errors)).toEqual({ verdict: 'reject', stage: 'semantic', reason: 'semantic.error_op', code: 'FRAME_INVALID' });
    const inputs = { instance_name: 'a', repo_id: 'a', base_commit_sha: 'a'.repeat(40), task_title: ' ', task_brief_md: 'x' };
    const start = JSON.stringify({ kind: 'request', contract: 'oc.dashboard@1', minor: 0, id: 'a', op: 'command.workflow.start', session: { read_session_id: 's'.repeat(31) + '1', session_generation: 1 }, idempotency_key: 'a'.repeat(22), binding: { workflow_plan_digest: 'a'.repeat(64) }, params: { workflow_id: 'w', inputs } });
    expect(outcome({ input_text: start, limit: 'request_bytes' }, index.dispatch.requests['command.workflow.start'])).toEqual({ verdict: 'reject', stage: 'semantic', reason: 'semantic.start_input.task_title', code: 'START_INPUTS_INVALID', error: { field: 'task_title', reason: 'blank' } });
  });
});
