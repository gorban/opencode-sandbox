// subset.ts: the portable subset's keyword allowlist (WALKTHROUGH 2.2), as the TypeScript loader enforces it, and the shapes beyond the
// keyword list that keep schema text out of generated code and keep every validator reading one schema.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { SCHEMA_BASE } from './schema-index';
import {
  ALLOWED_KEYWORDS, ALLOWED_TYPES, ANNOTATION_NAME, DEF_NAME, DIALECT, FORBIDDEN_PROPERTY_NAMES, ONEOF_SIBLINGS, PROPERTY_NAME, REF_SIBLINGS, childSchemas, isObject, subsetProblems
} from './subset';
import type { JsonObject } from './parse';

const NOTES = new Set(['x-oc-max-bytes']);
const root = (extra: JsonObject): JsonObject => ({ $schema: DIALECT, $id: `${SCHEMA_BASE}f.json`, ...extra });
const problems = (extra: JsonObject, notes: ReadonlySet<string> = NOTES): string[] => subsetProblems(root(extra), 'f.json', notes);

describe('the allowlist', () => {
  it('is the 2.2 list: 22 keywords and six types', () => {
    expect(ALLOWED_KEYWORDS).toHaveLength(22);
    for (const banned of ['allOf', 'anyOf', 'not', 'if', 'format', 'patternProperties', 'uniqueItems', 'multipleOf', 'default', 'examples', '$anchor', '$dynamicRef']) {
      expect(ALLOWED_KEYWORDS).not.toContain(banned);
    }
    expect(ALLOWED_TYPES).toEqual(['object', 'array', 'string', 'integer', 'boolean', 'null']);
    expect(REF_SIBLINGS).toEqual(['$ref', '$comment', 'title', 'description']);
  });

  it('is the sentence of WALKTHROUGH 2.2 "Allowed keywords", keyword for keyword and type for type', () => {
    // The harness stages WALKTHROUGH.md read-only for this spec; the lint stream imports the same two constants.
    const text = readFileSync(new URL('../../../../../docs/prds/spikes/m/ui-contract/WALKTHROUGH.md', import.meta.url), 'utf8');
    const start = text.indexOf('**Allowed keywords.**');
    expect(start).toBeGreaterThan(0);
    const sentence = text.slice(start, text.indexOf('\n\n', start)).replace(/\s+/g, ' ');
    const [listed] = sentence.split(' and the registered ');
    expect(sentence).toContain('the registered `x-oc-*` annotations');
    const types = /`type` \(([^)]*)\)/.exec(listed!)![1]!;
    const names = (part: string): string[] => [...part.matchAll(/`([^`]+)`/g)].map((m) => m[1]!);
    expect(names(types)).toEqual(ALLOWED_TYPES);
    expect(names(listed!.replace(/\([^)]*\)/, ''))).toEqual([...ALLOWED_KEYWORDS]);
  });
});

describe('the name grammars', () => {
  it('accept the names the schema uses and refuse code, line breaks, leading digits and long names', () => {
    expect(['Authored', 'req_inbox_get', 'a'.repeat(64)].map((n) => DEF_NAME.test(n))).toEqual([true, true, true]);
    for (const bad of ['', '1a', '_a', 'a'.repeat(65), 'x = 1; console.log(1); export type Y', 'a\nb', 'import("data:text/javascript,1");//', 'a-b', 'a b', 'é']) {
      expect(DEF_NAME.test(bad), JSON.stringify(bad)).toBe(false);
    }
    expect(['kind', 'a1_b', 'a'.repeat(48)].map((n) => PROPERTY_NAME.test(n))).toEqual([true, true, true]);
    for (const bad of ['', 'Kind', '1a', '_a', 'a'.repeat(49), 'a-b', 'a\nb', 'a b']) expect(PROPERTY_NAME.test(bad), JSON.stringify(bad)).toBe(false);
    expect(['x-oc-max-bytes', 'x-oc-a'].map((n) => ANNOTATION_NAME.test(n))).toEqual([true, true]);
    for (const bad of ['discriminator', 'x-other', 'x-oc-', 'X-oc-a', 'x-oc-A', 'x-oc-a\n', 'x-oc-a_b']) expect(ANNOTATION_NAME.test(bad), JSON.stringify(bad)).toBe(false);
  });
});

describe('isObject and childSchemas', () => {
  it('tells an object from null, an array, a scalar and undefined', () => {
    expect([{}, null, [], 'x', 1, undefined].map(isObject)).toEqual([true, false, false, false, false, false]);
  });
  it('lists properties, items, oneOf branches and an additionalProperties schema, and nothing else', () => {
    const a = { type: 'string' };
    const b = { type: 'integer' };
    const c = { const: 1 };
    const d = { type: 'null' };
    expect(childSchemas({ properties: { a, b }, items: c, oneOf: [a], additionalProperties: d, $defs: { x: a }, not: a })).toEqual([a, b, c, a, d]);
    expect(childSchemas({ type: 'string', additionalProperties: false })).toEqual([]);
    expect(childSchemas({ properties: 5, oneOf: 5 })).toEqual([]);
  });
  it('lists hundreds of thousands of children without spreading them onto the stack', () => {
    const leaf = { type: 'null' };
    const properties = Object.fromEntries(Array.from({ length: 200_000 }, (_, i) => [`p${i}`, leaf]));
    expect(childSchemas({ properties, oneOf: Array.from({ length: 200_000 }, () => leaf) })).toHaveLength(400_000);
  });
});

describe('subsetProblems', () => {
  it('accepts a schema that uses only the allowlist and the registered annotations', () => {
    expect(
      problems({
        $comment: 'c', title: 't', description: 'd',
        $defs: {
          a: { type: 'string', enum: ['x'], minLength: 1, maxLength: 2, pattern: '^a$', 'x-oc-max-bytes': 8 },
          b: { type: ['object', 'null'], properties: { p: { $ref: '#/$defs/a', $comment: 'c', 'x-oc-max-bytes': 1 } }, required: ['p'], additionalProperties: false },
          c: { type: 'array', items: { const: 1 }, minItems: 0, maxItems: 3 },
          d: { type: 'integer', minimum: 0, maximum: 9 },
          e: { oneOf: [{ $ref: '#/$defs/a' }, { type: 'boolean' }, { type: 'null' }] }
        }
      })
    ).toEqual([]);
  });

  it('refuses a keyword outside the allowlist at any depth, in an unreferenced $defs entry, a property, items and a oneOf branch', () => {
    expect(problems({ $defs: { unused: { type: 'string', format: 'uri' } } })).toEqual([
      'f.json/$defs/unused: keyword "format" is outside the portable subset'
    ]);
    expect(problems({ allOf: [] })).toEqual(['f.json: keyword "allOf" is outside the portable subset']);
    expect(problems({ properties: { p: { not: {} } }, additionalProperties: false })).toEqual(['f.json/properties/p: keyword "not" is outside the portable subset']);
    expect(problems({ items: { uniqueItems: true } })).toEqual(['f.json/items: keyword "uniqueItems" is outside the portable subset']);
    expect(problems({ $defs: { A: { oneOf: [{ type: 'string' }, { default: 1 }] } } })).toEqual(['f.json/$defs/A/oneOf/1: keyword "default" is outside the portable subset']);
    expect(problems({ 'x-oc-unregistered': 1 })).toEqual(['f.json: keyword "x-oc-unregistered" is outside the portable subset']);
  });

  it('walks an additionalProperties subschema, and refuses any value but false (every object is closed)', () => {
    const open = { not: {}, if: {}, patternProperties: {}, format: 'uri' };
    const found = problems({ $defs: { a: { type: 'object', additionalProperties: open } } });
    expect(found).toEqual([
      'f.json/$defs/a: additionalProperties must be false (2.2: every object is closed)',
      'f.json/$defs/a/additionalProperties: keyword "not" is outside the portable subset',
      'f.json/$defs/a/additionalProperties: keyword "if" is outside the portable subset',
      'f.json/$defs/a/additionalProperties: keyword "patternProperties" is outside the portable subset',
      'f.json/$defs/a/additionalProperties: keyword "format" is outside the portable subset'
    ]);
    expect(problems({ additionalProperties: true })).toEqual(['f.json: additionalProperties must be false (2.2: every object is closed)']);
    expect(problems({ additionalProperties: {} })).toEqual(['f.json: additionalProperties must be false (2.2: every object is closed)']);
    expect(problems({ additionalProperties: 'x' })).toEqual(['f.json: additionalProperties must be false (2.2: every object is closed)']);
    expect(problems({ additionalProperties: false })).toEqual([]);
  });

  it('refuses an object that does not declare additionalProperties: false: a type object, a type list with object, properties alone', () => {
    const open = 'additionalProperties must be false (2.2: every object is closed)';
    expect(problems({ $defs: { A: { type: 'object', properties: {}, required: [] } } })).toEqual([`f.json/$defs/A: ${open}`]);
    expect(problems({ $defs: { A: { type: ['object', 'null'], properties: {}, required: [] } } })).toEqual([`f.json/$defs/A: ${open}`]);
    expect(problems({ $defs: { A: { properties: {}, required: [] } } })).toEqual([`f.json/$defs/A: ${open}`]);
    expect(problems({ $defs: { A: { type: 'object' } } })).toEqual([`f.json/$defs/A: ${open}`]);
    expect(problems({ $defs: { A: { type: 'object', additionalProperties: false }, B: { type: ['null', 'object'], additionalProperties: false } } })).toEqual([]);
    expect(problems({ $defs: { A: { type: 'string' }, B: { type: ['string', 'null'] }, C: { type: 'array', items: { type: 'string' } } } })).toEqual([]);
  });

  it('refuses an assertion keyword beside oneOf, as beside $ref', () => {
    const branches = [{ type: 'string' }, { type: 'null' }];
    expect(problems({ $defs: { A: { oneOf: branches, type: 'string' } } })).toEqual(['f.json/$defs/A: "type" beside oneOf (a oneOf is a tagged union and has no assertion keyword beside it)']);
    expect(problems({ $defs: { A: { oneOf: branches, maxLength: 3, pattern: '^a$' } } })).toHaveLength(2);
    expect(problems({ $defs: { A: { oneOf: branches, title: 't', description: 'd', $comment: 'c', 'x-oc-max-bytes': 1 } } })).toEqual([]);
    expect(ONEOF_SIBLINGS).toEqual(['oneOf', '$comment', 'title', 'description']);
  });

  it('allows $schema and $id only at the document root, with the one dialect and the file own $id', () => {
    expect(subsetProblems({ $id: `${SCHEMA_BASE}f.json`, $defs: {} }, 'f.json', NOTES)).toEqual([`f.json: $schema must be ${DIALECT} at the document root`]);
    expect(subsetProblems({ $schema: 'https://json-schema.org/draft-07/schema#', $id: `${SCHEMA_BASE}f.json` }, 'f.json', NOTES)).toEqual([
      `f.json: $schema must be ${DIALECT} at the document root`
    ]);
    expect(subsetProblems({ $schema: DIALECT, $defs: {} }, 'f.json', NOTES)).toEqual([`f.json: $id must be ${SCHEMA_BASE}f.json at the document root`]);
    expect(subsetProblems({ $schema: DIALECT, $id: `${SCHEMA_BASE}g.json` }, 'f.json', NOTES)).toEqual([`f.json: $id must be ${SCHEMA_BASE}f.json at the document root`]);
    // a nested $id with its own $defs splits $ref resolution between Ajv and the other loaders; a nested $schema makes jsonschema reselect its class
    expect(problems({ $defs: { a: { type: 'object', $id: 'https://oc-sandbox.invalid/other', $defs: { b: { type: 'string' } }, properties: {}, required: [], additionalProperties: false } } })).toEqual([
      'f.json/$defs/a: "$id" is allowed only at the document root',
      'f.json/$defs/a: "$defs" is allowed only at the document root'
    ]);
    expect(problems({ $defs: { a: { type: 'string', $schema: DIALECT } } })).toEqual(['f.json/$defs/a: "$schema" is allowed only at the document root']);
    expect(problems({ properties: { p: { type: 'string', $id: 'x' } }, additionalProperties: false })).toEqual(['f.json/properties/p: "$id" is allowed only at the document root']);
    expect(problems({ items: { type: 'string', $schema: DIALECT } })).toEqual(['f.json/items: "$schema" is allowed only at the document root']);
  });

  it('refuses a $defs key that is not a $ref name, and a property name that is not 2.2 grammar', () => {
    const key = 'x = 1; console.log(globalThis.process.env); export type Y';
    expect(problems({ $defs: { [key]: { type: 'string' } } })).toEqual([`f.json/$defs: the name ${JSON.stringify(key)} does not match ${DEF_NAME.source}`]);
    expect(problems({ $defs: { 'a\nb': { type: 'string' } } })).toEqual([`f.json/$defs: the name "a\\nb" does not match ${DEF_NAME.source}`]);
    expect(problems({ $defs: { 'import("data:text/javascript,1");//': { type: 'string' } } })).toHaveLength(1);
    expect(problems({ properties: { 'a-b': { type: 'string' }, Kind: { type: 'string' } }, additionalProperties: false })).toEqual([
      `f.json/properties: the name "a-b" does not match ${PROPERTY_NAME.source}`,
      `f.json/properties: the name "Kind" does not match ${PROPERTY_NAME.source}`
    ]);
    expect(problems({ $defs: { Ok_1: { type: 'string' } }, properties: { a1_b: { type: 'string' } }, additionalProperties: false })).toEqual([]);
  });

  it('refuses a property name, and a required entry, that would put constructor, prototype or __proto__ into generated code', () => {
    expect(FORBIDDEN_PROPERTY_NAMES).toEqual(['constructor', 'prototype', '__proto__']);
    const refused = (name: string): string => `the property name ${JSON.stringify(name)} is refused (it would put ${name} into the generated validators)`;
    for (const name of ['constructor', 'prototype']) {
      expect(problems({ $defs: { A: { type: 'object', properties: { [name]: { type: 'string' } }, additionalProperties: false } } })).toEqual([`f.json/$defs/A: ${refused(name)}`]);
      expect(problems({ $defs: { A: { type: 'object', properties: {}, required: [name], additionalProperties: false } } })).toEqual([`f.json/$defs/A: ${refused(name)}`]);
    }
    // __proto__ is also outside the 2.2 name grammar, so the grammar refuses it too
    const proto = problems({ $defs: { A: { type: 'object', properties: JSON.parse('{"__proto__": {"type": "string"}}'), required: ['__proto__'], additionalProperties: false } } });
    expect(proto).toEqual(expect.arrayContaining([expect.stringContaining('does not match'), `f.json/$defs/A: ${refused('__proto__')}`]));
    // a name that merely contains one, a non-string required entry and a $defs key are not property names
    expect(problems({ $defs: { A: { type: 'object', properties: { constructors: { type: 'string' }, my_prototype: { type: 'string' } }, required: ['constructors', 7], additionalProperties: false }, constructor: { type: 'string' } } })).toEqual([]);
  });

  it('does not take an annotation name that is not x-oc- plus lower-case words, even from the registry', () => {
    const registry = new Set(['discriminator', 'x-other', 'x-oc-max-bytes']);
    expect(problems({ discriminator: { propertyName: 'kind' } }, registry)).toEqual(['f.json: keyword "discriminator" is outside the portable subset']);
    expect(problems({ 'x-other': 1 }, registry)).toEqual(['f.json: keyword "x-other" is outside the portable subset']);
    expect(problems({ 'x-oc-max-bytes': 1 }, registry)).toEqual([]);
  });

  it('does not read a property name or an enum member as a keyword', () => {
    expect(problems({ type: 'object', properties: { format: { type: 'string' }, not: { type: 'string' } }, additionalProperties: false, enum: ['allOf'], const: { format: 1 } })).toEqual([]);
  });

  it('refuses an assertion keyword beside $ref, and allows a comment, a title, a description and an annotation', () => {
    expect(problems({ $defs: { A: { $ref: '#/$defs/a', maxLength: 3 } } })).toEqual(['f.json/$defs/A: "maxLength" beside $ref (a $ref has no assertion keyword beside it)']);
    expect(problems({ $defs: { A: { $ref: '#/$defs/a', title: 't', description: 'd', $comment: 'c', 'x-oc-max-bytes': 1 } } })).toEqual([]);
    // a $ref at the root would not be the keyword list's problem alone: the root's own $schema and $id sit beside it
    expect(problems({ $ref: '#/$defs/a' })).toHaveLength(2);
  });

  it('refuses a type outside the six, in a list too', () => {
    expect(problems({ type: 'number' })).toEqual(['f.json: type "number" is outside the portable subset']);
    expect(problems({ type: ['string', 'float'] })).toEqual(['f.json: type "float" is outside the portable subset']);
    expect(problems({ type: [1] })).toEqual(['f.json: type 1 is outside the portable subset']);
  });

  it('refuses a schema that is not an object, and a container of the wrong shape', () => {
    expect(problems({ $defs: { A: 5 } })).toEqual(['f.json/$defs/A: a schema must be an object']);
    expect(problems({ properties: [], additionalProperties: false })).toEqual(['f.json/properties: must be an object of schemas']);
    expect(problems({ $defs: 'x' })).toEqual(['f.json/$defs: must be an object of schemas']);
    expect(problems({ $defs: { A: { oneOf: {} } } })).toEqual(['f.json/$defs/A/oneOf: must be an array of schemas']);
    expect(problems({ items: [] })).toEqual(['f.json/items: a schema must be an object']);
    expect(problems({ $defs: { A: { oneOf: [null] } } })).toEqual(['f.json/$defs/A/oneOf/0: a schema must be an object']);
  });
});
