// The portable subset's keyword allowlist (WALKTHROUGH 2.2), as the loader of this lane enforces it.
//
// 2.2: "The Python and Rust loaders also refuse, at load, any keyword outside the allowlist at any depth, including inside `$defs`
// nothing references, because silently ignoring a keyword is how a small validator fails open." The generators of this lane
// (codegen.ts) are the TypeScript loaders: they refuse a schema that uses one before they emit anything. lint.ts (L1 to L12) is the
// separate, wider rule set and is not this file; the constants below are exported so that it can import them.
//
// Beyond the keyword list, the loader refuses every shape that would let the generators and the other validators read one schema two
// ways, or let schema text reach generated code as anything but a JSON literal:
//   - `$schema` and `$id` only at the document root, with the one dialect and the file's own `$id`;
//   - `$defs` only at the document root, and every `$defs` key a name of the `$ref` grammar (it becomes a type name);
//   - every object closed: an object (a `type` that includes `object`, or `properties`) declares `additionalProperties: false`, and nothing
//     but `false` is accepted for it anywhere (2.2 "Objects");
//   - `oneOf` alone, as `$ref` is alone: no assertion keyword beside either;
//   - property names of the 2.2 grammar `^[a-z][a-z0-9_]{0,47}$` (they become property names of a type);
//   - annotation names `x-oc-` plus lower-case words, so a registry cannot make `discriminator` or `x-other` a keyword.
import { SCHEMA_BASE } from './schema-index';
import type { JsonObject, JsonValue } from './parse';

/** The keywords 2.2 allows, besides the registered `x-oc-*` annotations (named by index.json `annotations`). */
export const ALLOWED_KEYWORDS: readonly string[] = [
  '$schema', '$id', '$ref', '$defs', '$comment', 'title', 'description', 'type', 'enum', 'const', 'properties', 'required',
  'additionalProperties', 'items', 'minItems', 'maxItems', 'minLength', 'maxLength', 'pattern', 'minimum', 'maximum', 'oneOf'
];

/** The `type` values 2.2 allows. */
export const ALLOWED_TYPES: readonly string[] = ['object', 'array', 'string', 'integer', 'boolean', 'null'];

/** Keywords that may sit beside `$ref`: 2.2 says only that "a `$ref` has no assertion keyword beside it". */
export const REF_SIBLINGS: readonly string[] = ['$ref', '$comment', 'title', 'description'];

/** Keywords that may sit beside `oneOf`, which is a tagged union and nothing else (2.2): the same rule as for `$ref`. */
export const ONEOF_SIBLINGS: readonly string[] = ['oneOf', '$comment', 'title', 'description'];

/** 2.1: every file declares this dialect. */
export const DIALECT = 'https://json-schema.org/draft/2020-12/schema';

/** The name of an annotation the registry may add. */
export const ANNOTATION_NAME = /^x-oc-[a-z-]+$/;

/** A `$defs` key: the `$ref` name grammar (codegen-model.ts REF), one letter first, and short enough to be a type name. */
export const DEF_NAME = /^[A-Za-z]\w{0,63}$/;

/** Property names that become `data.constructor` in Ajv's code, a way to the function constructor: refused as property names and as `required` entries. */
export const FORBIDDEN_PROPERTY_NAMES: readonly string[] = ['constructor', 'prototype', '__proto__'];

/** 2.2 "Objects": property names. */
export const PROPERTY_NAME = /^[a-z][a-z0-9_]{0,47}$/;

export function isObject(value: JsonValue | undefined): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The subschemas a schema nests directly: its properties, its `items`, its `oneOf` branches and an `additionalProperties` schema
 * (not `$defs`, which sit at the root, and not `$ref` targets, which the caller follows).
 */
export function childSchemas(node: JsonObject): JsonValue[] {
  const out: JsonValue[] = [];
  const properties = node['properties'];
  if (isObject(properties)) for (const child of Object.values(properties)) out.push(child); // not push(...list): a call spreads onto the stack, and a schema can have very many
  const items = node['items'];
  if (items !== undefined) out.push(items);
  const branches = node['oneOf'];
  if (Array.isArray(branches)) for (const branch of branches) out.push(branch);
  const extra = node['additionalProperties'];
  if (isObject(extra)) out.push(extra);
  return out;
}

/** A schema's `type` as a list: none, one name, or the list it already is. */
function typeList(type: JsonValue | undefined): JsonValue[] {
  if (type === undefined) return [];
  return Array.isArray(type) ? type : [type];
}

/** The keyword rules of one schema object: every key is on the allowlist, `$ref` and `oneOf` stand alone, the root-only keys stay at the root. */
function keywordProblems(node: JsonObject, at: string, annotations: ReadonlySet<string>, root: boolean, out: string[]): void {
  const known = (key: string): boolean => ALLOWED_KEYWORDS.includes(key) || (annotations.has(key) && ANNOTATION_NAME.test(key));
  const alone = (siblings: readonly string[], key: string): boolean => siblings.includes(key) || annotations.has(key);
  for (const key of Object.keys(node)) {
    if (!known(key)) out.push(`${at}: keyword ${JSON.stringify(key)} is outside the portable subset`);
    else if ('$ref' in node && !alone(REF_SIBLINGS, key)) {
      out.push(`${at}: ${JSON.stringify(key)} beside $ref (a $ref has no assertion keyword beside it)`);
    } else if ('oneOf' in node && !alone(ONEOF_SIBLINGS, key)) {
      out.push(`${at}: ${JSON.stringify(key)} beside oneOf (a oneOf is a tagged union and has no assertion keyword beside it)`);
    } else if (!root && (key === '$schema' || key === '$id' || key === '$defs')) {
      out.push(`${at}: ${JSON.stringify(key)} is allowed only at the document root`);
    }
  }
}

function typeProblems(type: JsonValue | undefined, at: string, out: string[]): void {
  for (const t of typeList(type)) {
    if (typeof t !== 'string' || !ALLOWED_TYPES.includes(t)) out.push(`${at}: type ${JSON.stringify(t)} is outside the portable subset`);
  }
}

function forbiddenName(at: string, name: string): string {
  return `${at}: the property name ${JSON.stringify(name)} is refused (it would put ${name} into the generated validators)`;
}

/** A `required` entry names a property, so the same names are refused there. */
function requiredProblems(node: JsonObject, at: string, out: string[]): void {
  const required = node['required'];
  if (!Array.isArray(required)) return;
  for (const name of required) if (typeof name === 'string' && FORBIDDEN_PROPERTY_NAMES.includes(name)) out.push(forbiddenName(at, name));
}

/** One name of `properties` or `$defs`: it follows the grammar of its map, a property is not a forbidden name, and its schema is checked in turn. */
function entryProblems(keyword: 'properties' | '$defs', name: string, child: JsonValue, at: string, annotations: ReadonlySet<string>, out: string[]): void {
  const grammar = keyword === 'properties' ? PROPERTY_NAME : DEF_NAME;
  if (!grammar.test(name)) out.push(`${at}/${keyword}: the name ${JSON.stringify(name)} does not match ${grammar.source}`);
  if (keyword === 'properties' && FORBIDDEN_PROPERTY_NAMES.includes(name)) out.push(forbiddenName(at, name));
  schemaProblems(child, `${at}/${keyword}/${name}`, annotations, false, out);
}

/** `properties` and `$defs`: each is an object of schemas whose names follow their grammar, and each schema is checked in turn. */
function mapProblems(node: JsonObject, at: string, annotations: ReadonlySet<string>, out: string[]): void {
  for (const [keyword, map] of [['properties', node['properties']], ['$defs', node['$defs']]] as const) {
    if (map === undefined) continue;
    if (!isObject(map)) out.push(`${at}/${keyword}: must be an object of schemas`);
    else for (const [name, child] of Object.entries(map)) entryProblems(keyword, name, child, at, annotations, out);
  }
}

/** 2.2: every object is closed. An object (a `type` with `object`, or `properties`) declares `additionalProperties: false`, and nothing else is accepted. */
function closedProblems(node: JsonObject, at: string, annotations: ReadonlySet<string>, out: string[]): void {
  const extra = node['additionalProperties'];
  const isObjectSchema = node['properties'] !== undefined || typeList(node['type']).includes('object');
  if (extra === false || (extra === undefined && !isObjectSchema)) return;
  out.push(`${at}: additionalProperties must be false (2.2: every object is closed)`);
  if (isObject(extra)) schemaProblems(extra, `${at}/additionalProperties`, annotations, false, out);
}

/** `items` and the `oneOf` branches. */
function applicatorProblems(node: JsonObject, at: string, annotations: ReadonlySet<string>, out: string[]): void {
  if (node['items'] !== undefined) schemaProblems(node['items'], `${at}/items`, annotations, false, out);
  const branches = node['oneOf'];
  if (branches === undefined) return;
  if (!Array.isArray(branches)) out.push(`${at}/oneOf: must be an array of schemas`);
  else branches.forEach((branch, i) => schemaProblems(branch, `${at}/oneOf/${i}`, annotations, false, out));
}

function schemaProblems(node: JsonValue, at: string, annotations: ReadonlySet<string>, root: boolean, out: string[]): void {
  if (!isObject(node)) {
    out.push(`${at}: a schema must be an object`);
    return;
  }
  keywordProblems(node, at, annotations, root, out);
  typeProblems(node['type'], at, out);
  mapProblems(node, at, annotations, out);
  requiredProblems(node, at, out);
  closedProblems(node, at, annotations, out);
  applicatorProblems(node, at, annotations, out);
}

/**
 * Every use of a keyword outside the allowlist, at any depth (unreferenced `$defs` included), and every other shape listed in the
 * header, in the schema file FILE whose document is DOC.
 */
export function subsetProblems(doc: JsonObject, file: string, annotations: ReadonlySet<string>): string[] {
  const out: string[] = [];
  if (doc['$schema'] !== DIALECT) out.push(`${file}: $schema must be ${DIALECT} at the document root`);
  if (doc['$id'] !== SCHEMA_BASE + file) out.push(`${file}: $id must be ${SCHEMA_BASE}${file} at the document root`);
  schemaProblems(doc, file, annotations, true, out);
  return out;
}
