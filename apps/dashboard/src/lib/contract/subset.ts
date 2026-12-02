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
export const DEF_NAME = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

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
  if (isObject(properties)) out.push(...Object.values(properties));
  const items = node['items'];
  if (items !== undefined) out.push(items);
  const branches = node['oneOf'];
  if (Array.isArray(branches)) out.push(...branches);
  const extra = node['additionalProperties'];
  if (isObject(extra)) out.push(extra);
  return out;
}

function schemaProblems(node: JsonValue, at: string, annotations: ReadonlySet<string>, root: boolean, out: string[]): void {
  if (!isObject(node)) {
    out.push(`${at}: a schema must be an object`);
    return;
  }
  const known = (key: string): boolean => ALLOWED_KEYWORDS.includes(key) || (annotations.has(key) && ANNOTATION_NAME.test(key));
  for (const key of Object.keys(node)) {
    if (!known(key)) out.push(`${at}: keyword ${JSON.stringify(key)} is outside the portable subset`);
    else if ('$ref' in node && !REF_SIBLINGS.includes(key) && !annotations.has(key)) {
      out.push(`${at}: ${JSON.stringify(key)} beside $ref (a $ref has no assertion keyword beside it)`);
    } else if ('oneOf' in node && !ONEOF_SIBLINGS.includes(key) && !annotations.has(key)) {
      out.push(`${at}: ${JSON.stringify(key)} beside oneOf (a oneOf is a tagged union and has no assertion keyword beside it)`);
    } else if (!root && (key === '$schema' || key === '$id' || key === '$defs')) {
      out.push(`${at}: ${JSON.stringify(key)} is allowed only at the document root`);
    }
  }
  const type = node['type'];
  for (const t of type === undefined ? [] : Array.isArray(type) ? type : [type]) {
    if (typeof t !== 'string' || !ALLOWED_TYPES.includes(t)) out.push(`${at}: type ${JSON.stringify(t)} is outside the portable subset`);
  }
  for (const [keyword, map] of [['properties', node['properties']], ['$defs', node['$defs']]] as const) {
    if (map === undefined) continue;
    if (!isObject(map)) {
      out.push(`${at}/${keyword}: must be an object of schemas`);
      continue;
    }
    const grammar = keyword === 'properties' ? PROPERTY_NAME : DEF_NAME;
    for (const [name, child] of Object.entries(map)) {
      if (!grammar.test(name)) out.push(`${at}/${keyword}: the name ${JSON.stringify(name)} does not match ${grammar.source}`);
      schemaProblems(child, `${at}/${keyword}/${name}`, annotations, false, out);
    }
  }
  const extra = node['additionalProperties'];
  const isObjectSchema = node['properties'] !== undefined || (Array.isArray(type) ? type : [type]).includes('object');
  if (extra !== false && (extra !== undefined || isObjectSchema)) {
    out.push(`${at}: additionalProperties must be false (2.2: every object is closed)`);
    if (isObject(extra)) schemaProblems(extra, `${at}/additionalProperties`, annotations, false, out);
  }
  if (node['items'] !== undefined) schemaProblems(node['items'], `${at}/items`, annotations, false, out);
  const branches = node['oneOf'];
  if (branches === undefined) return;
  if (!Array.isArray(branches)) out.push(`${at}/oneOf: must be an array of schemas`);
  else branches.forEach((branch, i) => schemaProblems(branch, `${at}/oneOf/${i}`, annotations, false, out));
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
