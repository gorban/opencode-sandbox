// What the two generators read: the schema directory, loaded once, checked and parsed (WALKTHROUGH 2.1 to 2.3).
//
// Loading refuses, before anything is emitted:
//   - a schema directory that is not canonical (names, bytes, `$id` forms, and a stale index.json or DIGEST: run write-schema-index
//     first), because a generated file is pinned to the DIGEST it was made from;
//   - a keyword or a shape outside the portable subset, at any depth, in any `$defs` entry (subset.ts), and an annotation name that is
//     not `x-oc-` plus lower-case words;
//   - a `dispatch` table that is not closed maps of `file#/$defs/name` references that resolve.
import { MAX_FILE_BYTES, computeEntries, drift, readSchemaDir } from './schema-index';
import { parseFrame, type JsonObject, type JsonValue } from './parse';
import { ANNOTATION_NAME, isObject, subsetProblems } from './subset';

export { SCHEMA_BASE } from './schema-index';

/** Order strings by UTF-16 code unit, which is what `.sort()` with no comparator does. Not `localeCompare`: its order depends on the locale. */
export function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

export interface SchemaDoc {
  readonly path: string;
  readonly doc: JsonObject;
}

/** A `$defs` entry: the file that holds it and its name. */
export interface DefAddr {
  readonly file: string;
  readonly name: string;
}

/** The closed maps of index.json `dispatch`, wire name to `file#/$defs/name`. */
export interface Dispatch {
  readonly requests: Readonly<Record<string, string>>;
  readonly responses: Readonly<Record<string, string>>;
  readonly events: Readonly<Record<string, string>>;
  readonly errors: string;
}

export interface Contract {
  /** The schema files that have a `$id`, in index.json order (sorted by path bytes). `unicode-policy.json` is data, not here. */
  readonly docs: readonly SchemaDoc[];
  /** index.json `annotations`: each registered `x-oc-*` name with the schema of its value. */
  readonly annotations: Readonly<Record<string, JsonObject>>;
  readonly dispatch: Dispatch;
  /** The one line of schema/DIGEST. */
  readonly digest: string;
}

const REF = /^([A-Za-z0-9._-]*)#\/\$defs\/(\w+)$/;

/** Read a `$ref` of the subset: `#/$defs/name` (in FROM) or `file#/$defs/name`. */
export function parseRef(ref: string, from: string | null): DefAddr {
  const match = REF.exec(ref);
  if (match === null) throw new Error(`${JSON.stringify(ref)}: not a reference of the form file#/$defs/name`);
  const file = match[1] === '' ? from : match[1]!;
  if (file === null) throw new Error(`${JSON.stringify(ref)}: names no file`);
  return { file, name: match[2]! };
}

/** The `$defs` entry at ADDR; an unknown file or name is an error. */
export function defOf(contract: Contract, addr: DefAddr): JsonObject {
  const defs = contract.docs.find((d) => d.path === addr.file)?.doc['$defs'];
  const def = isObject(defs) && Object.hasOwn(defs, addr.name) ? defs[addr.name] : undefined;
  if (!isObject(def)) throw new Error(`${addr.file}#/$defs/${addr.name}: no such definition`);
  return def;
}

function expectObject(value: JsonValue | undefined, what: string): JsonObject {
  if (!isObject(value)) throw new Error(`${what}: must be an object`);
  return value;
}

/** One schema file under the strict parsing profile. drift() has already refused a file the profile refuses, so it parses. */
function parseStrict(bytes: Uint8Array): JsonObject {
  return (parseFrame(bytes, MAX_FILE_BYTES) as { ok: true; value: JsonObject }).value;
}

/** A wire name: `query.inbox.get`, `invalidate`. It becomes a key of a dispatch table, so `__proto__` and the mixed-case Object.prototype names are not wire names. */
export const WIRE_NAME = /^[a-z][a-z0-9_.]{0,63}$/;

function refMap(value: JsonValue | undefined, what: string, contract: Contract): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const [name, ref] of Object.entries(expectObject(value, what))) {
    if (!WIRE_NAME.test(name)) throw new Error(`${what}: the wire name ${JSON.stringify(name)} does not match ${WIRE_NAME.source}`);
    out[name] = checkedRef(ref, `${what}/${name}`, contract);
  }
  return out;
}

function checkedRef(value: JsonValue | undefined, what: string, contract: Contract): string {
  if (typeof value !== 'string') throw new Error(`${what}: must be a string reference`);
  defOf(contract, parseRef(value, null));
  return value;
}

/** Load and check the schema directory DIR. Throws one Error naming the first problem. */
export function loadContract(dir: string): Contract {
  const files = readSchemaDir(dir);
  const problems = drift(files);
  if (problems.length > 0) throw new Error(`${problems[0]} (run write-schema-index first)`);
  const byPath = new Map(files.map((f) => [f.path, f.bytes]));
  const index = parseStrict(byPath.get('index.json')!);
  const annotations: Record<string, JsonObject> = {};
  for (const [name, row] of Object.entries(expectObject(index['annotations'], 'index.json annotations'))) {
    if (!ANNOTATION_NAME.test(name)) throw new Error(`annotation ${JSON.stringify(name)}: a registered annotation is named ${ANNOTATION_NAME.source}`);
    annotations[name] = expectObject(expectObject(row, `annotation ${name}`)['value'], `annotation ${name} value`);
  }
  const docs = computeEntries(files)
    .filter((e) => e.id !== null)
    .map((e) => ({ path: e.path, doc: parseStrict(byPath.get(e.path)!) }));
  for (const d of docs) expectObject(d.doc['$defs'], `${d.path} $defs`);
  const known = new Set(Object.keys(annotations));
  for (const d of docs) {
    const bad = subsetProblems(d.doc, d.path, known);
    if (bad.length > 0) throw new Error(bad[0]);
  }
  const partial: Contract = { docs, annotations, dispatch: { requests: {}, responses: {}, events: {}, errors: '' }, digest: '' };
  const wire = expectObject(index['dispatch'], 'index.json dispatch');
  const dispatch: Dispatch = {
    requests: refMap(wire['requests'], 'dispatch/requests', partial),
    responses: refMap(wire['responses'], 'dispatch/responses', partial),
    events: refMap(wire['events'], 'dispatch/events', partial),
    errors: checkedRef(wire['errors'], 'dispatch/errors', partial)
  };
  const digest = new TextDecoder().decode(byPath.get('DIGEST')!).trim();
  return { docs, annotations, dispatch, digest };
}
