// Builds and checks schema/index.json `files` and schema/DIGEST (WALKTHROUGH 2.1).
//
// index.json `files` lists {path, id, sha256} for every file in schema/ except index.json and DIGEST:
// `id` is the file's `$id` or null for a data file, `sha256` is lower-case hex of the raw bytes, and the
// list is sorted by the UTF-8 bytes of `path`. DIGEST is one line: the lower-case hex SHA-256 of the lines
// `<path>\t<sha256>\n` for every regular file in schema/ except DIGEST (index.json included), sorted by
// path bytes. Nothing here reads the clock, the environment or the network.

import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseFrame, type JsonObject } from './parse';
import { compilePolicy } from './unicode';

export const INDEX_FILE = 'index.json';
export const DIGEST_FILE = 'DIGEST';

/** The `$id` of every `*.schema.json` is this base plus its file name (2.1). `.invalid` can never resolve. */
export const SCHEMA_BASE = 'https://oc-sandbox.invalid/contract/oc.dashboard/1/';

/** The only names schema/ may hold (2.1 line 1431 to 1436: "the directory may hold nothing else"). */
export const ALLOWED_FILES: readonly string[] = [
  'DIGEST', 'commands.schema.json', 'common.schema.json', 'envelope.schema.json', 'events.schema.json', 'index.json',
  'queries.schema.json', 'surface.schema.json', 'unicode-policy.json'
];

/** The cap handed to the strict parser for a schema file: far above any file here, far below memory trouble. */
export const MAX_FILE_BYTES = 16 * 1024 * 1024;

export interface SchemaFile {
  readonly path: string;
  readonly bytes: Uint8Array;
}

export interface IndexEntry {
  readonly path: string;
  readonly id: string | null;
  readonly sha256: string;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Order by the UTF-8 bytes of the path, not by UTF-16 code units. */
export function comparePathBytes(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function sortedByPath<T extends { readonly path: string }>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => comparePathBytes(a.path, b.path));
}

/** One schema file under the strict parsing profile (2.5: strict UTF-8, no BOM, no duplicate key, no float, depth 16). */
function parseStrict(file: SchemaFile): JsonObject {
  const r = parseFrame(file.bytes, MAX_FILE_BYTES);
  if (!r.ok) throw new Error(`${file.path}: refused by the strict parsing profile (${r.reason})`);
  return r.value;
}

/** The file's `$id`, or null when it has none (a data file such as unicode-policy.json). */
export function idOf(file: SchemaFile): string | null {
  const id = parseStrict(file)['$id'];
  return typeof id === 'string' ? id : null;
}

/** The `files` entries: every file except index.json and DIGEST, sorted by path bytes. */
export function computeEntries(files: readonly SchemaFile[]): IndexEntry[] {
  return sortedByPath(files.filter((f) => f.path !== INDEX_FILE && f.path !== DIGEST_FILE)).map((f) => ({
    path: f.path,
    id: idOf(f),
    sha256: sha256Hex(f.bytes)
  }));
}

/** The DIGEST value: SHA-256 over `<path>\t<sha256>\n` for every file except DIGEST, sorted by path bytes. */
export function computeDigest(files: readonly SchemaFile[]): string {
  const lines = sortedByPath(files.filter((f) => f.path !== DIGEST_FILE)).map((f) => `${f.path}\t${sha256Hex(f.bytes)}\n`);
  return createHash('sha256').update(lines.join(''), 'utf8').digest('hex');
}

/** index.json bytes: the given document with `files` replaced, 2-space indent, LF, final newline. */
export function renderIndex(index: Record<string, unknown>, entries: readonly IndexEntry[]): Uint8Array {
  const doc = { ...index, files: entries.map((e) => ({ path: e.path, id: e.id, sha256: e.sha256 })) };
  return Buffer.from(`${JSON.stringify(doc, null, 2)}\n`, 'utf8');
}

export function renderDigest(digest: string): Uint8Array {
  return Buffer.from(`${digest}\n`, 'utf8');
}

export interface Rebuilt {
  readonly entries: IndexEntry[];
  readonly index: Uint8Array;
  readonly digest: string;
}

// eslint-disable-next-line no-control-regex
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f]/;

/** The name checks: null when the name is acceptable, else the one problem. */
function nameProblem(path: string): string | null {
  if (CONTROL_CHARACTER.test(path)) return `${JSON.stringify(path)}: control character in the file name`;
  if (!ALLOWED_FILES.includes(path)) return `${JSON.stringify(path)}: not a file the layout allows`;
  return null;
}

/** The byte checks that apply to every file, DIGEST included. */
function byteProblems(f: SchemaFile): string[] {
  const out: string[] = [];
  if (f.bytes[0] === 0xef && f.bytes[1] === 0xbb && f.bytes[2] === 0xbf) out.push(`${f.path}: starts with a byte order mark`);
  if (f.bytes.includes(0x0d)) out.push(`${f.path}: contains a CR byte (LF line endings only)`);
  return out;
}

/** unicode-policy.json is a data file: no $id and no $schema, and its contents are the policy (not only its key names). */
function policyProblems(f: SchemaFile, doc: JsonObject): string[] {
  const out: string[] = [];
  if ('$id' in doc || '$schema' in doc) out.push(`${f.path}: a data file has no $id or $schema`);
  // compilePolicy (unicode.ts) refuses a wrong key set, an emptied or overlapping range list, a bad code point and an inconsistent
  // line mode, which is what every host loader would refuse too.
  try {
    compilePolicy(doc);
  } catch (e) {
    out.push((e as Error).message);
  }
  return out;
}

/** The `$id` of a schema file must be the 2.1 scheme plus its file name. */
function schemaIdProblems(f: SchemaFile, doc: JsonObject): string[] {
  const id = doc['$id'];
  if (id === SCHEMA_BASE + f.path) return [];
  return [`${f.path}: $id is ${typeof id === 'string' ? JSON.stringify(id) : 'missing'}, want ${SCHEMA_BASE}${f.path}`];
}

/** Every problem of one file, in the order the checks run: name, bytes, strict parse, then the file's own form. */
function fileProblems(f: SchemaFile): string[] {
  const named = nameProblem(f.path);
  if (named !== null) return [named];
  const out = byteProblems(f);
  if (f.path === DIGEST_FILE) return out;
  let doc: JsonObject;
  try {
    doc = parseStrict(f);
  } catch (e) {
    return [...out, (e as Error).message];
  }
  if (f.path === INDEX_FILE) return out;
  return [...out, ...(f.path === 'unicode-policy.json' ? policyProblems(f, doc) : schemaIdProblems(f, doc))];
}

/** Why this directory is not a canonical schema/: names, bytes, parsing and `$id` forms. Empty when it is canonical. */
export function validateFiles(files: readonly SchemaFile[]): string[] {
  const out = files.flatMap(fileProblems);
  // Every file of the layout must be there; DIGEST is the one the writer creates, so check mode reports it separately.
  for (const n of ALLOWED_FILES) if (n !== DIGEST_FILE && !files.some((f) => f.path === n)) out.push(`${n}: missing`);
  return out;
}

function parseIndex(files: readonly SchemaFile[]): JsonObject {
  return parseStrict(files.find((f) => f.path === INDEX_FILE)!); // validateFiles has already required and parsed it
}

/** What index.json and DIGEST must be for these files: the existing index with `files` recomputed. */
export function rebuild(files: readonly SchemaFile[]): Rebuilt {
  const bad = validateFiles(files);
  if (bad.length > 0) throw new Error(bad[0]);
  const entries = computeEntries(files);
  const index = renderIndex(parseIndex(files), entries);
  const rest = files.filter((f) => f.path !== INDEX_FILE && f.path !== DIGEST_FILE);
  const digest = computeDigest([...rest, { path: INDEX_FILE, bytes: index }]);
  return { entries, index, digest };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.compare(a, b) === 0;
}

function describeEntry(e: IndexEntry): string {
  return `${e.path} (${e.id ?? 'no $id'}, ${e.sha256})`;
}

/** The recorded `files` rows by path; a row without a string path is ignored (it then shows as a missing entry). */
function recordedRows(recorded: unknown): Map<string, unknown> {
  const have = new Map<string, unknown>();
  for (const row of Array.isArray(recorded) ? (recorded as unknown[]) : []) {
    const p = typeof row === 'object' && row !== null ? (row as Record<string, unknown>)['path'] : undefined;
    if (typeof p === 'string') have.set(p, row);
  }
  return have;
}

/** Drift of the recorded `files` list from the entries the files give. */
function entryDrift(want: readonly IndexEntry[], have: Map<string, unknown>): string[] {
  const out: string[] = [];
  for (const e of want) {
    const row = have.get(e.path);
    if (row === undefined) out.push(`index.json files: missing ${describeEntry(e)}`);
    else if (JSON.stringify(row) !== JSON.stringify({ path: e.path, id: e.id, sha256: e.sha256 }))
      out.push(`index.json files: stale entry for ${describeEntry(e)}`);
  }
  const wanted = new Set(want.map((e) => e.path));
  for (const p of have.keys()) if (!wanted.has(p)) out.push(`index.json files: ${p} is listed but not in the directory`);
  return out;
}

/** Drift of DIGEST: missing, or a value other than the one the files give. */
function digestDrift(files: readonly SchemaFile[], digest: string): string[] {
  const recorded = files.find((f) => f.path === DIGEST_FILE);
  if (recorded === undefined) return ['DIGEST: missing'];
  return sameBytes(recorded.bytes, renderDigest(digest)) ? [] : [`DIGEST: recorded value differs from ${digest}`];
}

/** Drift of the recorded index.json and DIGEST from what the files give; empty when there is none. */
export function drift(files: readonly SchemaFile[]): string[] {
  const bad = validateFiles(files);
  if (bad.length > 0) return bad;
  const want = rebuild(files);
  const index = files.find((f) => f.path === INDEX_FILE)!;
  const recorded = parseIndex(files)['files'];
  const out: string[] = Array.isArray(recorded) ? [] : ['index.json files: not an array'];
  for (const line of entryDrift(want.entries, recordedRows(recorded))) out.push(line); // not push(...list): a call spreads onto the stack, and the list can be long
  if (!sameBytes(index.bytes, want.index)) {
    out.push('index.json bytes differ from the canonical rendering (order, indentation or a non-files change)');
  }
  return [...out, ...digestDrift(files, want.digest)];
}

/** Read schema/: only regular files are allowed (the directory may hold nothing else). */
export function readSchemaDir(dir: string): SchemaFile[] {
  const files: SchemaFile[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = lstatSync(full);
    if (!st.isFile()) throw new Error(`${name}: not a regular file`);
    files.push({ path: name, bytes: new Uint8Array(readFileSync(full)) });
  }
  return sortedByPath(files);
}

/** Rewrite index.json `files` and DIGEST in place; returns the new digest. */
export function writeIndex(dir: string): string {
  const files = readSchemaDir(dir);
  const want = rebuild(files);
  writeFileSync(join(dir, INDEX_FILE), want.index);
  writeFileSync(join(dir, DIGEST_FILE), renderDigest(want.digest));
  return want.digest;
}

/** Check mode: the drift lines (empty when none); a directory that cannot be read is one line. */
export function checkIndex(dir: string): string[] {
  try {
    return drift(readSchemaDir(dir));
  } catch (e) {
    return [(e as Error).message];
  }
}

const USAGE = 'usage: schema-index [--check] [--dir <schema directory>]';

/** The CLI body: returns the exit code (0 ok, 1 drift or failure, 2 usage). */
export function runCli(argv: readonly string[], defaultDir: string, out: (line: string) => void): number {
  let check = false;
  let dir = defaultDir;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--check') check = true;
    else if (arg === '--dir' && i + 1 < argv.length) dir = argv[++i]!;
    else {
      out(USAGE);
      return 2;
    }
  }
  if (check) {
    const lines = checkIndex(dir);
    for (const line of lines) out(line);
    if (lines.length > 0) return 1;
    out('schema index ok');
    return 0;
  }
  try {
    out(`wrote index.json and DIGEST ${writeIndex(dir)}`);
    return 0;
  } catch (e) {
    out((e as Error).message);
    return 1;
  }
}
