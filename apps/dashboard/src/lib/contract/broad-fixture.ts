// The broad scratch schema and its fixture (Gap M3.6). The committed schema uses some of the portable subset's shapes; this scratch schema uses all of them: inline
// `items` of every type, nested arrays, a `oneOf` inside an array, a nested array of `oneOf` leaves with a pattern and a length limit, a long `enum` and a long union
// inside an array and as a property, objects nested at depth with optional and required properties, and a nullable object. Both generators render it, and the rendered
// files are committed under harness/broad-fixture/ so that harness/test_generated.py holds the Python rules to the same output (they cannot run the generators).
// The generated .ts files are stored with a `.txt` added (`validators-events.ts.txt`) so that no scanner or compiler reads them as source; nothing imports them.
// `run.sh write-broad-fixture [--check]` writes and checks the fixture; the host copy-back (harness/copy_back.py) is the only thing that writes it outside a container.
import { copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ALL_GENERATED, writeGenerated } from './codegen';
import { byCodeUnit } from './codegen-model';
import { ALLOWED_FILES, SCHEMA_BASE, writeIndex } from './schema-index';

const REAL_SCHEMA = fileURLToPath(new URL('./schema/', import.meta.url));
const ref = (name: string): { $ref: string } => ({ $ref: `common.schema.json#/$defs/${name}` });
const obj = (properties: object, required: string[]): object => ({ type: 'object', properties, required, additionalProperties: false });
/** An object of ten properties, nine of them strings with a pattern and a length limit: it is checked against its own property list, as a oneOf branch below the def root. */
const wide = (kind: string): object =>
  obj({ kind: { const: kind }, ...Object.fromEntries(Array.from({ length: 9 }, (_, i) => [`p${i + 1}`, { type: 'string', pattern: '^[a-z]{1,5}$', maxLength: 5 }])) }, ['kind']);
const LONG = Array.from({ length: 30 }, (_, i) => `member_${String(i).padStart(2, '0')}`);

const KINDS = Array.from({ length: 8 }, (_, i) => `LeafKindNumber${i + 1}`);
const KIND_DEFS = Object.fromEntries(KINDS.map((k, i) => [k, obj({ kind: { const: `kind_${i + 1}` }, n: { type: 'integer', minimum: 0, maximum: 9 } }, ['kind'])]));
const COMMON = {
  ...KIND_DEFS,
  Tag: { type: 'string', enum: ['a', 'b'] },
  Id: { type: 'string', minLength: 1, maxLength: 8, pattern: '^[a-z]{1,8}$', 'x-oc-max-bytes': 32 },
  Num: { type: 'integer', minimum: 0, maximum: 99 },
  Flag: { type: 'boolean' },
  Nothing: { type: 'null' },
  LongEnum: { type: 'string', enum: LONG },
  Leaf1: obj({ kind: { const: 'one' }, v: { type: 'integer', minimum: 0, maximum: 9 } }, ['kind', 'v']),
  Leaf2: obj({ kind: { const: 'two' }, w: { type: 'string', maxLength: 6 } }, ['kind', 'w']),
  Leaf3: obj({ kind: { const: 'three' }, flag: { type: 'boolean' } }, ['kind']),
  Nullable: { type: ['object', 'null'], properties: { x: { type: 'integer', minimum: 0, maximum: 9 } }, required: ['x'], additionalProperties: false },
  Leaves: { oneOf: [ref('Leaf1'), ref('Leaf2'), ref('Leaf3')] },
  Wrapped: { oneOf: [ref('Leaves'), ref('Nullable')] },
  Open: { type: 'object', properties: { k: { type: 'string', maxLength: 3 } }, required: [], additionalProperties: false },
  Mixed: { oneOf: [ref('Open'), ref('Leaf1')] },
  // three oneOf levels nested at the def root (the strict parser allows 16 levels of containers, so a deeper nesting has to start at the root of a def)
  DeepThree: {
    oneOf: [wide('a1'), obj({ kind: { const: 'b' }, sub: { oneOf: [wide('c1'), obj({ kind: { const: 'd' }, deep: { oneOf: [wide('e1'), wide('e2')] } }, ['kind', 'deep'])] } }, ['kind', 'sub'])]
  },
  ManyLeaves: { oneOf: [ref('Leaf1'), ref('Leaf2'), ref('Leaf3'), ref('Nullable'), ref('Tag'), ref('Id'), ref('Num'), ref('Flag'), ref('Nothing'), ref('LongEnum')] }
};
const RES = obj(
  {
    ok: { type: 'boolean' },
    inline_strings: { type: 'array', items: { type: 'string', maxLength: 5 }, maxItems: 4 },
    inline_ints: { type: 'array', items: { type: 'integer', minimum: 0, maximum: 9 }, maxItems: 4 },
    inline_bools: { type: 'array', items: { type: 'boolean' }, maxItems: 4 },
    inline_nulls: { type: 'array', items: { type: 'null' }, maxItems: 4 },
    inline_objects: { type: 'array', items: obj({ a: { type: 'string', maxLength: 3 }, b: { type: 'integer', minimum: 0, maximum: 9 } }, ['a']), maxItems: 3, minItems: 0 },
    nested_arrays: { type: 'array', items: { type: 'array', items: { type: 'string', maxLength: 3 }, maxItems: 3 }, maxItems: 3 },
    nested_three: { type: 'array', items: { type: 'array', items: { type: 'array', items: { type: 'integer', minimum: 0, maximum: 9 }, maxItems: 2 }, maxItems: 2 }, maxItems: 2 },
    nested_one_of: { type: 'array', items: { type: 'array', items: { oneOf: [ref('Leaf1'), ref('Leaf2')] }, maxItems: 3 }, maxItems: 3 },
    inline_one_of: {
      type: 'array',
      items: { oneOf: [obj({ kind: { const: 'x' }, n: { type: 'integer', minimum: 0, maximum: 9 } }, ['kind', 'n']), obj({ kind: { const: 'y' }, s: { type: 'string', maxLength: 4 } }, ['kind', 's'])] },
      maxItems: 3
    },
    long_enum_items: { type: 'array', items: { type: 'string', enum: LONG }, maxItems: 3 },
    long_union_items: { type: 'array', items: { oneOf: KINDS.map(ref) }, maxItems: 3 },
    long_inline_union: { oneOf: KINDS.map(ref) },
    refs: { type: 'array', items: ref('Leaves'), maxItems: 3 },
    long_union: ref('ManyLeaves'),
    wrapped: ref('Wrapped'),
    mixed: ref('Mixed'),
    long_enum: { type: 'string', enum: LONG },
    deep: obj({ a: obj({ b: obj({ c: obj({ d: obj({ leaf: { type: 'integer', minimum: 0, maximum: 9 }, opt: { type: 'string', maxLength: 3 } }, ['leaf']) }, ['d']) }, ['c']) }, ['b']) }, ['a']),
    nullable_inline: { type: ['object', 'null'], properties: { x: { type: 'string', maxLength: 3 } }, required: [], additionalProperties: false },
    nested_pattern_one_of: {
      type: 'array',
      items: { type: 'array', items: { oneOf: [{ type: 'string', pattern: '^[a-z]{1,5}$', maxLength: 5 }, { type: 'string', pattern: '^[0-9]{1,5}$', maxLength: 5 }] }, maxItems: 3 },
      maxItems: 3
    },
    nested_wide_one_of: {
      type: 'array',
      items: { type: 'array', items: { oneOf: [wide('w1'), wide('w2')] }, maxItems: 3 },
      maxItems: 3
    },
    nested_obj: obj({ pick: { oneOf: [wide('a1'), obj({ kind: { const: 'b' }, sub: { oneOf: [wide('c1'), wide('c2')] } }, ['kind', 'sub'])] } }, ['pick']),
    deep_three: ref('DeepThree'),
    optional_array: { type: 'array', items: { type: 'object', properties: {}, required: [], additionalProperties: false }, maxItems: 2 }
  },
  ['ok', 'inline_strings', 'nested_one_of', 'deep']
);
export const BROAD_NAMES = ['commands', 'common', 'envelope', 'events', 'queries', 'surface'] as const;


/** Write the scratch contract's schema files, index.json and DIGEST into the existing directory DIR. */
export function writeBroadSchema(dir: string): void {
  const defs: { [n: string]: object } = {
    commands: {}, surface: {}, common: COMMON,
    envelope: { error_response: obj({ ok: { const: false } }, ['ok']) },
    queries: { req_one: obj({ kind: { const: 'request' } }, ['kind']), res_one: RES },
    events: { ev_one: obj({ event: { const: 'one' }, payload: { type: 'array', items: { type: 'array', items: ref('Leaves'), maxItems: 2 }, maxItems: 2 } }, ['event']) }
  };
  for (const name of BROAD_NAMES) {
    const file = `${name}.schema.json`;
    const schema = { $schema: 'https://json-schema.org/draft/2020-12/schema', $id: SCHEMA_BASE + file, $defs: defs[name] };
    writeFileSync(join(dir, file), `${JSON.stringify(schema, null, 2)}\n`);
  }
  copyFileSync(join(REAL_SCHEMA, 'unicode-policy.json'), join(dir, 'unicode-policy.json'));
  const dispatch = { requests: { 'q.one': 'queries.schema.json#/$defs/req_one' }, responses: { 'q.one': 'queries.schema.json#/$defs/res_one' }, events: { 'e.one': 'events.schema.json#/$defs/ev_one' }, errors: 'envelope.schema.json#/$defs/error_response' };
  const annotations = { 'x-oc-max-bytes': { where: ['string_def'], value: { type: 'integer', minimum: 1, maximum: 262144 } } };
  writeFileSync(join(dir, 'index.json'), JSON.stringify({ contract: 'oc.dashboard@1', minor: 0, files: [], dispatch, annotations }));
  writeIndex(dir);
}

/** The two directories of the fixture. */
const PARTS = ['schema', 'generated'] as const;

/** The name a generated file has in the fixture: a source file gets `.txt` added, so it is text to every scanner and compiler. */
export const fixtureName = (name: string): string => (name.endsWith('.ts') ? `${name}.txt` : name);

/** Every file the fixture holds, rendered now and keyed by its path below the fixture directory: schema/ as the scratch schema, generated/ as the writers give it. */
export function renderBroad(): { [path: string]: string } {
  const root = mkdtempSync(join(tmpdir(), 'broad-'));
  try {
    const [schema, generated] = PARTS.map((part) => join(root, part)) as [string, string];
    mkdirSync(schema);
    mkdirSync(generated);
    writeBroadSchema(schema);
    writeGenerated('validators', schema, generated);
    writeGenerated('types', schema, generated);
    const out: { [path: string]: string } = {};
    for (const name of ALLOWED_FILES) out[`schema/${name}`] = readFileSync(join(schema, name), 'utf8');
    for (const name of ALL_GENERATED) out[`generated/${fixtureName(name)}`] = readFileSync(join(generated, name), 'utf8');
    return out;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** What PATH is, looked at without following a link: nothing at all, a real directory, a regular file, or anything else (a link, a device, a socket). */
function kindOf(path: string): 'missing' | 'directory' | 'file' | 'other' {
  try {
    const info = lstatSync(path);
    if (info.isDirectory()) return 'directory';
    return info.isFile() ? 'file' : 'other';
  } catch {
    return 'missing';
  }
}

/** True when PATH is a real KIND, or is not there at all (so that it can be made); a link is neither. */
function isOrWillBe(path: string, kind: 'directory' | 'file'): boolean {
  return [kind, 'missing'].includes(kindOf(path));
}

/** The fixture directory DIR as it is, keyed like renderBroad, and a line for every entry that is not a regular file. DIR and each of its parts must be real directories. */
function readFixture(dir: string): { files: { [path: string]: string }; problems: string[] } {
  const files: { [path: string]: string } = {};
  const problems: string[] = [];
  for (const part of PARTS) {
    const kind = kindOf(join(dir, part));
    if (kind !== 'directory') {
      problems.push(kind === 'missing' ? `${part}/: missing or unreadable` : `${part}/: not a real directory (a link or a file)`);
      continue;
    }
    for (const name of readdirSync(join(dir, part)).sort(byCodeUnit)) {
      const path = join(dir, part, name);
      if (kindOf(path) === 'file') files[`${part}/${name}`] = readFileSync(path, 'utf8');
      else problems.push(`${part}/${name}: not a regular file`);
    }
  }
  return { files, problems };
}

/** Check mode: the drift lines (empty when the fixture is exactly what the generators give for the scratch schema, and holds nothing else). */
export function checkBroad(dir: string): string[] {
  if (!isOrWillBe(dir, 'directory')) return ['the fixture directory is not a real directory (a link or a file)'];
  const want = renderBroad();
  const { files, problems } = readFixture(dir);
  for (const path of Object.keys(want)) {
    if (!(path in files)) problems.push(`${path}: missing`);
    else if (files[path] !== want[path]) problems.push(`${path}: stale (run.sh write-broad-fixture)`);
  }
  for (const path of Object.keys(files)) if (!(path in want)) problems.push(`${path}: not written by the generators (broad-fixture/ holds only generator output)`);
  return problems.sort(byCodeUnit);
}

/**
 * Write the fixture into DIR, replacing what is there. DIR, `schema` and `generated` must each be a real directory (or not there yet, and then made) and every target
 * a regular file (or not there yet): a link or anything else at any of them refuses the write, before the first file is written. Returns the paths written.
 */
export function writeBroad(dir: string): string[] {
  const files = renderBroad();
  const refuse = (path: string): never => {
    throw new Error(`${path}: not a real directory or a regular file (a link, or something else)`);
  };
  if (!isOrWillBe(dir, 'directory')) refuse(dir);
  for (const part of PARTS) if (!isOrWillBe(join(dir, part), 'directory')) refuse(part);
  for (const path of Object.keys(files)) if (!isOrWillBe(join(dir, path), 'file')) refuse(path);
  for (const part of PARTS) mkdirSync(join(dir, part), { recursive: true });
  for (const [path, text] of Object.entries(files)) writeFileSync(join(dir, path), text);
  return Object.keys(files);
}

const USAGE = 'usage: broad-fixture [--check]';

/** The CLI body: returns the exit code (0 ok, 1 drift or failure, 2 usage). */
export function runBroadCli(argv: readonly string[], dir: string, out: (line: string) => void): number {
  if (argv.length > 1 || (argv.length === 1 && argv[0] !== '--check')) {
    out(USAGE);
    return 2;
  }
  try {
    if (argv.length === 0) {
      for (const path of writeBroad(dir)) out(`wrote ${path}`);
      return 0;
    }
    const lines = checkBroad(dir);
    for (const line of lines) out(line);
    if (lines.length > 0) return 1;
    out('broad-fixture ok');
    return 0;
  } catch (e) {
    out((e as Error).message);
    return 1;
  }
}
