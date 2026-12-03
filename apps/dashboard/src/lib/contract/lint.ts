// The schema lint of the oc.dashboard@1 contract: rules L1 to L12 of WALKTHROUGH 4.1, with the portable-subset
// allowlist of 2.2 (S1: keywords, pattern grammar, root-only `$id`, `$schema` and `$defs`, no absolute URL) so that no rule can be
// bypassed through a keyword or a nesting it does not walk.
//
// It runs in CI as `lint.spec.ts` over `contract/schema/` (there is no separate CLI: the spec is the entry point)
// and is a guard-set file (DP-48): a PR that touches it may not also touch the schema or the card registry.
//
// Pure apart from `lintDir`, which reads `contract/`. The checks work on the parsed files, so a test builds a mutated
// copy in memory and never edits the committed schema.
//
// Findings are `{rule, check, where, message}`. A finding is silenced only by an entry of the one closed list
// `EXCEPTIONS` (rule, check and exact location, with a reason); an entry that silences nothing is itself a finding
// (`exception`), so a fixed violation cannot leave a stale exception behind.
//
//   L1  a bare `type: "string"` outside `common.schema.json` `$defs` (inside it only a named class, or Authored text); the bare
//       classes of a command held by a command alone; a def of common that nothing reaches
//   L2  an `Authored` (a def of common that passes L2, and nothing else) without a source subset, a `maxLength` plus byte
//       cap, or (for `_md` positions, and only for them) `md_inert`; an `Authored | Withheld` wrapper that is not exactly that
//   L3  a `HostCode` (a string `enum`) that lacks `x-oc-authority` or holds a value that is not a token
//   L4  a property named label, title, name, description, text, summary, detail, note, reason, message or body that is
//       not `Authored`, `Withheld`, a typed list of them, or a closed code
//   L5  a non-closed object, or a property name that is not wholly `^[a-z][a-z0-9_]{0,47}$`
//   L6  a command property named actor, role, principal, owner, channel or source, or `secret` or `value` (banned on every command)
//   L7  the fixture marker anywhere under `contract/`
//   L8  a float type or value, a remote `$ref`, a `$ref` with no `$defs` fragment, or one that does not resolve
//   L9  size budget: worst-case wire size of every request, response, event and bound view under its cap; the limits of index.json
//       (each at least 1, at most its pin), and the cursor class held to `limits.cursor_bytes`
//   L10 every projected field of a bound view is displayed or omitted with a closed reason (shape, not truth)
//   L11 `actions[]` has `maxItems` at most 8 and a closed `kind`
//   L12 a `oneOf` is a tagged union: a `required` `const` discriminator, nested unions carrying every ancestor tag
//   B1  the live schema against the frozen baseline in oracle/schema-baseline/: every keyword of every node, by position, moves only in
//       its tightening direction (a bound down or up, a type or an enum or a class narrower, a `$ref` and a `const` the same, no
//       member or def or union branch or dispatch entry that the baseline lacks, none of the baseline's lost, `required` and the
//       displayed and digest-covered paths only growing); a loosening is a change of the baseline first, a guard change of its own
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { MAX_DEPTH, parseFrame, type JsonObject, type JsonValue } from './parse';
import { MAX_FILE_BYTES, SCHEMA_BASE, readSchemaDir, type SchemaFile } from './schema-index';

export type RuleId =
  | 'L1' | 'L2' | 'L3' | 'L4' | 'L5' | 'L6' | 'L7' | 'L8' | 'L9' | 'L10' | 'L11' | 'L12' | 'B1' | 'S1' | 'load' | 'exception';

export interface Finding {
  readonly rule: RuleId;
  /** The sub-check, so that an exception names what it silences and nothing else. */
  readonly check: string;
  /** `file#/$defs/...` for a schema location, a file path for L7. */
  readonly where: string;
  readonly message: string;
  /** The offending values of an enum, for an exception that carries its own grammar. */
  readonly values?: readonly string[];
  /** The def a free-text property resolves to (`file#/$defs/name`), for an exception that names the def it expects. */
  readonly cls?: string;
}

export interface SchemaSet {
  readonly files: Readonly<Record<string, JsonObject>>;
  readonly index: JsonObject;
  /** unicode-policy.json, the data file of schema/ (WALKTHROUGH 2.1): the sanitise, reject and blank sets of the contract. */
  readonly policy?: JsonObject;
}

export interface LintException {
  readonly rule: RuleId;
  readonly check: string;
  /** An exact location, or `ANY` for a structural exception that matches by shape (it must still match something). */
  readonly where: string;
  readonly reason: string;
  /** An alternative grammar: the exception silences a finding only when every offending value matches it. */
  readonly grammar?: RegExp;
  /** The def the silenced position must resolve to: a retyped position is a new finding, not this exception. */
  readonly expects?: string;
  /**
   * The entry is being retired (DP-48, in three changes: this guard change marks it, a schema change removes or fixes what it covers, a
   * guard change deletes it). It then does not report itself stale when it matches nothing. It still silences exactly what it silenced.
   */
  readonly retiring?: true;
}

export interface LintStats {
  readonly defs: number;
  readonly boundViews: number;
  readonly unions: number;
  readonly authoredDefs: number;
  readonly hostCodes: number;
  readonly actionLists: number;
  readonly commandProperties: number;
  readonly pricedFrames: number;
  readonly exceptionsUsed: number;
}

export interface LintReport {
  readonly findings: Finding[];
  readonly stats: LintStats;
}

export interface LintOptions {
  readonly exceptions?: readonly LintException[];
  /** The semantic classes of the three ASCII identifier defs of L9 (tests pass a hostile one). */
  readonly identClasses?: Readonly<Record<string, readonly CodePointRange[]>>;
  /** The baseline the live schema is held to (tests pass their own, to stand where a guard change has edited it); by default SCHEMA_BASELINE. */
  readonly baseline?: SchemaSet;
  /** The positions being retired (tests pass their own); by default RETIRING_ROWS. */
  readonly retiring?: ReadonlySet<string>;
}

export type CodePointRange = readonly [number, number];

export const COMMON = 'common.schema.json';
const QUERIES_FILE = 'queries.schema.json';
const COMMANDS = 'commands.schema.json';
export const ANY = '*';
/** The data file of schema/ that is no schema: the Unicode policy (WALKTHROUGH 2.1). */
const POLICY_FILE = 'unicode-policy.json';

// ---- the closed lists ---------------------------------------------------------------------------------------------

/** The one closed list of silenced findings. Wave 1 recorded all of these in IMPLEMENTATION_NOTES except the last. */
export const EXCEPTIONS: readonly LintException[] = [
  {
    rule: 'L1', check: 'common-bare', where: `${COMMON}#/$defs/inbox_resolve_note`,
    reason: 'The `note` of inbox.resolve is operator text, sanitised at intake, at most 2 KiB (1.3). It has no 4.1 class: it is neither Authored (no source or truncation is stored) nor OperatorInput (it is sanitised, not rejected).'
  },
  {
    rule: 'L3', check: 'token', where: 'envelope.schema.json#/$defs/error_code', grammar: /^[A-Z][A-Z0-9_]{1,39}$/,
    reason: 'Wire error codes are SCREAMING_SNAKE (1.1, 1.6): the one vocabulary that is not a lower snake token. Its values must match ^[A-Z][A-Z0-9_]{1,39}$.'
  },
  {
    rule: 'L3', check: 'token', where: 'queries.schema.json#/$defs/enabled_op', grammar: /^(?=.{1,64}$)(query|command)(\.[a-z][a-z0-9_]{0,39})+$/,
    reason: String.raw`An enabled op is the dotted wire name of an operation (query.inbox.get), not a token. Its values must match ^(query|command)(\.[a-z][a-z0-9_]{0,39})+$ and be at most 64 characters.`
  },
  {
    rule: 'L4', check: 'free-text', where: 'commands.schema.json#/$defs/inbox_resolve_params/properties/note', expects: `${COMMON}#/$defs/inbox_resolve_note`,
    reason: 'The inbox.resolve note is operator text. It is not a host frame field and is in no digest, key or card (1.3, line 210).'
  },
  {
    rule: 'L4', check: 'free-text', where: 'queries.schema.json#/$defs/grant/properties/name', expects: `${COMMON}#/$defs/HostId`,
    reason: 'A grant name is a host-minted HostId (the merge-map key is {kind, name}), not authored text.'
  },
  ...(
    [
      [`${QUERIES_FILE}#/$defs/project/properties/label`, 'authored_name_or_w'],
      [`${QUERIES_FILE}#/$defs/quota_row/properties/label`, 'authored_name_o_w'],
      ['surface.schema.json#/$defs/surface_orchestrator_overlay_metric_kpi/properties/label', 'authored_name_r_w'],
      ['surface.schema.json#/$defs/surface_orchestrator_overlay_sparkline_series/properties/label', 'authored_name_r_w'],
      ['surface.schema.json#/$defs/surface_workflow_default_metric_kpi/properties/label', 'authored_name_bo_w'],
      ['surface.schema.json#/$defs/surface_workflow_default_sparkline_series/properties/label', 'authored_name_bo_w']
    ] as const
  ).map(
    ([where, cls]): LintException => ({
      rule: 'L2', check: 'position-kind', where, expects: `${COMMON}#/$defs/${cls}`,
      reason: 'A project, quota, metric or sparkline label names a thing: 1.1 sizes it as a name (120 / 480), while the label kind (80 / 320) is the label of an action.'
    })
  ),
  ...(
    [
      ['surface.schema.json#/$defs/timeline_orchestrator_overlay/properties/text', 'authored_detail_r_w'],
      ['surface.schema.json#/$defs/timeline_workflow_default/properties/text', 'authored_detail_bo_w']
    ] as const
  ).map(
    ([where, cls]): LintException => ({
      rule: 'L2', check: 'position-kind', where, expects: `${COMMON}#/$defs/${cls}`,
      reason: 'A timeline entry text is a step description, sized as a detail (300 / 1.2 KiB, 1.1 step-log); the other text positions (check items) are names.'
    })
  ),
  ...(['Authored', 'OperatorIdent', 'source'] as const).map(
    (name): LintException => ({
      rule: 'L1', check: 'unreferenced', where: `${COMMON}#/$defs/${name}`,
      reason: `common.schema.json#/$defs/${name} is reached by no def of another schema file today. Remove the def from the schema in its own change: this exception then matches nothing, and is removed with it.`
    })
  ),
  {
    rule: 'L12', check: 'authored-withheld', where: ANY,
    reason: 'Authored | Withheld has no const tag (open question 2): its two closed branches split on the presence of `placeholder`, so exactly one of them accepts any instance. Matches only a oneOf of one Authored class and Withheld.'
  }
];

/**
 * The bare strings `common.schema.json` may hold besides the `text` of an Authored class. Each is a 4.1 class whose
 * grammar is a semantic rule, not a schema pattern. Anything else bare in common is an L1 finding.
 */
export const COMMON_STRING_CLASSES: ReadonlyMap<string, string> = new Map([
  ['Addr', 'canonical address (oc_address.py grammar, holds spaces)'],
  ['HostUrl', 'canonical endpoint URL (ASCII, a semantic rule)'],
  ['start_instance_name', 'OperatorInput identifier (workflow.start)'],
  ['start_repo_id', 'OperatorInput identifier (workflow.start)'],
  ['start_commit_sha', 'OperatorInput identifier (workflow.start)'],
  ['start_task_title', 'OperatorInput text (workflow.start)'],
  ['start_task_brief', 'OperatorInput text (workflow.start)']
]);

/** L9: an OperatorInput text position costs 2 bytes per byte of its `x-oc-max-bytes` (only `"`, `\`, LF and TAB are escaped). */
export const OPERATOR_TEXT_DEFS: ReadonlySet<string> = new Set(['start_task_title', 'start_task_brief']);

/**
 * L9: the three ASCII identifier defs, named, at 1 byte per character. Their grammar is a semantic rule, so the lint
 * holds the class it admits (1.1, 4.1: `[a-z0-9-]`, `[a-z0-9._-]`, `[0-9a-f]`) and fails if a member is a character
 * the serialisers escape.
 */
export const ASCII_IDENT_CLASSES: Readonly<Record<string, readonly CodePointRange[]>> = {
  start_instance_name: [[0x61, 0x7a], [0x30, 0x39], [0x2d, 0x2d]],
  start_repo_id: [[0x61, 0x7a], [0x30, 0x39], [0x2e, 0x2e], [0x5f, 0x5f], [0x2d, 0x2d]],
  start_commit_sha: [[0x30, 0x39], [0x61, 0x66]]
};

const COMMAND_FORBIDDEN = new Set(['actor', 'role', 'principal', 'owner', 'channel', 'source']);
const SECRET_NAMES = new Set(['secret', 'value']);
const FREE_TEXT_NAMES = new Set(['label', 'title', 'name', 'description', 'text', 'summary', 'detail', 'note', 'reason', 'message', 'body']);
const PRICED_TYPES: ReadonlySet<string> = new Set(['string', 'integer', 'boolean', 'null', 'array', 'object']);
/** An Authored class names its sources by letter, in this order: authored_title_ors is operator, orchestrator and sandbox. */
const SOURCE_BY_LETTER: ReadonlyMap<string, string> = new Map([['b', 'builtin'], ['o', 'operator'], ['r', 'orchestrator'], ['s', 'sandbox']]);
/**
 * The most an Authored text of each kind may hold, from the design rows of 1.1: code points and bytes. A schema may tighten a kind;
 * raising one is a decision for the design, and so for this guard file first (DP-48). `authored` is the generic class.
 */
export const AUTHORED_CEILINGS: ReadonlyMap<string, readonly [number, number]> = new Map([
  ['authored', [4000, 16384]], ['desc', [500, 2048]], ['detail', [300, 1200]], ['entry', [2000, 8192]], ['evidence', [2000, 8192]],
  ['label', [80, 320]], ['name', [120, 480]], ['page', [16384, 16384]], ['summary', [4000, 16384]], ['task_brief', [8192, 8192]],
  ['task_title', [200, 200]], ['title', [200, 800]]
]);
/**
 * The seven limits of index.json (1.1: request 20 KiB, response 256 KiB, event 64 KiB, cursor 512 bytes, bound view 128 KiB, depth 16 and the
 * safe integer). A closed set: index.json may lower one and never raise it, and an extra or a missing key is a finding. A cap that grows would
 * loosen every budget the lint holds a frame to.
 */
export const LIMIT_PINS: ReadonlyMap<string, number> = new Map([
  ['request_bytes', 20480], ['response_bytes', 262144], ['event_bytes', 65536], ['cursor_bytes', 512], ['bound_view_bytes', 131072], ['max_depth', 16], ['safe_integer_max', 9007199254740991]
]);
/** The four limits that cap a frame: the budget reads these, and the rest of LIMIT_PINS are pinned and read by nothing else. */
const FRAME_CAPS: ReadonlySet<string> = new Set(['request_bytes', 'response_bytes', 'event_bytes', 'bound_view_bytes']);
/** The one error frame every error answer is (1.6). */
const ERROR_FRAME = 'envelope.schema.json#/$defs/error_response';
/** The values `x-oc-format` may take (2.2: the registered annotation is the const md_inert), and only on the text of an `_md` Authored. */
const FORMATS: ReadonlySet<string> = new Set(['md_inert']);
/** The schema files of the contract: a closed list, so that a new file is a decision for this guard file before it is a schema file. */
export const SCHEMA_FILES: readonly string[] = [
  'common.schema.json', 'envelope.schema.json', 'commands.schema.json', 'queries.schema.json', 'events.schema.json', 'surface.schema.json'
];
const BOUND_VIEW_OPS = ['query.approval.get', 'query.inbox.get'];
const START_OP = 'command.workflow.start';
const START_MARGIN_BYTES = 2048;
/** The design's own figure for the workflow.start request at its caps (1.1, V16(b)): five inputs, the maximal envelope, compact JSON. */
const START_WORST_BYTES = 17655;
const MAX_ACTIONS = 8;
const BYTES_PER_CODE_POINT = 6;
/** The keywords of a schema node. `$schema`, `$id` and `$defs` belong to the file root alone: anywhere else they open a second resource or a def the walk never reaches. */
const NODE_KEYWORDS = [
  '$ref', '$comment', 'title', 'description', 'type', 'enum', 'const', 'properties', 'required', 'additionalProperties', 'items',
  'minItems', 'maxItems', 'minLength', 'maxLength', 'pattern', 'minimum', 'maximum', 'oneOf'
];
/** The values `type` may take. `number` may be named, so that L8 reports it as the float type it is. */
const SCHEMA_TYPES: ReadonlySet<string> = new Set(['string', 'integer', 'boolean', 'null', 'array', 'object', 'number']);
/** The keywords that may stand beside `oneOf`, besides the registered annotations: a sibling assertion would be a second schema the walk never reads. */
const ONEOF_COMPANIONS: ReadonlySet<string> = new Set(['oneOf', '$comment', 'title', 'description']);
/** The keywords of a string, which need `type: "string"` exactly. */
const STRING_KEYWORDS = ['pattern', 'minLength', 'maxLength'];
/** A node with none of these accepts any instance. */
const TYPING_KEYWORDS = ['type', '$ref', 'oneOf', 'enum', 'const'];
const ROOT_KEYWORDS = ['$schema', '$id', '$defs', '$comment', 'title', 'description'];
/** The registered annotations (2.2): index.json may not whitelist any other keyword. */
export const ANNOTATION_NAMES: readonly string[] = [
  'x-oc-authority', 'x-oc-covered-not-shown', 'x-oc-deprecated', 'x-oc-digest-covers', 'x-oc-format', 'x-oc-max-bytes', 'x-oc-must-display', 'x-oc-topics'
];
const DIALECT = 'https://json-schema.org/draft/2020-12/schema';
/** The digest fields a bound view may name on `x-oc-digest-covers` (1.3): the covering digest of Tier A, and the two of Tier B. */
const DIGEST_FIELDS = ['/digest', '/content_digest', '/review_pin_v2_sha256'];
/**
 * The files each file may reference besides itself, as the schema is layered today. A command therefore reaches only common and
 * envelope, and the envelope only common, so no command can pull in a read-side def by a chain of refs either. A new file or a new
 * edge is a decision for the guard set first (DP-48).
 */
export const REF_FILES: Readonly<Record<string, readonly string[]>> = {
  'common.schema.json': [],
  'envelope.schema.json': ['common.schema.json'],
  'commands.schema.json': ['common.schema.json', 'envelope.schema.json'],
  'queries.schema.json': ['common.schema.json', 'envelope.schema.json', 'surface.schema.json'],
  'events.schema.json': ['common.schema.json', 'envelope.schema.json', 'queries.schema.json'],
  'surface.schema.json': ['common.schema.json', 'queries.schema.json']
};
const SCHEME_CHAR = /[a-z0-9+.-]/i;
const LETTER = /[a-z]/i;

const REF = /^([a-z]+\.schema\.json)?#\/\$defs\/(\w+)$/;
const PROPERTY_NAME = /^[a-z][a-z0-9_]{0,47}$/;
const TOKEN = /^[a-z][a-z0-9_]{1,39}$/;
const PATH = /^(\/([a-z][a-z0-9_]*|\*))+$/;
const SINGLE_CLASS = /^\^\[((?:A-Z|a-z|0-9|a-f|[_.:/@+])+-?)\]\{(\d+)(?:,(\d+))?\}\$$/;
const REASONS = ['format', 'fence', 'viewer', 'indirection'];

// ---- JSON helpers -------------------------------------------------------------------------------------------------

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

function typesOf(node: JsonObject): string[] {
  const t = node['type'];
  return (Array.isArray(t) ? t : [t]).filter((x): x is string => typeof x === 'string');
}
const hasType = (node: JsonObject, t: string): boolean => typesOf(node).includes(t);

/** A size bound as a number: Infinity when the keyword is absent, negative or not a safe integer, so that a bad bound never prices low. */
function bound(node: JsonObject, key: string): number {
  const v = node[key];
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : Infinity;
}

/** An integer limit (`minimum`, `maximum`) as a number, which may be negative: Infinity when absent or not a safe integer. */
function limit(node: JsonObject, key: string): number {
  const v = node[key];
  return typeof v === 'number' && Number.isSafeInteger(v) ? v : Infinity;
}

/** Sorts by UTF-16 code unit, which is what the pointers and key lists of the contract are ordered by (never the locale). */
export function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

const isAuthoredName = (name: string): boolean => name === 'Authored' || name.startsWith('authored_');
const isWrapperName = (name: string): boolean => name.endsWith('_w');
const isMdName = (name: string): boolean => /_md(_|$)/.test(name);
const bytesOf = (v: JsonValue): number => Buffer.byteLength(JSON.stringify(v), 'utf8');
const show = (n: number): string => (n === Infinity ? 'unbounded' : String(n));

// ---- the walk -----------------------------------------------------------------------------------------------------

interface Visit {
  readonly file: string;
  readonly path: string;
  readonly node: JsonObject;
  readonly root: string;
  /** The property name when this node is the schema of a property. */
  readonly prop: string | null;
  readonly parentPath: string | null;
  /** The schema this node is a property, item or branch of. */
  readonly parent: JsonObject | null;
}

interface Extra {
  readonly values?: readonly string[];
  readonly cls?: string;
}

type Add = (rule: RuleId, check: string, where: string, message: string, extra?: Extra) => void;

interface Resolved {
  readonly node: JsonObject;
  readonly file: string;
  /** The def names followed, in order. */
  readonly chain: string[];
  /** The same defs as `file#/$defs/name`, so that a def of another file with the same name is not mistaken for it. */
  readonly ids: string[];
}

interface Ctx {
  readonly set: SchemaSet;
  readonly add: Add;
  readonly visits: Visit[];
  readonly options: LintOptions;
  readonly classes: Classes;
}

function lookup(set: SchemaSet, file: string, ref: string): { file: string; name: string; node: JsonObject } | null {
  const m = REF.exec(ref);
  if (m === null) return null;
  const f = m[1] ?? file;
  const defs = set.files[f]?.['$defs'];
  const node = isObject(defs) && Object.hasOwn(defs, m[2]!) ? defs[m[2]!] : undefined;
  return isObject(node) ? { file: f, name: m[2]!, node } : null;
}

/** Follows a `$ref` chain to the schema it names; null when a link does not resolve or the chain loops. */
function deref(set: SchemaSet, file: string, node: JsonObject): Resolved | null {
  let cur = node;
  let f = file;
  const chain: string[] = [];
  const ids: string[] = [];
  while (typeof cur['$ref'] === 'string') {
    const t = lookup(set, f, cur['$ref']);
    if (t === null || chain.length >= 16) return null;
    chain.push(t.name);
    ids.push(`${t.file}#/$defs/${t.name}`);
    cur = t.node;
    f = t.file;
  }
  return { node: cur, file: f, chain, ids };
}

interface Walk {
  readonly out: Visit[];
  readonly allowed: ReadonlySet<string>;
  readonly add: Add;
}

/** `type` is a type, or a non-empty list of distinct types. */
function typeProblems(walk: Walk, node: JsonObject, path: string): void {
  if (!(Object.hasOwn(node, 'type'))) return;
  const t = node['type'];
  const list = Array.isArray(t) ? t : [t];
  const ok = list.length > 0 && list.every((x) => SCHEMA_TYPES.has(x as string)) && new Set(list).size === list.length;
  if (!ok) walk.add('S1', 'type', path, `type ${JSON.stringify(t)} must be one of ${[...SCHEMA_TYPES].join(', ')}, or a non-empty list of distinct ones`);
}

/** What stands beside what: a `$ref` alone, a `oneOf` with annotations only, string keywords only with `type: "string"`, and a type, ref, union, enum or const at all. */
function companionProblems(walk: Walk, node: JsonObject, path: string): void {
  if (Object.hasOwn(node, '$ref') && Object.keys(node).length > 1) walk.add('S1', 'ref-sibling', path, 'a $ref has no other keyword beside it');
  if (Object.hasOwn(node, 'oneOf'))
    for (const k of Object.keys(node)) if (!ONEOF_COMPANIONS.has(k) && !k.startsWith('x-oc-')) walk.add('S1', 'oneOf-sibling', path, `keyword ${k} beside oneOf is a second schema the lint does not read`);
  const stringKeyword = STRING_KEYWORDS.find((k) => Object.hasOwn(node, k));
  if (stringKeyword !== undefined && node['type'] !== 'string') walk.add('S1', 'string-type', path, `${stringKeyword} needs type "string" exactly`);
  if (!TYPING_KEYWORDS.some((k) => Object.hasOwn(node, k))) walk.add('S1', 'untyped', path, 'a schema with no type, $ref, oneOf, enum or const accepts any instance');
}

function nodeKeywordProblems(walk: Walk, node: JsonObject, path: string): void {
  for (const k of Object.keys(node)) if (!walk.allowed.has(k)) walk.add('S1', 'keyword', path, `keyword ${k} is outside the portable subset`);
  typeProblems(walk, node, path);
  companionProblems(walk, node, path);
}

function visitSchema(walk: Walk, node: JsonValue | undefined, path: string, at: Pick<Visit, 'file' | 'root' | 'prop' | 'parentPath' | 'parent'>): void {
  if (!isObject(node)) {
    walk.add('S1', 'schema', path, 'a subschema must be an object');
    return;
  }
  walk.out.push({ file: at.file, path, node, root: at.root, prop: at.prop, parentPath: at.parentPath, parent: at.parent });
  nodeKeywordProblems(walk, node, path);
  visitChildren(walk, node, path, at);
}

function visitChildren(walk: Walk, node: JsonObject, path: string, at: Pick<Visit, 'file' | 'root'>): void {
  const below = { file: at.file, root: at.root, parentPath: path, parent: node };
  const props = node['properties'];
  if (props !== undefined && !isObject(props)) walk.add('S1', 'schema', path, 'properties must be an object');
  else if (props !== undefined) for (const [k, v] of Object.entries(props)) visitSchema(walk, v, `${path}/properties/${k}`, { ...below, prop: k });
  const items = node['items'];
  if (items !== undefined) visitSchema(walk, items, `${path}/items`, { ...below, prop: null });
  const one = node['oneOf'];
  if (one !== undefined && !Array.isArray(one)) walk.add('S1', 'schema', path, 'oneOf must be an array');
  else if (one !== undefined) one.forEach((b, i) => visitSchema(walk, b, `${path}/oneOf/${i}`, { ...below, prop: null }));
}

function rootProblems(file: string, doc: JsonObject, rootAllowed: ReadonlySet<string>, add: Add): void {
  for (const k of Object.keys(doc)) if (!rootAllowed.has(k)) add('S1', 'keyword', `${file}#`, `keyword ${k} is outside the portable subset`);
  if (doc['$id'] !== SCHEMA_BASE + file) add('S1', 'id', `${file}#`, `$id must be ${SCHEMA_BASE}${file}`);
  if (doc['$schema'] !== DIALECT) add('S1', 'dialect', `${file}#`, `$schema must be ${DIALECT}`);
}

function collect(set: SchemaSet, allowed: ReadonlySet<string>, rootAllowed: ReadonlySet<string>, add: Add): Visit[] {
  const walk: Walk = { out: [], allowed, add };
  for (const [file, doc] of Object.entries(set.files)) {
    rootProblems(file, doc, rootAllowed, add);
    const defs = doc['$defs'];
    if (!isObject(defs)) add('S1', 'schema', `${file}#`, '$defs must be an object');
    else for (const [name, def] of Object.entries(defs)) visitSchema(walk, def, `${file}#/$defs/${name}`, { file, root: name, prop: null, parentPath: null, parent: null });
  }
  return walk.out;
}

const rootPath = (v: Visit): string => `${v.file}#/$defs/${v.root}`;

// ---- S1 + L8: keywords, numbers and references ---------------------------------------------------------------------

function scanNumbers(value: JsonValue, where: string, add: Add): void {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) add('L8', 'float-value', where, `${value} is not a safe integer`);
  else if (Array.isArray(value)) for (const v of value) scanNumbers(v, where, add);
  else if (isObject(value)) for (const v of Object.values(value)) scanNumbers(v, where, add);
}

/** True when a `scheme://` occurs: the characters just before `://` form a run of scheme characters that holds a letter. */
export function hasUrlScheme(text: string): boolean {
  let at = text.indexOf('://');
  while (at !== -1) {
    let letter = false;
    for (let i = at - 1; i >= 0 && SCHEME_CHAR.test(text.charAt(i)); i--) letter = letter || LETTER.test(text.charAt(i));
    if (letter) return true;
    at = text.indexOf('://', at + 1);
  }
  return false;
}

/** No absolute URL anywhere, in a value or a key, but this contract's own `$id` base and the 2020-12 dialect. */
function scanUrls(value: JsonValue, where: string, add: Add): void {
  if (typeof value === 'string') {
    if (hasUrlScheme(value.replaceAll(DIALECT, '').replaceAll(SCHEMA_BASE, ''))) add('S1', 'url', where, `an absolute URL in ${JSON.stringify(value.slice(0, 60))}`);
  } else if (Array.isArray(value)) for (const v of value) scanUrls(v, where, add);
  else if (isObject(value))
    for (const [k, v] of Object.entries(value)) {
      scanUrls(k, where, add);
      scanUrls(v, where, add);
    }
}

/** 2.2: a `pattern` is one bounded character class, read as a whole string, with m <= n, `maxLength` n and `minLength` at least m. */
function rulePatterns(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const p = v.node['pattern'];
    if (p === undefined) continue;
    const m = typeof p === 'string' ? SINGLE_CLASS.exec(p) : null;
    if (m === null) {
      ctx.add('S1', 'pattern', v.path, `pattern ${JSON.stringify(p)} is not one bounded character class ^[members]{m,n}$`);
      continue;
    }
    const lo = Number(m[2]);
    const hi = Number(m[3] ?? m[2]);
    const min = v.node['minLength'] ?? 0;
    if (lo > hi || hi < 1 || v.node['maxLength'] !== hi || typeof min !== 'number' || min < lo)
      ctx.add('S1', 'pattern-bounds', v.path, `pattern ${JSON.stringify(p)} needs m <= n, maxLength ${hi} and a minLength of at least ${lo}`);
  }
}

function refFileAllowed(file: string, target: string | undefined): boolean {
  return target === undefined || target === file || (Object.hasOwn(REF_FILES, file) && REF_FILES[file]!.includes(target));
}

function ruleL8(ctx: Ctx): void {
  const { set, add } = ctx;
  for (const [file, doc] of Object.entries(set.files)) {
    scanNumbers(doc, `${file}#`, add);
    scanUrls(doc, `${file}#`, add);
  }
  scanNumbers(set.index, 'index.json#', add);
  scanUrls(set.index, 'index.json#', add);
  if (set.index['dialect'] !== DIALECT) add('S1', 'dialect', 'index.json#', `index.json dialect must be ${DIALECT}`);
  for (const v of ctx.visits) {
    if (hasType(v.node, 'number')) add('L8', 'float-type', v.path, 'a float type: fractions travel as integer parts');
    const ref = v.node['$ref'];
    if (ref === undefined) continue;
    if (typeof ref !== 'string' || !REF.test(ref)) add('L8', 'ref', v.path, `$ref ${JSON.stringify(ref)} is remote or has no $defs fragment`);
    else if (!refFileAllowed(v.file, REF.exec(ref)![1]))
      add('L8', 'cross-file', v.path, `${v.file} may reference only ${[v.file, ...(Object.hasOwn(REF_FILES, v.file) ? REF_FILES[v.file]! : [])].join(', ')}: ${ref}`);
    else if (lookup(set, v.file, ref) === null) add('L8', 'dangling', v.path, `$ref ${ref} does not resolve in the schema files`);
    else if (deref(set, v.file, v.node) === null) add('L8', 'dangling', v.path, `$ref ${ref} loops`);
  }
}

// ---- L1 -----------------------------------------------------------------------------------------------------------

/** The def ids of the dispatched request frames, where `x-oc-topics` belongs. */
function requestFrameIds(set: SchemaSet): Set<string> {
  const dispatch = isObject(set.index['dispatch']) ? set.index['dispatch'] : {};
  const requests = isObject(dispatch['requests']) ? Object.values(dispatch['requests']) : [];
  return new Set(requests.filter((r): r is string => typeof r === 'string'));
}

/**
 * Where each registered annotation may appear: the `where` its entry in index.json names (2.2). The lint holds the registry to these values
 * (a registry that says something looser is a finding), and holds each annotation to its `where`. `bound_view` is L10's (a view annotation
 * on anything but a bound view is its `placement`), and `x-oc-format` is held further to the text of an `_md` Authored by L2.
 */
export const ANNOTATION_WHERE: ReadonlyMap<string, string> = new Map([
  ['x-oc-authority', 'string_enum'], ['x-oc-covered-not-shown', 'bound_view'], ['x-oc-deprecated', 'any_def'], ['x-oc-digest-covers', 'bound_view'],
  ['x-oc-format', 'string_def'], ['x-oc-max-bytes', 'string_def'], ['x-oc-must-display', 'bound_view'], ['x-oc-topics', 'request_frame']
]);

/** What each `where` means for a schema node `v` (a bound view is L10's). */
const WHERE_OK: ReadonlyMap<string, (v: Visit, requests: ReadonlySet<string>) => boolean> = new Map([
  ['string_enum', (v) => v.node['type'] === 'string' && Object.hasOwn(v.node, 'enum')],
  ['string_def', (v) => v.node['type'] === 'string'],
  ['any_def', (v) => v.path === rootPath(v)],
  ['request_frame', (v, requests) => requests.has(v.path)]
]);

function ruleAnnotationPlacement(ctx: Ctx): void {
  const registry = isObject(ctx.set.index['annotations']) ? ctx.set.index['annotations'] : {};
  for (const [key, where] of ANNOTATION_WHERE) {
    const entry = registry[key];
    const said = isObject(entry) ? entry['where'] : undefined;
    if (entry !== undefined && !(Array.isArray(said) && said.length === 1 && said[0] === where))
      ctx.add('S1', 'registry-where', `index.json#/annotations/${key}`, `the registry says ${JSON.stringify(said)} for ${key}, the design says [${JSON.stringify(where)}]`);
  }
  const requests = requestFrameIds(ctx.set);
  for (const v of ctx.visits)
    for (const [key, where] of ANNOTATION_WHERE) {
      const ok = WHERE_OK.get(where);
      if (Object.hasOwn(v.node, key) && ok !== undefined && !ok(v, requests)) ctx.add('S1', 'annotation-placement', v.path, `${key} belongs on ${where}`);
    }
}

function ruleL1(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const n = v.node;
    if (!hasType(n, 'string') || Object.hasOwn(n, 'enum') || Object.hasOwn(n, 'const') || Object.hasOwn(n, 'pattern')) continue;
    if (v.file !== COMMON) {
      ctx.add('L1', 'bare', v.path, 'a bare string outside common.schema.json $defs: use a class of common, an enum, a const or a pattern');
      continue;
    }
    const isClass = v.path === rootPath(v) && COMMON_STRING_CLASSES.has(v.root);
    const isText = v.prop === 'text' && v.parentPath === rootPath(v) && isAuthoredName(v.root) && !isWrapperName(v.root);
    if (!isClass && !isText) ctx.add('L1', 'common-bare', v.path, 'a bare string in common.schema.json that is neither a named string class nor the text of an Authored');
  }
}

/** A def of common that is an Authored class (by name, so that a broken one is still refused) or the Withheld. */
const isAuthoredOrWithheld = (id: string): boolean => id.startsWith(`${COMMON}#/$defs/`) && (isAuthoredName(id.split('/').pop()!) || id === WITHHELD_ID);

/**
 * The bare-string classes that are OperatorInput and belong to a command alone (the five inputs of workflow.start and the note of
 * inbox.resolve): a frame outside commands.schema.json that named one would carry free text that no Authored cap or source holds. Where inside
 * the commands each sits is the baseline's to hold (B1); that it is never outside them is this rule's, whatever the baseline says.
 */
export const COMMAND_ONLY_NAMES: ReadonlySet<string> = new Set(['start_instance_name', 'start_repo_id', 'start_commit_sha', 'start_task_title', 'start_task_brief', 'inbox_resolve_note']);

/** A command-only class, named by a `$ref` chain, is held by a def of commands.schema.json alone. */
function ruleCommandOnly(ctx: Ctx): void {
  for (const v of ctx.visits) {
    // a class is a string def with no ref of its own, so it is the end of any chain that names it
    const id = deref(ctx.set, v.file, v.node)?.ids.at(-1);
    if (id?.startsWith(`${COMMON}#/$defs/`) === true && COMMAND_ONLY_NAMES.has(id.split('/').pop()!) && v.file !== COMMANDS)
      ctx.add('L1', 'command-only', v.path, `${id} is OperatorInput of a command: a frame outside commands.schema.json may not name it`, { cls: id });
  }
}

/** A def of common that nothing in the other schema files reaches, through refs, is a class no frame uses and no review has read: it is refused. */
function ruleUnreferenced(ctx: Ctx): void {
  const seeds = Object.entries(ctx.set.files).filter(([file]) => file !== COMMON).flatMap(([file, doc]) => Object.keys(isObject(doc['$defs']) ? doc['$defs'] : {}).map((n) => `${file}#/$defs/${n}`));
  const used = reachable(ctx.set, seeds);
  for (const [name] of commonDefs(ctx.set)) if (!used.has(idOf(name))) ctx.add('L1', 'unreferenced', idOf(name), 'a def of common.schema.json that no def of another schema file reaches: a class nothing uses is not a class to keep');
}

// ---- L2: what an Authored is --------------------------------------------------------------------------------------

/** The Authored classes of this schema: defs of `common.schema.json` that pass L2, and the one Withheld, by `file#/$defs/name`. */
interface Classes {
  readonly authored: ReadonlySet<string>;
  /** The Authored classes whose `type` is exactly "object": the only ones a wrapper may name (a nullable one would accept null at every position). */
  readonly plain: ReadonlySet<string>;
  readonly wrappers: ReadonlySet<string>;
  readonly withheld: boolean;
}

const WITHHELD_ID = `${COMMON}#/$defs/Withheld`;
const commonDefs = (set: SchemaSet): [string, JsonValue][] => {
  const defs = set.files[COMMON]?.['$defs'];
  return isObject(defs) ? Object.entries(defs) : [];
};
const idOf = (name: string): string => `${COMMON}#/$defs/${name}`;
const commonDef = (set: SchemaSet, name: string): JsonValue | undefined => commonDefs(set).find(([n]) => n === name)?.[1];

interface AuthoredName {
  readonly kind: string;
  readonly letters: string;
}

/** `Authored`, or `authored_<kind>_<letters>[_md][_n]` with the letters among b, o, r, s: the kind and the sources the name states. */
function authoredName(name: string): AuthoredName | null {
  if (name === 'Authored') return { kind: 'authored', letters: 'bors' };
  const rest = name.split('_').slice(1); // the name starts with `authored_`: only Authored names are asked
  if (rest.at(-1) === 'n') rest.pop();
  if (rest.at(-1) === 'md') rest.pop();
  const letters = rest.pop() ?? '';
  const kind = rest.join('_');
  return kind !== '' && letters !== '' && [...letters].every((l) => SOURCE_BY_LETTER.has(l)) ? { kind, letters } : null;
}

/** The sources of an Authored are some of the letters of its name, in the order of the name: a schema may narrow a class, never widen or reorder it. */
function sourceProblems(props: JsonObject, spec: AuthoredName | null): string[] {
  if (spec === null) return ['name'];
  const source = props['source'];
  const sources = isObject(source) ? source['enum'] : undefined;
  const expected = [...spec.letters].map((l) => SOURCE_BY_LETTER.get(l));
  const at = Array.isArray(sources) ? sources.map((v) => expected.indexOf(v as string)) : [];
  const ok = at.length > 0 && at.every((i, k) => i >= 0 && (k === 0 || i > at[k - 1]!));
  return ok ? [] : ['source'];
}

/** A text of a string type, bounded in code points and in bytes, and within the design's ceiling for its kind. */
function textProblems(text: JsonValue | undefined, spec: AuthoredName | null): string[] {
  if (!isObject(text)) return ['bounds'];
  const out: string[] = [];
  const length = bound(text, 'maxLength');
  const bytes = bound(text, 'x-oc-max-bytes');
  if (!hasType(text, 'string') || length < 1 || bytes < length || bytes === Infinity) out.push('bounds');
  if (text['type'] !== 'string') out.push('text-type');
  const ceiling = spec === null ? undefined : AUTHORED_CEILINGS.get(spec.kind);
  if (spec !== null && ceiling === undefined) out.push('kind');
  else if (ceiling !== undefined && (length > ceiling[0] || bytes > ceiling[1])) out.push('ceiling');
  return out;
}

/** A closed object of exactly text, source and truncated (a boolean), with those three required, that is an object and no Withheld. */
function shapeProblems(name: string, def: JsonObject, props: JsonObject): string[] {
  const out: string[] = [];
  const required = def['required'];
  if (!Array.isArray(required) || !['text', 'source', 'truncated'].every((r) => required.includes(r))) out.push('required');
  // closed, and without `placeholder`: a Withheld never validates as an Authored, so the two split on that property (L12)
  if (def['additionalProperties'] !== false || Object.hasOwn(props, 'placeholder')) out.push('closed');
  if (Object.keys(props).sort(byCodeUnit).join(',') !== 'source,text,truncated') out.push('properties');
  const truncated = props['truncated'];
  if (!isObject(truncated) || truncated['type'] !== 'boolean' || Object.keys(truncated).length !== 1) out.push('truncated');
  // an object; only a `_n` class (a nullable label, never inside a wrapper) may also be null
  if (def['type'] !== 'object' && !(name.endsWith('_n') && typesOf(def).length === 2 && hasType(def, 'object') && hasType(def, 'null'))) out.push('type');
  return out;
}

/** The L2 problems of one Authored class def, by check name. */
function authoredProblems(name: string, def: JsonObject): string[] {
  const props = isObject(def['properties']) ? def['properties'] : {};
  const text = props['text'];
  const spec = authoredName(name);
  const md = isObject(text) && text['x-oc-format'] === 'md_inert';
  return [...sourceProblems(props, spec), ...textProblems(text, spec), ...(isMdName(name) === md ? [] : ['md-inert']), ...shapeProblems(name, def, props)];
}

/** The Withheld: a closed object of exactly placeholder (the const WITHHELD string) and reason_code (a HostCode string enum), both required. */
function isWithheld(set: SchemaSet, def: JsonValue | undefined): boolean {
  if (!isObject(def)) return false;
  const props = isObject(def['properties']) ? def['properties'] : {};
  const tag = props['placeholder'];
  const code = isObject(props['reason_code']) ? deref(set, COMMON, props['reason_code'])?.node : undefined;
  const required = def['required'];
  const typed = def['type'] === 'object' && def['additionalProperties'] === false;
  const placeholder = isObject(tag) && tag['type'] === 'string' && tag['const'] === 'WITHHELD' && Object.keys(tag).length === 2;
  const exact = Object.keys(props).sort(byCodeUnit).join(',') === 'placeholder,reason_code' && Array.isArray(required) && required.includes('placeholder') && required.includes('reason_code');
  return typed && placeholder && exact && code?.['type'] === 'string' && Array.isArray(code['enum']) && code['enum'].length > 0;
}

/** The def ids a wrapper branch names: a branch that is exactly one `$ref`, resolved from common, else nothing. */
function branchIds(set: SchemaSet, branch: JsonValue): string[] {
  if (!isObject(branch) || Object.keys(branch).length !== 1) return [];
  return deref(set, COMMON, branch)?.ids ?? [];
}

/** `{oneOf: [{$ref: Authored class}, {$ref: Withheld}]}` and nothing more, in either order, each branch resolved from common to its full id. */
function isWrapperDef(set: SchemaSet, def: JsonObject, plain: ReadonlySet<string>): boolean {
  const one = def['oneOf'];
  const ids = Array.isArray(one) ? one.map((b) => branchIds(set, b)) : [];
  const keys = Object.keys(def).filter((k) => k !== '$comment');
  return keys.length === 1 && ids.length === 2 && ids.filter((c) => c.length === 1 && plain.has(c[0]!)).length === 1 && ids.filter((c) => c.length === 1 && c[0] === WITHHELD_ID).length === 1;
}

function computeClasses(set: SchemaSet): Classes {
  const all = commonDefs(set);
  const authored = new Set(
    all.filter(([n, d]) => isObject(d) && isAuthoredName(n) && !isWrapperName(n) && authoredProblems(n, d).length === 0).map(([n]) => idOf(n))
  );
  const plain = new Set([...authored].filter((id) => all.some(([n, d]) => idOf(n) === id && isObject(d) && d['type'] === 'object')));
  const withheld = isWithheld(set, all.find(([n]) => n === 'Withheld')?.[1]);
  const wrappers = new Set(
    withheld ? all.filter(([n, d]) => isObject(d) && isAuthoredName(n) && isWrapperName(n) && isWrapperDef(set, d, plain)).map(([n]) => idOf(n)) : []
  );
  return { authored, plain, wrappers, withheld };
}

const AUTHORED_MESSAGES: Readonly<Record<string, string>> = {
  name: 'an Authored class is named Authored or authored_<kind>_<letters>[_md][_n], the letters among b, o, r, s',
  source: 'the source enum of an Authored is a non-empty subset of the sources its name states by letter, in the order of the name',
  bounds: 'an Authored text needs a maxLength (code points) and an x-oc-max-bytes of at least that many bytes',
  'text-type': 'an Authored text has type "string" exactly, never nullable',
  kind: 'an Authored kind has no design ceiling in AUTHORED_CEILINGS',
  ceiling: 'an Authored text is above the design ceiling of its kind (1.1), in code points or bytes',
  properties: 'an Authored has exactly the properties text, source and truncated',
  truncated: 'the truncated of an Authored is exactly {type: boolean}',
  'md-inert': 'x-oc-format "md_inert" belongs to the _md classes and to no other',
  required: 'an Authored requires text, source and truncated',
  closed: 'an Authored is a closed object with no `placeholder` property',
  type: 'an Authored has type "object" (a `_n` class may also be null)'
};

function ruleL2Classes(ctx: Ctx): void {
  for (const [name, def] of commonDefs(ctx.set)) {
    if (!isAuthoredName(name)) continue;
    const where = idOf(name);
    if (!isWrapperName(name)) {
      for (const check of isObject(def) ? authoredProblems(name, def) : ['source']) ctx.add('L2', check, where, AUTHORED_MESSAGES[check]!);
    } else if (!ctx.classes.wrappers.has(where)) {
      ctx.add('L2', 'wrapper', where, 'a _w def is exactly a oneOf of one Authored class of common and the Withheld of common, and nothing else');
    }
  }
  if (!ctx.classes.withheld) ctx.add('L2', 'withheld', WITHHELD_ID, 'Withheld must be a closed object requiring placeholder (const WITHHELD) and reason_code');
}

/** A nullable `_n` class is for the label of an action (open question 3) and nowhere else: a must-display field that could be null would show nothing at all. */
function ruleL2Nullable(ctx: Ctx): void {
  const actionItems = new Set<JsonObject>(actionLists(ctx).flatMap((l) => l.leaves.map((x) => x.node)));
  for (const v of ctx.visits) {
    // by name, so that a nullable class that fails L2 is refused in the wrong position as well
    if (!deref(ctx.set, v.file, v.node)?.ids.some((id) => id.startsWith(`${COMMON}#/$defs/authored_`) && id.endsWith('_n'))) continue;
    const label = v.prop === 'label'; // a property always has its parent
    const required = label ? v.parent!['required'] : undefined;
    if (!label || !actionItems.has(v.parent!) || !Array.isArray(required) || !required.includes('action_id'))
      ctx.add('L2', 'nullable-position', v.path, 'a nullable (_n) Authored may be used only as the `label` of an action: an item of an action list that requires its action_id');
  }
}

/**
 * An _md position names only _md classes, and only an _md position does (an OperatorInput request field is not Authored: L1 holds it). Every
 * Authored class the position holds counts, through `$ref`, each `oneOf` branch and an array's items: one class of the other kind in a union is
 * a finding, and so is a list of titles under an `_md` name.
 */
function ruleL2MdPositions(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const md = v.prop?.endsWith('_md') === true;
    const wrong = v.prop === null ? [] : authoredIdsAt(ctx, v).filter((id) => isMdName(id.split('/').pop()!) !== md);
    if (wrong.length > 0) ctx.add('L2', 'md-position', v.path, `the position ${v.prop} is ${md ? '' : 'not '}named _md but holds ${wrong.join(', ')}`);
  }
}

/** `x-oc-format` takes only the registered value, and sits only on the text of an `_md` Authored class of common. */
function ruleL2Formats(ctx: Ctx): void {
  for (const v of ctx.visits) {
    if (!(Object.hasOwn(v.node, 'x-oc-format'))) continue;
    const value = v.node['x-oc-format'];
    const onMdText = v.file === COMMON && v.prop === 'text' && v.parentPath === rootPath(v) && isAuthoredName(v.root) && !isWrapperName(v.root) && isMdName(v.root);
    if (typeof value !== 'string' || !FORMATS.has(value) || !onMdText)
      ctx.add('L2', 'format', v.path, `x-oc-format ${JSON.stringify(value)} is allowed only as ${[...FORMATS].join(', ')} on the text of an _md Authored class of common`);
  }
}

/** Not a def id: what a walk holds where it stopped at the depth limit (a position's defs, a bound view's paths), so that the stop is seen and never silent. */
const DEPTH_STOP = '#depth-limit';

/**
 * Every def a position names, through `$ref`, each `oneOf` branch and an array's items, down to 16 levels of nesting (the depth of JSON the
 * contract allows, so a file of nested arrays inline never reaches it, and only a chain of defs can). Below that it holds DEPTH_STOP.
 */
function defIdsIn(ctx: Ctx, file: string, node: JsonObject, depth: number): string[] {
  const r = deref(ctx.set, file, node);
  if (depth > MAX_DEPTH) return [DEPTH_STOP];
  if (r === null) return [];
  const one = r.node['oneOf'];
  const items = r.node['items'];
  const below = [...(Array.isArray(one) ? one : []), ...(isObject(items) ? [items] : [])].filter(isObject);
  return [...r.ids, ...below.flatMap((b) => defIdsIn(ctx, r.file, b, depth + 1))];
}

/** The Authored classes a position holds, in any of those shapes. */
function authoredIdsAt(ctx: Ctx, v: Visit): string[] {
  return defIdsIn(ctx, v.file, v.node, 0).filter((id) => ctx.classes.authored.has(id) || ctx.classes.wrappers.has(id));
}

/** The kind of an Authored class (or its wrapper) by id. */
function kindOfId(id: string): string | undefined {
  const name = id.split('/').pop()!;
  return authoredName(isWrapperName(name) ? name.slice(0, -2) : name)?.kind;
}

/** A property holds the Authored kind its name is listed with, and only a listed property holds an Authored at all. */
function ruleL2Positions(ctx: Ctx): void {
  for (const v of ctx.visits) {
    if (v.prop !== null && defIdsIn(ctx, v.file, v.node, 0).includes(DEPTH_STOP))
      ctx.add('L2', 'position-depth', v.path, `this property nests lists or unions deeper than ${MAX_DEPTH} levels: what is below is not read, so no Authored may sit there`);
    const ids = v.prop === null ? [] : authoredIdsAt(ctx, v);
    if (ids.length === 0) continue;
    const expected = POSITION_KINDS.get(v.prop!);
    const wrong = ids.find((id) => kindOfId(id) !== expected);
    if (expected === undefined) ctx.add('L2', 'position-unlisted', v.path, `property ${v.prop} holds an Authored but is not in POSITION_KINDS: a new Authored position is a decision for this guard file first`);
    else if (wrong !== undefined) ctx.add('L2', 'position-kind', v.path, `property ${v.prop} is the ${expected} kind, and holds ${wrong} (the ${kindOfId(wrong)} kind)`, { cls: wrong });
  }
}

function ruleL2(ctx: Ctx): void {
  ruleL2Classes(ctx);
  ruleL2Positions(ctx);
  ruleL2Nullable(ctx);
  ruleL2MdPositions(ctx);
  ruleL2Formats(ctx);
}

// ---- L3 -----------------------------------------------------------------------------------------------------------

/** The token finding of one enum: the finding carries every value, so that an exception with its own grammar can replace the token rule only if all of them match it. */
function tokenProblem(ctx: Ctx, v: Visit): void {
  const values = v.node['enum'];
  const all = Array.isArray(values) ? values.map(String) : ['<not a list>'];
  const bad = Array.isArray(values) ? values.filter((x) => typeof x !== 'string' || !TOKEN.test(x)).map(String) : all;
  if (bad.length > 0) ctx.add('L3', 'token', v.path, `HostCode values must match ^[a-z][a-z0-9_]{1,39}$: ${JSON.stringify(bad).slice(0, 120)}`, { values: all });
}

function ruleL3(ctx: Ctx): number {
  let codes = 0;
  for (const v of ctx.visits) {
    const n = v.node;
    if (Array.isArray(n['enum']) && n['enum'].length === 0) ctx.add('L3', 'empty-enum', v.path, 'an enum with no member accepts no instance at all');
    // a string, or an enum that names no type (it would otherwise escape the rule)
    if (!hasType(n, 'string') && !(Object.hasOwn(n, 'enum') && typesOf(n).length === 0)) continue;
    const authority = n['x-oc-authority'];
    if (Object.hasOwn(n, 'enum')) {
      codes++;
      if (typeof authority !== 'boolean') ctx.add('L3', 'authority', v.path, 'a HostCode enum declares x-oc-authority as true or false');
      tokenProblem(ctx, v);
    } else if (authority !== undefined) ctx.add('L3', 'not-enum', v.path, 'a HostCode is a closed enum: x-oc-authority on a string that is not one');
  }
  return codes;
}

// ---- L4 -----------------------------------------------------------------------------------------------------------

/** A closed code: an enum that passes L3 (a boolean `x-oc-authority`, token values), or a const that is a token or null. */
function isClosedCode(n: JsonObject): boolean {
  const values = n['enum'];
  if (Array.isArray(values)) return typeof n['x-oc-authority'] === 'boolean' && values.length > 0 && values.every((x) => typeof x === 'string' && TOKEN.test(x));
  return Object.hasOwn(n, 'const') && (n['const'] === null || (typeof n['const'] === 'string' && TOKEN.test(n['const'])));
}

/** What a property named like free text may be: Authored, Withheld, a list of them, or a closed code. */
function isTextSafe(classes: Classes, set: SchemaSet, file: string, node: JsonObject, depth = 0): boolean {
  const r = deref(set, file, node);
  if (r === null) return false;
  if (r.ids.some((id) => classes.authored.has(id) || classes.wrappers.has(id) || (id === WITHHELD_ID && classes.withheld))) return true;
  if (isClosedCode(r.node)) return true;
  const items = r.node['items'];
  // a list and nothing else: a `["array","string"]` would also admit a bare string
  return r.node['type'] === 'array' && isObject(items) && depth < 4 && isTextSafe(classes, set, r.file, items, depth + 1);
}

function ruleL4(ctx: Ctx): void {
  for (const v of ctx.visits) {
    if (v.prop === null || !FREE_TEXT_NAMES.has(v.prop)) continue;
    if (v.file === COMMON && v.prop === 'text' && v.parentPath === rootPath(v) && isAuthoredName(v.root) && !isWrapperName(v.root)) continue; // Authored.text is the class itself
    if (!isTextSafe(ctx.classes, ctx.set, v.file, v.node)) {
      const cls = deref(ctx.set, v.file, v.node)?.ids.at(-1);
      ctx.add('L4', 'free-text', v.path, `property ${v.prop} must be Authored, Withheld, a typed list of them or a closed code`, cls === undefined ? {} : { cls });
    }
  }
}

// ---- L5 -----------------------------------------------------------------------------------------------------------

/** `type: "object"` exactly; a nullable `_n` Authored class of common may also be null. */
function isObjectType(v: Visit): boolean {
  const nullableClass = v.file === COMMON && v.path === rootPath(v) && v.root.endsWith('_n') && isAuthoredName(v.root);
  return v.node['type'] === 'object' || (nullableClass && typesOf(v.node).length === 2 && hasType(v.node, 'object') && hasType(v.node, 'null'));
}

/** The L5 problems of one object-like schema: a type, closed, a required list of its own properties, and property names that are wholly the grammar. */
function objectProblems(ctx: Ctx, v: Visit, props: JsonObject | null): void {
  const n = v.node;
  const required = n['required'];
  if (!isObjectType(v)) ctx.add('L5', 'type', v.path, 'an object schema has type "object" exactly (only a _n class of common is also null)');
  if (n['additionalProperties'] !== false) ctx.add('L5', 'closed', v.path, 'an object must set additionalProperties to false');
  if (!Array.isArray(required) || !required.every((r) => typeof r === 'string' && props !== null && Object.hasOwn(props, r)))
    ctx.add('L5', 'required', v.path, 'an object needs a required list naming only its own properties');
  for (const k of Object.keys(props ?? {})) if (!PROPERTY_NAME.test(k)) ctx.add('L5', 'name', `${v.path}/properties/${k}`, `property name ${JSON.stringify(k)} is not wholly ^[a-z][a-z0-9_]{0,47}$`);
}

function ruleL5(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const n = v.node;
    const props = isObject(n['properties']) ? n['properties'] : null;
    // anything that looks like an object schema, typed or not: an open map has no `properties` at all
    if (hasType(n, 'object') || props !== null || Object.hasOwn(n, 'additionalProperties') || Object.hasOwn(n, 'required')) objectProblems(ctx, v, props);
  }
}

// ---- L6 -----------------------------------------------------------------------------------------------------------

/** The roots (`file#/$defs/name`) reachable from a start ref through `$ref`, across files. */
function reachable(set: SchemaSet, refs: readonly string[]): Set<string> {
  const seen = new Set<string>();
  const todo: [string, string][] = refs.map((r) => ['', r]);
  while (todo.length > 0) {
    const [file, ref] = todo.pop()!;
    const t = lookup(set, file, ref);
    const key = t === null ? null : `${t.file}#/$defs/${t.name}`;
    if (t === null || seen.has(key!)) continue;
    seen.add(key!);
    const stack: JsonValue[] = [t.node];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (Array.isArray(cur)) stack.push(...cur);
      else if (isObject(cur)) {
        if (typeof cur['$ref'] === 'string') todo.push([t.file, cur['$ref']]);
        stack.push(...Object.values(cur));
      }
    }
  }
  return seen;
}

/** The file each dispatch prefix belongs to: `command.*` is in commands, `query.*` in queries, and the one `events.subscribe` request in events. */
const DISPATCH_FILES: ReadonlyMap<string, string> = new Map([
  ['command', COMMANDS],
  ['query', 'queries.schema.json'],
  ['events', 'events.schema.json']
]);

/**
 * Every def of commands.schema.json, whether or not it is dispatched or how its key is spelled, and everything a `command.*` dispatch
 * key names wherever it lives, with whatever they reach through refs.
 */
function commandRoots(set: SchemaSet): Set<string> {
  const dispatch = isObject(set.index['dispatch']) ? set.index['dispatch'] : {};
  const defs = set.files[COMMANDS]?.['$defs'];
  const refs: string[] = (isObject(defs) ? Object.keys(defs) : []).map((n) => `${COMMANDS}#/$defs/${n}`);
  for (const kind of ['requests', 'responses']) {
    const m = dispatch[kind];
    for (const [op, ref] of isObject(m) ? Object.entries(m) : []) if (op.startsWith('command.') && typeof ref === 'string') refs.push(ref);
  }
  return reachable(set, refs);
}

/** A dispatch key belongs to the file its prefix names, so that a def cannot slip out of the command roots by how it is dispatched. */
function dispatchProblems(set: SchemaSet, add: Add): void {
  const dispatch = isObject(set.index['dispatch']) ? set.index['dispatch'] : {};
  const check = (section: string, key: string, ref: JsonValue, file: string): void => {
    if (typeof ref !== 'string' || !ref.startsWith(`${file}#`))
      add('L6', 'dispatch-prefix', `index.json#/dispatch/${section}/${key}`, `${key} must name a def of ${file}: ${JSON.stringify(ref)}`);
  };
  for (const section of ['requests', 'responses']) {
    const m = dispatch[section];
    for (const [key, ref] of isObject(m) ? Object.entries(m) : []) {
      const file = DISPATCH_FILES.get(key.split('.')[0]!);
      if (file === undefined) add('L6', 'dispatch-prefix', `index.json#/dispatch/${section}/${key}`, `${key} has no registered prefix (${[...DISPATCH_FILES.keys()].join(', ')})`);
      else check(section, key, ref, file);
    }
  }
  const events = dispatch['events'];
  for (const [key, ref] of isObject(events) ? Object.entries(events) : []) check('events', key, ref, 'events.schema.json');
}

function ruleL6(ctx: Ctx): number {
  const roots = commandRoots(ctx.set);
  dispatchProblems(ctx.set, ctx.add);
  let seen = 0;
  for (const v of ctx.visits) {
    if (v.file !== COMMANDS && !roots.has(rootPath(v))) continue;
    // Command positions are OperatorInput, rejected and never sanitised (2.2): an Authored carries a `source` the client could choose,
    // so no command, request or response, reaches an Authored or a Withheld at all.
    if (deref(ctx.set, v.file, v.node)?.ids.some(isAuthoredOrWithheld))
      ctx.add('L6', 'authored', v.path, 'a command may not reach an Authored or Withheld class: command text is OperatorInput, and its source is the transport\'s, never the client\'s');
    if (v.prop === null) continue;
    seen++;
    if (COMMAND_FORBIDDEN.has(v.prop)) ctx.add('L6', 'name', v.path, `a command may not carry a property named ${v.prop}: the host derives the actor from the transport`);
    // `secret` and `value` belong only to secret entry, which is reserved: no command has them
    if (SECRET_NAMES.has(v.prop)) ctx.add('L6', 'secret', v.path, `a command may not carry a ${v.prop} property outside secret entry`);
  }
  return seen;
}

// ---- L7 -----------------------------------------------------------------------------------------------------------

/** The fixture marker, its key and the canary prefix. Assembled here so that this file never holds them (L7 reads this file too). */
function fixtureNeedles(): string[] {
  return [['OC-FIXTURE', 'DO-NOT-SHIP'].join('-'), ['_fixture', 'marker'].join('_'), 'fx' + '6c1d'];
}

export interface TreeFile {
  readonly path: string;
  readonly bytes: Uint8Array;
}

const ESCAPE = /\\u\{([0-9a-fA-F]{1,8})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})/g;

/** The text with `\uXXXX`, `\u{X}` and `\xXX` escapes decoded, so that an escaped needle reads as the needle. */
function unescaped(text: string): string {
  return text.replace(ESCAPE, (_m, a?: string, b?: string, c?: string) => {
    const cp = Number.parseInt((a ?? b ?? c)!, 16);
    return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
  });
}

/** Every key and string of a JSON document, decoded, one per line. */
function jsonStrings(value: JsonValue): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(jsonStrings);
  return isObject(value) ? Object.entries(value).flatMap(([k, v]) => [k, ...jsonStrings(v)]) : [];
}

function decodedJson(text: string): string {
  try {
    return jsonStrings(JSON.parse(text) as JsonValue).join('\n');
  } catch {
    return ''; // not JSON, or not valid: the raw text and its decoded escapes are still scanned
  }
}

export function scanForFixtureMarker(files: readonly TreeFile[]): Finding[] {
  const out: Finding[] = [];
  for (const f of files) {
    const raw = Buffer.from(f.bytes).toString('utf8');
    const texts = [raw, unescaped(raw), ...(f.path.endsWith('.json') ? [decodedJson(raw)] : [])];
    if (fixtureNeedles().some((needle) => texts.some((t) => t.includes(needle))))
      out.push({ rule: 'L7', check: 'marker', where: f.path, message: 'the fixture marker or canary prefix must never sit under contract/ (also when written with escapes)' });
  }
  return out;
}

/** Every file under `dir` (paths relative to it, `/`-separated, sorted); an entry that is not a plain file or directory is an error. */
export function readTree(dir: string, base: string = dir): TreeFile[] {
  const out: TreeFile[] = [];
  for (const name of readdirSync(dir).sort(byCodeUnit)) {
    const full = join(dir, name);
    const st = lstatSync(full);
    if (st.isDirectory()) out.push(...readTree(full, base));
    else if (st.isFile()) out.push({ path: relative(base, full).split(sep).join('/'), bytes: new Uint8Array(readFileSync(full)) });
    else throw new Error(`${full}: not a plain file or directory`);
  }
  return out;
}

// ---- L12 and the union walk ---------------------------------------------------------------------------------------

/** Reports each place a walk stopped at the depth limit, so that what lies below it is a finding and never silently unread. */
function depthFindings(add: Add, rule: RuleId, stops: readonly string[], message: string): void {
  for (const where of stops) add(rule, 'depth', where, message);
}

interface Leaf {
  readonly file: string;
  readonly where: string;
  readonly node: JsonObject;
}

/**
 * The leaf schemas under a node: refs followed, nested unions flattened, down to MAX_DEPTH levels of union. Where it stops at the limit it
 * says so in `stops` (a location each), so that a union nested deeper than the limit is a finding for the caller and never a union that
 * silently has fewer leaves.
 */
function leavesOf(set: SchemaSet, file: string, node: JsonObject, where: string, stops: string[], depth = 0): Leaf[] {
  if (depth > MAX_DEPTH) {
    stops.push(where);
    return [];
  }
  const r = deref(set, file, node);
  if (r === null) return [];
  const last = r.chain.at(-1);
  const here = last === undefined ? where : `${r.file}#/$defs/${last}`;
  const one = r.node['oneOf'];
  if (!Array.isArray(one)) return [{ file: r.file, where: here, node: r.node }];
  return one.flatMap((b, i) => (isObject(b) ? leavesOf(set, r.file, b, `${here}/oneOf/${i}`, stops, depth + 1) : []));
}

/** A required property whose schema is a const: its value, else undefined. */
function tagOf(set: SchemaSet, leaf: Leaf, prop: string): JsonValue | undefined {
  const required = leaf.node['required'];
  const props = leaf.node['properties'];
  const p = isObject(props) ? props[prop] : undefined;
  const r = Array.isArray(required) && required.includes(prop) && isObject(p) ? deref(set, leaf.file, p) : null;
  return r !== null && Object.hasOwn(r.node, 'const') ? r.node['const'] : undefined;
}

/** Exactly two branches: one Authored class of common (it passes L2: closed, no `placeholder`) and the Withheld of common (it requires the `placeholder` const). */
function isAuthoredWithheld(set: SchemaSet, file: string, one: JsonValue[], classes: Classes): boolean {
  const ids = one.map((b) => (isObject(b) ? deref(set, file, b)?.ids ?? [] : []));
  const authored = ids.filter((c) => c.length === 1 && classes.plain.has(c[0]!));
  const withheld = ids.filter((c) => c.length === 1 && c[0] === WITHHELD_ID);
  return one.length === 2 && authored.length === 1 && withheld.length === 1 && classes.withheld;
}

function ruleL12(ctx: Ctx): number {
  let unions = 0;
  for (const v of ctx.visits) {
    const one = v.node['oneOf'];
    if (!Array.isArray(one)) continue;
    unions++;
    if (isAuthoredWithheld(ctx.set, v.file, one, ctx.classes)) {
      ctx.add('L12', 'authored-withheld', v.path, 'Authored | Withheld has no const discriminator');
      continue;
    }
    const stops: string[] = [];
    const branches = one.map((b, i) => (isObject(b) ? leavesOf(ctx.set, v.file, b, `${v.path}/oneOf/${i}`, stops) : []));
    depthFindings(ctx.add, 'L12', stops, `this union nests unions deeper than ${MAX_DEPTH} levels: what is below is not read, so it may not be a tagged union`);
    // a leaf is an object and nothing else: `["object","null"]` would let an instance that is null match it
    if (!branches.flat().every((l) => l.node['type'] === 'object'))
      ctx.add('L12', 'leaf-type', v.path, 'every leaf of a tagged union must have type "object" exactly');
    const candidates = new Set(branches.flat().flatMap((l) => (isObject(l.node['properties']) ? Object.keys(l.node['properties']) : [])));
    const splits = (prop: string): boolean => {
      const values = branches.map((leaves) => leaves.map((l) => tagOf(ctx.set, l, prop)));
      if (values.some((vals) => vals.length === 0 || vals.includes(undefined))) return false;
      const per = values.map((vals) => new Set(vals.map((x) => JSON.stringify(x))));
      return per.every((s) => s.size === 1) && new Set(per.map((s) => [...s][0])).size === per.length;
    };
    if (![...candidates].some(splits))
      ctx.add('L12', 'discriminator', v.path, 'no property is a required const in every leaf of every branch, one value per branch and distinct between branches (an inner tag must be required, and every leaf must carry every ancestor tag)');
  }
  return unions;
}

// ---- L11 ----------------------------------------------------------------------------------------------------------

/** A closed kind: a const or an enum of tokens. */
function isKindCode(n: JsonObject): boolean {
  const values = n['enum'];
  if (Array.isArray(values)) return values.length > 0 && values.every((x) => typeof x === 'string' && TOKEN.test(x));
  return typeof n['const'] === 'string' && TOKEN.test(n['const']);
}

interface ActionList {
  readonly v: Visit;
  readonly target: { readonly node: JsonObject; readonly file: string };
  readonly leaves: Leaf[];
  /** Where the union under the items nests deeper than MAX_DEPTH. */
  readonly stops: string[];
}

/**
 * The action lists: a list is an action list when its property is named `actions` or its items carry an `action_id`, whether the list
 * is written in place or behind a `$ref`. Accepted limit: a list whose items drop `action_id` and is not called `actions` is not
 * recognised. The resolve binding needs an `action_id` to act on an item, so such a list could not be acted on; the owner question is open.
 */
function actionLists(ctx: Ctx): ActionList[] {
  const out: ActionList[] = [];
  for (const v of ctx.visits) {
    if (v.prop === null) continue;
    const target = deref(ctx.set, v.file, v.node) ?? { node: v.node, file: v.file };
    const items = target.node['items'];
    const stops: string[] = [];
    const leaves = hasType(target.node, 'array') && isObject(items) ? leavesOf(ctx.set, target.file, items, `${v.path}/items`, stops) : [];
    const withId = leaves.some((l) => isObject(l.node['properties']) && Object.hasOwn(l.node['properties'], 'action_id'));
    if (v.prop === 'actions' || withId) out.push({ v, target, leaves, stops });
  }
  return out;
}

function ruleL11(ctx: Ctx): number {
  const lists = actionLists(ctx);
  for (const { v, target, leaves, stops } of lists) {
    depthFindings(ctx.add, 'L11', stops, `the items of this action list nest unions deeper than ${MAX_DEPTH} levels: what is below is not read`);
    if (target.node['type'] !== 'array' || bound(target.node, 'maxItems') > MAX_ACTIONS)
      ctx.add('L11', 'max-items', v.path, `an action list must be an array with maxItems at most ${MAX_ACTIONS}`);
    const closed = (l: Leaf): boolean => {
      const props = isObject(l.node['properties']) ? l.node['properties'] : {};
      const kind = props['kind'];
      const r = isObject(kind) ? deref(ctx.set, l.file, kind) : null;
      const required = l.node['required'];
      return r !== null && isKindCode(r.node) && Array.isArray(required) && required.includes('kind');
    };
    if (leaves.length === 0 || !leaves.every(closed)) ctx.add('L11', 'kind', v.path, 'every action must carry a required kind that is a closed enum or const of tokens');
  }
  return lists.length;
}

// ---- L10: bound views ---------------------------------------------------------------------------------------------

interface BoundView {
  readonly file: string;
  readonly name: string;
  readonly path: string;
  readonly node: JsonObject;
}

/** The `data` schema of the response a bound-view op dispatches, with the response it belongs to; null when the op names no such response. */
function responseData(set: SchemaSet, op: string): { response: NonNullable<ReturnType<typeof lookup>>; data: JsonObject } | null {
  const dispatch = set.index['dispatch'];
  const responses = isObject(dispatch) && isObject(dispatch['responses']) ? dispatch['responses'] : {};
  const ref = responses[op];
  const response = typeof ref === 'string' ? lookup(set, '', ref) : null;
  const props = response?.node['properties'];
  const data = isObject(props) ? props['data'] : undefined;
  return response !== null && isObject(data) ? { response, data } : null;
}

/** The bound views are the leaves of the data of the two `.get` responses that carry a binding (Tier A and Tier B), whatever annotations they hold. */
export function boundViews(set: SchemaSet, add: Add = () => undefined): BoundView[] {
  const out: BoundView[] = [];
  for (const op of BOUND_VIEW_OPS) {
    const found = responseData(set, op);
    if (found === null) {
      add('L10', 'bound-view-op', op, `the ${op} response has no data schema to find its bound views in`);
      continue;
    }
    const { response, data } = found;
    const stops: string[] = [];
    const leaves = leavesOf(set, response.file, data, `${response.file}#/$defs/${response.name}/properties/data`, stops);
    depthFindings(add, 'L10', stops, `the data of ${op} nests unions deeper than ${MAX_DEPTH} levels: the bound views below are not read`);
    for (const leaf of leaves) if (!out.some((o) => o.path === leaf.where)) out.push({ file: leaf.file, name: leaf.where.split('/').pop()!, path: leaf.where, node: leaf.node });
  }
  return out;
}

interface Expansion {
  readonly set: SchemaSet;
  readonly out: Map<string, string>;
}

const objectish = (n: JsonObject): boolean => Object.hasOwn(n, 'properties') || Object.hasOwn(n, 'oneOf') || hasType(n, 'object');

/** The label of a leaf field: its class, or what kind of value it is. */
function leafLabel(n: JsonObject): string {
  if (Object.hasOwn(n, 'enum')) return 'enum';
  return Object.hasOwn(n, 'const') ? 'const' : typesOf(n).join('|');
}

/** A class is shown whole: an Authored (and its wrappers), the Withheld, and a scalar of common. Any other composite is expanded into the fields it holds. */
function isWholeClass(file: string, name: string, node: JsonObject): boolean {
  return file === COMMON && (isAuthoredName(name) || name === 'Withheld' || !objectish(node));
}

function expandRef(x: Expansion, ref: string, f: string, prefix: string, depth: number): void {
  const t = lookup(x.set, f, ref);
  if (depth > MAX_DEPTH) x.out.set(prefix, DEPTH_STOP);
  else if (t === null || isWholeClass(t.file, t.name, t.node)) x.out.set(prefix, t?.name ?? 'unresolved');
  else expand(x, t.node, t.file, prefix, depth + 1);
}

/** An element that is an object is expanded; an array of scalars, of Authored values or of a common class is named by the array path. */
function expandList(x: Expansion, items: JsonObject, f: string, prefix: string, depth: number): void {
  const r = deref(x.set, f, items);
  const last = r?.chain.at(-1);
  const whole = r !== null && last !== undefined && isWholeClass(r.file, last, r.node);
  if (r !== null && objectish(r.node) && !whole) expand(x, items, f, `${prefix}/*`, depth + 1);
  else x.out.set(prefix, 'list');
}

function expandBranches(x: Expansion, one: JsonValue[], f: string, prefix: string, depth: number): void {
  for (const b of one) if (isObject(b)) expand(x, b, f, prefix, depth + 1);
}

function expandMembers(x: Expansion, props: JsonObject, f: string, prefix: string, depth: number): void {
  for (const [k, v] of Object.entries(props)) if (isObject(v)) expand(x, v, f, `${prefix}/${k}`, depth + 1);
}

function expand(x: Expansion, n: JsonObject, f: string, prefix: string, depth: number): void {
  const ref = n['$ref'];
  if (typeof ref === 'string') {
    expandRef(x, ref, f, prefix, depth);
    return;
  }
  const one = n['oneOf'];
  const props = n['properties'];
  const items = n['items'];
  const isList = hasType(n, 'array');
  if (Array.isArray(one)) expandBranches(x, one, f, prefix, depth);
  if (isObject(props)) expandMembers(x, props, f, prefix, depth);
  if (isList && isObject(items)) expandList(x, items, f, prefix, depth);
  if (!Array.isArray(one) && !isObject(props) && !isList) x.out.set(prefix, leafLabel(n));
}

/** Every projected path of a view with its class label (array of objects: one path per element property; `*` is any index). */
export function projectedPaths(set: SchemaSet, file: string, node: JsonObject): Map<string, string> {
  const x: Expansion = { set, out: new Map<string, string>() };
  const props = node['properties'];
  if (isObject(props)) for (const [k, v] of Object.entries(props)) if (isObject(v)) expand(x, v, file, `/${k}`, 0);
  return x.out;
}

function pathList(value: JsonValue | undefined): string[] | null {
  return Array.isArray(value) && value.every((p) => typeof p === 'string' && PATH.test(p)) ? (value as string[]) : null;
}

/** The next schema down a pointer segment: `*` is the items, a name is a property. */
function stepInto(node: JsonObject, seg: string): JsonValue | undefined {
  if (seg === '*') return node['items'];
  const props = node['properties'];
  return isObject(props) ? props[seg] : undefined;
}

function nodeAt(set: SchemaSet, file: string, view: JsonObject, path: string): JsonObject | null {
  let cur: JsonValue | undefined = view;
  let f = file;
  for (const seg of path.split('/').slice(1)) {
    const r: Resolved | null = isObject(cur) ? deref(set, f, cur) : null;
    if (r === null) return null;
    f = r.file;
    cur = stepInto(r.node, seg);
  }
  return isObject(cur) ? deref(set, f, cur)?.node ?? null : null;
}

interface ViewCheck {
  readonly ctx: Ctx;
  readonly view: BoundView;
  readonly projected: Map<string, string>;
  readonly shown: Set<string>;
  readonly omitted: Map<string, string>;
}

function unknownPath(c: ViewCheck, path: string, what: string): void {
  if (!c.projected.has(path)) c.ctx.add('L10', 'unknown-path', c.view.path, `${what} names ${path}, which is not a projected field of this view`);
}

/** A covered-not-shown entry is {path, reason} (plus resolves_to if and only if the reason is indirection) with a closed reason. */
function entryShape(e: JsonValue): { path: string; reason: string; entry: JsonObject } | null {
  const ok = isObject(e) && typeof e['path'] === 'string' && PATH.test(e['path']);
  const reason = ok ? e['reason'] : undefined;
  const keys = isObject(e) ? Object.keys(e).sort(byCodeUnit).join(',') : '';
  const wanted = reason === 'indirection' ? 'path,reason,resolves_to' : 'path,reason';
  return ok && typeof reason === 'string' && REASONS.includes(reason) && keys === wanted ? { path: e['path'] as string, reason, entry: e } : null;
}

function checkEntry(c: ViewCheck, e: JsonValue): void {
  const { ctx, view } = c;
  const shape = entryShape(e);
  if (shape === null) {
    ctx.add('L10', 'entry-shape', view.path, `a covered-not-shown entry is {path, reason} with reason one of ${REASONS.join(', ')}, plus resolves_to if and only if the reason is indirection: ${JSON.stringify(e).slice(0, 100)}`);
    return;
  }
  const { path, reason, entry } = shape;
  if (c.omitted.has(path)) ctx.add('L10', 'duplicate', view.path, `${path} is listed twice on x-oc-covered-not-shown`);
  c.omitted.set(path, reason);
  unknownPath(c, path, 'x-oc-covered-not-shown');
  if (c.shown.has(path)) ctx.add('L10', 'both', view.path, `${path} is both displayed and omitted`);
  const target = entry['resolves_to'];
  if (reason === 'indirection' && !(typeof target === 'string' && c.shown.has(target)))
    ctx.add('L10', 'indirection', view.path, `the indirection at ${path} must resolve to a field of x-oc-must-display`);
  if (reason === 'format' && !Object.hasOwn(nodeAt(ctx.set, view.file, view.node, path) ?? {}, 'const'))
    ctx.add('L10', 'format', view.path, `the format omission at ${path} must be a schema const`);
}

/** The digest keys: one of the named digest fields (a HostDigest of the view), covering something. Any other field named here would escape the display rule. */
function checkDigests(c: ViewCheck, digest: JsonObject | null): Set<string> {
  const { ctx, view } = c;
  const covers = new Set<string>();
  for (const [digestPath, list] of Object.entries(digest ?? {})) {
    covers.add(digestPath);
    unknownPath(c, digestPath, 'x-oc-digest-covers');
    if (!DIGEST_FIELDS.includes(digestPath) || (c.projected.has(digestPath) && c.projected.get(digestPath) !== 'HostDigest'))
      ctx.add('L10', 'digest-field', view.path, `${digestPath} is not a digest field: x-oc-digest-covers may name only ${DIGEST_FIELDS.join(', ')}, each a HostDigest`);
    const inner = pathList(list);
    if (inner === null) ctx.add('L10', 'digest-covers', view.path, `the digest ${digestPath} must list path pointers`);
    else if (inner.includes(digestPath)) ctx.add('L10', 'digest-covers', view.path, `the digest ${digestPath} covers itself, and covers nothing else by that`);
    else if (inner.length === 0) ctx.add('L10', 'digest-covers', view.path, `the digest ${digestPath} covers nothing`);
    for (const p of inner ?? []) unknownPath(c, p, `x-oc-digest-covers ${digestPath}`);
  }
  return covers;
}

/** The three annotations of a view, each reported when it is of the wrong shape; a wrong one reads as empty. */
function readAnnotations(ctx: Ctx, view: BoundView): { must: string[]; covered: JsonValue[]; digest: JsonObject | null } {
  const must = pathList(view.node['x-oc-must-display']);
  if (must === null) ctx.add('L10', 'must-display', view.path, 'x-oc-must-display must be a list of path pointers');
  const coveredRaw = view.node['x-oc-covered-not-shown'];
  const covered = Array.isArray(coveredRaw) ? coveredRaw : null;
  if (covered === null) ctx.add('L10', 'covered-not-shown', view.path, 'x-oc-covered-not-shown must be a list of {path, reason}');
  const digestRaw = view.node['x-oc-digest-covers'];
  const digest = isObject(digestRaw) ? digestRaw : null;
  if (digest === null) ctx.add('L10', 'digest-covers', view.path, 'x-oc-digest-covers must be an object (empty when the view has no digest)');
  return { must: must ?? [], covered: covered ?? [], digest };
}

/** A path that stopped at the depth limit: what is below it was never projected, so it cannot be shown to be displayed or omitted. */
function depthProblems(c: ViewCheck): void {
  for (const [path, cls] of c.projected)
    if (cls === DEPTH_STOP) c.ctx.add('L10', 'depth', c.view.path, `${path} nests deeper than ${MAX_DEPTH} levels: the fields below it are not read, so the view cannot be held to display them`);
}

function checkView(ctx: Ctx, view: BoundView): void {
  const { must, covered, digest } = readAnnotations(ctx, view);
  const c: ViewCheck = { ctx, view, projected: projectedPaths(ctx.set, view.file, view.node), shown: new Set(must), omitted: new Map<string, string>() };
  for (const p of must) unknownPath(c, p, 'x-oc-must-display');
  for (const e of covered) checkEntry(c, e);
  if (c.shown.size !== must.length) ctx.add('L10', 'duplicate', view.path, 'x-oc-must-display lists a path twice');
  const covers = checkDigests(c, digest);
  depthProblems(c);
  for (const [path, cls] of c.projected)
    if (!covers.has(path) && !c.shown.has(path) && !c.omitted.has(path))
      ctx.add('L10', 'not-displayed', view.path, `${path} (${cls}) is projected but neither displayed nor omitted with a closed reason`);
}

function ruleL10(ctx: Ctx): number {
  const views = boundViews(ctx.set, ctx.add);
  for (const view of views) checkView(ctx, view);
  const viewPaths = new Set(views.map((v) => v.path));
  for (const v of ctx.visits)
    for (const k of ['x-oc-must-display', 'x-oc-covered-not-shown', 'x-oc-digest-covers'])
      if (Object.hasOwn(v.node, k) && !viewPaths.has(v.path)) ctx.add('L10', 'placement', v.path, `${k} is allowed only on a bound-view schema`);
  return views.length;
}

// ---- L9: size budget ----------------------------------------------------------------------------------------------

/** True when a code point range holds a character the serialisers escape: `"`, `\` or C0. */
function escapes(ranges: readonly CodePointRange[]): boolean {
  return ranges.some(([lo, hi]) => lo <= 0x1f || (lo <= 0x22 && hi >= 0x22) || (lo <= 0x5c && hi >= 0x5c));
}

class Sizer {
  private readonly memo = new Map<string, number>();
  private readonly open = new Set<string>();

  constructor(private readonly set: SchemaSet, private readonly add: Add) {}

  /** Worst-case compact JSON bytes of the def `file#/$defs/name`. */
  def(file: string, name: string): number {
    const key = `${file}#/$defs/${name}`;
    const known = this.memo.get(key);
    if (known !== undefined) return known;
    const t = lookup(this.set, file, `#/$defs/${name}`);
    if (t === null || this.open.has(key)) {
      this.add('L9', 'unpriced', key, this.open.has(key) ? 'a recursive def has no worst-case size' : 'a def that does not resolve has no size');
      return Infinity;
    }
    this.open.add(key);
    const n = this.node(t.node, file, name);
    this.open.delete(key);
    this.memo.set(key, n);
    return n;
  }

  private string(node: JsonObject, name: string | null, file: string): number {
    const length = bound(node, 'maxLength');
    if (file === COMMON && name !== null && OPERATOR_TEXT_DEFS.has(name)) return 2 + 2 * bound(node, 'x-oc-max-bytes');
    if (file === COMMON && name !== null && Object.hasOwn(ASCII_IDENT_CLASSES, name)) return 2 + length;
    const single = typeof node['pattern'] === 'string' ? SINGLE_CLASS.exec(node['pattern']) : null;
    // one bounded class of members that no serialiser escapes: 1 byte per character, never more characters than the pattern admits
    if (single !== null) return 2 + Math.min(length, Number(single[3] ?? single[2]));
    return 2 + BYTES_PER_CODE_POINT * length;
  }

  node(node: JsonObject, file: string, name: string | null = null): number {
    const ref = node['$ref'];
    if (typeof ref === 'string') return this.reference(file, ref);
    const one = node['oneOf'];
    if (Array.isArray(one)) return Math.max(...one.map((b) => (isObject(b) ? this.node(b, file) : Infinity)));
    if (Object.hasOwn(node, 'const')) return bytesOf(node['const'] as JsonValue);
    const values = node['enum'];
    if (Array.isArray(values)) return Math.max(...values.map(bytesOf));
    // a node that names no type accepts any JSON, and `number` is a float: neither has a worst case
    const types = typesOf(node);
    return types.length === 0 || !types.every((t) => PRICED_TYPES.has(t)) ? Infinity : this.typed(node, file, name);
  }

  private reference(file: string, ref: string): number {
    const t = lookup(this.set, file, ref);
    return t === null ? this.unresolved(ref) : this.def(t.file, t.name);
  }

  /** The worst of the types a node allows. */
  private typed(node: JsonObject, file: string, name: string | null): number {
    const costs = [hasType(node, 'null') ? 4 : 0, hasType(node, 'boolean') ? 5 : 0];
    if (hasType(node, 'string')) costs.push(this.string(node, name, file));
    if (hasType(node, 'integer')) costs.push(this.integer(node));
    if (hasType(node, 'array')) costs.push(this.list(node, file));
    if (hasType(node, 'object')) costs.push(this.members(node, file));
    return Math.max(...costs);
  }

  /** The widest of the maximum and the minimum, as written; no bound is no size. */
  private integer(node: JsonObject): number {
    const width = (key: string): number => {
      const b = limit(node, key);
      return Number.isFinite(b) ? String(b).length : Infinity;
    };
    return Math.max(width('maximum'), width('minimum'));
  }

  /** Brackets, commas and `maxItems` worst-case items. */
  private list(node: JsonObject, file: string): number {
    const count = bound(node, 'maxItems');
    if (count === 0) return 2;
    const items = node['items'];
    return 2 + count * (isObject(items) ? this.node(items, file) : Infinity) + (count - 1);
  }

  /** Braces, commas, and per member its quoted key, colon and worst case, every optional member present. */
  private members(node: JsonObject, file: string): number {
    const props = node['properties'];
    const entries = isObject(props) ? Object.entries(props) : [];
    return entries.reduce((sum, [k, v]) => sum + k.length + 3 + (isObject(v) ? this.node(v, file) : Infinity), 2 + Math.max(entries.length - 1, 0));
  }

  private unresolved(ref: string): number {
    this.add('L9', 'unpriced', ref, 'a $ref that does not resolve has no size');
    return Infinity;
  }
}

/** Worst-case wire bytes of the def `file#/$defs/name` (compact separators, optional properties all present). */
export function priceDef(set: SchemaSet, file: string, name: string): number {
  return new Sizer(set, () => undefined).def(file, name);
}

/** Why a set of identifier classes cannot be priced at 1 byte per character. */
export function identClassProblems(classes: Readonly<Record<string, readonly CodePointRange[]>>): string[] {
  return Object.entries(classes).filter(([, ranges]) => escapes(ranges)).map(([name]) => `${name}: its class admits a character that the serialisers escape (a quote, a backslash or a C0 control)`);
}

/**
 * True when at least `margin` bytes remain under `cap`. An unbounded cap with an unbounded request is Infinity minus Infinity, which is
 * NaN, and NaN is no room: the comparison is false there, so the caller's finding stands (it is not flipped to `room < margin`, which is
 * false for NaN too and would pass it).
 */
function leavesRoom(cap: number, bytes: number, margin: number): boolean {
  return cap - bytes >= margin;
}

interface Budget {
  readonly ctx: Ctx;
  readonly sizer: Sizer;
  readonly caps: { readonly request: number; readonly response: number; readonly event: number; readonly view: number };
  priced: number;
}

const isLimit = (v: JsonValue | undefined): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;

/** A cap of index.json: an integer of at least 1, and no higher than the design's (a lower one is a tightening). */
function readCap(ctx: Ctx, key: string): number {
  const limits = isObject(ctx.set.index['limits']) ? ctx.set.index['limits'] : {};
  const v = limits[key];
  if (!isLimit(v)) {
    ctx.add('L9', 'limits', 'index.json#/limits', `limits.${key} is missing, not an integer or below 1`);
    return Infinity;
  }
  const pin = LIMIT_PINS.get(key)!;
  if (v > pin) ctx.add('L9', 'cap-raised', `index.json#/limits/${key}`, `limits.${key} is ${v}, above the design's ${pin}: a larger cap loosens every frame it holds`);
  return v;
}

/** The limits the budget does not read (cursor, depth, safe integer): each present, an integer of at least 1 and no higher than its pin; and no key besides the seven. */
function checkOtherLimits(ctx: Ctx): void {
  const limits = isObject(ctx.set.index['limits']) ? ctx.set.index['limits'] : {};
  for (const [key, pin] of LIMIT_PINS) {
    if (FRAME_CAPS.has(key)) continue;
    const v = limits[key];
    if (!isLimit(v)) ctx.add('L9', 'limits', 'index.json#/limits', `limits.${key} is missing, not an integer or below 1`);
    else if (v > pin) ctx.add('L9', 'cap-raised', `index.json#/limits/${key}`, `limits.${key} is ${v}, above the design's ${pin}`);
  }
  for (const key of Object.keys(limits)) if (!LIMIT_PINS.has(key)) ctx.add('L9', 'limits-key', `index.json#/limits/${key}`, `limits.${key} is not one of the seven limits of 1.1: ${[...LIMIT_PINS.keys()].join(', ')}`);
}

function priceFrame(b: Budget, label: string, ref: unknown, limit: number): number {
  const t = typeof ref === 'string' ? lookup(b.ctx.set, '', ref) : null;
  if (t === null) {
    b.ctx.add('L9', 'unpriced', label, `${label} does not name a def`);
    return Infinity;
  }
  b.priced++;
  const bytes = b.sizer.def(t.file, t.name);
  if (bytes > limit) b.ctx.add('L9', 'over-cap', label, `${label}: worst case ${show(bytes)} bytes, over the ${limit} byte cap`);
  return bytes;
}

function dispatchSection(ctx: Ctx, kind: string): [string, unknown][] {
  const dispatch = isObject(ctx.set.index['dispatch']) ? ctx.set.index['dispatch'] : {};
  const m = dispatch[kind];
  if (isObject(m)) return Object.entries(m);
  ctx.add('L9', 'dispatch', 'index.json#/dispatch', `dispatch.${kind} is missing`);
  return [];
}

/** The workflow.start request: 2 KiB under its cap, and no larger than the design's figure. */
function checkStart(b: Budget, bytes: number): void {
  const label = `request ${START_OP}`;
  if (!leavesRoom(b.caps.request, bytes, START_MARGIN_BYTES))
    b.ctx.add('L9', 'start-margin', label, `${START_OP} must leave at least ${START_MARGIN_BYTES} bytes under its cap: worst case ${show(bytes)} of ${b.caps.request}`);
  // a sixth inputs field, a larger maxLength, a dropped x-oc-max-bytes or a dropped bound each raise the figure above the design's
  if (bytes > START_WORST_BYTES)
    b.ctx.add('L9', 'start-worst', label, `${START_OP} worst case is ${show(bytes)} bytes, above the design's ${START_WORST_BYTES}: a larger request is a decision for the design (tightening needs no change here)`);
}

/**
 * The page cursor is the one def whose size is a pinned limit (1.1: 512 bytes), and a frame is priced with it at that size. So the def holds
 * the limit itself: an ASCII class (one byte per character, so its characters are its bytes) whose maxLength, x-oc-max-bytes and
 * repetition bound are each at most `limits.cursor_bytes` (the pin when index.json holds a lower figure that is not valid).
 */
function checkCursor(ctx: Ctx): void {
  const def = commonDef(ctx.set, 'cursor');
  const limits = isObject(ctx.set.index['limits']) ? ctx.set.index['limits'] : {};
  const pin = LIMIT_PINS.get('cursor_bytes')!;
  const cap = isLimit(limits['cursor_bytes']) ? Math.min(limits['cursor_bytes'], pin) : pin;
  const single = isObject(def) && typeof def['pattern'] === 'string' ? SINGLE_CLASS.exec(def['pattern']) : null;
  const bounds = isObject(def) && single !== null ? [bound(def, 'maxLength'), bound(def, 'x-oc-max-bytes'), Number(single[3] ?? single[2])] : [Infinity];
  if (!bounds.every((n) => n <= cap))
    ctx.add('L9', 'cursor', idOf('cursor'), `the cursor class must be one ASCII character class whose maxLength, x-oc-max-bytes and repetition bound are each at most limits.cursor_bytes (${cap}): ${bounds.map(show).join(', ')}`);
}

/** The named identifier and operator text defs of workflow.start, which are priced by their own rates, must be the shape those rates assume. */
function checkNamedDefs(ctx: Ctx): void {
  for (const name of Object.keys(ASCII_IDENT_CLASSES)) {
    const def = commonDef(ctx.set, name);
    if (!isObject(def) || Object.hasOwn(def, 'pattern') || bound(def, 'maxLength') === Infinity)
      ctx.add('L9', 'start-def', idOf(name), 'a named identifier def must exist with a maxLength and no schema pattern (its grammar is a semantic rule)');
  }
  for (const name of OPERATOR_TEXT_DEFS) {
    const def = commonDef(ctx.set, name);
    if (!isObject(def) || bound(def, 'x-oc-max-bytes') === Infinity || bound(def, 'maxLength') > bound(def, 'x-oc-max-bytes'))
      ctx.add('L9', 'operator-text', idOf(name), 'an OperatorInput text def needs x-oc-max-bytes and a maxLength no larger than it (it is priced by the byte cap)');
  }
}

/** Every def has a worst case, whether or not a frame reaches it: no type outside the six, and every bound present. */
function checkEveryDef(ctx: Ctx, sizer: Sizer): void {
  for (const [file, doc] of Object.entries(ctx.set.files)) {
    const defs = doc['$defs'];
    for (const name of isObject(defs) ? Object.keys(defs) : [])
      if (sizer.def(file, name) === Infinity) ctx.add('L9', 'unbounded', `${file}#/$defs/${name}`, 'this def has no worst-case size: a type outside string, integer, boolean, null, array and object, or a bound that is missing');
  }
}

function ruleL9(ctx: Ctx): number {
  const b: Budget = {
    ctx, sizer: new Sizer(ctx.set, ctx.add), priced: 0,
    caps: { request: readCap(ctx, 'request_bytes'), response: readCap(ctx, 'response_bytes'), event: readCap(ctx, 'event_bytes'), view: readCap(ctx, 'bound_view_bytes') }
  };
  for (const [op, ref] of dispatchSection(ctx, 'requests')) {
    const bytes = priceFrame(b, `request ${op}`, ref, b.caps.request);
    if (op === START_OP) checkStart(b, bytes);
  }
  for (const [op, ref] of dispatchSection(ctx, 'responses')) priceFrame(b, `response ${op}`, ref, b.caps.response);
  for (const [ev, ref] of dispatchSection(ctx, 'events')) priceFrame(b, `event ${ev}`, ref, b.caps.event);
  const errors = isObject(ctx.set.index['dispatch']) ? ctx.set.index['dispatch']['errors'] : undefined;
  priceFrame(b, 'error response', errors, b.caps.response);
  if (errors !== ERROR_FRAME) ctx.add('L9', 'errors-frame', 'index.json#/dispatch/errors', `dispatch.errors must name ${ERROR_FRAME}, the one error frame: ${JSON.stringify(errors)}`);
  for (const view of boundViews(ctx.set)) priceFrame(b, `bound view ${view.name}`, `${view.file}#/$defs/${view.name}`, b.caps.view);
  for (const problem of identClassProblems(ctx.options.identClasses ?? ASCII_IDENT_CLASSES)) ctx.add('L9', 'ident-class', COMMON, problem);
  checkOtherLimits(ctx);
  checkCursor(ctx);
  checkNamedDefs(ctx);
  checkEveryDef(ctx, b.sizer);
  return b.priced;
}

// ---- B1: the frozen baseline, and what the live schema may move to ------------------------------------------------------

/**
 * oracle/schema-baseline/ is a byte copy of the six schema files and index.json as the guard last accepted them (DP-48: contract/oracle/ is
 * in the guard set). The live schema is held to it node by node, by position, and every keyword may move only in its tightening
 * direction (B1). A loosening is a change of the baseline first, in a guard change of its own; a tightening is a schema change alone. So
 * nothing that a schema-only change can do widens what a frame accepts, whatever it is called: no table of facets, one structural rule.
 */

/** One finding of the comparison, before it is given its rule. */
interface Delta {
  readonly check: string;
  readonly where: string;
  readonly message: string;
}

/** Where a node is in the live schema, and where the baseline node it is held to is (they differ only when a union has lost a branch before it). */
interface At {
  readonly live: string;
  readonly base: string;
}

/** One keyword: its live value, the baseline's, where the node is, and the live node itself (for a keyword that depends on its siblings). */
type Compare = (retiring: ReadonlySet<string>, live: JsonValue | undefined, base: JsonValue | undefined, at: At, node: JsonObject) => Delta[];

const delta = (check: string, where: string, message: string): Delta[] => [{ check, where, message }];
const asList = (v: JsonValue | undefined): JsonValue[] => (Array.isArray(v) ? v : []);
const asStrings = (v: JsonValue | undefined): string[] => asList(v).filter((x): x is string => typeof x === 'string');

/** The value with its object keys in code-unit order, so that two documents are the same whatever the order their keys were written in. */
function canon(v: JsonValue | undefined): string {
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  if (isObject(v)) {
    const members = Object.keys(v).sort(byCodeUnit).map((k) => [JSON.stringify(k), canon(v[k])].join(':'));
    return `{${members.join(',')}}`;
  }
  return JSON.stringify(v) ?? 'absent';
}
const same = (a: JsonValue | undefined, b: JsonValue | undefined): boolean => canon(a) === canon(b);

/** A thing of the baseline that is gone from the schema: a finding, unless the guard has marked it retiring (by its position in the baseline). */
function lost(retiring: ReadonlySet<string>, check: string, where: string, what: string): Delta[] {
  return retiring.has(where) ? [] : delta(check, where, `${what} is gone from the schema: removing it is a decision for the guard first`);
}

const isCount = (v: JsonValue): boolean => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isInteger = (v: JsonValue): boolean => typeof v === 'number' && Number.isSafeInteger(v);

/** What a bound is, and the type of node it belongs on: a length or an item count is a non-negative integer, a minimum or a maximum an integer, a byte cap at least 1. */
const BOUND_SHAPES: ReadonlyMap<string, { readonly on: string; readonly valid: (v: JsonValue) => boolean; readonly what: string }> = new Map([
  ['maxLength', { on: 'string', valid: isCount, what: 'a non-negative integer' }], ['minLength', { on: 'string', valid: isCount, what: 'a non-negative integer' }],
  ['maxItems', { on: 'array', valid: isCount, what: 'a non-negative integer' }], ['minItems', { on: 'array', valid: isCount, what: 'a non-negative integer' }],
  ['maximum', { on: 'integer', valid: isInteger, what: 'an integer' }], ['minimum', { on: 'integer', valid: isInteger, what: 'an integer' }],
  ['x-oc-max-bytes', { on: 'string', valid: (v) => isInteger(v) && (v as number) >= 1, what: 'an integer of at least 1' }]
]);

/** A bound that is there is well formed and sits on a node of the type it bounds, whether or not the baseline has it: a keyword that is only added is held too. */
function malformedBound(key: string, live: JsonValue | undefined, node: JsonObject, at: At): Delta[] {
  const shape = BOUND_SHAPES.get(key);
  if (live === undefined || shape === undefined) return [];
  if (!shape.valid(live)) return delta('keyword-malformed', at.live, `${key} is ${canon(live)}: it must be ${shape.what}`);
  return hasType(node, shape.on) ? [] : delta('keyword-misplaced', at.live, `${key} bounds a ${shape.on}, and this node is of type ${canon(node['type'])}`);
}

/** A bound that may only decrease: `maxLength`, `maxItems`, `maximum`, `x-oc-max-bytes`. A bound the baseline lacks may be added, well formed, at any value. */
const atMost = (name: string): Compare => (_retiring, live, base, at, node) => [
  ...malformedBound(name, live, node, at),
  ...(base === undefined || (typeof live === 'number' && typeof base === 'number' && live <= base) ? [] : delta('bound-loosened', at.live, `${name} is ${canon(live)} and the baseline holds ${canon(base)}: it may only decrease`))
];

/** A bound that may only increase: `minLength`, `minItems`, `minimum`. */
const atLeast = (name: string): Compare => (_retiring, live, base, at, node) => [
  ...malformedBound(name, live, node, at),
  ...(base === undefined || (typeof live === 'number' && typeof base === 'number' && live >= base) ? [] : delta('bound-loosened', at.live, `${name} is ${canon(live)} and the baseline holds ${canon(base)}: it may only increase`))
];

/** A keyword that may not move at all, absent or present. */
const unchanged = (name: string, check: string): Compare => (_retiring, live, base, at) =>
  same(live, base) ? [] : delta(check, at.live, `${name} is ${canon(live)} and the baseline holds ${canon(base)}: it may not change`);

const typeList = (v: JsonValue | undefined): string[] => asStrings(Array.isArray(v) ? v : [v ?? null]);

/** The live types are some of the baseline's. */
const compareType: Compare = (_retiring, live, base, at) => {
  const allowed = typeList(base);
  const held = typeList(live);
  return base === undefined || (held.length > 0 && held.every((t) => allowed.includes(t))) ? [] : delta('type-widened', at.live, `type is ${canon(live)} and the baseline holds ${canon(base)}: a type may only narrow`);
};

const isScalar = (v: JsonValue): boolean => v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';

/** The live values are some of the baseline's, and an enum that is there is a list of scalars that is not empty, whether or not the baseline has it. */
const compareEnum: Compare = (_retiring, live, base, at) => {
  const allowed = asList(base);
  const malformed = live !== undefined && !(Array.isArray(live) && live.length > 0 && live.every(isScalar));
  return [
    ...(malformed ? delta('keyword-malformed', at.live, `enum is ${canon(live)}: it must be a list of scalars that is not empty`) : []),
    ...(base === undefined || (Array.isArray(live) && live.every((v) => allowed.some((a) => same(v, a)))) ? [] : delta('enum-widened', at.live, `enum is ${canon(live)} and the baseline holds ${canon(base)}: a vocabulary may only narrow`))
  ];
};

/** The characters a single-class pattern's members stand for (`A-Z`, `a-z`, `0-9`, `a-f` ranges and single characters). */
function classChars(members: string): Set<string> {
  const out = new Set<string>();
  for (const [token] of members.matchAll(/A-Z|a-z|0-9|a-f|[\s\S]/g)) {
    if (token.length === 1) out.add(token);
    else for (let c = token.codePointAt(0)!; c <= token.codePointAt(2)!; c++) out.add(String.fromCodePoint(c));
  }
  return out;
}

/** True when both are single-class patterns and the live one's class is a subset of the baseline's with its repetition bounds inside. */
function narrowerPattern(live: JsonValue | undefined, base: JsonValue | undefined): boolean {
  const a = typeof live === 'string' ? SINGLE_CLASS.exec(live) : null;
  const b = typeof base === 'string' ? SINGLE_CLASS.exec(base) : null;
  if (a === null || b === null) return false;
  const allowed = classChars(b[1]!);
  return [...classChars(a[1]!)].every((c) => allowed.has(c)) && Number(a[2]) >= Number(b[2]) && Number(a[3] ?? a[2]) <= Number(b[3] ?? b[2]);
}

/** The same pattern, or one that is provably narrower (a subset class, bounds inside); anything else is a finding. */
const comparePattern: Compare = (_retiring, live, base, at) =>
  base === undefined || live === base || narrowerPattern(live, base) ? [] : delta('pattern-widened', at.live, `pattern is ${canon(live)} and the baseline holds ${canon(base)}: it must be the same, or a single class that is provably narrower`);

/** `required` only grows. A member that left it by being deleted outright is the deletion's finding (member-lost), which a mark excuses and this does not repeat. */
const compareRequired: Compare = (retiring, live, base, at, node) => {
  const held = asList(live);
  const members = isObject(node['properties']) ? node['properties'] : {};
  const missing = asStrings(base).filter((r) => !held.includes(r) && (Object.hasOwn(members, r) || !retiring.has(`${at.base}/properties/${r}`)));
  if (missing.length === 0) return [];
  return delta('required-lost', at.live, `${missing.join(', ')} ${missing.length === 1 ? 'is' : 'are'} required in the baseline and no longer in required: a member may only become required`);
};

const compareClosed: Compare = (_retiring, live, base, at) =>
  live === false || same(live, base) ? [] : delta('closed-loosened', at.live, 'additionalProperties may only stay false');

/** The must-display paths of a view may grow and never shrink: a path of the baseline that is gone is lost, unless it is marked retiring. */
const compareMustDisplay: Compare = (retiring, live, base, at) => {
  const held = asList(live);
  return asStrings(base).filter((p) => !held.includes(p)).flatMap((p) => lost(retiring, 'display-lost', `${at.base}/x-oc-must-display${p}`, `the path ${p} of x-oc-must-display`));
};

/** The omissions of a view may only be fewer: an entry that the baseline does not hold is a field that moved out of view. */
const compareCovered: Compare = (_retiring, live, base, at) =>
  asList(live).filter((e) => !asList(base).some((b) => same(e, b))).flatMap((e) => delta('annotation-added', at.live, `x-oc-covered-not-shown holds ${canon(e)}, which the baseline does not`));

/** The digests of a view keep every key they had and every path each covered. */
const compareDigests: Compare = (retiring, live, base, at) => {
  const held = isObject(live) ? live : {};
  return Object.entries(isObject(base) ? base : {}).flatMap(([key, list]) => {
    const where = `${at.base}/x-oc-digest-covers${key}`;
    if (!Object.hasOwn(held, key)) return lost(retiring, 'digest-lost', where, `the digest ${key}`);
    const have = asList(held[key]);
    return asStrings(list).filter((p) => !have.includes(p)).flatMap((p) => lost(retiring, 'digest-lost', `${where}${p}`, `the path ${p} of the digest ${key}`));
  });
};

/**
 * The topics of a query are its staleness dependencies (1.7, Stale joins): an invalidate clears `fresh`, and disarms a bound view, only when
 * its topic is one of the query's. A topic dropped leaves a card armed over data that has changed; a topic added only disarms it more often.
 * So the topics may only grow.
 */
const compareTopics: Compare = (_retiring, live, base, at) => {
  const held = asStrings(live);
  const missing = asStrings(base).filter((t) => !held.includes(t));
  return missing.length === 0 ? [] : delta('topics-lost', at.live, `x-oc-topics no longer holds ${missing.join(', ')}: a topic that is dropped leaves a card armed over changed data, so the topics may only grow`);
};

/** A deprecation may be added and not taken back. */
const compareDeprecated: Compare = (_retiring, live, base, at) =>
  base === undefined || same(live, base) ? [] : delta('deprecation-removed', at.live, 'x-oc-deprecated may be added and never removed or changed');

/** A schema that is an object on both sides is compared; anything else must be the same. */
function diffChild(retiring: ReadonlySet<string>, live: JsonValue | undefined, base: JsonValue, at: At): Delta[] {
  if (isObject(live) && isObject(base)) return diffNode(retiring, live, base, at);
  return same(live, base) ? [] : delta('shape', at.live, 'this is not a schema where the baseline has one, or the reverse');
}

/** The members: the same set, each compared. A member that is gone is lost (unless retiring) and a member that is new is unlisted. */
const compareMembers: Compare = (retiring, live, base, at) => {
  const held = isObject(live) ? live : {};
  const frozen = isObject(base) ? base : {};
  const kept = Object.entries(frozen).flatMap(([name, node]) => {
    const where = `${at.base}/properties/${name}`;
    return Object.hasOwn(held, name) ? diffChild(retiring, held[name], node, { live: `${at.live}/properties/${name}`, base: where }) : lost(retiring, 'member-lost', where, `the member ${name}`);
  });
  const added = Object.keys(held).filter((name) => !Object.hasOwn(frozen, name)).flatMap((name) => delta('member-unlisted', `${at.live}/properties/${name}`, `the member ${name} is not in the baseline: a new member is a decision for the guard first`));
  return [...kept, ...added];
};

const compareItems: Compare = (retiring, live, base, at) => {
  if (base === undefined) return delta('shape', at.live, 'items is new: the baseline holds none');
  if (live === undefined) return delta('shape', at.live, 'items is gone: the baseline holds it');
  return diffChild(retiring, live, base, { live: `${at.live}/items`, base: `${at.base}/items` });
};

/** One live branch of a union: the baseline branch it narrows (the one at its own index first), else a finding that names why. */
function matchBranch(retiring: ReadonlySet<string>, branch: JsonValue, frozen: readonly JsonValue[], i: number, at: At): Delta[] {
  const here = `${at.live}/oneOf/${i}`;
  let aligned: Delta[] | undefined;
  for (const j of [i, ...[...frozen.keys()].filter((k) => k !== i)].filter((k) => k < frozen.length)) {
    const found = diffChild(retiring, branch, frozen[j]!, { live: here, base: `${at.base}/oneOf/${j}` });
    if (found.length === 0) return [];
    aligned ??= found;
  }
  return i < frozen.length && aligned !== undefined ? aligned : delta('oneOf-new', here, 'this branch narrows no branch of the baseline: a new branch is a decision for the guard first');
}

/** A union: each live branch narrows a baseline branch. A branch may be removed, never added; a union may not appear or disappear. */
const compareBranches: Compare = (retiring, live, base, at) => {
  if (!Array.isArray(live) || !Array.isArray(base)) return same(live, base) ? [] : delta('shape', at.live, 'oneOf is present on one side only');
  return live.flatMap((branch, i) => matchBranch(retiring, branch, base, i, at));
};

/** The keywords of a schema node, each with the comparison that holds it to its tightening direction. */
const KEYWORD_COMPARISONS: ReadonlyMap<string, Compare> = new Map<string, Compare>([
  ['$ref', unchanged('$ref', 'ref-changed')], ['type', compareType], ['enum', compareEnum], ['const', unchanged('const', 'const-changed')], ['pattern', comparePattern],
  ['maxLength', atMost('maxLength')], ['maxItems', atMost('maxItems')], ['maximum', atMost('maximum')], ['x-oc-max-bytes', atMost('x-oc-max-bytes')],
  ['minLength', atLeast('minLength')], ['minItems', atLeast('minItems')], ['minimum', atLeast('minimum')],
  ['required', compareRequired], ['additionalProperties', compareClosed], ['properties', compareMembers], ['items', compareItems], ['oneOf', compareBranches],
  ['x-oc-must-display', compareMustDisplay], ['x-oc-covered-not-shown', compareCovered], ['x-oc-digest-covers', compareDigests],
  ['x-oc-format', unchanged('x-oc-format', 'annotation-changed')], ['x-oc-authority', unchanged('x-oc-authority', 'annotation-changed')],
  ['x-oc-topics', compareTopics], ['x-oc-deprecated', compareDeprecated]
]);
/** The keywords that say nothing a validator reads. */
const DOCUMENTATION_KEYWORDS: ReadonlySet<string> = new Set(['$comment', 'title', 'description']);

function diffKeyword(retiring: ReadonlySet<string>, key: string, node: JsonObject, base: JsonObject, at: At): Delta[] {
  const [live, frozen] = [node[key], base[key]];
  const compare = KEYWORD_COMPARISONS.get(key);
  if (compare !== undefined) return compare(retiring, live, frozen, at, node);
  return DOCUMENTATION_KEYWORDS.has(key) || same(live, frozen) ? [] : delta('keyword', at.live, `the keyword ${key} is not one that the comparison knows, and it is not the baseline's: an unknown keyword fails closed`);
}

function diffNode(retiring: ReadonlySet<string>, live: JsonObject, base: JsonObject, at: At): Delta[] {
  return [...new Set([...Object.keys(base), ...Object.keys(live)])].flatMap((key) => diffKeyword(retiring, key, live, base, at));
}

const defsOf = (doc: JsonObject | undefined): JsonObject => {
  const defs = doc?.['$defs'];
  return isObject(defs) ? defs : {};
};

/** One file: its root keywords, each def of the baseline (still there, and compared), and each def that the baseline does not hold. */
function diffFile(retiring: ReadonlySet<string>, file: string, live: JsonObject | undefined, base: JsonObject | undefined): Delta[] {
  const roots = [...new Set([...Object.keys(base ?? {}), ...Object.keys(live ?? {})])].filter((k) => k !== '$defs' && !DOCUMENTATION_KEYWORDS.has(k));
  const rootDeltas = roots.flatMap((k) => (same(live?.[k], base?.[k]) ? [] : delta('keyword', `${file}#`, `the root keyword ${k} is not the baseline's`)));
  const held = defsOf(live);
  const frozen = defsOf(base);
  const kept = Object.entries(frozen).flatMap(([name, def]) => {
    const where = `${file}#/$defs/${name}`;
    return Object.hasOwn(held, name) ? diffChild(retiring, held[name], def, { live: where, base: where }) : lost(retiring, 'def-lost', where, `the def ${name}`);
  });
  const added = Object.keys(held).filter((name) => !Object.hasOwn(frozen, name)).flatMap((name) => delta('def-unlisted', `${file}#/$defs/${name}`, `the def ${name} is not in the baseline: a new def is a decision for the guard first`));
  return [...rootDeltas, ...kept, ...added];
}

/** The entries of one section of the dispatch table: each of the baseline's is the same, or lost (unless retiring), and none is new. */
function diffRows(retiring: ReadonlySet<string>, section: string, rows: JsonObject, wanted: JsonObject): Delta[] {
  const where = (name: string): string => `index.json#/dispatch/${section}/${name}`;
  const kept = Object.entries(wanted).flatMap(([name, def]) => {
    if (!Object.hasOwn(rows, name)) return lost(retiring, 'dispatch-lost', where(name), `the entry ${name}`);
    return same(rows[name], def) ? [] : delta('dispatch-retarget', where(name), `${name} names ${canon(rows[name])} and the baseline holds ${canon(def)}`);
  });
  const added = Object.keys(rows).filter((name) => !Object.hasOwn(wanted, name)).flatMap((name) => delta('dispatch-unlisted', where(name), `${name} is not in the baseline: a new entry is a decision for the guard first`));
  return [...kept, ...added];
}

/** The dispatch table of index.json: each section is a table of the baseline's, entry by entry, or it is the same. */
function diffDispatch(retiring: ReadonlySet<string>, live: JsonValue | undefined, base: JsonValue | undefined): Delta[] {
  const held = isObject(live) ? live : {};
  const frozen = isObject(base) ? base : {};
  return [...new Set([...Object.keys(frozen), ...Object.keys(held)])].flatMap((section) => {
    const [rows, wanted] = [held[section], frozen[section]];
    if (isObject(rows) && isObject(wanted)) return diffRows(retiring, section, rows, wanted);
    return same(rows, wanted) ? [] : delta('dispatch-changed', `index.json#/dispatch/${section}`, `dispatch.${section} is not the baseline's`);
  });
}

/** The limits only go down: each is the baseline's or lower, none is new and none is gone. */
function diffLimits(live: JsonValue | undefined, base: JsonValue | undefined): Delta[] {
  const held = isObject(live) ? live : {};
  const frozen = isObject(base) ? base : {};
  return [...new Set([...Object.keys(frozen), ...Object.keys(held)])].flatMap((key) => {
    const [now, was] = [held[key], frozen[key]];
    const ok = typeof now === 'number' && typeof was === 'number' && now <= was;
    return ok ? [] : delta('limits-raised', `index.json#/limits/${key}`, `limits.${key} is ${canon(now)} and the baseline holds ${canon(was)}: a limit may only decrease, and none is added or dropped`);
  });
}

/** The file list of index.json by path and id: the digest of each file is computed from the file, which B1 compares itself, so it moves with every schema change. */
const fileList = (v: JsonValue | undefined): JsonValue[] => asList(v).map((e) => (isObject(e) ? { path: e['path'] ?? null, id: e['id'] ?? null } : e));

/** Each entry of the file list is exactly `{path, id, sha256}`, the digest a 64-digit hex string. Whether it is the digest of the file is `write-schema-index --check`'s. */
function filesShape(live: JsonValue | undefined): Delta[] {
  const bad = asList(live).filter((e) => !(isObject(e) && Object.keys(e).sort(byCodeUnit).join(',') === 'id,path,sha256' && typeof e['sha256'] === 'string' && /^[0-9a-f]{64}$/.test(e['sha256'])));
  return bad.length === 0 ? [] : delta('index', 'index.json#/files', `index.json files holds ${bad.length} entries that are not exactly {path, id, sha256} with a 64-digit hex sha256`);
}

/** index.json: the dispatch rows and the limits as above, the file list by path and id, and everything else (dialect, notation, the registry of annotations) as it was. */
function diffIndex(retiring: ReadonlySet<string>, live: JsonObject, base: JsonObject): Delta[] {
  return [...new Set([...Object.keys(base), ...Object.keys(live)])].flatMap((key) => {
    if (key === 'dispatch') return diffDispatch(retiring, live[key], base[key]);
    if (key === 'limits') return diffLimits(live[key], base[key]);
    if (key === 'files') return [...filesShape(live[key]), ...(same(fileList(live[key]), fileList(base[key])) ? [] : delta('index', `index.json#/${key}`, 'index.json files is not the baseline\'s: the paths and ids of the schema files are the baseline\'s'))];
    return same(live[key], base[key]) ? [] : delta('index', `index.json#/${key}`, `index.json ${key} is not the baseline's`);
  });
}

/** `U+XXXX` as a code point, or null when it is not that. */
const policyPoint = (v: JsonValue | undefined): number | null => {
  const point = typeof v === 'string' && /^U\+[0-9A-F]{4,6}$/.test(v) ? Number.parseInt(v.slice(2), 16) : null;
  return point !== null && point <= 0x10ffff ? point : null;
};
const POLICY_ENTRY_NAME = /^[a-z][a-z0-9_]{0,63}$/;

/** The ranges of a policy section as `[from, to]`, or null when any entry is not exactly `{name, from, to}`: a name, and two code points in order. */
function policyRanges(v: JsonValue | undefined): [number, number][] | null {
  if (!Array.isArray(v)) return null;
  const out: [number, number][] = [];
  for (const entry of v) {
    const exact = isObject(entry) && Object.keys(entry).sort(byCodeUnit).join(',') === 'from,name,to' && typeof entry['name'] === 'string' && POLICY_ENTRY_NAME.test(entry['name']);
    const [from, to] = exact ? [policyPoint(entry['from']), policyPoint(entry['to'])] : [null, null];
    if (from === null || to === null || from > to) return null;
    out.push([from, to]);
  }
  return out;
}

const hex = (n: number): string => `U+${n.toString(16).toUpperCase().padStart(4, '0')}`;

/**
 * A set of code points that the contract refuses or replaces (`sanitise`, `reject`, `blank`) may only grow: every range of the baseline is
 * still covered, whatever the entries are named or split into. A set that is malformed, on either side, must be the baseline's own.
 */
const policyGrows = (key: string): ((live: JsonValue | undefined, base: JsonValue | undefined) => Delta[]) => (live, base) => {
  const [held, frozen] = [policyRanges(live), policyRanges(base)];
  if (held === null || frozen === null) return same(live, base) ? [] : delta('policy-shape', `${POLICY_FILE}#/${key}`, `${key} is not a list of {from, to} ranges, or is not the baseline's`);
  const merged = [...held].sort((a, b) => a[0] - b[0]).reduce<[number, number][]>((acc, [from, to]) => {
    const last = acc.at(-1);
    if (last !== undefined && from <= last[1] + 1) last[1] = Math.max(last[1], to);
    else acc.push([from, to]);
    return acc;
  }, []);
  return frozen.filter(([from, to]) => !merged.some(([lo, hi]) => lo <= from && hi >= to)).flatMap(([from, to]) => delta('policy-shrunk', `${POLICY_FILE}#/${key}/${hex(from)}`, `${key} no longer covers ${hex(from)} to ${hex(to)}: the set may only grow`));
};

/** The code points that a line mode keeps may only shrink; the rest of a mode (the CRLF rule) is the baseline's. */
function policyModes(live: JsonValue | undefined, base: JsonValue | undefined): Delta[] {
  const held = isObject(live) ? live : {};
  const frozen = isObject(base) ? base : {};
  return [...new Set([...Object.keys(frozen), ...Object.keys(held)])].flatMap((mode) => {
    const [now, was] = [held[mode], frozen[mode]];
    if (!isObject(now) || !isObject(was)) return same(now, was) ? [] : delta('policy-changed', `${POLICY_FILE}#/line_modes/${mode}`, `line_modes.${mode} is not the baseline's`);
    return [...new Set([...Object.keys(was), ...Object.keys(now)])].flatMap((key) => {
      if (key !== 'keep') return same(now[key], was[key]) ? [] : delta('policy-changed', `${POLICY_FILE}#/line_modes/${mode}/${key}`, `line_modes.${mode}.${key} is not the baseline's`);
      const allowed = asStrings(was[key]);
      const extra = Array.isArray(now[key]) ? asList(now[key]).filter((c) => typeof c !== 'string' || !allowed.includes(c)) : [null];
      return extra.length === 0 ? [] : delta('policy-keep', `${POLICY_FILE}#/line_modes/${mode}/keep`, `line_modes.${mode}.keep keeps ${canon(extra)}, which the baseline does not: what a mode keeps may only shrink`);
    });
  });
}

/** How each key of unicode-policy.json may move. A key that is not here, or that has no safe direction, must be the baseline's. */
const POLICY_KEYS: ReadonlyMap<string, (live: JsonValue | undefined, base: JsonValue | undefined) => Delta[]> = new Map([
  ['sanitise', policyGrows('sanitise')], ['reject', policyGrows('reject')], ['blank', policyGrows('blank')], ['line_modes', policyModes]
]);

/**
 * unicode-policy.json against the baseline's. What the contract replaces (`sanitise`), refuses in an identifier (`reject`) and counts as blank
 * (`blank`) may only grow; what a line mode keeps may only shrink. The `description` is words. Everything else (the version, the replacement,
 * the joiners that pass, the CRLF rule of each mode) has no direction that is safe by itself, and an unknown key is unknown: each must be the
 * baseline's own.
 */
function diffPolicy(live: JsonObject | undefined, base: JsonObject | undefined): Delta[] {
  if (base === undefined) return [];
  if (live === undefined) return delta('policy-missing', `${POLICY_FILE}#`, 'unicode-policy.json is missing from the schema files');
  return [...new Set([...Object.keys(base), ...Object.keys(live)])].flatMap((key) => {
    const compare = POLICY_KEYS.get(key);
    if (compare !== undefined) return compare(live[key], base[key]);
    return key === 'description' || same(live[key], base[key]) ? [] : delta('policy-changed', `${POLICY_FILE}#/${key}`, `${key} is not the baseline's, and has no direction that is safe by itself`);
  });
}

/** The JSON type of a value, as a registry schema names it. */
function jsonType(v: JsonValue | undefined): string {
  if (Array.isArray(v)) return 'array';
  if (v === null) return 'null';
  if (typeof v === 'number') return Number.isSafeInteger(v) ? 'integer' : 'number';
  return typeof v;
}

const withinBounds = (n: number, lo: JsonValue | undefined, hi: JsonValue | undefined): boolean => (typeof lo !== 'number' || n >= lo) && (typeof hi !== 'number' || n <= hi);

/**
 * The one pattern the registry uses: the class grammar of the portable subset (SINGLE_CLASS: the ranges A-Z, a-z, 0-9 and a-f, a short list of
 * single characters, a trailing hyphen) with `*` as one more character, for its path class. The registry's patterns are read by `classChars`, which
 * implements exactly this grammar, so nothing outside it (a negated class, any other range) is a pattern here.
 */
const REGISTRY_CLASS = /^\^\[((?:A-Z|a-z|0-9|a-f|[_.:/@*+])+-?)\]\{(\d+)(?:,(\d+))?\}\$$/;

/** A registry pattern as the characters it allows and the count of them (`{m,n}`, in code points); null when it is not the grammar, or m > n, or n < 1. */
function registryPattern(p: JsonValue | undefined): { chars: Set<string>; lo: number; hi: number } | null {
  const m = typeof p === 'string' ? REGISTRY_CLASS.exec(p) : null;
  if (m === null) return null;
  const [lo, hi] = [Number(m[2]), Number(m[3] ?? m[2])];
  return lo <= hi && hi >= 1 ? { chars: classChars(m[1]!), lo, hi } : null;
}

/** A string within the length bounds of a registry schema, in code points, and of the characters and the count of its pattern when it has one. */
function stringFits(v: string, schema: JsonObject): boolean {
  const points = [...v];
  const pattern = registryPattern(schema['pattern']);
  const classOk = schema['pattern'] === undefined || (pattern !== null && points.length >= pattern.lo && points.length <= pattern.hi && points.every((c) => pattern.chars.has(c)));
  return withinBounds(points.length, schema['minLength'], schema['maxLength']) && classOk;
}

/** A list within its `maxItems` whose items each fit the registry's `items` schema. */
function listFits(v: JsonValue[], schema: JsonObject): boolean {
  const items = schema['items'];
  return withinBounds(v.length, undefined, schema['maxItems']) && (!isObject(items) || v.every((x) => fits(x, items)));
}

/** An object that has what the registry requires, nothing it does not name unless it allows more, and a fitting value under each name. */
function objectFits(v: JsonObject, schema: JsonObject): boolean {
  const props = isObject(schema['properties']) ? schema['properties'] : {};
  const extra = schema['additionalProperties'];
  if (!asStrings(schema['required']).every((k) => Object.hasOwn(v, k))) return false;
  if (!withinBounds(Object.keys(v).length, undefined, schema['maxProperties'])) return false;
  return Object.entries(v).every(([k, x]) => {
    const own = Object.hasOwn(props, k) ? props[k] : extra;
    return isObject(own) && fits(x, own);
  });
}

const isNumber = (v: JsonValue): boolean => typeof v === 'number' && Number.isFinite(v);
const isText = (v: JsonValue): boolean => typeof v === 'string';

/**
 * The keywords of a registry `value` schema that `fits` implements, each with the shape its value must have. A keyword that is not here, or
 * one here whose value is of another shape, makes the schema allow nothing: `fits` fails closed, and never ignores what it does not read.
 */
const REGISTRY_KEYWORDS: ReadonlyMap<string, (v: JsonValue) => boolean> = new Map([
  ['type', (v) => typeof v === 'string' && PRICED_TYPES.has(v)], ['enum', (v) => Array.isArray(v) && v.length > 0], ['const', () => true], ['minimum', isNumber], ['maximum', isNumber],
  ['minLength', isCount], ['maxLength', isCount], ['maxItems', isCount], ['maxProperties', isCount], ['pattern', (v) => registryPattern(v) !== null], ['items', isObject],
  ['required', (v) => Array.isArray(v) && v.every(isText)], ['properties', (v) => isObject(v) && Object.values(v).every(isObject)],
  ['additionalProperties', (v) => v === false || isObject(v)]
]);

/** True when every keyword of a registry schema, and of each schema below it, is one `fits` implements with a value of its shape. */
function wellFormed(schema: JsonObject): boolean {
  if (!Object.entries(schema).every(([k, v]) => DOCUMENTATION_KEYWORDS.has(k) || REGISTRY_KEYWORDS.get(k)?.(v) === true)) return false;
  const below = [schema['items'], schema['additionalProperties'], ...Object.values(isObject(schema['properties']) ? schema['properties'] : {})].filter(isObject);
  return below.every(wellFormed);
}

/** True when a value is one that a registry `value` schema allows: the subset of 2.2 that the registry itself is written in. */
function fits(v: JsonValue | undefined, schema: JsonObject): boolean {
  if (!wellFormed(schema)) return false;
  const type = schema['type'];
  if (typeof type === 'string' && jsonType(v) !== type) return false;
  if (Array.isArray(schema['enum']) && !schema['enum'].some((e) => same(e, v))) return false;
  if (Object.hasOwn(schema, 'const') && !same(schema['const'], v)) return false;
  if (typeof v === 'number') return withinBounds(v, schema['minimum'], schema['maximum']);
  if (typeof v === 'string') return stringFits(v, schema);
  if (Array.isArray(v)) return listFits(v, schema);
  return !isObject(v) || objectFits(v, schema);
}

/**
 * Every annotation on a node is a value its entry in the registry of index.json allows (the registry is the baseline's: any change of it is
 * a finding). A topic that is no topic, a deprecation of another shape, a byte cap of nothing: new content is held to the shape it is
 * declared to have, and not only to the direction it may move in.
 */
function ruleAnnotationValues(ctx: Ctx): void {
  const registry = isObject(ctx.set.index['annotations']) ? ctx.set.index['annotations'] : {};
  for (const v of ctx.visits)
    for (const [key, entry] of Object.entries(registry)) {
      const schema = isObject(entry) ? entry['value'] : undefined;
      if (Object.hasOwn(v.node, key) && !(isObject(schema) && fits(v.node[key], schema))) ctx.add('S1', 'annotation-value', v.path, `${key} is not a value that the registry of index.json allows: ${canon(v.node[key]).slice(0, 80)}`);
    }
}

function ruleBaseline(ctx: Ctx): void {
  const base = ctx.options.baseline ?? SCHEMA_BASELINE;
  const retiring = ctx.options.retiring ?? RETIRING_ROWS;
  const files = [...new Set([...Object.keys(base.files), ...Object.keys(ctx.set.files)])];
  const deltas = [
    ...files.flatMap((file) => diffFile(retiring, file, ctx.set.files[file], base.files[file])),
    ...diffIndex(retiring, ctx.set.index, base.index),
    ...diffPolicy(ctx.set.policy, base.policy)
  ];
  for (const d of deltas) ctx.add('B1', d.check, d.where, d.message);
}

/** The positions of one node that a retiring mark may name: itself when it is a member or a def, and the paths its annotations list. */
function nodeRows(v: Visit): string[] {
  const covers = isObject(v.node['x-oc-digest-covers']) ? v.node['x-oc-digest-covers'] : {};
  return [
    ...(v.prop !== null || v.path === rootPath(v) ? [v.path] : []),
    ...asStrings(v.node['x-oc-must-display']).map((p) => `${v.path}/x-oc-must-display${p}`),
    ...Object.entries(covers).flatMap(([key, list]) => [`${v.path}/x-oc-digest-covers${key}`, ...asStrings(list).map((p) => `${v.path}/x-oc-digest-covers${key}${p}`)])
  ];
}

/** Every position of the baseline that a retiring mark may name: a def, a member, a dispatch entry, a path of a must-display or a digest. */
function retirableRows(base: SchemaSet): Set<string> {
  const rows = new Set(collect(base, new Set(NODE_KEYWORDS), new Set(ROOT_KEYWORDS), () => undefined).flatMap(nodeRows));
  const dispatch = isObject(base.index['dispatch']) ? base.index['dispatch'] : {};
  for (const [section, table] of Object.entries(dispatch))
    for (const name of Object.keys(isObject(table) ? table : {})) rows.add(`index.json#/dispatch/${section}/${name}`);
  return rows;
}

const RETIRABLE = new WeakMap<SchemaSet, Set<string>>();

/** The retirable positions of a baseline, worked out once for each baseline that a run is given. */
function retirableOf(base: SchemaSet): Set<string> {
  let rows = RETIRABLE.get(base);
  if (rows === undefined) {
    rows = retirableRows(base);
    RETIRABLE.set(base, rows);
  }
  return rows;
}

/** A retiring mark names a position of the baseline, so that it cannot be a free pass for something that was never frozen. */
function ruleRetiring(ctx: Ctx): void {
  const rows = retirableOf(ctx.options.baseline ?? SCHEMA_BASELINE);
  for (const mark of ctx.options.retiring ?? RETIRING_ROWS) if (!rows.has(mark)) ctx.add('exception', 'retiring-unknown', mark, 'a retiring mark names no position of the baseline: it excuses nothing and is removed');
}

/**
 * The baseline from its directory: exactly the six schema files, index.json and unicode-policy.json, as plain files (no link, no directory,
 * nothing else), each under the strict parsing profile. Anything else is an error at load, never a baseline that holds less than it should.
 *
 * How the baseline is written: by hand, in a guard change, as a reviewed copy of the files of `schema/` at the moment the guard accepts them.
 * No generator writes it, and no schema change touches it (DP-48: contract/oracle/ is in the guard set, schema/ is the subject). A tightening
 * of the schema leaves it as it is; a deliberate loosening, or a new def, member, branch or dispatch entry, is first a guard change that
 * edits the baseline, and the schema change follows. `DIGEST` is not copied: it is computed from the bytes of the schema files, and
 * `write-schema-index --check` holds it. Nor are the sha256 of `index.json` `files`, for the same reason.
 */
export function loadBaseline(dir: URL): SchemaSet {
  const wanted = [...SCHEMA_FILES, 'index.json', POLICY_FILE].sort(byCodeUnit);
  const entries = readdirSync(dir, { withFileTypes: true });
  const plain = entries.filter((e) => e.isFile()).map((e) => e.name).sort(byCodeUnit);
  if (entries.length !== wanted.length || plain.join(' ') !== wanted.join(' '))
    throw new Error(`oracle/schema-baseline holds exactly ${wanted.join(', ')}, as plain files: no link, no directory and no other file`);
  const parsed = new Map<string, JsonObject>();
  for (const name of wanted) {
    const r = parseFrame(readFileSync(new URL(name, dir)), MAX_FILE_BYTES);
    if (!r.ok) throw new Error(`oracle/schema-baseline/${name} is refused by the strict parsing profile (${r.reason})`);
    parsed.set(name, r.value);
  }
  const files: Record<string, JsonObject> = {};
  for (const name of SCHEMA_FILES) files[name] = parsed.get(name)!;
  return { files, index: parsed.get('index.json')!, policy: parsed.get(POLICY_FILE)! };
}

/** The baseline the live schema is held to. */
export const SCHEMA_BASELINE: SchemaSet = loadBaseline(new URL('./oracle/schema-baseline/', import.meta.url));

/**
 * The positions of the baseline whose loss is being retired, each by its position in the baseline (a def `file#/$defs/name`, a member
 * `.../properties/name`, a dispatch entry `index.json#/dispatch/section/name`, a path `.../x-oc-must-display/path` or a digest
 * `.../x-oc-digest-covers/key[/path]`). The flow is three changes: the guard marks the position here, a schema change removes it, and a guard
 * change deletes it from the baseline and the mark from here. A mark excuses a thing being gone and nothing else (never a retype, a bound, a
 * new member or a new def), and a mark that names no position of the baseline is a finding.
 */
export const RETIRING_ROWS: ReadonlySet<string> = new Set<string>();

// ---- running the rules --------------------------------------------------------------------------------------------

function applyExceptions(raw: Finding[], exceptions: readonly LintException[]): { findings: Finding[]; used: number } {
  const hits = new Map<LintException, number>(exceptions.map((e) => [e, 0]));
  const kept = raw.filter((f) => {
    const e = exceptions.find(
      (x) =>
        x.rule === f.rule && x.check === f.check && (x.where === ANY || x.where === f.where) &&
        (x.grammar === undefined || (f.values !== undefined && f.values.length > 0 && f.values.every((val) => x.grammar!.test(val)))) &&
        (x.expects === undefined || f.cls === x.expects)
    );
    if (e !== undefined) hits.set(e, hits.get(e)! + 1);
    return e === undefined;
  });
  const stale = exceptions
    .filter((e) => hits.get(e) === 0 && e.retiring !== true)
    .map((e): Finding => ({ rule: 'exception', check: 'stale', where: e.where, message: `the ${e.rule} ${e.check} exception no longer matches anything: remove it (${e.reason})` }));
  return { findings: [...kept, ...stale], used: [...hits.values()].filter((n) => n > 0).length };
}

/** The schema files are a closed list: a file that is not on it is a finding, and so is one that is missing. */
function fileListProblems(set: SchemaSet, add: Add): void {
  for (const f of Object.keys(set.files)) if (!SCHEMA_FILES.includes(f)) add('S1', 'file', f, `${f} is not a schema file of the contract: a new file is added to SCHEMA_FILES (and REF_FILES) first`);
  for (const f of SCHEMA_FILES) if (!Object.hasOwn(set.files, f)) add('S1', 'missing-file', f, `${f} is a schema file of the contract and is missing`);
}

/** Runs L1 to L6 and L8 to L12 (and S1) over an in-memory schema set. L7 reads files: `lintDir`. */
export function lintSet(set: SchemaSet, options: LintOptions = {}): LintReport {
  const raw: Finding[] = [];
  const add: Add = (rule, check, where, message, extra) => {
    raw.push({ rule, check, where, message, ...extra });
  };
  const annotations = isObject(set.index['annotations']) ? Object.keys(set.index['annotations']) : [];
  for (const name of annotations) if (!ANNOTATION_NAMES.includes(name)) add('S1', 'annotation', `index.json#/annotations/${name}`, `${name} is not a registered annotation: index.json may whitelist only ${ANNOTATION_NAMES.join(', ')}`);
  fileListProblems(set, add);
  const allowed = new Set([...NODE_KEYWORDS, ...annotations.filter((a) => ANNOTATION_NAMES.includes(a))]);
  const rootAllowed = new Set(ROOT_KEYWORDS);
  const classes = computeClasses(set);
  const ctx: Ctx = { set, add, visits: collect(set, allowed, rootAllowed, add), options, classes };
  rulePatterns(ctx);
  ruleAnnotationPlacement(ctx);
  ruleL1(ctx);
  ruleCommandOnly(ctx);
  ruleUnreferenced(ctx);
  ruleL2(ctx);
  const hostCodes = ruleL3(ctx);
  ruleL4(ctx);
  ruleL5(ctx);
  const commandProperties = ruleL6(ctx);
  ruleL8(ctx);
  const pricedFrames = ruleL9(ctx);
  const boundViewCount = ruleL10(ctx);
  const actionLists = ruleL11(ctx);
  const unions = ruleL12(ctx);
  ruleAnnotationValues(ctx);
  ruleBaseline(ctx);
  ruleRetiring(ctx);
  const applied = applyExceptions(raw, options.exceptions ?? EXCEPTIONS);
  return {
    findings: applied.findings,
    stats: {
      defs: Object.values(set.files).reduce((n, f) => n + (isObject(f['$defs']) ? Object.keys(f['$defs']).length : 0), 0),
      boundViews: boundViewCount,
      unions,
      authoredDefs: classes.authored.size,
      hostCodes,
      actionLists,
      commandProperties,
      pricedFrames,
      exceptionsUsed: applied.used
    }
  };
}

/** What the parse of the schema directory has found so far. */
interface Loaded {
  readonly files: Record<string, JsonObject>;
  index: JsonObject | null;
  policy: JsonObject | undefined;
}

/** One file of the directory under the strict profile: the schema files, index.json and unicode-policy.json are read, any other is not this lint's. */
function loadFile(f: SchemaFile, into: Loaded, findings: Finding[]): void {
  if (f.path !== 'index.json' && f.path !== POLICY_FILE && !f.path.endsWith('.schema.json')) return;
  const r = parseFrame(f.bytes, MAX_FILE_BYTES);
  if (!r.ok) findings.push({ rule: r.reason === 'parse.number' ? 'L8' : 'load', check: r.reason, where: f.path, message: `${f.path} is refused by the strict parsing profile (${r.reason})` });
  else if (f.path === 'index.json') into.index = r.value;
  else if (f.path === POLICY_FILE) into.policy = r.value;
  else into.files[f.path] = r.value;
}

/** Parses the schema files under the strict profile (2.5): a float or any other refusal is a finding, not a crash. */
export function parseSchemaFiles(files: readonly SchemaFile[]): { set: SchemaSet | null; findings: Finding[] } {
  const findings: Finding[] = [];
  const loaded: Loaded = { files: {}, index: null, policy: undefined };
  for (const f of files) loadFile(f, loaded, findings);
  const { index, policy } = loaded;
  if (index === null) findings.push({ rule: 'load', check: 'index', where: 'index.json', message: 'index.json is missing or unreadable' });
  if (findings.length > 0 || index === null) return { set: null, findings };
  return { set: { files: loaded.files, index, ...(policy === undefined ? {} : { policy }) }, findings };
}

const EMPTY_STATS: LintStats = { defs: 0, boundViews: 0, unions: 0, authoredDefs: 0, hostCodes: 0, actionLists: 0, commandProperties: 0, pricedFrames: 0, exceptionsUsed: 0 };

/** L1 to L6 and L8 to L12 over the bytes of a schema directory. */
export function lintFiles(files: readonly SchemaFile[], options: LintOptions = {}): LintReport {
  const { set, findings } = parseSchemaFiles(files);
  return set === null ? { findings, stats: EMPTY_STATS } : lintSet(set, options);
}

/** The whole lint over a `contract/` directory: its `schema/` through L1 to L12, and every file under it through L7. */
export function lintDir(contractDir: string, options: LintOptions = {}): LintReport {
  const report = lintFiles(readSchemaDir(join(contractDir, 'schema')), options);
  return { findings: [...report.findings, ...scanForFixtureMarker(readTree(contractDir))], stats: report.stats };
}

/**
 * The Authored kind each property name carries (1.1: a title is 200/800, a name or label 120/480, a detail 300/1.2 KiB, and so on), derived
 * from where the schema uses Authored today. Retargeting a position to a class of another kind would raise its bound and widen its sources
 * (a title to a description is 200 to 500 code points), so a position names its kind here and anything else is a finding. A property that
 * is not listed may not hold an Authored. The few positions that use another kind on purpose are recorded in EXCEPTIONS, each with its reason.
 */
export const POSITION_KINDS: ReadonlyMap<string, string> = new Map([
  ['title', 'title'], ['label', 'label'], ['name', 'name'], ['description', 'desc'], ['text', 'name'], ['detail', 'detail'], ['summary', 'detail'],
  ['summary_md', 'summary'], ['body', 'entry'], ['status', 'name'], ['state', 'name'], ['key', 'name'], ['value', 'name'], ['branch', 'name'],
  ['authored_key', 'name'], ['tool', 'name'], ['guard', 'detail'], ['before', 'detail'], ['after', 'detail'], ['intent', 'desc'], ['rubric', 'desc'],
  ['choices', 'title'], ['evidence', 'evidence'], ['page', 'page'], ['task_title', 'task_title'], ['task_brief_md', 'task_brief']
]);
