// The semantic-rule layer of the oc.dashboard@1 contract (walkthrough 2.4, 2.5, 1.3, 4.1; host question 8).
//
// Validation is a pure function of (frame bytes, contract): parse profile, envelope, dispatch, payload schema, then these rules.
// This module is the last step. It never reads a session, a database or the clock, and decides nothing about authority. Its entry point
// is `validateFrame`, which runs the caller's schema step and then the rules. The rules alone are `checkSemanticAfterSchema`, named so
// that nobody takes it for the whole check.
//
// What the walk guarantees on its own, with no schema step: it does not call a frame `ok` that it could not follow. A first pass checks the
// SHAPE of the whole frame against the schema nodes it walks (no `oneOf` branch fits it, a type that the node does not allow, a property
// the node lacks, a `required` property that is missing, a leaf outside its `enum` or `const`), and answers `semantic.unchecked` before
// any rule runs, so no rule reads a frame that has the wrong shape. A second pass runs the rules. What the walk does NOT check, and the
// schema step does, are the bounds: `minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `maxItems` and `pattern`. A frame that
// passed neither step is not validated by this module: use `validateFrame`.
//
// Where a rule applies. The rules are keyed by schema address, so no rule can miss a position that the schema holds:
//   - the address of a def is `<file>#/$defs/<name>`;
//   - the address of a property is its parent's address plus `/<name>`, and of an array element the array's address plus `/*`,
//     counted from the nearest enclosing def (a `$ref` starts a new address).
// The walk goes over the frame against the committed schema files, in schema property order (so the first violation is the same
// in every language when a frame has several), follows `$ref`, picks the branch of a tagged `oneOf` by its `const` tags, and runs
// the rule registered at each address it reaches. `x-oc-max-bytes` is applied wherever the schema carries it. The Python and Rust
// layers generate their tables from the same files; `semantic.spec.ts` proves every position that the schema marks as a semantic
// rule is registered here, or listed with the reason it is not enforced.
//
// A violation is `{rule, path, code}`. `rule` is the corpus class (`semantic.<rule>`, 2.5). `code` is the wire code (1.6):
// `FRAME_INVALID`, or `START_INPUTS_INVALID` with `error.field` and `error.reason` for a `workflow.start` input. `path` is a JSON
// Pointer for the host log; it is never sent (a pointer can echo an attacker-chosen key).
//
// Not here, because they read state or another owner's data: session echo, duplicate in-flight `id`, idempotency, revision and digest
// binding, evidence viewed, `INVALID_ACTION_FOR_REVISION` against the pinned plan, cursor decoding, `HostId` grammar (the schema
// class is all the walkthrough defines). The op of the request that an error reply answers is the caller's to give (`check`'s `op`).
// `semantic.spec.ts` lists each schema position that names a semantic rule this layer does not enforce, with the reason.

import commandsSchema from './schema/commands.schema.json';
import commonSchema from './schema/common.schema.json';
import envelopeSchema from './schema/envelope.schema.json';
import eventsSchema from './schema/events.schema.json';
import queriesSchema from './schema/queries.schema.json';
import labelTables from './unicode17-label-tables.json';
import surfaceSchema from './schema/surface.schema.json';
import type { JsonObject, JsonValue } from './parse';
import { checkOperatorInput, isBlank, isSanitiseMember, sanitise, utf8ByteLength, type LineModeName } from './unicode';

// ---- result types ---------------------------------------------------------------------------------------------------------

export type StartField = 'instance_name' | 'repo_id' | 'base_commit_sha' | 'task_title' | 'task_brief_md';
export type StartReason = 'forbidden_char' | 'blank' | 'too_long' | 'pattern';
export type OperatorIdentField = 'instance_name' | 'repo_id' | 'expected_repo_id';

/** The `error.field` and `error.reason` of a `START_INPUTS_INVALID` reply (1.3). The value is never carried. */
export interface StartFailure {
  readonly field: StartField;
  readonly reason: StartReason;
}

export interface Violation {
  /** The corpus class, `semantic.<rule>` (2.5). */
  readonly rule: string;
  /** JSON Pointer of the failing position, for the host log only. */
  readonly path: string;
  readonly code: 'FRAME_INVALID' | 'START_INPUTS_INVALID';
  /** Present exactly when `code` is `START_INPUTS_INVALID`. */
  readonly start?: StartFailure;
}

export type SemanticResult = { readonly ok: true } | ({ readonly ok: false } & Violation);

/** Every rule name that this layer can report, apart from the per-field `operator_ident` and `start_input` families. */
export const RULE = {
  maxBytes: 'semantic.max_bytes',
  addr: 'semantic.addr',
  hostUrl: 'semantic.host_url',
  gitOid: 'semantic.git_oid',
  threadId: 'semantic.thread_id',
  noteBytes: 'semantic.note_bytes',
  errorFields: 'semantic.error_fields',
  errorOp: 'semantic.error_op',
  actionsKind: 'semantic.actions.kind',
  actionsOrdinal: 'semantic.actions.ordinal',
  actionsId: 'semantic.actions.action_id',
  actionsWellKnownId: 'semantic.actions.well_known_id',
  evidenceTooLarge: 'semantic.evidence.content_too_large',
  evidencePages: 'semantic.evidence.total_pages',
  evidenceApproving: 'semantic.evidence.approving_action',
  uniqueProjectId: 'semantic.unique.project_id',
  uniqueNodeRef: 'semantic.unique.node_ref',
  approval: 'semantic.approval',
  sortedEffects: 'semantic.sorted.reachable_effects',
  invalidateKey: 'semantic.invalidates.key'
} as const;

/**
 * The rule of a frame that this layer could not check: a value that fits no branch of its `oneOf`, has a type that its schema node does
 * not allow, holds a property that the node lacks, or meets a node that this walk does not follow. A schema-valid frame never gives it,
 * so it is no case of the corpus; it is what a caller that skipped the schema step gets in place of a false `ok`.
 */
export const UNCHECKED_RULE = 'semantic.unchecked';

export const operatorIdentRule = (field: OperatorIdentField): string => `semantic.operator_ident.${field}`;
export const startInputRule = (field: StartField): string => `semantic.start_input.${field}`;

/** Thrown for a schema that this walk cannot follow (an unknown file or def, an unsupported `$ref`): a load error, never an instance's. */
export class SemanticSchemaError extends Error {
  constructor(message: string) {
    super(`semantic: ${message}`);
    this.name = 'SemanticSchemaError';
  }
}

const fail = (rule: string, path: string): Violation => ({ rule, path, code: 'FRAME_INVALID' });
const unchecked = (path: string): Violation => fail(UNCHECKED_RULE, path);

// ---- character classes ----------------------------------------------------------------------------------------------------

const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;
const isLower = (c: number): boolean => c >= 0x61 && c <= 0x7a;
const isUpper = (c: number): boolean => c >= 0x41 && c <= 0x5a;
const isAlnum = (c: number): boolean => isDigit(c) || isLower(c);
const isHexLower = (c: number): boolean => isDigit(c) || (c >= 0x61 && c <= 0x66);
const HYPHEN = 0x2d;

/**
 * True when every code point of `text` from UTF-16 index `from` satisfies `member`. The string iterator reads a surrogate pair whole and a
 * lone surrogate alone. Every `member` here is an ASCII class, so an astral code point and a lone surrogate both fail it. `from` is 0 or 1:
 * a pair that index 1 cuts in half reads as its lone low surrogate, which fails too.
 */
function allCodePoints(text: string, from: number, member: (codePoint: number) => boolean): boolean {
  for (const character of text.slice(from)) {
    if (!member(character.codePointAt(0)!)) {
      return false;
    }
  }
  return true;
}

/** `^[a-z0-9][a-z0-9-]{0,max-2}[a-z0-9]$` or one character: an RFC 1123 label of `1..max` characters (oc_address.py `_INSTANCE_RE`). */
function isLabel(text: string, max: number): boolean {
  if (text.length < 1 || text.length > max) {
    return false;
  }
  const last = text.codePointAt(text.length - 1)!; // the length is at least 1; a low surrogate here is a lone one and not alphanumeric
  return isAlnum(text.codePointAt(0)!) && isAlnum(last) && allCodePoints(text, 1, (c) => isAlnum(c) || c === HYPHEN);
}

// ---- Addr (4.1, 2.2; oc_address.py `parse_canonical_addr`) -------------------------------------------------------------------

// The same names as in `oc_address.py`. A test compares them.
export const RESERVED_INSTANCE_NAMES: ReadonlySet<string> = new Set(['agent', 'chromium', 'chrome', 'postgres', 'pg', 'dind', 'home']);
export const RESERVED_WORKER_NAMES: ReadonlySet<string> = new Set(['local', 'peer', 'workstation']);

const isInstanceAtom = (text: string): boolean => isLabel(text, 24) && !RESERVED_INSTANCE_NAMES.has(text);
const isRemoteAtom = (text: string): boolean => isLabel(text, 32) && !RESERVED_WORKER_NAMES.has(text);

/** The parts of an address. The kinds are those of `oc_address.py` and of `host_kind`. */
export type AddrParts =
  | { readonly kind: 'local' | 'peer'; readonly name: string }
  | { readonly kind: 'remote'; readonly host: string; readonly name: string };

/**
 * Splits a canonical address: `NAME`, `REMOTE / NAME` (one space, slash, space) or `@PEER`, each atom ASCII lower case with digits and
 * inner hyphens, at most 24 (instance, peer) or 32 (remote) characters, and no reserved name. Every other text gives null. The grammar
 * is the ASCII subset of `oc_address.py`, so the control, surrogate and bidi `reject` list cannot match and needs no second pass
 * (4.1 `Addr`; host question 8). This is the only place that splits an address.
 */
export function parseAddr(text: string): AddrParts | null {
  if (text.startsWith('@')) {
    const name = text.slice(1);
    return isInstanceAtom(name) ? { kind: 'peer', name } : null;
  }
  const parts = text.split(' / ');
  if (parts.length === 1) {
    return isInstanceAtom(text) ? { kind: 'local', name: text } : null;
  }
  const [host, name] = parts as [string, string];
  return parts.length === 2 && isRemoteAtom(host) && isInstanceAtom(name) ? { kind: 'remote', host, name } : null;
}

export const isAddr = (text: string): boolean => parseAddr(text) !== null;

/** A wire `thread_id`: 1 to 32 lower-case label characters, first and last not a hyphen (oc_address.py `validate_thread_id`, 4.1). */
export const isThreadId = (text: string): boolean => isLabel(text, 32);

// ---- GitOid and OperatorIdent (4.1, 2.2, 1.3) ------------------------------------------------------------------------------

/** A git object id: 40 or 64 lower-case hex digits. The schema class is `{40,64}`; the length 40 or 64 is this rule (2.2, 4.1). */
export function isGitOid(text: string): boolean {
  return (text.length === 40 || text.length === 64) && allCodePoints(text, 0, isHexLower);
}

/**
 * The first-character and class rule of an `OperatorIdent` (4.1, 1.3 table): `instance_name` is 1 to 63 of `a-z 0-9 -`, first not `-`;
 * `repo_id` and `expected_repo_id` are 1 to 64 of `a-z 0-9 . _ -`, first in `a-z 0-9`. Lower case and ASCII only, never `isalnum()`.
 * The request side (`semantic.start_input.<field>`) and the response side (`semantic.operator_ident.<field>`) use this one table.
 */
export function isOperatorIdent(field: OperatorIdentField, text: string): boolean {
  const dotted = field !== 'instance_name';
  const max = dotted ? 64 : 63;
  return (
    text.length >= 1 &&
    text.length <= max &&
    isAlnum(text.codePointAt(0)!) &&
    allCodePoints(text, 1, (c) => isAlnum(c) || c === HYPHEN || (dotted && (c === 0x2e || c === 0x5f)))
  );
}

// ---- HostUrl (4.1; host question 8) -----------------------------------------------------------------------------------------

/** Provisional (not named by the walkthrough): the schemes an endpoint URL may use. `javascript:` and every other scheme fail (G15). */
const URL_SCHEMES: ReadonlySet<string> = new Set(['https', 'http']);
/** The port that a canonical URL leaves out. */
const DEFAULT_PORT: Readonly<Record<string, string>> = { https: '443', http: '80' };
const UNRESERVED_EXTRA = new Set<number>([...'-._~'].map((c) => c.codePointAt(0)!));
const SUB_DELIMS = new Set<number>([...`!$&'()*+,;=:@/`].map((c) => c.codePointAt(0)!));
const PUNYCODE_BASE = 36;
const PUNYCODE_LIMIT = 2 ** 32;

function punycodeDigit(unit: number): number {
  if (isLower(unit)) {
    return unit - 0x61;
  }
  return isDigit(unit) ? unit - 0x30 + 26 : -1;
}

function punycodeAdapt(delta: number, count: number, first: boolean): number {
  let value = first ? Math.floor(delta / 700) : Math.floor(delta / 2); // not `>> 1`: a delta of 2^31 or more overflows a 32-bit shift
  value += Math.floor(value / count);
  let k = 0;
  while (value > 455) {
    value = Math.floor(value / 35);
    k += PUNYCODE_BASE;
  }
  return k + Math.floor((36 * value) / (value + 38));
}

/** The threshold of RFC 3492 for digit position `k` at `bias`: tmin 1 up to the bias, tmax 26 from bias + 26, the distance between. */
function punycodeThreshold(k: number, bias: number): number {
  if (k <= bias) {
    return 1;
  }
  return k >= bias + 26 ? 26 : k - bias;
}

/** Whether `codePoint` may not be inserted: above U+10FFFF, or a surrogate. */
const isUnusableCodePoint = (codePoint: number): boolean => codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff);

/**
 * Reads one generalised variable-length integer (RFC 3492 section 6.2) from `text` at `position`, onto the running value `i` at `bias`:
 * the new value and the position after it, or null for a digit that is no digit, a number that runs out, or a value above 2^32 (checked
 * as soon as it is added, so the last digit cannot slip by). Once the threshold is 26 only a digit of 26 or more goes on, so `i` passes
 * the limit well before the weight could, and every value stays under 2^32 times 36, where double arithmetic is exact.
 */
function readPunycodeDelta(text: string, position: number, i: number, bias: number): { value: number; next: number } | null {
  let weight = 1;
  let value = i;
  for (let k = PUNYCODE_BASE, at = position; ; k += PUNYCODE_BASE, at += 1) {
    const digit = at < text.length ? punycodeDigit(text.codePointAt(at)!) : -1;
    value += Math.max(digit, 0) * weight;
    if (digit < 0 || value > PUNYCODE_LIMIT) {
      return null;
    }
    const threshold = punycodeThreshold(k, bias);
    if (digit < threshold) {
      return { value, next: at + 1 };
    }
    weight *= PUNYCODE_BASE - threshold;
  }
}

/**
 * RFC 3492 decoding of the part of an A-label after `xn--`, as code points, or null when it is not valid Punycode. `text` must be lower-case
 * ASCII `[a-z0-9-]`: any other character (a surrogate pair included) is null, as the RFC says of a non-basic code point. A leading hyphen
 * is an error here, as in the RFC (Python's codec reads it as an empty basic part). A value of 2^32 or more is an error too, where
 * Python's codec, with no bound, would go on.
 */
export function decodePunycode(text: string): number[] | null {
  if (!allCodePoints(text, 0, (codePoint) => codePoint < 0x80)) {
    return null;
  }
  const delimiter = text.lastIndexOf('-');
  const output = Array.from(delimiter > 0 ? text.slice(0, delimiter) : '', (character) => character.codePointAt(0)!);
  let n = 128;
  let i = 0;
  let bias = 72;
  let position = delimiter > 0 ? delimiter + 1 : 0;
  while (position < text.length) {
    const read = readPunycodeDelta(text, position, i, bias);
    if (read === null) {
      return null;
    }
    const length = output.length + 1;
    bias = punycodeAdapt(read.value - i, length, i === 0);
    n += Math.floor(read.value / length);
    if (isUnusableCodePoint(n)) {
      return null;
    }
    i = (read.value % length) + 1;
    output.splice(i - 1, 0, n);
    position = read.next;
  }
  return output;
}

function punycodeChar(digit: number): string {
  return String.fromCodePoint(digit < 26 ? 0x61 + digit : 0x30 + digit - 26);
}

/** The digits of one delta (RFC 3492 section 6.3) at `bias`. */
function punycodeDigits(delta: number, bias: number): string {
  let output = '';
  let q = delta;
  for (let k = PUNYCODE_BASE; ; k += PUNYCODE_BASE) {
    const threshold = punycodeThreshold(k, bias);
    if (q < threshold) {
      return output + punycodeChar(q);
    }
    output += punycodeChar(threshold + ((q - threshold) % (PUNYCODE_BASE - threshold)));
    q = Math.floor((q - threshold) / (PUNYCODE_BASE - threshold));
  }
}

/** The smallest code point of `codePoints` that is `n` or more (no spread, so a long label cannot overflow the argument limit). */
const smallestFrom = (codePoints: readonly number[], n: number): number => codePoints.reduce((least, codePoint) => (codePoint >= n && codePoint < least ? codePoint : least), Infinity);

/** RFC 3492 encoding of code points, the inverse of `decodePunycode`, without the `xn--` prefix. */
export function encodePunycode(codePoints: readonly number[]): string {
  const basic = codePoints.filter((codePoint) => codePoint < 0x80);
  let output = basic.map((codePoint) => String.fromCodePoint(codePoint)).join('') + (basic.length > 0 ? '-' : '');
  let n = 128;
  let delta = 0;
  let bias = 72;
  let handled = basic.length;
  while (handled < codePoints.length) {
    const next = smallestFrom(codePoints, n);
    delta += (next - n) * (handled + 1);
    n = next;
    for (const codePoint of codePoints) {
      if (codePoint < n) {
        delta += 1;
      } else if (codePoint === n) {
        output += punycodeDigits(delta, bias);
        bias = punycodeAdapt(delta, handled + 1, handled === basic.length);
        delta = 0;
        handled += 1;
      }
    }
    delta += 1;
    n += 1;
  }
  return output;
}

/**
 * The Unicode version of the code point tables that the A-label rule reads. The tables are committed (`unicode17-label-tables.json`), so
 * the shipped decoder gives the same answer on a WebView, a Node or a Rust build whatever Unicode data that runtime carries; the
 * Python and Rust layers generate theirs from the same Unicode 17.0 data (the devbox Python 3.15 gives them exactly) or read the file.
 * `semantic.spec.ts` checks the tables against the engine over U+0000 to U+10FFFF and fails if the engine's version is not this one.
 * A code point that is unassigned in this version is in no table that admits, so it is refused.
 */
export const UNICODE_VERSION = '17.0';

/**
 * A flat ascending list of inclusive ranges: pairs [from, to, ...] for `idna_label`, `mark`, `nfc_not_yes` and `format`, and triples
 * [from, to, class, ...] for `ccc`.
 */
type RangeTable = readonly number[];
interface LabelTables {
  /** What a label may hold: the code points that RFC 5892 makes PVALID on Unicode 17.0, and the CONTEXTO digits U+0660 to 0669 and U+06F0 to 06F9. */
  readonly idna_label: RangeTable;
  readonly mark: RangeTable;
  readonly nfc_not_yes: RangeTable;
  readonly ccc: RangeTable;
  /** General category Cf, Zl or Zp. */
  readonly format: RangeTable;
  /** The ascending code points of decimal digit value 0, each the start of a block of ten digits of one script. */
  readonly digit_zero: readonly number[];
}

/** The index of the range of a table (of `stride` numbers per range) that holds `codePoint`, or -1 (a binary search). */
function findRange(table: RangeTable, stride: number, codePoint: number): number {
  let low = 0;
  let high = table.length / stride - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    if (codePoint < table[stride * middle]!) {
      high = middle - 1;
    } else if (codePoint > table[stride * middle + 1]!) {
      low = middle + 1;
    } else {
      return middle;
    }
  }
  return -1;
}

/** True when `codePoint` is in a range of a table of pairs. */
export function inRangeTable(table: RangeTable, codePoint: number): boolean {
  return findRange(table, 2, codePoint) >= 0;
}

/** The nonzero canonical combining class of a code point in the `ccc` table of triples, or 0. */
export function combiningClass(table: RangeTable, codePoint: number): number {
  const index = findRange(table, 3, codePoint);
  return index < 0 ? 0 : table[3 * index + 2]!;
}

/**
 * The problem with a table, or null: its length is a multiple of `stride` (2 for pairs, 3 for triples), every range is inside the code
 * space with `from <= to`, the ranges ascend and are apart (no overlap, and no two neighbours that touch; for triples, two that touch
 * may differ in class, and every class is 1 to 254). A port checks the same when it loads the file.
 */
export function tableProblem(table: RangeTable, stride: number): string | null {
  if (table.length % stride !== 0) {
    return `length ${table.length} is not a multiple of ${stride}`;
  }
  for (let index = 0; index < table.length; index += stride) {
    const [from, to, value] = [table[index]!, table[index + 1]!, table[index + 2]!];
    if (![from, to].every((n) => Number.isInteger(n) && n >= 0 && n <= 0x10ffff) || from > to) {
      return `range ${index / stride} is not inside U+0000 to U+10FFFF with from <= to`;
    }
    if (stride === 3 && !(Number.isInteger(value) && value >= 1 && value <= 254)) {
      return `range ${index / stride} has no class of 1 to 254`;
    }
    if (index > 0) {
      const previousTo = table[index - 1 - (stride - 2)]!;
      const touching = from === previousTo + 1 && (stride === 2 || table[index - 1] === value);
      if (from <= previousTo || touching) {
        return `range ${index / stride} does not ascend apart from the range before`;
      }
    }
  }
  return null;
}

/**
 * The problem with the list of digit zeros, or null: each is a code point, they ascend, and no two blocks of ten digits overlap (the
 * next zero is at least ten above the one before).
 */
export function zeroListProblem(zeros: readonly number[]): string | null {
  for (const [index, zero] of zeros.entries()) {
    if (!Number.isInteger(zero) || zero < 0 || zero + 9 > 0x10ffff) {
      return `zero ${index} leaves no room for ten digits inside the code space`;
    }
    if (index > 0 && zero < zeros[index - 1]! + 10) {
      return `zero ${index} is not ten or more above the zero before`;
    }
  }
  return null;
}

/** Throws if a table of the file is malformed (checked once, when the module loads). */
export function assertLabelTables(tables: LabelTables): LabelTables {
  const problems = [
    ...(['idna_label', 'mark', 'nfc_not_yes', 'format'] as const).map((name) => [name, tableProblem(tables[name], 2)] as const),
    ['ccc', tableProblem(tables.ccc, 3)] as const,
    ['digit_zero', zeroListProblem(tables.digit_zero)] as const
  ];
  for (const [name, problem] of problems) {
    if (problem !== null) {
      throw new SemanticSchemaError(`unicode17-label-tables.json ${name}: ${problem}`);
    }
  }
  return tables;
}

export const LABEL_TABLES: LabelTables = assertLabelTables(labelTables as unknown as LabelTables);

/** The zero of the block of ten decimal digits that `codePoint` belongs to, or -1 if it is no decimal digit (a binary search of `digit_zero`). */
export function digitBlock(zeros: readonly number[], codePoint: number): number {
  let low = 0;
  let high = zeros.length - 1;
  let found = -1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    if (zeros[middle]! <= codePoint) {
      found = middle;
      low = middle + 1;
    } else {
      high = middle - 1;
    }
  }
  return found >= 0 && codePoint <= zeros[found]! + 9 ? zeros[found]! : -1;
}

/**
 * True when a label is in NFC by the quick check (UAX 15): none of its code points is in `nfc_not_yes`, and no code point of nonzero
 * combining class follows a code point of a higher class. Sound for any input: it never says yes to text that NFC would change.
 */
export function isNfcQuickYes(codePoints: readonly number[]): boolean {
  let previous = 0;
  for (const codePoint of codePoints) {
    const current = combiningClass(LABEL_TABLES.ccc, codePoint);
    if (inRangeTable(LABEL_TABLES.nfc_not_yes, codePoint) || (current !== 0 && previous > current)) {
      return false;
    }
    previous = current;
  }
  return true;
}

/**
 * Default_Ignorable_Code_Point of Unicode 17.0, as inclusive ranges: the invisible characters (soft hyphen, the combining grapheme
 * joiner, Hangul fillers, the Mongolian free variation selectors, the format controls, the variation selectors and the tag block
 * among them) that the category test alone lets through when they are marks. A table, not a property lookup, because Python has none.
 */
export const DEFAULT_IGNORABLE: readonly (readonly [number, number])[] = [
  [0xad, 0xad], [0x34f, 0x34f], [0x61c, 0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f], [0x200b, 0x200f], [0x202a, 0x202e],
  [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff0, 0xfff8], [0x1bca0, 0x1bca3],
  [0x1d173, 0x1d17a], [0xe0000, 0xe0fff]
];

/**
 * The decoded form of an `xn--` label is admitted when it has a non-ASCII code point; each code point is in the `idna_label` table, the
 * code points that RFC 5892 makes PVALID on Unicode 17.0 (the table is generated by the RFC's own algorithm, section 3: so no control,
 * format character, surrogate, unassigned, space, symbol, punctuation, ignorable, filler or compatibility character, and the RFC's
 * exceptions are in: sharp s, final sigma, the Tibetan tsheg, U+3007 and the Cherokee capitals) plus the CONTEXTO digits. It has no
 * hyphen at either end, no `--` at its third and fourth positions (RFC 5891 section 4.2.3.1), no combining mark first, digits of
 * one script only, and passes `isNfcQuickYes` (no code point of the `nfc_not_yes` table, and no nonzero combining class below the one
 * before it, so it is in NFC; this is stricter than NFC for a label that holds a combining mark that could compose with the code
 * point before it, and exact for composed text in canonical order); and encoding it again gives the label (the canonical, shortest
 * Punycode).
 *
 * Every code point it admits is PVALID or a CONTEXTO digit, so it is a subset of what IDNA2008 allows, never a superset. It is no
 * implementation of IDNA2008: the code points that the RFC admits only in context (ZWJ, ZWNJ, the middle dot, the Katakana middle
 * dot, the Hebrew geresh and gershayim, the Greek lower numeral sign) are all refused here outright, a label that mixes decimal digits
 * of two scripts is refused (which covers the RFC's rule for the Arabic-Indic and the extended Arabic-Indic digits, and more), and
 * the bidi rule of RFC 5893 and the script rules are not applied (the remaining gap: a label of mixed directionality that IDNA2008
 * would refuse can pass).
 */
function isAdmittedALabel(rest: string): boolean {
  const decoded = decodePunycode(rest);
  if (!decoded?.some((codePoint) => codePoint >= 0x80)) {
    return false; // not Punycode (null), or all ASCII
  }
  return (
    decoded.every((codePoint) => inRangeTable(LABEL_TABLES.idna_label, codePoint)) &&
    new Set(decoded.map((codePoint) => digitBlock(LABEL_TABLES.digit_zero, codePoint)).filter((zero) => zero >= 0)).size <= 1 &&
    isNfcQuickYes(decoded) &&
    decoded[0] !== HYPHEN &&
    decoded.at(-1) !== HYPHEN &&
    !(decoded[2] === HYPHEN && decoded[3] === HYPHEN) &&
    !inRangeTable(LABEL_TABLES.mark, decoded[0]!) &&
    encodePunycode(decoded) === rest
  );
}

/** A host label: 1 to 63 of `a-z 0-9 -`, no edge hyphen, and `--` in positions 3 and 4 only in an admitted `xn--` label. */
function isHostLabel(label: string): boolean {
  if (!isLabel(label, 63)) {
    return false;
  }
  return label.startsWith('xn--') ? isAdmittedALabel(label.slice(4)) : label.slice(2, 4) !== '--';
}

/** A final label of digits, or `0x` and hex digits, reads as a number (WHATWG): `2130706433`, `0x7f.0.0.1` and `a.123` are not host names. */
const NUMERIC_LABEL = /^(?:\d+|0x[0-9a-f]*)$/;
const DOTTED_QUAD = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

/** A canonical dotted quad: four decimal numbers of 0 to 255 without a leading zero. */
function isDottedQuad(host: string): boolean {
  return DOTTED_QUAD.test(host) && host.split('.').every((part) => Number(part) <= 255);
}

function isHostName(host: string): boolean {
  const labels = host.split('.');
  if (NUMERIC_LABEL.test(labels.at(-1) as string) && !isDottedQuad(host)) {
    return false;
  }
  return host.length <= 253 && labels.every(isHostLabel);
}

function isPort(text: string): boolean {
  return text.length >= 1 && text.length <= 5 && text.codePointAt(0) !== 0x30 && allCodePoints(text, 0, isDigit) && Number(text) <= 65535;
}

const BRAILLE_BLANK = 0x2800;

/**
 * Invisible, control, blank or format code points: the sanitise set, the default-ignorable ones, general category Cf, Zl or Zp, the 2.2
 * blank list (U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F, U+3000: every Zs but the space), and the Braille blank U+2800, which looks
 * like a space and is in neither list.
 */
function isInvisible(codePoint: number): boolean {
  return (
    isSanitiseMember(codePoint) ||
    DEFAULT_IGNORABLE.some(([from, to]) => codePoint >= from && codePoint <= to) ||
    inRangeTable(LABEL_TABLES.format, codePoint) ||
    isBlank(String.fromCodePoint(codePoint)) ||
    codePoint === BRAILLE_BLANK
  );
}


const hexUpper = (c: number): boolean => isDigit(c) || (c >= 0x41 && c <= 0x46);

/** The byte of the escape `%HH` (upper-case hex) at `index`, or -1 if there is none there. */
export function escapedByte(text: string, index: number): number {
  if (index + 2 >= text.length || text.codePointAt(index) !== 0x25) {
    return -1; // no room for `%HH` (codePointAt past the end is undefined, never read)
  }
  // a surrogate pair at index + 1 reads as one code point above 0xFFFF, which is no hex digit
  return hexUpper(text.codePointAt(index + 1)!) && hexUpper(text.codePointAt(index + 2)!) ? Number.parseInt(text.slice(index + 1, index + 3), 16) : -1;
}

const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** True when the bytes of a run of escapes above 0x7F are well-formed UTF-8 and decode to no invisible, control or format code point. */
function isCleanEscapedText(bytes: readonly number[]): boolean {
  let text: string;
  try {
    text = STRICT_UTF8.decode(Uint8Array.from(bytes));
  } catch {
    return false;
  }
  return [...text].every((character) => !isInvisible(character.codePointAt(0)!));
}

/** True when `unit` is a path or query character that needs no escape: unreserved, a sub-delim, `:`, `@`, `/`, and `?` in the query. */
function isPlainPathUnit(unit: number, allowQuestion: boolean): boolean {
  return isAlnum(unit) || isUpper(unit) || UNRESERVED_EXTRA.has(unit) || SUB_DELIMS.has(unit) || (allowQuestion && unit === 0x3f);
}

/** An escape of an ASCII byte is canonical only if it is needed: not a control (C0, DEL) and not an unreserved character. */
function isNeededAsciiEscape(byte: number): boolean {
  return !(byte < 0x20 || byte === 0x7f || isAlnum(byte) || isUpper(byte) || UNRESERVED_EXTRA.has(byte));
}

/**
 * Reads the escape or the run of escapes at `cursor` (a `%`): the cursor after it, or -1 if it is not allowed. A single ASCII escape must
 * be needed (`isNeededAsciiEscape`). A run of consecutive escapes of bytes at or above 0x80 is read whole and must be clean UTF-8
 * (`isCleanEscapedText`).
 */
function readEscapes(text: string, cursor: number): number {
  const byte = escapedByte(text, cursor);
  if (byte < 0x80) {
    return byte >= 0 && isNeededAsciiEscape(byte) ? cursor + 3 : -1;
  }
  const bytes = [byte];
  let next = cursor + 3;
  let more = escapedByte(text, next);
  while (more >= 0x80) {
    bytes.push(more);
    next += 3;
    more = escapedByte(text, next);
  }
  return isCleanEscapedText(bytes) ? next : -1;
}

/** The cursor after the character or the escape run at `cursor`, or -1 if it is not allowed. An astral code point is read whole, is in no class, and fails. */
function readPathUnit(text: string, cursor: number, allowQuestion: boolean): number {
  const unit = text.codePointAt(cursor)!;
  if (unit === 0x25) {
    return readEscapes(text, cursor);
  }
  return isPlainPathUnit(unit, allowQuestion) ? cursor + 1 : -1;
}

/**
 * Path and query characters: unreserved, sub-delims, `:`, `@`, `/` (and `?` in the query), and `%` followed by two upper-case hex digits.
 * An escape is canonical only if it is needed: `%41` for an unreserved character is not, and an escaped control character (`%00`, `%0D`,
 * `%0A`, any of `%00` to `%1F` and `%7F`) is refused, so no host can smuggle a line break or a NUL into the shown bytes (fail closed).
 * A run of escapes above 0x7F (the percent-encoded UTF-8 of a non-ASCII path) is admitted only if it is well-formed UTF-8 and decodes to
 * no code point of the sanitise set, no default-ignorable code point, no code point of general category Cf, Zl or Zp, no blank code
 * point of 2.2 and not the Braille blank: `%E2%80%AE` (U+202E) and `%C2%A0` (U+00A0) fail, `%C3%A9` passes. The URL is shown as ASCII and
 * never percent-decoded for display, so this keeps a client that decodes it later (a link, a copy) from showing a bidi override, an
 * invisible character or a blank that looks like a space.
 */
export function isEncodedPart(text: string, allowQuestion: boolean): boolean {
  let cursor = 0;
  while (cursor < text.length) {
    cursor = readPathUnit(text, cursor, allowQuestion);
    if (cursor < 0) {
      return false;
    }
  }
  return true;
}

/**
 * An endpoint URL the host canonicalised (4.1 `HostUrl`, host question 8): ASCII only (graphic characters, no space or control), at most
 * 2,048 characters, a lower-case scheme, no userinfo, a lower-case host whose labels are LDH or `xn--` A-labels, a path and query of
 * percent-encoded characters (upper-case hex, only where needed), and no fragment. Provisional where the walkthrough is silent: the scheme
 * set (`https`, `http`), a port of 1 to 65535 without a leading zero and not the scheme's default, a query allowed, an IPv6 literal, a
 * numeric host that is no canonical dotted quad, a dot segment and an escaped control character refused. The exact algorithm is in
 * `fixtures/conformance/README.md`, so that the Python and Rust layers implement the same one.
 */
export function isHostUrl(text: string): boolean {
  if (text.length < 1 || text.length > 2048 || !allCodePoints(text, 0, (c) => c >= 0x21 && c <= 0x7e)) {
    return false;
  }
  const colon = text.indexOf(':');
  const scheme = text.slice(0, colon);
  if (colon < 0 || !URL_SCHEMES.has(scheme) || !text.startsWith('//', colon + 1)) {
    return false;
  }
  const rest = text.slice(colon + 3);
  let end = 0;
  while (end < rest.length && rest[end] !== '/' && rest[end] !== '?' && rest[end] !== '#') {
    end += 1;
  }
  const authority = rest.slice(0, end);
  const portAt = authority.lastIndexOf(':');
  const host = portAt < 0 ? authority : authority.slice(0, portAt);
  const port = portAt < 0 ? '' : authority.slice(portAt + 1);
  if (host.length === 0 || (portAt >= 0 && !isPort(port)) || port === DEFAULT_PORT[scheme] || !isHostName(host)) {
    return false;
  }
  const tail = rest.slice(end);
  const query = tail.indexOf('?');
  const path = query < 0 ? tail : tail.slice(0, query);
  return !path.split('/').some((segment) => segment === '.' || segment === '..') && isEncodedPart(path, false) && (query < 0 || isEncodedPart(tail.slice(query + 1), true));
}

// ---- workflow.start inputs (1.3 table, "Blank", "Intake rejects"; 2.2) -----------------------------------------------------------

export const START_FIELDS: readonly StartField[] = ['instance_name', 'repo_id', 'base_commit_sha', 'task_title', 'task_brief_md'];

interface TextLimit {
  readonly mode: LineModeName;
  readonly maxBytes: number;
}

/** The two text fields: `task_title` is one line of at most 200 bytes, `task_brief_md` allows LF and TAB and is at most 8,192 bytes. */
const TEXT_FIELDS: Readonly<Partial<Record<StartField, TextLimit>>> = {
  task_title: { mode: 'single_line', maxBytes: 200 },
  task_brief_md: { mode: 'multi_line', maxBytes: 8192 }
};

/** The grammar of an identifier field (`pattern`, which includes length); the text fields have none. */
function matchesStartPattern(field: StartField, text: string): boolean {
  if (field === 'instance_name' || field === 'repo_id') {
    return isOperatorIdent(field, text);
  }
  return text.length === 40 && allCodePoints(text, 0, isHexLower);
}

/**
 * The first failing rule of one `OperatorInput` value (1.3): `forbidden_char` (a code point of the `sanitise` set, LF and TAB allowed only
 * in the brief), then `blank` and `too_long` for the two text fields, or `pattern` for the identifiers. The value is never echoed.
 */
export function checkStartInput(field: StartField, text: string): StartReason | null {
  const limit = TEXT_FIELDS[field];
  if (!checkOperatorInput(text, limit?.mode ?? 'single_line').ok) {
    return 'forbidden_char';
  }
  if (limit === undefined) {
    return matchesStartPattern(field, text) ? null : 'pattern';
  }
  if (isBlank(text)) {
    return 'blank';
  }
  return utf8ByteLength(text) > limit.maxBytes ? 'too_long' : null;
}

/** The five `inputs` in the table's order, the first failing field first. A missing or non-string value is the schema's to refuse. */
export function checkStartInputs(inputs: JsonObject): StartFailure | null {
  for (const field of START_FIELDS) {
    const value = inputs[field];
    const reason = typeof value === 'string' ? checkStartInput(field, value) : null;
    if (reason !== null) {
      return { field, reason };
    }
  }
  return null;
}

// ---- actions (1.3 "Actions", L11) ---------------------------------------------------------------------------------------------

/** `mark_reviewed`, `request_changes`, `reject`, `hold` and `snooze` appear at most once per item; `choose_option` has distinct ordinals. */
const ONCE_PER_ITEM: ReadonlySet<string> = new Set(['mark_reviewed', 'request_changes', 'reject', 'hold', 'snooze']);
/** Approving actions are `mark_reviewed` and `choose_option`; every other kind is non-approving (1.3). */
const APPROVING_KINDS: ReadonlySet<string> = new Set(['mark_reviewed', 'choose_option']);

/**
 * The ids that a host gate mints for its fixed kinds (1.3 line 689, PR #116): `approve` is `mark_reviewed`, and `request_changes` and
 * `reject` are their own kinds. Each is allowed on its own kind only, so a button of one kind cannot carry another kind's id.
 */
const WELL_KNOWN_ACTION_IDS: ReadonlyMap<string, string> = new Map([
  ['approve', 'mark_reviewed'],
  ['request_changes', 'request_changes'],
  ['reject', 'reject']
]);

/**
 * The first rule that an `actions[]` array breaks, by element: a repeated once-only kind, a repeated ordinal, a repeated `action_id`, and
 * then a well-known `action_id` on a kind other than its own.
 */
export function checkActions(actions: readonly JsonValue[]): string | null {
  const kinds = new Set<string>();
  const ordinals = new Set<JsonValue>();
  const ids = new Set<JsonValue>();
  for (const action of actions as readonly JsonObject[]) {
    const kind = action['kind'] as string;
    if (ONCE_PER_ITEM.has(kind) && kinds.has(kind)) {
      return RULE.actionsKind;
    }
    kinds.add(kind);
    const ordinal = action['ordinal'];
    if (ordinal !== undefined) {
      if (ordinals.has(ordinal)) {
        return RULE.actionsOrdinal;
      }
      ordinals.add(ordinal);
    }
    if (ids.has(action['action_id']!)) {
      return RULE.actionsId;
    }
    ids.add(action['action_id']!);
    const owner = WELL_KNOWN_ACTION_IDS.get(action['action_id'] as string);
    if (owner !== undefined && owner !== kind) {
      return RULE.actionsWellKnownId;
    }
  }
  return null;
}

// ---- evidence descriptor (1.3 "Evidence") -----------------------------------------------------------------------------------

/** `content_too_large` is `size_bytes > 262144 or total_pages > 16`, which the client reads and never derives (1.3). */
const EVIDENCE_MAX_BYTES = 262144;
const EVIDENCE_MAX_PAGES = 16;

// ---- the rule table -------------------------------------------------------------------------------------------------------------

export interface RuleContext {
  readonly path: string;
  /** The property name that the value was reached by, or null for an array element or the root. */
  readonly prop: string | null;
  /** The op of the request that the frame answers, when the caller gives it (a reply carries no op of its own). */
  readonly op: string | undefined;
}
export type Rule = (value: JsonValue, at: RuleContext) => Violation | null;

const asObject = (value: JsonValue): JsonObject => value as JsonObject;
const asArray = (value: JsonValue): JsonValue[] => value as JsonValue[];
const asText = (value: JsonValue): string => value as string;

const stringRule =
  (rule: string, member: (text: string) => boolean): Rule =>
  (value, at) =>
    member(asText(value)) ? null : fail(rule, at.path);

/** `ident_instance_name` and `ident_repo_id`; the `repo_id` def is also the `expected_repo_id` position, named by its property. */
const identRule =
  (fallback: OperatorIdentField): Rule =>
  (value, at) => {
    const field: OperatorIdentField = fallback === 'repo_id' && at.prop === 'expected_repo_id' ? 'expected_repo_id' : fallback;
    return isOperatorIdent(field, asText(value)) ? null : fail(operatorIdentRule(field), at.path);
  };

/** The `inbox.resolve` `note` is at most 2 KiB measured on the sanitised UTF-8 bytes (1.3, line 210; open question 18, provisional line mode). */
const noteRule: Rule = (value, at) => (utf8ByteLength(sanitise(asText(value), 'single_line')) > 2048 ? fail(RULE.noteBytes, at.path) : null);

/**
 * The reasons that a field can give (1.3): `blank` and `too_long` apply to the two text fields only, and `pattern` to the identifiers
 * only; every field checks `forbidden_char` first. Any other pair is not something a host can send.
 */
export const REASONS_OF_FIELD: Readonly<Record<StartField, readonly StartReason[]>> = {
  instance_name: ['forbidden_char', 'pattern'],
  repo_id: ['forbidden_char', 'pattern'],
  base_commit_sha: ['forbidden_char', 'pattern'],
  task_title: ['forbidden_char', 'blank', 'too_long'],
  task_brief_md: ['forbidden_char', 'blank', 'too_long']
};

/** The one op whose reply may carry `START_INPUTS_INVALID` (1.6): a start request is the only one with inputs. */
const START_OP = 'command.workflow.start';

/**
 * The rules of a `START_INPUTS_INVALID` reply: `field` and `reason` are both present, the field is one of the table and gives that
 * reason, and the reply answers `command.workflow.start`.
 */
function startReplyViolation(error: JsonObject, at: RuleContext): Violation | null {
  if (!(Object.hasOwn(error, 'field') && Object.hasOwn(error, 'reason'))) {
    return fail(RULE.errorFields, at.path);
  }
  const field = error['field'];
  // own properties only: `toString`, `__proto__` and the like are no field, and a non-string value is none either
  const reasons = typeof field === 'string' && Object.hasOwn(REASONS_OF_FIELD, field) ? REASONS_OF_FIELD[field as StartField] : undefined;
  if (reasons === undefined) {
    return fail(RULE.errorFields, `${at.path}/field`);
  }
  if (!reasons.includes(error['reason'] as StartReason)) {
    return fail(RULE.errorFields, `${at.path}/reason`);
  }
  return at.op === START_OP ? null : fail(RULE.errorOp, `${at.path}/code`);
}

/**
 * `field` and `reason` are present if and only if `code` is `START_INPUTS_INVALID` (1.1 `error` row, 1.6), the pair is one that the
 * field can give, and it answers `command.workflow.start`. A reply carries no op of its own, so the caller must name the op of the request
 * that it answers; without it the rule cannot tell a form refusal from a host fault, and the check refuses to run (never to pass).
 */
const errorRule: Rule = (value, at) => {
  if (at.op === undefined) {
    throw new SemanticSchemaError('an error reply is checked with the op of the request that it answers: pass `op`');
  }
  const error = asObject(value);
  if (error['code'] === 'START_INPUTS_INVALID') {
    return startReplyViolation(error, at);
  }
  if (Object.hasOwn(error, 'field')) {
    return fail(RULE.errorFields, `${at.path}/field`);
  }
  return Object.hasOwn(error, 'reason') ? fail(RULE.errorFields, `${at.path}/reason`) : null;
};

const startInputsRule: Rule = (value, at) => {
  const failure = checkStartInputs(asObject(value));
  return failure === null
    ? null
    : { rule: startInputRule(failure.field), path: `${at.path}/${failure.field}`, code: 'START_INPUTS_INVALID', start: failure };
};

/** The `workflow.start` result invalidates exactly its own `request_id` (host question 8, 1.3). */
const invalidateKeyRule: Rule = (value, at) => {
  const data = asObject(value);
  const entries = asArray(data['invalidates']!);
  const index = entries.findIndex((entry) => asObject(entry)['key'] !== data['request_id']);
  return index < 0 ? null : fail(RULE.invalidateKey, `${at.path}/invalidates/${index}/key`);
};

const actionsRule: Rule = (value, at) => {
  const rule = checkActions(asArray(value));
  return rule === null ? null : fail(rule, at.path);
};

/** A `code_review` leaf: the descriptor is consistent with itself and with the item's actions (1.3 "Evidence", V2). */
const evidenceRule: Rule = (value, at) => {
  const item = asObject(value);
  const artifact = item['evidence_artifact'] as JsonObject | undefined;
  if (artifact === undefined) {
    return null;
  }
  const size = artifact['size_bytes'] as number;
  const pages = artifact['total_pages'] as number;
  const tooLarge = artifact['content_too_large'] as boolean;
  if (tooLarge !== (size > EVIDENCE_MAX_BYTES || pages > EVIDENCE_MAX_PAGES)) {
    return fail(RULE.evidenceTooLarge, `${at.path}/evidence_artifact/content_too_large`);
  }
  if (pages < Math.ceil(size / (artifact['page_bytes'] as number))) {
    return fail(RULE.evidencePages, `${at.path}/evidence_artifact/total_pages`);
  }
  const approving = asArray(item['actions']!).some((action) => APPROVING_KINDS.has(asObject(action)['kind'] as string));
  return tooLarge && approving ? fail(RULE.evidenceApproving, `${at.path}/actions`) : null;
};

/** Ids are unique where a section says so. The second use is the one reported. Python ports must guard `type(node_ref) is not int`. */
const uniqueFieldRule =
  (field: string, rule: string): Rule =>
  (value, at) => {
    const seen = new Set<JsonValue>();
    for (const [index, entry] of asArray(value).entries()) {
      const key = asObject(entry)[field]!;
      if (seen.has(key)) {
        return fail(rule, `${at.path}/${index}/${field}`);
      }
      seen.add(key);
    }
    return null;
  };

/** Project `id` is unique in `workspace.tree` (H19, fixtures.md). */
const projectIdRule: Rule = uniqueFieldRule('id', RULE.uniqueProjectId);

/** Stage `node_ref` is unique in `workflow.definition` `stages[]` (1.3; non-contiguous allowed). */
const stageNodeRefRule: Rule = uniqueFieldRule('node_ref', RULE.uniqueNodeRef);

/** `reachable_effects[]` is sorted (by code unit) and without a repeat (1.3 lease card; 5, `prdn-resume-reachable-effects`). */
const sortedEffectsRule: Rule = (value, at) => {
  const effects = asArray(value) as string[];
  return effects.every((effect, index) => index === 0 || effects[index - 1]! < effect) ? null : fail(RULE.sortedEffects, at.path);
};

// ---- Tier A (1.3). Check every copy before choosing which one to display. ---------------------------------------------

export type ApprovalTarget = { kind: 'local'; instance: string } | { kind: 'remote'; worker: string; instance: string };

/** Project only canonical addresses. The caller retains the original string for binding and hashing. */
export function projectApprovalTargets(captured: readonly string[]): ApprovalTarget[] | null {
  if (captured.length > 16) return null;
  const rows: ApprovalTarget[] = [];
  for (const raw of captured) {
    const parts = parseAddr(raw);
    if (parts === null || parts.kind === 'peer') return null;
    const target: ApprovalTarget = parts.kind === 'remote'
      ? { kind: 'remote', worker: parts.host, instance: parts.name }
      : { kind: 'local', instance: parts.name };
    rows.push(target);
  }
  return validatedApprovalTargets(captured, rows);
}

/** Also compare a supplied projection with the host capture before display. Both atoms are ASCII. */
export function validatedApprovalTargets(captured: readonly string[], rows: ApprovalTarget[]): ApprovalTarget[] | null {
  if (rows.length > 16 || captured.length !== rows.length) return null;
  for (const [i, row] of rows.entries()) {
    if (!isInstanceAtom(row.instance)) return null;
    if (row.kind === 'local') {
      if (Object.hasOwn(row, 'worker') || captured[i] !== row.instance) return null;
    } else if (row.kind !== 'remote' || typeof row.worker !== 'string' ||
      !isRemoteAtom(row.worker) || captured[i] !== row.worker + ' / ' + row.instance) return null;
  }
  return rows;
}

const isDistinct = (items: readonly JsonValue[]): boolean => new Set(items).size === items.length;
const ascending = (items: JsonValue[]): boolean => items.every((v, i) => i === 0 || asText(items[i - 1]!) < asText(v));
const fieldValues = (items: JsonValue, field: string): JsonValue[] => asArray(items).map((row) => asObject(row)[field]!);

function sameValue(a: JsonValue, b: JsonValue): boolean {
  if (a === b) return true;
  if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((v, i) => sameValue(v, b[i]!));
  if (!isRecord(a) || !isRecord(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && sameValue(asObject(a)[k]!, asObject(b)[k]!));
}

/** Compare a validated v2 pair. A list row alone cannot establish that the host included every element. */
export function approvalPreviewMatches(preview: JsonObject, detail: JsonObject): boolean {
  const { format_version, kind_body, ...head } = detail;
  return format_version === 2 && kind_body !== undefined && sameValue(preview, head);
}

const spendKeys = ['max_decisions_spend_microusd', 'max_blind_check_spend_microusd'];
const requiredLimits = ['max_turns', 'max_review_rounds', 'max_spawns', 'max_total_nudges_per_run', ...spendKeys];

function unsupportedLeaseSpend(detail: JsonObject): boolean {
  return spendKeys.some((key) => detail[key] !== 0);
}

function resumeSupport(entry: JsonObject): string | null {
  const limits = asArray(entry['remaining_limits']!).map(asObject);
  const amounts = Object.fromEntries(limits.map((item) => [asText(item['code']!), item['value']!]));
  if (Object.keys(amounts).some((key) => !requiredLimits.includes(key) && key !== 'max_nudges_per_target_per_hour')) {
    return 'unsupported_resume_limit';
  }
  return unsupportedLeaseSpend(amounts) ? 'unsupported_lease_spend' : null;
}

/** Presentation only, after schema and semantic validation. A null reason never enables approval.decide. */
export function approvalUnsupportedReason(card: JsonObject): string | null {
  if (card['format_version'] !== 2 || !isRecord(card['kind_body'])) return 'unsupported_request';
  const body = asObject(card['kind_body']);
  switch (card['kind']) {
    case 'sandbox_launch_plan': return 'unsupported_launch';
    case 'calibration_replay_grant': {
      if (body['route_kind'] !== 'synthetic') return 'unsupported_live_replay';
      const principal = card['requester_role'] === 'operator' ? card['operator_session'] : 'workflow_orch';
      return body['requesting_principal'] === principal ? null : 'unsupported_request';
    }
    case 'workflow_run_lease':
      if (card['requester_role'] !== 'operator' || body['requested_by'] !== card['operator_session']) return 'unsupported_request';
      return unsupportedLeaseSpend(body) ? 'unsupported_lease_spend' : null;
    case 'workflow_resume_batch':
      if (card['requester_role'] !== 'operator') return 'unsupported_request';
      for (const run of asArray(body['runs']!)) {
        const reason = resumeSupport(asObject(run));
        if (reason !== null) return reason;
      }
      return null;
    case 'paid_fallback_grant':
    case 'config_propose_revision':
    case 'input_lease': return null;
    default: return 'unsupported_request';
  }
}

function duplicateDelta(deltas: JsonObject[]): boolean {
  const keys = deltas.map((d) => asText(d['code']!) + '/' + (d['server'] ?? d['route'] ?? ''));
  return !isDistinct(keys);
}

function deltaMismatch(card: JsonObject, body: JsonObject): boolean {
  const deltas = asArray(body['security_delta']!).map(asObject);
  if (duplicateDelta(deltas)) return true;
  if (card['kind'] === 'paid_fallback_grant') {
    const spend = deltas.find((delta) => delta['code'] === 'spend_cap');
    return spend?.['max_spend_microusd'] !== body['max_spend_microusd'];
  }
  const caps = asArray(asObject(card['scope']!)['capabilities']!);
  return caps.includes('cap:browser.chromium@1.0') !== deltas.some((d) => d['code'] === 'browser_capability');
}

function resumeMismatch(card: JsonObject, body: JsonObject): string | null {
  const eligible = fieldValues(body['runs']!, 'run_id');
  if (!isDistinct([...eligible, ...fieldValues(body['held_apart']!, 'run_id')])) return '/kind_body/held_apart';
  if (!sameValue(eligible, asObject(card['scope']!)['run_ids']!)) return '/scope/run_ids';
  return body['daemon_incarnation'] === asObject(card['pin']!)['revision'] ? null : '/kind_body/daemon_incarnation';
}

const resumeLimitsRule: Rule = (value, at) => {
  const names = fieldValues(value, 'code');
  return isDistinct(names) && requiredLimits.every((k) => names.includes(k)) ? null : fail(RULE.approval, at.path);
};

function disclosureMatches(disc: JsonObject, route: JsonValue): boolean {
  const sources = asArray(disc['sources']!);
  const routes = asArray(disc['allowed_routes']!);
  const uses = asArray(disc['permitted_uses']!);
  if (disc['mode'] === 'none') return sources.length + routes.length + uses.length === 0 && disc['max_bytes'] === 0;
  return [sources, routes, uses].every(ascending) && sources.length > 0 && routes.includes(route) &&
    uses.includes('replay') && disc['max_bytes'] !== 0;
}

function choicesMatch(body: JsonObject): boolean {
  const choices = asArray(body['choices']!).map(asObject);
  const labels = fieldValues(body['choices']!, 'choice');
  return isDistinct(labels) && labels.includes(body['healthy_choice']!) &&
    choices.every((c) => (c['choice'] === body['healthy_choice']) === (c['choice_class'] === 'none'));
}

function replayMismatch(body: JsonObject): string | null {
  const ids = asArray(asObject(body['authorized_sample_scope']!)['sample_ids']!);
  const disc = asObject(body['excerpt_disclosure']!);
  if (!ascending(ids) || body['max_replay_samples'] !== ids.length) return '/kind_body/authorized_sample_scope';
  if (!disclosureMatches(disc, body['approved_decisions_route']!)) return '/kind_body/excerpt_disclosure';
  if (body['max_calls'] !== ids.length * (disc['mode'] === 'none' ? 1 : 2)) return '/kind_body/max_calls';
  if ((body['route_kind'] === 'synthetic') !== (body['max_spend_microusd'] === 0)) return '/kind_body/max_spend_microusd';
  return choicesMatch(body) ? null : '/kind_body/choices';
}

function headMismatch(card: JsonObject, scope: JsonObject): string | null {
  const id = scope['card_id'] ?? scope['grant_id'] ?? scope['run_id'];
  if (id !== undefined && scope['controller_scope'] !== asText(card['kind']!) + ':' + asText(id)) return '/scope/controller_scope';
  for (const key of ['capabilities', 'allowed_models', 'run_ids']) {
    if (scope[key] !== undefined && !isDistinct(asArray(scope[key]))) return '/scope/' + key;
  }
  if (scope['capabilities'] !== undefined && asArray(scope['capabilities']).some((cap) =>
    asText(cap).startsWith('cap:browser') && cap !== 'cap:browser.chromium@1.0')) return '/scope/capabilities';
  return null;
}

function leaseInputMismatch(body: JsonObject): string | null {
  const inputs = asObject(body['inputs']!);
  for (const key of ['task_title', 'task_brief_md']) {
    const source = asObject(inputs[key]!)['source'];
    if (source !== undefined && source !== body['owner_role']) return '/kind_body/inputs/' + key + '/source';
  }
  return null;
}

function detailMismatch(card: JsonObject, body: JsonObject, scope: JsonObject): string | null {
  for (const [key, value] of Object.entries(scope)) {
    if (key === 'controller_scope' || key === 'run_ids' || key === 'capabilities' || key === 'model') continue;
    if (!sameValue(value, body[key]!)) return '/scope/' + key;
  }
  const target = body['target_addr'] ?? body['addr'];
  if (target !== undefined && target !== asObject(card['pin']!)['target']) return '/pin/target';
  const role = body['owner_role'] ?? body['proposer_role'];
  if (role !== undefined && card['requester_role'] !== role) return '/requester_role';
  if (card['kind'] === 'workflow_run_lease') return leaseInputMismatch(body);
  if (body['security_delta'] && deltaMismatch(card, body)) return '/kind_body/security_delta';
  if (card['kind'] === 'workflow_resume_batch') return resumeMismatch(card, body);
  if (card['kind'] === 'calibration_replay_grant') return replayMismatch(body);
  return null;
}

const approvalRule: Rule = (value, at) => {
  const card = asObject(value);
  const scope = asObject(card['scope']!);
  const mismatch = headMismatch(card, scope) ??
    (card['kind_body'] === undefined ? null : detailMismatch(card, asObject(card['kind_body']), scope));
  return mismatch === null ? null : fail(RULE.approval, at.path + mismatch);
};
const orderedRule: Rule = (value, at) => ascending(asArray(value)) ? null : fail(RULE.approval, at.path);

const COMMON = 'common.schema.json#/$defs/';
const COMMANDS = 'commands.schema.json#/$defs/';
const ENVELOPE = 'envelope.schema.json#/$defs/';
const QUERIES = 'queries.schema.json#/$defs/';

/** The addresses with a rule, and the rule. Every entry cites the walkthrough in its comment. */
export const RULE_TABLE: ReadonlyMap<string, Rule> = new Map<string, Rule>([
  [`${COMMON}Addr`, stringRule(RULE.addr, isAddr)], // 4.1 Addr; oc_address.py; host question 8
  [`${COMMON}HostUrl`, stringRule(RULE.hostUrl, isHostUrl)], // 4.1 HostUrl; host question 8; G15
  [`${COMMON}GitOid`, stringRule(RULE.gitOid, isGitOid)], // 2.2, 4.1 GitOid: length 40 or 64
  [`${COMMON}thread_id`, stringRule(RULE.threadId, isThreadId)], // 4.1; oc_address.py validate_thread_id
  [`${COMMON}ident_instance_name`, identRule('instance_name')], // 4.1 OperatorIdent; 2.5 semantic.operator_ident.<field>
  [`${COMMON}ident_repo_id`, identRule('repo_id')], // 4.1 OperatorIdent (repo_id and expected_repo_id)
  [`${COMMON}inbox_resolve_note`, noteRule], // 1.3 (line 210); open question 18
  [`${ENVELOPE}error`, errorRule], // 1.1 error row; 1.6 START_INPUTS_INVALID
  [`${COMMANDS}workflow_start_inputs`, startInputsRule], // 1.3 inputs table; 2.2 operator input; V16
  [`${COMMANDS}workflow_start_data`, invalidateKeyRule], // 1.3 (line 211); host question 8
  [`${QUERIES}inbox_get_decision/actions`, actionsRule], // 1.3 Actions, L11
  [`${QUERIES}inbox_get_advisory/actions`, actionsRule],
  [`${QUERIES}inbox_get_code_review_normal/actions`, actionsRule],
  [`${QUERIES}inbox_get_code_review_anomaly/actions`, actionsRule],
  [`${QUERIES}inbox_get_code_review_closed/actions`, actionsRule],
  [`${QUERIES}inbox_get_code_review_normal`, evidenceRule], // 1.3 Evidence; V2
  [`${QUERIES}data_workspace_tree/projects`, projectIdRule], // 2.4 ids unique; H19
  [`${QUERIES}data_workflow_definition/stages`, stageNodeRefRule], // 1.3 workflow.definition; stage node_ref unique
  // 1.3 Tier A. Every detail and preview has its own dispatch key.
  [`${QUERIES}approval_sandbox_launch_plan`, approvalRule],
  [`${QUERIES}approval_head_sandbox_launch_plan`, approvalRule],
  [`${QUERIES}approval_paid_fallback_grant`, approvalRule],
  [`${QUERIES}approval_head_paid_fallback_grant`, approvalRule],
  [`${QUERIES}approval_workflow_run_lease`, approvalRule],
  [`${QUERIES}approval_head_workflow_run_lease`, approvalRule],
  [`${QUERIES}approval_calibration_replay_grant`, approvalRule],
  [`${QUERIES}approval_head_calibration_replay_grant`, approvalRule],
  [`${QUERIES}approval_config_propose_revision`, approvalRule],
  [`${QUERIES}approval_head_config_propose_revision`, approvalRule],
  [`${QUERIES}approval_input_lease`, approvalRule],
  [`${QUERIES}approval_head_input_lease`, approvalRule],
  [`${QUERIES}approval_workflow_resume_batch`, approvalRule],
  [`${QUERIES}approval_head_workflow_resume_batch`, approvalRule],
  [`${QUERIES}target_worker`, stringRule(RULE.addr, isRemoteAtom)],
  [`${QUERIES}target_instance`, stringRule(RULE.addr, isInstanceAtom)],
  [`${QUERIES}workflow_subject_id`, stringRule(RULE.approval, (v) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(v))],
  [`${QUERIES}workflow_name`, stringRule(RULE.approval, (v) => /^(?:builtin|user)\/[a-z0-9][a-z0-9-]{0,63}$/.test(v))],
  [`${QUERIES}decisions_route`, stringRule(RULE.approval, (v) => /^decisions:[a-z0-9][a-z0-9._-]{0,63}$/.test(v))],
  [`${QUERIES}disclosure_route`, stringRule(RULE.approval, (v) => /^[a-z][a-z0-9_-]{1,31}:[a-z0-9][a-z0-9._-]{0,63}$/.test(v))],
  [`${QUERIES}replay_grant_id`, stringRule(RULE.approval, (v) => /^crg_[a-zA-Z0-9_-]{8,96}$/.test(v))],
  [`${QUERIES}replay_choice`, stringRule(RULE.approval, (v) => /^[a-z][a-z0-9_]{1,47}$/.test(v))],
  [`${QUERIES}resume_run/remaining_limits`, resumeLimitsRule],
  [`${QUERIES}resume_run/usage`, uniqueFieldRule('code', RULE.approval)],
  [`${QUERIES}held_run/exclusion_reasons`, orderedRule],
  [`${QUERIES}resume_run/allowed_orchestrator_signals`, orderedRule],
  [`${QUERIES}approval_workflow_run_lease/kind_body/allowed_orchestrator_signals`, orderedRule],
  [`${QUERIES}resume_run/reachable_effects`, sortedEffectsRule], // 5 (prdn-resume-reachable-effects)
  [`${QUERIES}approval_workflow_run_lease/kind_body/reachable_effects`, sortedEffectsRule] // 1.3 lease card; 3.4 (a)
]);

/**
 * The strings whose `x-oc-max-bytes` is measured by their own rule instead: the two operator text fields (`too_long`, after
 * `forbidden_char` and `blank`) and the resolve `note` (sanitised bytes).
 */
export const OWN_BYTE_RULE: ReadonlySet<string> = new Set([`${COMMON}start_task_title`, `${COMMON}start_task_brief`, `${COMMON}inbox_resolve_note`]);

// ---- the schema walk ------------------------------------------------------------------------------------------------------------

type SchemaNode = { readonly [keyword: string]: unknown };
/** A schema file by the name a `$ref` uses, holding its `$defs`. */
export type SchemaFiles = Readonly<Record<string, SchemaNode>>;

export const SCHEMA_FILES: SchemaFiles = {
  'commands.schema.json': commandsSchema as unknown as SchemaNode,
  'common.schema.json': commonSchema as unknown as SchemaNode,
  'envelope.schema.json': envelopeSchema as unknown as SchemaNode,
  'events.schema.json': eventsSchema as unknown as SchemaNode,
  'queries.schema.json': queriesSchema as unknown as SchemaNode,
  'surface.schema.json': surfaceSchema as unknown as SchemaNode
};

const isRecord = (value: unknown): value is { readonly [key: string]: unknown } => typeof value === 'object' && value !== null && !Array.isArray(value);
const recordOf = (node: SchemaNode, keyword: string): SchemaNode => {
  const value = node[keyword];
  return isRecord(value) ? value : {};
};
const listOf = (node: SchemaNode, keyword: string): readonly unknown[] => {
  const value = node[keyword];
  return Array.isArray(value) ? value : [];
};
/** The JSON type of a value, as the `type` keyword names it (a number with no fraction is an `integer`). */
function jsonKind(value: JsonValue): string {
  if (value === null) {
    return 'null';
  }
  if (Array.isArray(value)) {
    return 'array';
  }
  return typeof value === 'number' && Number.isInteger(value) ? 'integer' : typeof value;
}

/** True when a leaf holds its `const` and is one of its `enum`: a scalar is compared as it is, anything else is not equal to a scalar. */
function holdsLeaf(node: SchemaNode, value: JsonValue): boolean {
  if (Object.hasOwn(node, 'const') && node['const'] !== value) {
    return false;
  }
  const allowed = node['enum'];
  return !Array.isArray(allowed) || allowed.includes(value);
}

/**
 * True when this walk knows what to do with `value` at `node`: the node's `type` names the value's JSON type, or the node has no `type`
 * and is a leaf (`const` or `enum`) that holds a scalar; and the value is the node's `const` and one of its `enum`. Anything else is a
 * node that the walk does not follow, or a value outside it, and so a value it could not check.
 */
function accepts(node: SchemaNode, value: JsonValue): boolean {
  const kind = jsonKind(value);
  const declared = node['type'];
  if (declared === undefined) {
    return kind !== 'object' && kind !== 'array' && (Object.hasOwn(node, 'const') || Object.hasOwn(node, 'enum')) && holdsLeaf(node, value);
  }
  const kinds: readonly unknown[] = Array.isArray(declared) ? declared : [declared];
  return (kinds.includes(kind) || (kind === 'integer' && kinds.includes('number'))) && holdsLeaf(node, value);
}

const DEF_REF = /^(.*)#\/\$defs\/(\w+)$/;

interface Resolved {
  readonly file: string;
  readonly node: SchemaNode;
  /** `<file>#/$defs/<name>`, the address of the def. */
  readonly key: string;
}

/** Walks a frame against the schema files and reports the first violation of the rule table. Build one per schema set. */
export class SemanticChecker {
  readonly #files: SchemaFiles;
  readonly #rules: ReadonlyMap<string, Rule>;
  readonly #ownBytes: ReadonlySet<string>;
  readonly #resolved = new Map<string, Resolved>();
  #op: string | undefined;
  /** True during the first pass, which checks the shape only: no rule runs and no byte cap is measured. */
  #shapeOnly = false;

  constructor(files: SchemaFiles, rules: ReadonlyMap<string, Rule> = RULE_TABLE, ownBytes: ReadonlySet<string> = OWN_BYTE_RULE) {
    this.#files = files;
    this.#rules = rules;
    this.#ownBytes = ownBytes;
  }

  /**
   * `ref` is a dispatch value of `index.json`, for example `queries.schema.json#/$defs/res_inbox_get`. `op` is the op of the request that a
   * reply answers. It is required for an error reply (`errorRule` throws `SemanticSchemaError` without it) and ignored elsewhere.
   */
  check(ref: string, frame: JsonValue, op?: string): SemanticResult {
    const root = this.resolve('', ref);
    this.#op = op;
    this.#shapeOnly = true;
    const shape = this.visit(root.file, root.node, frame, '', root.key, null);
    this.#shapeOnly = false;
    const found = shape ?? this.visit(root.file, root.node, frame, '', root.key, null);
    return found === null ? { ok: true } : { ok: false, ...found };
  }

  /** Follows `ref` (a file name and `#/$defs/<name>`, or `#/$defs/<name>` within `from`) to its def. */
  resolve(from: string, ref: string): Resolved {
    const cacheKey = `${from}|${ref}`;
    const cached = this.#resolved.get(cacheKey);
    if (cached !== undefined) {
      return cached;
    }
    const parts = DEF_REF.exec(ref);
    if (parts === null) {
      throw new SemanticSchemaError(`unsupported $ref ${JSON.stringify(ref)}`);
    }
    const file = parts[1] === '' ? from : (parts[1] as string);
    const node = recordOf(recordOf(this.#files, file), '$defs')[parts[2] as string];
    if (!isRecord(node)) {
      throw new SemanticSchemaError(`no def at ${JSON.stringify(ref)} from ${JSON.stringify(from)}`);
    }
    const resolved = { file, node, key: `${file}#/$defs/${parts[2]}` };
    this.#resolved.set(cacheKey, resolved);
    return resolved;
  }

  /** Runs the rule registered at `address`, then descends. */
  private visit(file: string, node: SchemaNode, value: JsonValue, path: string, address: string, prop: string | null): Violation | null {
    const rule = this.#shapeOnly ? undefined : this.#rules.get(address);
    return (rule === undefined ? null : rule(value, { path, prop, op: this.#op })) ?? this.descend(file, node, value, path, address, prop);
  }

  private descend(file: string, node: SchemaNode, value: JsonValue, path: string, address: string, prop: string | null): Violation | null {
    const ref = node['$ref'];
    if (typeof ref === 'string') {
      const target = this.resolve(file, ref);
      return this.visit(target.file, target.node, value, path, target.key, prop);
    }
    const branches = node['oneOf'];
    if (Array.isArray(branches)) {
      const branch = branches.find((candidate) => this.fits(file, candidate as SchemaNode, value));
      return branch === undefined ? unchecked(path) : this.descend(file, branch as SchemaNode, value, path, address, prop);
    }
    if (!accepts(node, value)) {
      return unchecked(path);
    }
    if (typeof value === 'string') {
      return this.checkString(node, value, path, address);
    }
    if (Array.isArray(value)) {
      return this.descendArray(file, node, value, path, address);
    }
    return value === null || typeof value !== 'object' ? null : this.descendObject(file, node, value, path, address);
  }

  /** A string: `x-oc-max-bytes`, unless the address measures its own bytes. */
  private checkString(node: SchemaNode, value: string, path: string, address: string): Violation | null {
    const limit = node['x-oc-max-bytes'];
    return !this.#shapeOnly && typeof limit === 'number' && !this.#ownBytes.has(address) && utf8ByteLength(value) > limit ? fail(RULE.maxBytes, path) : null;
  }

  private descendArray(file: string, node: SchemaNode, value: JsonValue[], path: string, address: string): Violation | null {
    const items = node['items'];
    if (!isRecord(items)) {
      return unchecked(path);
    }
    for (const [index, element] of value.entries()) {
      const found = this.visit(file, items, element, `${path}/${index}`, `${address}/*`, null);
      if (found !== null) {
        return found;
      }
    }
    return null;
  }

  private descendObject(file: string, node: SchemaNode, value: JsonObject, path: string, address: string): Violation | null {
    const properties = recordOf(node, 'properties');
    const stranger = Object.keys(value).find((name) => !Object.hasOwn(properties, name));
    if (stranger !== undefined) {
      return unchecked(`${path}/${stranger}`);
    }
    const missing = listOf(node, 'required').find((name) => !Object.hasOwn(value, name as string));
    if (missing !== undefined) {
      return unchecked(`${path}/${missing as string}`);
    }
    for (const [name, child] of Object.entries(properties)) {
      if (Object.hasOwn(value, name)) {
        const found = this.visit(file, child as SchemaNode, value[name]!, `${path}/${name}`, `${address}/${name}`, name);
        if (found !== null) {
          return found;
        }
      }
    }
    return null;
  }

  /**
   * True when `value` fits a branch of a tagged `oneOf`: an object that has every `required` property, no property the branch lacks, and
   * every `const` the branch states for a property it holds. Exactly one branch of a schema-valid instance fits. A branch that is itself
   * a `oneOf` fits when one of its own branches does.
   */
  private fits(file: string, branch: SchemaNode, value: JsonValue): boolean {
    const target = typeof branch['$ref'] === 'string' ? this.resolve(file, branch['$ref']) : { file, node: branch };
    const alternatives = target.node['oneOf'];
    if (Array.isArray(alternatives)) {
      return alternatives.some((sub) => this.fits(target.file, sub as SchemaNode, value));
    }
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      return false;
    }
    const properties = recordOf(target.node, 'properties');
    return (
      listOf(target.node, 'required').every((name) => Object.hasOwn(value, name as string)) &&
      Object.keys(value).every((name) => Object.hasOwn(properties, name)) &&
      Object.entries(properties).every(([name, sub]) => {
        const tag = typeof (sub as SchemaNode)['$ref'] === 'string' ? this.resolve(target.file, (sub as SchemaNode)['$ref'] as string).node : (sub as SchemaNode);
        return !Object.hasOwn(value, name) || !Object.hasOwn(tag, 'const') || tag['const'] === value[name];
      })
    );
  }
}

/** The semantic layer over the committed schema files: the walk, with the rules of this module. Used by `checkSemanticAfterSchema`. */
export const SEMANTIC = new SemanticChecker(SCHEMA_FILES);

/**
 * The shape check and the rules, for a caller that has run the schema step on this frame and this `ref` itself; NOT the whole validation.
 * It does not call a frame `ok` that it could not follow (the shape pass of the header), but it does not check the bounds of the schema
 * (`minimum`, `maxLength`, `pattern` and the rest). Take `validateFrame` unless the schema step is yours to run.
 */
export const checkSemanticAfterSchema = (ref: string, frame: JsonValue, op?: string): SemanticResult => SEMANTIC.check(ref, frame, op);

/** The schema step: true when `frame` is valid against the def at `ref` (an `index.json` dispatch value), in the caller's validator. */
export type SchemaStep = (ref: string, frame: JsonValue) => boolean;

/**
 * THE ENTRY POINT of validation after the parse (2.4): the schema step, then the semantic rules, in that order, and the first failure
 * wins. `ref` is the `index.json` dispatch value of the frame's message; `op` is the op of the request that an error reply answers (a
 * reply carries none) and is required for an error reply; `schema` is the caller's validator (the generated Ajv validators, in the
 * product). A schema failure is `{ok: false, rule: 'schema', path: '', code: 'FRAME_INVALID'}`; a semantic failure is the violation of
 * `checkSemanticAfterSchema`. A schema step that says yes to everything still cannot make a frame of the wrong shape `ok`: the shape
 * pass answers `semantic.unchecked`.
 */
export function validateFrame(frame: JsonValue, ref: string, op: string | undefined, schema: SchemaStep): SemanticResult {
  return schema(ref, frame) ? checkSemanticAfterSchema(ref, frame, op) : { ok: false, rule: 'schema', path: '', code: 'FRAME_INVALID' };
}
