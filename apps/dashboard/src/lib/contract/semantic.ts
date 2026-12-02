// The semantic-rule layer of the oc.dashboard@1 contract (walkthrough 2.4, 2.5, 1.3, 4.1; host question 8).
//
// Validation is a pure function of (frame bytes, contract): parse profile, envelope, dispatch, payload schema, then these rules.
// This module is the last step. It runs on a frame that already passed the schema, never reads a session, a database or the clock,
// and decides nothing about authority. A frame that is not schema-valid has no defined result here.
//
// Where a rule applies. The rules are keyed by schema address, so no rule can miss a position that the schema holds:
//   - the address of a def is `<file>#/$defs/<name>`;
//   - the address of a property is its parent's address plus `/<name>`, and of an array element the array's address plus `/*`,
//     counted from the nearest enclosing def (a `$ref` starts a new address).
// `checkSemantic` walks the frame against the committed schema files, in schema property order (so the first violation is the same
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
  sortedEffects: 'semantic.sorted.reachable_effects',
  invalidateKey: 'semantic.invalidates.key'
} as const;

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

// ---- character classes ----------------------------------------------------------------------------------------------------

const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;
const isLower = (c: number): boolean => c >= 0x61 && c <= 0x7a;
const isUpper = (c: number): boolean => c >= 0x41 && c <= 0x5a;
const isAlnum = (c: number): boolean => isDigit(c) || isLower(c);
const isHexLower = (c: number): boolean => isDigit(c) || (c >= 0x61 && c <= 0x66);
const HYPHEN = 0x2d;

/** True when every UTF-16 unit of `text` from `from` satisfies `member`. A non-ASCII unit is never a member. */
function allUnits(text: string, from: number, member: (unit: number) => boolean): boolean {
  for (let index = from; index < text.length; index += 1) {
    if (!member(text.charCodeAt(index))) {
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
  const last = text.charCodeAt(text.length - 1);
  return isAlnum(text.charCodeAt(0)) && isAlnum(last) && allUnits(text, 1, (c) => isAlnum(c) || c === HYPHEN);
}

// ---- Addr (4.1, 2.2; oc_address.py `parse_canonical_addr`) -------------------------------------------------------------------

const RESERVED_INSTANCE_NAMES: ReadonlySet<string> = new Set(['agent', 'chromium', 'chrome', 'postgres', 'pg', 'dind', 'home']);
const RESERVED_WORKER_NAMES: ReadonlySet<string> = new Set(['local', 'peer']);

const isInstanceAtom = (text: string): boolean => isLabel(text, 24) && !RESERVED_INSTANCE_NAMES.has(text);
const isRemoteAtom = (text: string): boolean => isLabel(text, 32) && !RESERVED_WORKER_NAMES.has(text);

/**
 * A canonical address: `NAME`, `REMOTE / NAME` (one space, slash, space) or `@PEER`, each atom ASCII lower case with digits and inner
 * hyphens, at most 24 (instance, peer) or 32 (remote) characters, and no reserved name. The grammar is the ASCII subset of
 * `oc_address.py`, so the control, surrogate and bidi `reject` list cannot match and needs no second pass (4.1 `Addr`; host question 8).
 */
export function isAddr(text: string): boolean {
  if (text.startsWith('@')) {
    return isInstanceAtom(text.slice(1));
  }
  const parts = text.split(' / ');
  if (parts.length === 1) {
    return isInstanceAtom(text);
  }
  return parts.length === 2 && isRemoteAtom(parts[0]!) && isInstanceAtom(parts[1]!);
}

/** A wire `thread_id`: 1 to 32 lower-case label characters, first and last not a hyphen (oc_address.py `validate_thread_id`, 4.1). */
export const isThreadId = (text: string): boolean => isLabel(text, 32);

// ---- GitOid and OperatorIdent (4.1, 2.2, 1.3) ------------------------------------------------------------------------------

/** A git object id: 40 or 64 lower-case hex digits. The schema class is `{40,64}`; the length 40 or 64 is this rule (2.2, 4.1). */
export function isGitOid(text: string): boolean {
  return (text.length === 40 || text.length === 64) && allUnits(text, 0, isHexLower);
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
    isAlnum(text.charCodeAt(0)) &&
    allUnits(text, 1, (c) => isAlnum(c) || c === HYPHEN || (dotted && (c === 0x2e || c === 0x5f)))
  );
}

// ---- HostUrl (4.1; host question 8) -----------------------------------------------------------------------------------------

/** Provisional (not named by the walkthrough): the schemes an endpoint URL may use. `javascript:` and every other scheme fail (G15). */
const URL_SCHEMES: ReadonlySet<string> = new Set(['https', 'http']);
/** The port that a canonical URL leaves out. */
const DEFAULT_PORT: Readonly<Record<string, string>> = { https: '443', http: '80' };
const UNRESERVED_EXTRA = new Set<number>([...'-._~'].map((c) => c.charCodeAt(0)));
const SUB_DELIMS = new Set<number>([...`!$&'()*+,;=:@/`].map((c) => c.charCodeAt(0)));
const PUNYCODE_BASE = 36;
const PUNYCODE_LIMIT = 0x1_0000_0000;

function punycodeDigit(unit: number): number {
  if (isLower(unit)) {
    return unit - 0x61;
  }
  return isDigit(unit) ? unit - 0x30 + 26 : -1;
}

function punycodeAdapt(delta: number, count: number, first: boolean): number {
  let value = first ? Math.floor(delta / 700) : delta >> 1;
  value += Math.floor(value / count);
  let k = 0;
  while (value > 455) {
    value = Math.floor(value / 35);
    k += PUNYCODE_BASE;
  }
  return k + Math.floor((36 * value) / (value + 38));
}

/**
 * RFC 3492 decoding of the part of an A-label after `xn--`, as code points, or null when it is not valid Punycode. `text` is lower-case
 * ASCII `[a-z0-9-]` already. Every intermediate value stays under 2^32 times 36, so double arithmetic is exact. A leading hyphen is an
 * error here, as in the RFC (Python's codec reads it as an empty basic part).
 */
export function decodePunycode(text: string): number[] | null {
  const delimiter = text.lastIndexOf('-');
  const output: number[] = [];
  for (let index = 0; index < delimiter; index += 1) {
    output.push(text.charCodeAt(index));
  }
  let n = 128;
  let i = 0;
  let bias = 72;
  let position = delimiter > 0 ? delimiter + 1 : 0;
  while (position < text.length) {
    const before = i;
    let weight = 1;
    for (let k = PUNYCODE_BASE; ; k += PUNYCODE_BASE) {
      const digit = position < text.length ? punycodeDigit(text.charCodeAt(position)) : -1;
      position += 1;
      if (digit < 0) {
        return null;
      }
      i += digit * weight;
      const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < threshold) {
        break;
      }
      weight *= PUNYCODE_BASE - threshold;
      // Once the threshold is 26 only a digit of 26 or more goes on, so `i` passes the limit well before `weight` could.
      if (i > PUNYCODE_LIMIT) {
        return null;
      }
    }
    const length = output.length + 1;
    bias = punycodeAdapt(i - before, length, before === 0);
    n += Math.floor(i / length);
    i %= length;
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) {
      return null;
    }
    output.splice(i, 0, n);
    i += 1;
  }
  return output;
}

function punycodeChar(digit: number): string {
  return String.fromCharCode(digit < 26 ? 0x61 + digit : 0x30 + digit - 26);
}

/** RFC 3492 encoding of code points, the inverse of `decodePunycode`, without the `xn--` prefix. */
export function encodePunycode(codePoints: readonly number[]): string {
  const basic = codePoints.filter((codePoint) => codePoint < 0x80);
  let output = String.fromCharCode(...basic) + (basic.length > 0 ? '-' : '');
  let n = 128;
  let delta = 0;
  let bias = 72;
  let handled = basic.length;
  while (handled < codePoints.length) {
    const next = Math.min(...codePoints.filter((codePoint) => codePoint >= n));
    delta += (next - n) * (handled + 1);
    n = next;
    for (const codePoint of codePoints) {
      if (codePoint < n) {
        delta += 1;
      } else if (codePoint === n) {
        let q = delta;
        for (let k = PUNYCODE_BASE; ; k += PUNYCODE_BASE) {
          const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
          if (q < threshold) {
            break;
          }
          output += punycodeChar(threshold + ((q - threshold) % (PUNYCODE_BASE - threshold)));
          q = Math.floor((q - threshold) / (PUNYCODE_BASE - threshold));
        }
        output += punycodeChar(q);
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
 * A code point that is unassigned in this version is in no table of admitted categories, so it is refused.
 */
export const UNICODE_VERSION = '17.0';

/**
 * A flat ascending list of inclusive ranges: pairs [from, to, ...] for `admitted`, `mark` and `nfc_not_yes`, and triples
 * [from, to, class, ...] for `ccc`.
 */
type RangeTable = readonly number[];
interface LabelTables {
  readonly admitted: RangeTable;
  readonly mark: RangeTable;
  readonly nfc_not_yes: RangeTable;
  readonly ccc: RangeTable;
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

/** Throws if a table of the file is malformed (checked once, when the module loads). */
export function assertLabelTables(tables: LabelTables): LabelTables {
  for (const [name, stride] of [['admitted', 2], ['mark', 2], ['nfc_not_yes', 2], ['ccc', 3]] as const) {
    const problem = tableProblem(tables[name], stride);
    if (problem !== null) {
      throw new SemanticSchemaError(`unicode17-label-tables.json ${name}: ${problem}`);
    }
  }
  return tables;
}

export const LABEL_TABLES: LabelTables = assertLabelTables(labelTables as unknown as LabelTables);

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
 * A decoded code point that an A-label may not hold, whatever its category: a member of the `unicode-policy.json` `sanitise` set, a
 * default-ignorable code point, or U+0640 (ARABIC TATWEEL, a letter-modifier that IDNA2008 disallows).
 */
function isRefusedInALabel(codePoint: number): boolean {
  return isSanitiseMember(codePoint) || codePoint === 0x640 || DEFAULT_IGNORABLE.some(([from, to]) => codePoint >= from && codePoint <= to);
}

/**
 * The decoded form of an `xn--` label is admitted when it has a non-ASCII code point; each code point is `-` or in the `admitted` table
 * (general category Ll, Lm, Lo, Nd, Mn or Mc, so no control, format (Cf, which holds the bidi controls and the joiners), surrogate,
 * unassigned, space, symbol, punctuation, upper-case or other-number character) and no `isRefusedInALabel` names it; it has no hyphen at
 * either end, no combining mark first, and passes `isNfcQuickYes` (no code point of the `nfc_not_yes` table, and no nonzero combining
 * class below the one before it, so it is in NFC; this is stricter than NFC for a label that holds a combining mark that could compose
 * with the code point before it, and exact for composed text in canonical order); and encoding it
 * again gives the label (the canonical, shortest Punycode). This is a subset of IDNA2008 PVALID and no implementation of it: the
 * contextual rules (CONTEXTJ, CONTEXTO), the bidi rule and the script rules are not applied.
 */
function isAdmittedALabel(rest: string): boolean {
  const decoded = decodePunycode(rest);
  if (decoded === null || !decoded.some((codePoint) => codePoint >= 0x80) || decoded.some(isRefusedInALabel)) {
    return false;
  }
  return (
    decoded.every((codePoint) => codePoint === HYPHEN || inRangeTable(LABEL_TABLES.admitted, codePoint)) &&
    isNfcQuickYes(decoded) &&
    decoded[0] !== HYPHEN &&
    decoded.at(-1) !== HYPHEN &&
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
const NUMERIC_LABEL = /^(?:[0-9]+|0x[0-9a-f]*)$/;
const DOTTED_QUAD = /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/;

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
  return text.length >= 1 && text.length <= 5 && text.charCodeAt(0) !== 0x30 && allUnits(text, 0, isDigit) && Number(text) <= 65535;
}

/**
 * Path and query characters: unreserved, sub-delims, `:`, `@`, `/` (and `?` in the query), and `%` followed by two upper-case hex digits.
 * An escape is canonical only if it is needed: `%41` for an unreserved character is not, and an escaped control character (`%00`, `%0D`,
 * `%0A`, any of `%00` to `%1F` and `%7F`) is refused, so no host can smuggle a line break or a NUL into the shown bytes (fail closed).
 */
function isEncodedPart(text: string, allowQuestion: boolean): boolean {
  const hexUpper = (c: number): boolean => isDigit(c) || (c >= 0x41 && c <= 0x46);
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit === 0x25) {
      if (!(hexUpper(text.charCodeAt(index + 1)) && hexUpper(text.charCodeAt(index + 2)))) {
        return false;
      }
      const decoded = Number.parseInt(text.slice(index + 1, index + 3), 16);
      if (decoded < 0x20 || decoded === 0x7f || isAlnum(decoded) || isUpper(decoded) || UNRESERVED_EXTRA.has(decoded)) {
        return false;
      }
      index += 2;
    } else if (!(isAlnum(unit) || isUpper(unit) || UNRESERVED_EXTRA.has(unit) || SUB_DELIMS.has(unit) || (allowQuestion && unit === 0x3f))) {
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
  if (text.length < 1 || text.length > 2048 || !allUnits(text, 0, (c) => c >= 0x21 && c <= 0x7e)) {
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
  return text.length === 40 && allUnits(text, 0, isHexLower);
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
 * `field` and `reason` are present if and only if `code` is `START_INPUTS_INVALID` (1.1 `error` row, 1.6), the pair is one that the
 * field can give, and it answers `command.workflow.start`. A reply carries no op of its own, so the caller must name the op of the request
 * that it answers; without it the rule cannot tell a form refusal from a host fault, and the check refuses to run (never to pass).
 */
const errorRule: Rule = (value, at) => {
  if (at.op === undefined) {
    throw new SemanticSchemaError('an error reply is checked with the op of the request that it answers: pass `op`');
  }
  const error = asObject(value);
  const hasField = Object.hasOwn(error, 'field');
  const hasReason = Object.hasOwn(error, 'reason');
  if (error['code'] === 'START_INPUTS_INVALID') {
    if (!(hasField && hasReason)) {
      return fail(RULE.errorFields, at.path);
    }
    if (!REASONS_OF_FIELD[error['field'] as StartField].includes(error['reason'] as StartReason)) {
      return fail(RULE.errorFields, `${at.path}/reason`);
    }
    return at.op === START_OP ? null : fail(RULE.errorOp, `${at.path}/code`);
  }
  if (hasField) {
    return fail(RULE.errorFields, `${at.path}/field`);
  }
  return hasReason ? fail(RULE.errorFields, `${at.path}/reason`) : null;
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

/** Ids are unique where a section says so: a project `id` in `workspace.tree` (H19, fixtures.md). The second use is the one reported. */
const projectIdRule: Rule = (value, at) => {
  const seen = new Set<JsonValue>();
  for (const [index, project] of asArray(value).entries()) {
    const id = asObject(project)['id']!;
    if (seen.has(id)) {
      return fail(RULE.uniqueProjectId, `${at.path}/${index}/id`);
    }
    seen.add(id);
  }
  return null;
};

/** `reachable_effects[]` is sorted (by code unit) and without a repeat (1.3 lease card; 5, `prdn-resume-reachable-effects`). */
const sortedEffectsRule: Rule = (value, at) => {
  const effects = asArray(value) as string[];
  return effects.every((effect, index) => index === 0 || effects[index - 1]! < effect) ? null : fail(RULE.sortedEffects, at.path);
};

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
const DEF_REF = /^(.*)#\/\$defs\/([A-Za-z0-9_]+)$/;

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
    const found = this.visit(root.file, root.node, frame, '', root.key, null);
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
    const rule = this.#rules.get(address);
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
      return branch === undefined ? null : this.descend(file, branch as SchemaNode, value, path, address, prop);
    }
    if (typeof value === 'string') {
      const limit = node['x-oc-max-bytes'];
      return typeof limit === 'number' && !this.#ownBytes.has(address) && utf8ByteLength(value) > limit ? fail(RULE.maxBytes, path) : null;
    }
    if (Array.isArray(value)) {
      const items = recordOf(node, 'items');
      for (const [index, element] of value.entries()) {
        const found = this.visit(file, items, element, `${path}/${index}`, `${address}/*`, null);
        if (found !== null) {
          return found;
        }
      }
      return null;
    }
    if (value === null || typeof value !== 'object') {
      return null;
    }
    for (const [name, child] of Object.entries(recordOf(node, 'properties'))) {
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

/** The semantic layer over the committed schema files. `ref` is an `index.json` dispatch value; `frame` has passed the schema. */
export const SEMANTIC = new SemanticChecker(SCHEMA_FILES);
export const checkSemantic = (ref: string, frame: JsonValue, op?: string): SemanticResult => SEMANTIC.check(ref, frame, op);
