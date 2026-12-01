// Unicode policy for the oc.dashboard@1 contract (walkthrough 2.2, 3.5, 4.1; DP-25, DP-32, DP-55).
//
// Pure functions over `schema/unicode-policy.json`, the one file that the TypeScript, Python and Rust
// tables are all generated from. This module reads the policy at import time and builds its tables
// from it, so there is no second list in code. It holds no clock and does no I/O.
//
// Three consumers use it:
//   - `sanitise`: Authored text is sanitised at intake and again at render, never rejected for its
//     characters (DP-32). Each code point of the `sanitise` set becomes U+FFFD, one for one.
//   - `checkOperatorInput`: OperatorInput text (the `workflow.start` inputs) is rejected, never
//     sanitised, so that the bytes typed are the bytes validated, hashed, compared and shown (DP-55).
//   - `isBlank`, `codePointLength`, `utf8ByteLength`: the helpers the validators need.

import policyJson from './schema/unicode-policy.json';

/** Thrown at load when `unicode-policy.json` is malformed. A host must refuse to start on it. */
export class PolicyError extends Error {
  constructor(message: string) {
    super(`unicode-policy.json: ${message}`);
    this.name = 'PolicyError';
  }
}

/** An inclusive range of code points. */
export interface CodePointRange {
  readonly name: string;
  readonly from: number;
  readonly to: number;
}

/**
 * `single_line` is every field that holds one line (the default for `Authored`): LF, CR and TAB are
 * replaced like any other C0 character. `multi_line` is `task_brief_md`, `summary_md` and the other
 * markdown positions: LF and TAB stay, and CRLF becomes LF before anything else is applied.
 */
export type LineModeName = 'single_line' | 'multi_line';

export interface LineMode {
  readonly keep: ReadonlySet<number>;
  readonly crlfToLf: boolean;
}

export interface UnicodePolicy {
  readonly version: 1;
  readonly replacement: number;
  readonly sanitise: readonly CodePointRange[];
  /**
   * A copy of the host-identifier `reject` list. The authoritative constant stays in `oc_address.py`
   * (DP-25) and a contract test compares the two; nothing in this module applies the copy.
   */
  readonly reject: readonly CodePointRange[];
  readonly lineModes: Readonly<Record<LineModeName, LineMode>>;
  readonly joiners: readonly CodePointRange[];
  readonly blank: readonly CodePointRange[];
}

const MAX_CODE_POINT = 0x10ffff;
const CR = 0x0d;
const LF = 0x0a;

/** UTF-16 units that a code point takes in a JavaScript string. */
function width(codePoint: number): number {
  return codePoint > 0xffff ? 2 : 1;
}

function fail(message: string): never {
  throw new PolicyError(message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Orders strings by UTF-16 code unit, which is what `sort()` does with no comparator. */
function compareText(a: string, b: string): number {
  return Number(a > b) - Number(a < b);
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[], where: string): void {
  const actual = Object.keys(value).sort(compareText);
  const expected = [...keys].sort(compareText);
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail(`${where} must have exactly the keys ${expected.join(', ')}`);
  }
}

const CODE_POINT_TOKEN = /^U\+[0-9A-F]{4,6}$/;
const RANGE_NAME = /^[a-z][a-z0-9_]*$/;

function parseCodePoint(value: unknown, where: string): number {
  if (typeof value !== 'string' || !CODE_POINT_TOKEN.test(value)) {
    return fail(`${where} must be a code point written U+XXXX in upper-case hex`);
  }
  const codePoint = Number.parseInt(value.slice(2), 16);
  if (codePoint > MAX_CODE_POINT) {
    return fail(`${where} is above U+10FFFF`);
  }
  return codePoint;
}

function parseRanges(value: unknown, where: string): CodePointRange[] {
  if (!Array.isArray(value) || value.length === 0) {
    return fail(`${where} must be a non-empty array`);
  }
  const ranges: CodePointRange[] = [];
  for (const [index, entry] of value.entries()) {
    const at = `${where}[${index}]`;
    if (!isRecord(entry)) {
      return fail(`${at} must be an object`);
    }
    exactKeys(entry, ['name', 'from', 'to'], at);
    const name = entry['name'];
    if (typeof name !== 'string' || !RANGE_NAME.test(name)) {
      return fail(`${at}.name must be a lower snake_case name`);
    }
    const from = parseCodePoint(entry['from'], `${at}.from`);
    const to = parseCodePoint(entry['to'], `${at}.to`);
    if (to < from) {
      return fail(`${at} ends before it starts`);
    }
    const previous = ranges.at(-1);
    if (previous !== undefined && from <= previous.to) {
      return fail(`${at} must start after the previous range ends (ascending, no overlap)`);
    }
    ranges.push({ name, from, to });
  }
  return ranges;
}

function inRanges(ranges: readonly CodePointRange[], codePoint: number): boolean {
  let low = 0;
  let high = ranges.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const range = ranges[middle]!;
    if (codePoint < range.from) {
      high = middle - 1;
    } else if (codePoint > range.to) {
      low = middle + 1;
    } else {
      return true;
    }
  }
  return false;
}

function parseLineMode(
  value: unknown,
  where: string,
  sanitise: readonly CodePointRange[]
): LineMode {
  if (!isRecord(value)) {
    return fail(`${where} must be an object`);
  }
  exactKeys(value, ['keep', 'crlf_to_lf'], where);
  const rawKeep = value['keep'];
  if (!Array.isArray(rawKeep)) {
    return fail(`${where}.keep must be an array`);
  }
  const keep = new Set<number>();
  for (const [index, token] of rawKeep.entries()) {
    const codePoint = parseCodePoint(token, `${where}.keep[${index}]`);
    if (!inRanges(sanitise, codePoint)) {
      return fail(`${where}.keep[${index}] is not in the sanitise set, so keeping it means nothing`);
    }
    keep.add(codePoint);
  }
  const crlfToLf = value['crlf_to_lf'];
  if (typeof crlfToLf !== 'boolean') {
    return fail(`${where}.crlf_to_lf must be a boolean`);
  }
  if (crlfToLf && !keep.has(LF)) {
    return fail(`${where} collapses CRLF to LF but does not keep LF`);
  }
  return { keep, crlfToLf };
}

/** Validate a parsed `unicode-policy.json` and build its lookup tables. Throws `PolicyError`. */
export function compilePolicy(raw: unknown): UnicodePolicy {
  if (!isRecord(raw)) {
    return fail('the policy must be an object');
  }
  exactKeys(raw, ['description', 'version', 'replacement', 'sanitise', 'reject', 'line_modes', 'joiners', 'blank'], 'the policy');
  if (typeof raw['description'] !== 'string') {
    return fail('description must be a string');
  }
  if (raw['version'] !== 1) {
    return fail('version must be 1');
  }
  const replacement = parseCodePoint(raw['replacement'], 'replacement');
  const sanitise = parseRanges(raw['sanitise'], 'sanitise');
  if (inRanges(sanitise, replacement)) {
    return fail('the replacement is in the sanitise set, so sanitising would not be idempotent');
  }
  const reject = parseRanges(raw['reject'], 'reject');
  const rawModes = raw['line_modes'];
  if (!isRecord(rawModes)) {
    return fail('line_modes must be an object');
  }
  exactKeys(rawModes, ['multi_line', 'single_line'], 'line_modes');
  const lineModes = {
    multi_line: parseLineMode(rawModes['multi_line'], 'line_modes.multi_line', sanitise),
    single_line: parseLineMode(rawModes['single_line'], 'line_modes.single_line', sanitise)
  };
  const joiners = parseRanges(raw['joiners'], 'joiners');
  for (const joiner of joiners) {
    if (sanitise.some((range) => range.from <= joiner.to && range.to >= joiner.from)) {
      return fail(`joiner range ${joiner.name} overlaps the sanitise set`);
    }
  }
  const blank = parseRanges(raw['blank'], 'blank');
  return { version: 1, replacement, sanitise, reject, lineModes, joiners, blank };
}

/** The compiled policy, built once from `schema/unicode-policy.json`. */
export const POLICY: UnicodePolicy = compilePolicy(policyJson);

/** U+FFFD as a string: what every replaced code point becomes. */
export const REPLACEMENT: string = String.fromCodePoint(POLICY.replacement);

/** True when the code point is in the `sanitise` set. A lone surrogate is a code point here. */
export function isSanitiseMember(codePoint: number): boolean {
  return inRanges(POLICY.sanitise, codePoint);
}

/** True when the code point is a joiner kept in `Authored` (U+200C, U+200D, U+FE0E, U+FE0F). */
export function isJoiner(codePoint: number): boolean {
  return inRanges(POLICY.joiners, codePoint);
}

/** True when `sanitise` replaces this code point in this line mode (a kept LF or TAB is not). */
function isReplaced(codePoint: number, mode: LineMode): boolean {
  return isSanitiseMember(codePoint) && !mode.keep.has(codePoint);
}

/**
 * Sanitise `Authored` text. Every code point of the `sanitise` set becomes one U+FFFD, one for one: a
 * lone surrogate (one UTF-16 unit) and a tag character (two units) each become one replacement.
 * In `multi_line` mode LF and TAB stay and CRLF becomes LF; a lone CR becomes U+FFFD. In
 * `single_line` mode there is no CRLF collapse, so CRLF becomes two replacements. The joiners are
 * kept in both modes. The result holds no member of the set, so sanitising twice changes nothing.
 */
export function sanitise(text: string, mode: LineModeName): string {
  const rules = POLICY.lineModes[mode];
  let out = '';
  let run = 0;
  let index = 0;
  while (index < text.length) {
    const codePoint = text.codePointAt(index)!;
    if (codePoint === CR && rules.crlfToLf && text.codePointAt(index + 1) === LF) {
      out += `${text.slice(run, index)}\n`;
      index += 2;
      run = index;
    } else if (isReplaced(codePoint, rules)) {
      out += text.slice(run, index) + REPLACEMENT;
      index += width(codePoint);
      run = index;
    } else {
      index += width(codePoint);
    }
  }
  return out + text.slice(run);
}

/**
 * `forbidden_char` is the only reason this module gives; the field's other rules (`blank`,
 * `too_long`, `pattern`) and their order belong to the validator (1.3).
 */
export type OperatorInputResult = { readonly ok: true } | { readonly ok: false; readonly reason: 'forbidden_char' };

/**
 * Check `OperatorInput` text (DP-55). It is rejected, never sanitised, if it holds any code point of
 * the `sanitise` set, except what the line mode keeps: LF and TAB in a `multi_line` field
 * (`task_brief_md`). There is no CRLF collapse, so a CR is rejected. The joiners pass. The result
 * names no character and no position: the value is never echoed.
 */
export function checkOperatorInput(text: string, mode: LineModeName): OperatorInputResult {
  const rules = POLICY.lineModes[mode];
  for (let index = 0; index < text.length; ) {
    const codePoint = text.codePointAt(index)!;
    if (isReplaced(codePoint, rules)) {
      return { ok: false, reason: 'forbidden_char' };
    }
    index += width(codePoint);
  }
  return { ok: true };
}

/**
 * The one "blank" test of the form and the host (1.3): every code point is in the named list, never
 * a language's `strip()`. The empty string is blank, as `all()` is on an empty sequence.
 */
export function isBlank(text: string): boolean {
  for (let index = 0; index < text.length; ) {
    const codePoint = text.codePointAt(index)!;
    if (!inRanges(POLICY.blank, codePoint)) {
      return false;
    }
    index += width(codePoint);
  }
  return true;
}

/**
 * Length in code points, the unit of every schema `maxLength` (2.2). JavaScript `.length` counts
 * UTF-16 units, so hand-written TypeScript uses this. A lone surrogate counts as one.
 */
export function codePointLength(text: string): number {
  let count = 0;
  let index = 0;
  while (index < text.length) {
    index += width(text.codePointAt(index)!);
    count += 1;
  }
  return count;
}

/**
 * Length in bytes of the UTF-8 encoding, the unit of every `x-oc-max-bytes`. A lone surrogate counts
 * 3, the size of the U+FFFD that the encoder (and `sanitise`) writes for it, so the number is the
 * same before and after sanitising a lone surrogate.
 */
export function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let index = 0; index < text.length; ) {
    const codePoint = text.codePointAt(index)!;
    if (codePoint < 0x80) {
      bytes += 1;
    } else if (codePoint < 0x800) {
      bytes += 2;
    } else if (codePoint <= 0xffff) {
      bytes += 3;
    } else {
      bytes += 4;
    }
    index += width(codePoint);
  }
  return bytes;
}
