// The strict parsing profile for the oc.dashboard@1 contract (walkthrough 2.5, DP-29).
//
// It applies to the raw bytes of every frame, before any schema. The foundation lane's transports and
// the corpus runner call this one function, so a case that passes in the runner cannot fail in the
// product. The Python host and the Rust shell implement the same profile (corpus classes below).
//
// Steps, in this order. The reason is a corpus class, not a wire code. The design orders only the
// stages (size, encoding, depth, then the parse). It does not order the defects inside step 4, and
// the Python mechanism (`json.loads` hooks) cannot reproduce a left-to-right order among them, so
// a frame with more than one defect after step 3 has no specified reason, and the shared corpus
// must give every `parse.*` case exactly one:
//   1. size       empty, or longer than `maxBytes`                      parse.size       FRAME_TOO_LARGE
//   2. encoding   invalid UTF-8 (overlong forms and encoded surrogates included) or a leading BOM
//                                                                       parse.encoding   FRAME_INVALID
//   3. depth      pre-scan outside strings: containers nested over 16   parse.depth      FRAME_INVALID
//   4. scan       one pass that validates the whole document: parse.syntax,
//                 parse.duplicate_key, parse.number, parse.string
//   5. build      `JSON.parse`, only after the scanner accepted the text. It decides nothing: the
//                 scanner has already rejected everything the profile rejects, so what JSON.parse
//                 receives has no duplicate key, no float, no unsafe integer and no lone surrogate.
//
// Pure: no clock, no I/O, no state.

/** Nesting limit (2.2): the frame's own object is level 1, so 16 nested containers are allowed. */
export const MAX_DEPTH = 16;

/** The largest integer the profile accepts, in absolute value: 2^53 - 1. */
export const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

export type ParseReason =
  | 'parse.size'
  | 'parse.encoding'
  | 'parse.depth'
  | 'parse.syntax'
  | 'parse.duplicate_key'
  | 'parse.number'
  | 'parse.string';

/** The wire code of each reason (1.6). `FRAME_TOO_LARGE` is 413, `FRAME_INVALID` is 400. */
export const WIRE_CODE = {
  'parse.size': 'FRAME_TOO_LARGE',
  'parse.encoding': 'FRAME_INVALID',
  'parse.depth': 'FRAME_INVALID',
  'parse.syntax': 'FRAME_INVALID',
  'parse.duplicate_key': 'FRAME_INVALID',
  'parse.number': 'FRAME_INVALID',
  'parse.string': 'FRAME_INVALID'
} as const satisfies Record<ParseReason, 'FRAME_TOO_LARGE' | 'FRAME_INVALID'>;

export type ParseWireCode = (typeof WIRE_CODE)[ParseReason];

export type ParseResult =
  | { readonly ok: true; readonly value: JsonObject }
  | { readonly ok: false; readonly reason: ParseReason; readonly code: ParseWireCode };

/** Internal: thrown by the scanner and caught in `parseFrame`. Never leaves this module. */
class ParseFault {
  readonly reason: ParseReason;

  constructor(reason: ParseReason) {
    this.reason = reason;
  }
}

function fault(reason: ParseReason): never {
  throw new ParseFault(reason);
}

function failure(reason: ParseReason): ParseResult {
  return { ok: false, reason, code: WIRE_CODE[reason] };
}

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const OPEN_BRACE = 0x7b;
const CLOSE_BRACE = 0x7d;
const OPEN_BRACKET = 0x5b;
const CLOSE_BRACKET = 0x5d;
const BYTE_ORDER_MARK = 0xfeff;

const NON_FINITE = ['NaN', 'Infinity', '-Infinity'];
/** The longest valid RFC 8259 number at a position (a sticky match). Group 1 is the fraction, 2 the exponent. */
const NUMBER_PREFIX = /-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/y;
const HEX4 = /^[0-9a-fA-F]{4}$/;

const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t'
};

/**
 * The character code at `index`, or NaN past the end (what `charCodeAt` gives), for comparison with an
 * ASCII value or a BMP constant. For a high surrogate that is followed by its low surrogate this is
 * the whole code point, not the unit; no comparison below can tell the difference, because none uses
 * a surrogate value and the scanners step one unit at a time.
 */
function unitAt(text: string, index: number): number {
  return text.codePointAt(index) ?? Number.NaN;
}

const UNICODE_ESCAPE = String.raw`\u`;

function isHighSurrogate(unit: number): boolean {
  return unit >= 0xd800 && unit <= 0xdbff;
}

function isLowSurrogate(unit: number): boolean {
  return unit >= 0xdc00 && unit <= 0xdfff;
}

/**
 * Step 3. Count `{` and `[` (+1) and `}` and `]` (-1, never below 0) outside strings. A string starts
 * at `"` and ends at the next `"` that is not skipped by a backslash. The count is a pre-scan, so it
 * does not care whether the text is valid JSON: a document over the limit is `parse.depth` even if it
 * also has a syntax error later.
 */
function exceedsDepth(text: string): boolean {
  let depth = 0;
  let inString = false;
  for (let index = 0; index < text.length; index += 1) {
    const unit = unitAt(text, index);
    if (inString) {
      if (unit === BACKSLASH) {
        index += 1;
      } else if (unit === QUOTE) {
        inString = false;
      }
    } else if (unit === QUOTE) {
      inString = true;
    } else if (unit === OPEN_BRACE || unit === OPEN_BRACKET) {
      depth += 1;
      if (depth > MAX_DEPTH) {
        return true;
      }
    } else if ((unit === CLOSE_BRACE || unit === CLOSE_BRACKET) && depth > 0) {
      depth -= 1;
    }
  }
  return false;
}

/**
 * Step 4. Validate the whole document. Numbers are classified by the longest prefix that is a valid
 * JSON number (what CPython's scanner does):
 *   - no valid prefix (`-`, `-.5`, `+1`, `.5`): `parse.syntax`;
 *   - the prefix has a fraction or an exponent (`1.5`, `1e2`, `-0.0`): `parse.number`;
 *   - the prefix is `-0`, or an integer above 2^53 - 1 in absolute value: `parse.number`;
 *   - otherwise the number ends at the prefix, and whatever follows it (`1.`, `1e`, `1e+`, `01.5`,
 *     `0.e1`) is `parse.syntax`, because the container expects a separator there. `-01` is the
 *     prefix `-0`, so it is `parse.number`.
 * `NaN`, `Infinity` and `-Infinity` are `parse.number`. The top level must be an object, decided at
 * the first token that is not whitespace, so `[1.5]` is `parse.syntax`.
 */
function scan(text: string): void {
  let index = 0;

  function skipWhitespace(): void {
    for (;;) {
      const unit = unitAt(text, index);
      if (unit === 0x20 || unit === 0x09 || unit === 0x0a || unit === 0x0d) {
        index += 1;
      } else {
        return;
      }
    }
  }

  function hex4(at: number): number {
    const digits = text.slice(at, at + 4);
    return HEX4.test(digits) ? Number.parseInt(digits, 16) : -1;
  }

  /**
   * Reads a `\\u` escape at `index` and returns its text, or null for a lone surrogate or an escaped
   * U+0000 (`parse.string`, reported when the string ends). A malformed escape is a syntax error. A high
   * surrogate is paired only with a `\\u` escape of a low surrogate right after it, which is consumed
   * here; anything else leaves it lone and the next escape is read as usual.
   */
  function scanUnicodeEscape(): string | null {
    const first = hex4(index + 2);
    if (first < 0) {
      return fault('parse.syntax');
    }
    index += 6;
    const second = isHighSurrogate(first) && text.startsWith(UNICODE_ESCAPE, index) ? hex4(index + 2) : -1;
    if (isLowSurrogate(second)) {
      index += 6;
      return String.fromCodePoint(first, second);
    }
    if (first === 0 || isHighSurrogate(first) || isLowSurrogate(first)) {
      return null;
    }
    return String.fromCodePoint(first);
  }

  /** Reads the escape that starts at the backslash at `index`; null as for `scanUnicodeEscape`. */
  function scanEscape(): string | null {
    const letter = text.charAt(index + 1);
    if (letter === 'u') {
      return scanUnicodeEscape();
    }
    if (!Object.hasOwn(SIMPLE_ESCAPES, letter)) {
      return fault('parse.syntax');
    }
    index += 2;
    return SIMPLE_ESCAPES[letter] as string;
  }

  /**
   * Scans a string starting at the opening quote and returns its decoded value (used for keys). A lone
   * surrogate escape or an escaped U+0000 (`parse.string`) is reported when the string ends, so a
   * syntax error anywhere in the same string (a malformed escape after a high surrogate, a raw
   * control character, no closing quote) is reported first, as `json.loads` and `serde_json` do.
   */
  function scanString(): string {
    index += 1;
    let decoded = '';
    let run = index;
    let badEscape = false;
    for (;;) {
      if (index >= text.length) {
        return fault('parse.syntax');
      }
      const unit = unitAt(text, index);
      if (unit === QUOTE) {
        decoded += text.slice(run, index);
        index += 1;
        return badEscape ? fault('parse.string') : decoded;
      }
      if (unit < 0x20) {
        return fault('parse.syntax');
      }
      if (unit !== BACKSLASH) {
        index += 1;
        continue;
      }
      decoded += text.slice(run, index);
      const piece = scanEscape();
      badEscape ||= piece === null;
      decoded += piece ?? '';
      run = index;
    }
  }

  function scanNumber(): void {
    NUMBER_PREFIX.lastIndex = index;
    const match = NUMBER_PREFIX.exec(text);
    if (match === null) {
      return fault('parse.syntax');
    }
    const token = match[0];
    index += token.length;
    if (match[1] !== undefined || match[2] !== undefined || token === '-0') {
      fault('parse.number');
    }
    if (Math.abs(Number(token)) > MAX_SAFE_INTEGER) {
      fault('parse.number');
    }
  }

  function scanLiteral(word: string): void {
    if (!text.startsWith(word, index)) {
      fault('parse.syntax');
    }
    index += word.length;
  }

  function scanObject(): void {
    index += 1;
    skipWhitespace();
    if (unitAt(text, index) === CLOSE_BRACE) {
      index += 1;
      return;
    }
    const keys = new Set<string>();
    for (;;) {
      if (unitAt(text, index) !== QUOTE) {
        fault('parse.syntax');
      }
      const key = scanString();
      if (keys.has(key)) {
        fault('parse.duplicate_key');
      }
      keys.add(key);
      skipWhitespace();
      if (text.charAt(index) !== ':') {
        fault('parse.syntax');
      }
      index += 1;
      scanValue();
      skipWhitespace();
      const unit = unitAt(text, index);
      index += 1;
      if (unit === CLOSE_BRACE) {
        return;
      }
      if (unit !== 0x2c) {
        fault('parse.syntax');
      }
      skipWhitespace();
    }
  }

  function scanArray(): void {
    index += 1;
    skipWhitespace();
    if (unitAt(text, index) === CLOSE_BRACKET) {
      index += 1;
      return;
    }
    for (;;) {
      scanValue();
      skipWhitespace();
      const unit = unitAt(text, index);
      index += 1;
      if (unit === CLOSE_BRACKET) {
        return;
      }
      if (unit !== 0x2c) {
        fault('parse.syntax');
      }
    }
  }

  function scanValue(): void {
    skipWhitespace();
    const letter = text.charAt(index);
    switch (letter) {
      case '{':
        scanObject();
        return;
      case '[':
        scanArray();
        return;
      case '"':
        scanString();
        return;
      case 't':
        scanLiteral('true');
        return;
      case 'f':
        scanLiteral('false');
        return;
      case 'n':
        scanLiteral('null');
        return;
      default:
        if (NON_FINITE.some((word) => text.startsWith(word, index))) {
          fault('parse.number');
        }
        if (letter === '-' || (letter >= '0' && letter <= '9')) {
          scanNumber();
          return;
        }
        fault('parse.syntax');
    }
  }

  skipWhitespace();
  if (unitAt(text, index) !== OPEN_BRACE) {
    fault('parse.syntax');
  }
  scanValue();
  skipWhitespace();
  if (index < text.length) {
    fault('parse.syntax');
  }
}

/**
 * Parse one frame under the strict profile. `bytes` is the raw frame; `maxBytes` is the cap of its
 * kind from `index.json` `limits` (request, response, event). The transport has already refused to
 * buffer more than the cap where it can; this function checks again. It never throws for bad input
 * and returns a typed failure instead. `maxBytes` must be a positive safe integer.
 */
export function parseFrame(bytes: Uint8Array, maxBytes: number): ParseResult {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new RangeError('maxBytes must be a positive safe integer');
  }
  if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
    return failure('parse.size');
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return failure('parse.encoding');
  }
  if (unitAt(text, 0) === BYTE_ORDER_MARK) {
    return failure('parse.encoding');
  }
  if (exceedsDepth(text)) {
    return failure('parse.depth');
  }
  try {
    scan(text);
    return { ok: true, value: JSON.parse(text) as JsonObject };
  } catch (error) {
    // Anything but a ParseFault is a disagreement between the scanner and JSON.parse: fail closed.
    return failure(error instanceof ParseFault ? error.reason : 'parse.syntax');
  }
}
