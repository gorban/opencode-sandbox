import { createHash } from 'node:crypto';

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export interface DumpOptions {
  /** Python's `ensure_ascii`: true writes every non-ASCII code unit, and DEL, as `\uXXXX`. */
  ensureAscii: boolean;
}

function hex4(unit: number): string {
  return unit.toString(16).padStart(4, '0');
}

/** The two-character escapes of Python's JSON encoder, by code point. */
const SHORT_ESCAPES = new Map<number, string>([
  [0x22, String.raw`\"`],
  [0x5c, String.raw`\\`],
  [0x0a, String.raw`\n`],
  [0x0d, String.raw`\r`],
  [0x09, String.raw`\t`],
  [0x08, String.raw`\b`],
  [0x0c, String.raw`\f`]
]);

/** `\uXXXX` for a BMP code point, a surrogate pair of two escapes for an astral one (Python's `ensure_ascii`). */
function escapeCodePoint(codePoint: number): string {
  if (codePoint <= 0xffff) {
    return String.raw`\u` + hex4(codePoint);
  }
  const offset = codePoint - 0x10000;
  return String.raw`\u` + hex4(0xd800 + (offset >> 10)) + String.raw`\u` + hex4(0xdc00 + (offset & 0x3ff));
}

function dumpString(text: string, ensureAscii: boolean): string {
  let out = '"';
  for (const char of text) {
    const codePoint = char.codePointAt(0)!;
    const short = SHORT_ESCAPES.get(codePoint);
    if (short !== undefined) {
      out += short;
    } else if (codePoint < 0x20 || (ensureAscii && codePoint > 0x7e)) {
      out += escapeCodePoint(codePoint);
    } else if (!ensureAscii && codePoint >= 0xd800 && codePoint <= 0xdfff) {
      throw new Error('lone surrogate cannot be written as UTF-8'); // iterating by code point yields only unpaired surrogates here
    } else {
      out += char;
    }
  }
  return `${out}"`;
}

function compareCodePoints(a: string, b: string): number {
  const left = [...a];
  const right = [...b];
  const length = Math.min(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    const diff = left[i]!.codePointAt(0)! - right[i]!.codePointAt(0)!;
    if (diff !== 0) {
      return diff;
    }
  }
  return left.length - right.length;
}

/**
 * Python's `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=\u2026)` for the JSON
 * subset the contract allows (integers only, no floats). Keys sort by code point, as Python's do.
 */
export function pyDumps(value: Json, options: DumpOptions): string {
  if (value === null) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new TypeError('only safe integers are allowed');
    }
    return String(value);
  }
  if (typeof value === 'string') {
    return dumpString(value, options.ensureAscii);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => pyDumps(item, options)).join(',')}]`;
  }
  const keys = Object.keys(value).sort(compareCodePoints);
  const parts = keys.map((key) => `${dumpString(key, options.ensureAscii)}:${pyDumps(value[key]!, options)}`);
  return `{${parts.join(',')}}`;
}

/** Lower-case hex SHA-256 of a string (UTF-8) or of raw bytes. */
export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * The new digests of 2.4 (`content_digest`, `before_sha256`, `after_sha256`) serialise with
 * `json.dumps(v, ensure_ascii=False, separators=(",", ":"), sort_keys=True)`. This returns that text.
 */
export function canonicalJson(value: Json): string {
  return pyDumps(value, { ensureAscii: false });
}

/**
 * `oc_controller.Payload.digest()`: SHA-256 of `json.dumps(asdict(payload), sort_keys=True,
 * separators=(",", ":"))`, whose default is `ensure_ascii=True`.
 */
export function payloadDigest(payload: { [key: string]: Json }): string {
  return sha256Hex(pyDumps(payload, { ensureAscii: true }));
}

const RUN_PARAMETERS_DOMAIN = 'oc-wf-params-v1:';

/** `canonical` of 1.3: the canonical text of the validated five-field `inputs` object. */
export function runParametersCanonical(inputs: { [key: string]: Json }): string {
  return canonicalJson(inputs);
}

/**
 * `run_parameters_digest` of 1.3: `sha256(b"oc-wf-params-v1:" || utf8(canonical))`. The canonical text
 * is encoded once and never run through the serialiser again.
 */
export function runParametersDigest(inputs: { [key: string]: Json }): string {
  return sha256Hex(Buffer.concat([Buffer.from(RUN_PARAMETERS_DOMAIN, 'utf8'), Buffer.from(runParametersCanonical(inputs), 'utf8')]));
}
