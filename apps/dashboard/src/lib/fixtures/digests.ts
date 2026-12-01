import { createHash } from 'node:crypto';

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export interface DumpOptions {
  /** Python's `ensure_ascii`: true writes every non-ASCII code unit, and DEL, as `\uXXXX`. */
  ensureAscii: boolean;
}

function hex4(unit: number): string {
  return unit.toString(16).padStart(4, '0');
}

function dumpString(text: string, ensureAscii: boolean): string {
  let out = '"';
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i);
    if (unit === 0x22) {
      out += '\\"';
    } else if (unit === 0x5c) {
      out += '\\\\';
    } else if (unit === 0x0a) {
      out += '\\n';
    } else if (unit === 0x0d) {
      out += '\\r';
    } else if (unit === 0x09) {
      out += '\\t';
    } else if (unit === 0x08) {
      out += '\\b';
    } else if (unit === 0x0c) {
      out += '\\f';
    } else if (unit < 0x20 || (ensureAscii && unit > 0x7e)) {
      out += `\\u${hex4(unit)}`;
    } else if (!ensureAscii && unit >= 0xd800 && unit <= 0xdfff) {
      const next = text.charCodeAt(i + 1);
      const paired = unit <= 0xdbff && next >= 0xdc00 && next <= 0xdfff;
      if (!paired) {
        throw new Error('lone surrogate cannot be written as UTF-8');
      }
      out += text[i]! + text[i + 1]!;
      i += 1;
    } else {
      out += text[i]!;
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
      throw new Error('only safe integers are allowed');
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
