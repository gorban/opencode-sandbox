// Fixture generator, shared helpers. Plain data in, plain JSON files out. Run through the harness:
//   docs/prds/spikes/m/ui-contract/harness/run.sh exec node /work/repo/apps/dashboard/src/lib/fixtures/generate/main.mjs
// Node 24 strips the types of the `.ts` helpers it imports.
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canaryFor } from '../canary.ts';
import { cleanListed } from '../clean.ts';
import { canonicalJson, sha256Hex } from '../digests.ts';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const MARKER = 'OC-FIXTURE-DO-NOT-SHIP-6c1d';
export const CONTRACT = 'oc.dashboard@1';
export const MINOR = 0;
export const CANARY_TOKEN = '@@canary@@';

// ---- time ---------------------------------------------------------------------------------
export const DAY = '2026-11-25';
export const T0_MS = Date.parse('2026-11-25T15:30:00-06:00');
export function t(hhmm, day = DAY) {
  const m = /^(\d\d):(\d\d)(?::(\d\d))?$/.exec(hhmm);
  if (!m) throw new Error(`bad time ${hhmm}`);
  return Date.parse(`${day}T${m[1]}:${m[2]}:${m[3] ?? '00'}-06:00`);
}
export function iso(ms) {
  // wall clock in -06:00
  const d = new Date(ms - 6 * 3600 * 1000);
  return `${d.toISOString().slice(0, 19)}-06:00`;
}

// ---- digests ------------------------------------------------------------------------------
export function sha1Hex(s) {
  return createHash('sha1').update(s).digest('hex');
}
/** Git ids the fixture daemon never recomputes: derived from a label (3.3). */
export function gitId(label) {
  return sha1Hex(`oc-fixture/${label}`);
}
/** A digest value that must be replaced by a host function's output; see host/placeholders.json. */
export const placeholders = [];
export function placeholder(label, why) {
  const value = `0000000000000000${sha256Hex(`oc-fixture-placeholder/${label}`).slice(0, 48)}`;
  placeholders.push({ value, label, why });
  return value;
}

// ---- wire pieces --------------------------------------------------------------------------
export const SESSION = (generation = 1) => ({
  read_session_id: String(generation).padStart(32, 's'),
  session_generation: generation
});
export const authored = (text, source, truncated = false) => ({ text, source, truncated });
export const withheld = (reason_code) => ({ placeholder: 'WITHHELD', reason_code });

/** A response frame; `id` holds the canary token until the file is written. */
export function ok(data, { seq = 0, generation = 1 } = {}) {
  return { kind: 'response', contract: CONTRACT, minor: MINOR, id: CANARY_TOKEN, ok: true, session: SESSION(generation), snapshot_seq: seq, data };
}
export function err(code, extra = {}, { generation = 1 } = {}) {
  return { kind: 'response', contract: CONTRACT, minor: MINOR, id: CANARY_TOKEN, ok: false, session: SESSION(generation), error: { code, ...extra } };
}

// ---- schema gaps ----------------------------------------------------------------------------
// A frame that follows the design where the schema cannot hold it is marked with G(); the patch that makes
// it valid is recorded in schema-gaps.json and proved by contract-conformance.spec.ts.
const gapMarks = new WeakMap();
export const gapUses = [];
/** Every patch recorded for a frame, in order. */
export const gapPatches = (frame) => (gapMarks.get(frame) ?? []).flatMap((m) => m.patch);
export function G(gap, frame, patch) {
  const list = gapMarks.get(frame) ?? [];
  list.push({ gap, patch });
  gapMarks.set(frame, list);
  return frame;
}

// ---- file registry ------------------------------------------------------------------------
export const files = new Map(); // relative path -> object (the whole wrapper)

function substitute(value, canary) {
  if (value === CANARY_TOKEN) return canary;
  if (Array.isArray(value)) return value.map((v) => substitute(v, canary));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) Object.defineProperty(out, k, { value: substitute(v, canary), enumerable: true, writable: true, configurable: true });
    return out;
  }
  return value;
}

/**
 * Register one fixture file. `extra` is merged after the wrapper's fixed keys. Every catalogue-type
 * file passes its own inner key through `extra` (and `frames` omitted).
 */
export function putFile(rel, { scenario, origin, now, frames, extra = {}, placeholders: ph }) {
  if (files.has(rel)) throw new Error(`duplicate fixture file ${rel}`);
  const canary = canaryFor(rel);
  const wrapper = { _fixture_marker: MARKER, contract: CONTRACT, scenario, _origin: origin };
  if (now !== undefined) wrapper.now = typeof now === 'number' ? iso(now) : now;
  if (ph?.length) wrapper._placeholders = ph;
  if (frames) {
    wrapper.frames = substitute(frames, canary);
    for (const [name, frame] of Object.entries(frames)) for (const m of gapMarks.get(frame) ?? []) gapUses.push({ gap: m.gap, file: rel, frame: name, patch: m.patch });
  }
  for (const [i, p] of (extra.pairs ?? []).entries()) for (const side of ['request', 'response']) for (const m of gapMarks.get(p[side] ?? {}) ?? []) gapUses.push({ gap: m.gap, file: rel, frame: `pair:${i}:${side}`, patch: m.patch });
  for (const [i, item] of (extra.script ?? []).entries()) for (const m of gapMarks.get(item.frame ?? {}) ?? []) gapUses.push({ gap: m.gap, file: rel, frame: `script:${i}`, patch: m.patch });
  Object.assign(wrapper, substitute(extra, canary));
  files.set(rel, wrapper);
  return rel;
}

export function writeAll() {
  for (const [rel, obj] of files) {
    const target = join(ROOT, rel);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, `${escapeJson(JSON.stringify(obj, null, 2))}\n`);
  }
}

/** Remove the files the previous run wrote (listed in its manifest.json), every path checked to lie inside fixtures/ (clean.ts). */
export function cleanGenerated() {
  return cleanListed(ROOT);
}

/** Expand non-ASCII to \uXXXX escapes (R5): JSON.stringify already writes raw UTF-8, so post-process. */
export function escapeJson(text) {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    out += c > 0x7e ? `\\u${c.toString(16).padStart(4, '0')}` : text[i];
  }
  return out;
}

// ---- schema-derived key lists (so list rows and heads follow the schema) ---------------------
import { dirname as _d } from 'node:path';
const SCHEMA_DIR = join(ROOT, '..', 'contract', 'schema');
const schemaCache = new Map();
export function schemaDef(file, def) {
  if (!schemaCache.has(file)) schemaCache.set(file, JSON.parse(readFileSync(join(SCHEMA_DIR, `${file}.schema.json`), 'utf8')));
  return schemaCache.get(file).$defs[def];
}
/** Property names of a schema def (an object def); a row is a leaf picked down to these. */
export function schemaKeys(file, def) {
  return Object.keys(schemaDef(file, def).properties);
}
export const pick = (obj, keys) => Object.fromEntries(keys.filter((k) => k in obj).map((k) => [k, obj[k]]));
void _d;

export { canaryFor, canonicalJson, sha256Hex, relative, existsSync };
