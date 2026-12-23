// The 2.2 sanitise algorithm, read from contract/schema/unicode-policy.json (never a hand copy).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from './lib.mjs';

const policy = JSON.parse(readFileSync(join(ROOT, '..', 'contract', 'schema', 'unicode-policy.json'), 'utf8'));
const cp = (s) => Number.parseInt(s.slice(2), 16);
const ranges = (list) => list.map((r) => [cp(r.from), cp(r.to)]);
const inAny = (list, c) => list.some(([a, b]) => c >= a && c <= b);
const SANITISE = ranges(policy.sanitise);
const JOINERS = ranges(policy.joiners);
export const REPLACEMENT = String.fromCodePoint(cp(policy.replacement));

export function isMember(c) { return inAny(SANITISE, c) && !inAny(JOINERS, c); }
/** mode is `single_line` or `multi_line`. */
export function sanitise(text, mode) {
  const rules = policy.line_modes[mode];
  const keep = new Set(rules.keep.map(cp));
  const src = rules.crlf_to_lf ? text.replaceAll('\r\n', '\n') : text;
  let out = '';
  for (const ch of src) {
    const c = ch.codePointAt(0);
    out += isMember(c) && !keep.has(c) ? REPLACEMENT : ch;
  }
  return out;
}
export const both = (text) => ({ single_line: sanitise(text, 'single_line'), multi_line: sanitise(text, 'multi_line') });
