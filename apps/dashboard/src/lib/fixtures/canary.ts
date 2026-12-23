import { createHash } from 'node:crypto';

/** Fixed prefix of every fixture canary (DP-40, Walkthrough 3.6 item 4). */
export const CANARY_PREFIX = 'fx6c1d';

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** RFC 4648 base32 in lower case, without padding. */
export function base32Lower(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32[(value << (5 - bits)) & 31];
  }
  return out;
}

/**
 * The canary of one fixture file: `fx6c1d` plus the first 26 base32 characters of the SHA-256 of
 * `<world>/<file>`, the path relative to the fixtures directory (32 characters in all, valid as a
 * response `id` and as a `read_session_id`).
 */
export function canaryFor(relativePath: string): string {
  const digest = createHash('sha256').update(relativePath, 'utf8').digest();
  return CANARY_PREFIX + base32Lower(digest).slice(0, 26);
}

/** True when `value` has the canary shape. */
export function isCanary(value: string): boolean {
  return /^fx6c1d[a-z2-7]{26}$/.test(value);
}
