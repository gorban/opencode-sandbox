import { describe, expect, it } from 'vitest';
import { base32Lower, canaryFor, CANARY_PREFIX, isCanary } from './canary';

describe('canary', () => {
  it('encodes RFC 4648 base32 test vectors in lower case without padding', () => {
    const enc = (text: string): string => base32Lower(new TextEncoder().encode(text));
    expect(enc('')).toBe('');
    expect(enc('f')).toBe('my');
    expect(enc('fo')).toBe('mzxq');
    expect(enc('foo')).toBe('mzxw6');
    expect(enc('foob')).toBe('mzxw6yq');
    expect(enc('fooba')).toBe('mzxw6ytb');
    expect(enc('foobar')).toBe('mzxw6ytboi');
  });

  it('builds fx6c1d plus 26 characters of the SHA-256 of the relative path', () => {
    // Independent computation: python3 -c "import hashlib,base64; ..." over the same path.
    expect(canaryFor('design/header.json')).toBe('fx6c1dzci3haxp5vpwvwn5l5kgm26rkp');
    expect(canaryFor('design/header.json')).toHaveLength(32);
    expect(canaryFor('crew/a.json')).not.toBe(canaryFor('crew/b.json'));
    expect(canaryFor('crew/a.json').startsWith(CANARY_PREFIX)).toBe(true);
  });

  it('recognises canaries and refuses other 32-character values', () => {
    expect(isCanary(canaryFor('x'))).toBe(true);
    expect(isCanary('sssssssssssssssssssssssssssssss1')).toBe(false);
    expect(isCanary(`${CANARY_PREFIX}${'1'.repeat(26)}`)).toBe(false);
    expect(isCanary(canaryFor('x').slice(1))).toBe(false);
  });
});
