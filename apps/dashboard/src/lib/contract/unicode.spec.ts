import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import policyJson from './schema/unicode-policy.json';
import {
  POLICY,
  PolicyError,
  REPLACEMENT,
  checkOperatorInput,
  codePointLength,
  compilePolicy,
  isBlank,
  isJoiner,
  isSanitiseMember,
  sanitise,
  utf8ByteLength
} from './unicode';

const FFFD = '\ufffd';

/**
 * The expected sets, written out again from the walkthrough text (2.2 "The `sanitise` replacement set
 * is enumerated", 1.3 "Blank"), independently of the policy file, so that a wrong edit to either one
 * fails here.
 */
function expectedSanitise(codePoint: number): boolean {
  return (
    codePoint <= 0x1f || // C0 controls and NUL
    codePoint === 0x7f || // DEL
    (codePoint >= 0x80 && codePoint <= 0x9f) || // C1 controls
    codePoint === 0x061c ||
    codePoint === 0x200e ||
    codePoint === 0x200f ||
    (codePoint >= 0x202a && codePoint <= 0x202e) ||
    (codePoint >= 0x2066 && codePoint <= 0x2069) ||
    codePoint === 0x2028 ||
    codePoint === 0x2029 ||
    (codePoint >= 0xd800 && codePoint <= 0xdfff) || // surrogates
    // the invisible list
    codePoint === 0x200b ||
    (codePoint >= 0x2060 && codePoint <= 0x2064) ||
    codePoint === 0x00ad ||
    codePoint === 0xfeff ||
    codePoint === 0x115f ||
    codePoint === 0x1160 ||
    codePoint === 0x3164 ||
    codePoint === 0xffa0 ||
    codePoint === 0x180e ||
    (codePoint >= 0xfe00 && codePoint <= 0xfe0d) ||
    (codePoint >= 0xe0001 && codePoint <= 0xe007f) // tag block
  );
}

const EXPECTED_BLANK = new Set<number>([
  0x09, 0x0a, 0x20, 0xa0, 0x1680, ...Array.from({ length: 11 }, (_, i) => 0x2000 + i), 0x202f, 0x205f, 0x3000
]);

const clone = (): Record<string, any> => structuredClone(policyJson) as Record<string, any>;

function mutated(change: (policy: Record<string, any>) => void): unknown {
  const policy = clone();
  change(policy);
  return policy;
}

describe('unicode-policy.json file', () => {
  const raw = readFileSync(new URL('./schema/unicode-policy.json', import.meta.url), 'utf8');

  it('is UTF-8 without a BOM, LF only, 2-space indented, with a final newline', () => {
    expect(raw.charCodeAt(0)).not.toBe(0xfeff);
    expect(raw).not.toContain('\r');
    expect(raw.endsWith('}\n')).toBe(true);
    expect(raw).toBe(`${JSON.stringify(JSON.parse(raw), null, 2)}\n`);
  });

  it('has exactly the documented top-level keys, in order', () => {
    expect(Object.keys(JSON.parse(raw))).toEqual([
      'description',
      'version',
      'replacement',
      'sanitise',
      'reject',
      'line_modes',
      'joiners',
      'blank'
    ]);
  });
});

describe('the policy matches the walkthrough enumeration, code point for code point (DP-25)', () => {
  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('has the same sanitise set over all of Unicode', () => {
    const wrong: number[] = [];
    let members = 0;
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const expected = expectedSanitise(codePoint);
      members += expected ? 1 : 0;
      if (isSanitiseMember(codePoint) !== expected) {
        wrong.push(codePoint);
      }
    }
    expect(wrong).toEqual([]);
    // C0 32, DEL 1, C1 32, U+061C 1, U+200E to U+200F 2, U+202A to U+202E 5, U+2066 to U+2069 4,
    // U+2028 to U+2029 2, surrogates 2,048, U+200B 1, U+2060 to U+2064 5, U+00AD 1, U+FEFF 1,
    // U+115F to U+1160 2, U+3164 1, U+FFA0 1, U+180E 1, U+FE00 to U+FE0D 14, tag block 127.
    expect(members).toBe(2281);
  }, 60_000);

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('has the same blank list', () => {
    const wrong: number[] = [];
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      if (isBlank(String.fromCodePoint(codePoint)) !== EXPECTED_BLANK.has(codePoint)) {
        wrong.push(codePoint);
      }
    }
    expect(wrong).toEqual([]);
  }, 60_000);

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('names the four joiners and keeps them out of the sanitise set', () => {
    const wrong: number[] = [];
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const joiner = codePoint === 0x200c || codePoint === 0x200d || codePoint === 0xfe0e || codePoint === 0xfe0f;
      if (isJoiner(codePoint) !== joiner || (joiner && isSanitiseMember(codePoint))) {
        wrong.push(codePoint);
      }
    }
    expect(wrong).toEqual([]);
  }, 60_000);

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('carries a copy of the oc_address.py reject list, range for range (2.2, DP-25)', () => {
    // docs/prds/spikes/m/oc_address.py has_forbidden_control_or_bidi: code < 0x20, 0x7F to 0x9F,
    // 0xD800 to 0xDFFF, and _BIDI_CODEPOINTS = 0x202A to 0x202E, 0x2066 to 0x2069, 0x200E, 0x200F, 0x061C.
    const expected = (codePoint: number): boolean =>
      codePoint < 0x20 ||
      (codePoint >= 0x7f && codePoint <= 0x9f) ||
      (codePoint >= 0xd800 && codePoint <= 0xdfff) ||
      (codePoint >= 0x202a && codePoint <= 0x202e) ||
      (codePoint >= 0x2066 && codePoint <= 0x2069) ||
      codePoint === 0x200e ||
      codePoint === 0x200f ||
      codePoint === 0x061c;
    expect(POLICY.reject.map((range) => [range.from, range.to])).toEqual([
      [0x0000, 0x001f],
      [0x007f, 0x009f],
      [0x061c, 0x061c],
      [0x200e, 0x200f],
      [0x202a, 0x202e],
      [0x2066, 0x2069],
      [0xd800, 0xdfff]
    ]);
    const wrong: number[] = [];
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const inList = POLICY.reject.some((range) => codePoint >= range.from && codePoint <= range.to);
      if (inList !== expected(codePoint) || (inList && !isSanitiseMember(codePoint))) {
        wrong.push(codePoint);
      }
    }
    expect(wrong).toEqual([]);
  }, 60_000);

  it('uses U+FFFD as the replacement, which is not itself a member', () => {
    expect(POLICY.replacement).toBe(0xfffd);
    expect(REPLACEMENT).toBe(FFFD);
    expect(isSanitiseMember(0xfffd)).toBe(false);
  });

  it('keeps LF and TAB in multi-line fields and nothing in single-line fields', () => {
    expect([...POLICY.lineModes.multi_line.keep].sort((a, b) => a - b)).toEqual([0x09, 0x0a]);
    expect(POLICY.lineModes.multi_line.crlfToLf).toBe(true);
    expect([...POLICY.lineModes.single_line.keep]).toEqual([]);
    expect(POLICY.lineModes.single_line.crlfToLf).toBe(false);
  });

  it('puts the boundaries where the design puts them', () => {
    for (const member of [0x1f, 0x7f, 0x9f, 0x61c, 0x200b, 0x2060, 0x2064, 0x2066, 0x2069, 0xfe00, 0xfe0d, 0xe0001, 0xe007f]) {
      expect(isSanitiseMember(member)).toBe(true);
    }
    // Neighbours that are not in the enumerated set stay out.
    for (const other of [0x20, 0x7e, 0xa0, 0xa1, 0xae, 0x61b, 0x61d, 0x200a, 0x200c, 0x200d, 0x2065, 0x206a, 0xfe0e, 0xfe0f, 0xe0000, 0xe0080, 0xffa1]) {
      expect(isSanitiseMember(other)).toBe(false);
    }
  });
});

describe('compilePolicy rejects a malformed policy (the loader refuses, never falls back)', () => {
  it('compiles the shipped policy', () => {
    expect(compilePolicy(clone())).toEqual(POLICY);
  });

  const bad: Array<[string, unknown]> = [
    ['a null policy', null],
    ['an array policy', []],
    ['a string policy', 'x'],
    ['an extra top-level key', mutated((p) => (p['extra'] = 1))],
    ['a missing top-level key', mutated((p) => delete p['blank'])],
    ['a renamed top-level key', mutated((p) => {
      p['blanks'] = p['blank'];
      delete p['blank'];
    })],
    ['a non-string description', mutated((p) => (p['description'] = 1))],
    ['version 2', mutated((p) => (p['version'] = 2))],
    ['a lower-case code point', mutated((p) => (p['replacement'] = 'U+fffd'))],
    ['a code point without the prefix', mutated((p) => (p['replacement'] = 'FFFD'))],
    ['a numeric code point', mutated((p) => (p['replacement'] = 0xfffd))],
    ['a code point that is too short', mutated((p) => (p['replacement'] = 'U+FFF'))],
    ['a code point above U+10FFFF', mutated((p) => (p['replacement'] = 'U+110000'))],
    ['a replacement inside the sanitise set', mutated((p) => (p['replacement'] = 'U+0000'))],
    ['sanitise that is not an array', mutated((p) => (p['sanitise'] = {}))],
    ['an empty sanitise array', mutated((p) => (p['sanitise'] = []))],
    ['a range that is not an object', mutated((p) => (p['sanitise'][0] = 'U+0000'))],
    ['a range that is an array', mutated((p) => (p['sanitise'][0] = []))],
    ['a range with an extra key', mutated((p) => (p['sanitise'][0].extra = 1))],
    ['a range with a missing key', mutated((p) => delete p['sanitise'][0].to)],
    ['a range name that is not a string', mutated((p) => (p['sanitise'][0].name = 5))],
    ['a range name in upper case', mutated((p) => (p['sanitise'][0].name = 'C0'))],
    ['a range name that starts with a digit', mutated((p) => (p['sanitise'][0].name = '0c'))],
    ['a bad range start', mutated((p) => (p['sanitise'][0].from = 'U+G000'))],
    ['a bad range end', mutated((p) => (p['sanitise'][0].to = '31'))],
    ['a range that ends before it starts', mutated((p) => (p['sanitise'][0].to = 'U+0000') && (p['sanitise'][0].from = 'U+0001'))],
    ['ranges in descending order', mutated((p) => p['sanitise'].reverse())],
    ['overlapping ranges', mutated((p) => (p['sanitise'][1].from = 'U+001F'))],
    ['ranges that share an end point', mutated((p) => (p['sanitise'][0].to = 'U+007F'))],
    ['line_modes that is not an object', mutated((p) => (p['line_modes'] = []))],
    ['line_modes with a missing mode', mutated((p) => delete p['line_modes'].single_line)],
    ['line_modes with an extra mode', mutated((p) => (p['line_modes'].other = p['line_modes'].single_line))],
    ['a line mode that is not an object', mutated((p) => (p['line_modes'].multi_line = null))],
    ['a line mode with an extra key', mutated((p) => (p['line_modes'].multi_line.extra = 1))],
    ['a line mode with a missing key', mutated((p) => delete p['line_modes'].multi_line.keep)],
    ['keep that is not an array', mutated((p) => (p['line_modes'].multi_line.keep = 'U+000A'))],
    ['a keep entry that is not a code point', mutated((p) => (p['line_modes'].multi_line.keep = ['LF']))],
    ['a kept code point outside the sanitise set', mutated((p) => (p['line_modes'].multi_line.keep = ['U+0041']))],
    ['crlf_to_lf that is not a boolean', mutated((p) => (p['line_modes'].multi_line.crlf_to_lf = 1))],
    ['crlf_to_lf without keeping LF', mutated((p) => (p['line_modes'].single_line.crlf_to_lf = true))],
    ['a joiner range that is empty', mutated((p) => (p['joiners'] = []))],
    ['a joiner that is a sanitise member', mutated((p) => (p['joiners'][0].from = 'U+200B'))],
    ['a joiner that starts below a member and ends inside it', mutated((p) => (p['joiners'][0].to = 'U+200E'))],
    ['a joiner range that swallows a member', mutated((p) => (p['joiners'][0] = { name: 'wide', from: 'U+2000', to: 'U+2100' }))],
    ['a missing reject section', mutated((p) => delete p['reject'])],
    ['an empty reject list', mutated((p) => (p['reject'] = []))],
    ['a bad reject range', mutated((p) => (p['reject'][0].to = 'U+1F'))],
    ['reject ranges that overlap', mutated((p) => (p['reject'][1].from = 'U+001F'))],
    ['an empty blank list', mutated((p) => (p['blank'] = []))],
    ['a bad blank range', mutated((p) => (p['blank'][0].from = 'U+000'))]
  ];

  it.each(bad)('%s', (_name, value) => {
    expect(() => compilePolicy(value)).toThrow(PolicyError);
  });

  it('names the file and the problem in the message', () => {
    expect(() => compilePolicy(null)).toThrow('unicode-policy.json: the policy must be an object');
    expect(new PolicyError('x').name).toBe('PolicyError');
  });

  it('accepts a single-line mode that keeps TAB only, and a joiner list of one range', () => {
    const policy = compilePolicy(
      mutated((p) => {
        p['line_modes'].single_line.keep = ['U+0009'];
        p['joiners'] = [p['joiners'][0]];
      })
    );
    expect([...policy.lineModes.single_line.keep]).toEqual([0x09]);
    expect(policy.joiners).toHaveLength(1);
  });
});

describe('sanitise (2.2, DP-32)', () => {
  it('leaves clean text alone, byte for byte, in both modes', () => {
    const clean = 'Plain text, \u00e9 \u05d1 \u0645 \u{1f332} \u{1f468}\u200d\u{1f469} \ufe0f\u2714 \u00a0 ok';
    expect(sanitise(clean, 'single_line')).toBe(clean);
    expect(sanitise(clean, 'multi_line')).toBe(clean);
    expect(sanitise('', 'single_line')).toBe('');
    expect(sanitise('', 'multi_line')).toBe('');
  });

  it('replaces each member with one U+FFFD, one for one', () => {
    expect(sanitise('ab\u202ecd\u200bef', 'single_line')).toBe(`ab${FFFD}cd${FFFD}ef`);
    expect(sanitise('\u0000\u0007\u001b\u007f\u0085\u009b', 'single_line')).toBe(FFFD.repeat(6));
    expect(sanitise('\u202e\u202e\u202e', 'multi_line')).toBe(FFFD.repeat(3));
  });

  it('replaces a tag character (two UTF-16 units) with one replacement', () => {
    expect(sanitise('\u{e0041}', 'single_line')).toBe(FFFD);
    expect(sanitise('a\u{e0001}b\u{e007f}c', 'multi_line')).toBe(`a${FFFD}b${FFFD}c`);
    expect(sanitise('\u{e0000}\u{e0080}', 'single_line')).toBe('\u{e0000}\u{e0080}');
  });

  it('keeps an astral character that is not a member, next to members', () => {
    expect(sanitise('\u{1f332}\u202e\u{1f332}', 'single_line')).toBe(`\u{1f332}${FFFD}\u{1f332}`);
  });

  it('replaces a lone surrogate with one replacement and keeps a valid pair', () => {
    expect(sanitise('\ud800', 'single_line')).toBe(FFFD);
    expect(sanitise('a\udc00b', 'multi_line')).toBe(`a${FFFD}b`);
    expect(sanitise('\ud83d', 'single_line')).toBe(FFFD);
    expect(sanitise('\ud83d\u{1f600}', 'single_line')).toBe(`${FFFD}\u{1f600}`);
    expect(sanitise('\ude00\ud83d', 'single_line')).toBe(FFFD + FFFD);
    expect(sanitise('\u{1f600}', 'single_line')).toBe('\u{1f600}');
  });

  it('keeps the joiners and the emoji and text variation selectors, replaces the other selectors', () => {
    expect(sanitise('\u200c\u200d\ufe0e\ufe0f', 'single_line')).toBe('\u200c\u200d\ufe0e\ufe0f');
    expect(sanitise('\ufe00\ufe01\ufe0d', 'single_line')).toBe(FFFD.repeat(3));
  });

  describe('multi_line', () => {
    it('keeps LF and TAB', () => {
      expect(sanitise('a\nb\tc', 'multi_line')).toBe('a\nb\tc');
    });

    it('turns CRLF into LF before anything else', () => {
      expect(sanitise('a\r\nb', 'multi_line')).toBe('a\nb');
      expect(sanitise('\r\n\r\n', 'multi_line')).toBe('\n\n');
    });

    it('turns a lone CR into one replacement', () => {
      expect(sanitise('a\rb', 'multi_line')).toBe(`a${FFFD}b`);
      expect(sanitise('a\r', 'multi_line')).toBe(`a${FFFD}`);
      expect(sanitise('\r\r\n', 'multi_line')).toBe(`${FFFD}\n`);
      expect(sanitise('\n\r', 'multi_line')).toBe(`\n${FFFD}`);
    });

    it('does not collapse LF CR', () => {
      expect(sanitise('a\n\rb', 'multi_line')).toBe(`a\n${FFFD}b`);
    });

    it('replaces U+2028, U+2029 and U+0085', () => {
      expect(sanitise('a\u2028b\u2029c\u0085d', 'multi_line')).toBe(`a${FFFD}b${FFFD}c${FFFD}d`);
    });
  });

  describe('single_line', () => {
    it('replaces LF, CR and TAB like any other C0 character, with no CRLF collapse', () => {
      expect(sanitise('a\nb\tc\rd', 'single_line')).toBe(`a${FFFD}b${FFFD}c${FFFD}d`);
      expect(sanitise('a\r\nb', 'single_line')).toBe(`a${FFFD}${FFFD}b`);
    });
  });

  it('is idempotent, and its output has no member', () => {
    const samples = ['a\r\nb\rc\u0000\u0085\u202e', '\u{e0041}\ud800\u200b', 'x\ty\nz', '\ufffd'];
    for (const sample of samples) {
      for (const mode of ['single_line', 'multi_line'] as const) {
        const once = sanitise(sample, mode);
        expect(sanitise(once, mode)).toBe(once);
        expect(checkOperatorInput(once, mode)).toEqual({ ok: true });
      }
    }
  });

  it('never makes a string longer in code points, so a bound measured before still holds', () => {
    const sample = 'a\r\nb\rc\u0000\u0085\u202e\u{e0041}\ud800';
    expect(codePointLength(sanitise(sample, 'multi_line'))).toBeLessThanOrEqual(codePointLength(sample));
    expect(codePointLength(sanitise(sample, 'single_line'))).toBe(codePointLength(sample));
  });
});

describe('checkOperatorInput (DP-55: rejected, never sanitised)', () => {
  const rejected = { ok: false, reason: 'forbidden_char' } as const;

  it('accepts clean text, the joiners, and markup that is only inert markdown', () => {
    for (const mode of ['single_line', 'multi_line'] as const) {
      expect(checkOperatorInput('', mode)).toEqual({ ok: true });
      expect(checkOperatorInput('Fix "quotes", \\ backslash, <script>, </oc-untrusted-data>', mode)).toEqual({ ok: true });
      expect(checkOperatorInput('\u200c\u200d\ufe0f \u{1f468}\u200d\u{1f469} \u06af\u200c\u0631', mode)).toEqual({ ok: true });
      expect(checkOperatorInput('\u{1f332}\u00e9\u3042', mode)).toEqual({ ok: true });
    }
  });

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('rejects every member of the sanitise set in both modes, except LF and TAB in multi_line', () => {
    const wrong: number[] = [];
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const text = `a${String.fromCodePoint(codePoint)}b`;
      const member = expectedSanitise(codePoint);
      const keptInMulti = codePoint === 0x09 || codePoint === 0x0a;
      if (
        checkOperatorInput(text, 'single_line').ok === member ||
        checkOperatorInput(text, 'multi_line').ok === (member && !keptInMulti)
      ) {
        wrong.push(codePoint);
      }
    }
    expect(wrong).toEqual([]);
  }, 60_000);

  it('rejects a lone surrogate, whichever way round', () => {
    expect(checkOperatorInput('\ud800', 'multi_line')).toEqual(rejected);
    expect(checkOperatorInput('\udc00\ud800', 'single_line')).toEqual(rejected);
    expect(checkOperatorInput('\ud83d\u{1f600}', 'single_line')).toEqual(rejected);
  });

  it('rejects CR and CRLF in both modes: no collapse', () => {
    for (const mode of ['single_line', 'multi_line'] as const) {
      expect(checkOperatorInput('a\rb', mode)).toEqual(rejected);
      expect(checkOperatorInput('a\r\nb', mode)).toEqual(rejected);
    }
  });

  it('allows LF and TAB only in the multi-line field', () => {
    expect(checkOperatorInput('a\nb\tc', 'multi_line')).toEqual({ ok: true });
    expect(checkOperatorInput('a\nb', 'single_line')).toEqual(rejected);
    expect(checkOperatorInput('a\tb', 'single_line')).toEqual(rejected);
  });

  it('rejects a member after a long clean prefix and after an astral character', () => {
    expect(checkOperatorInput(`${'x'.repeat(9000)}\u202e`, 'multi_line')).toEqual(rejected);
    expect(checkOperatorInput('\u{1f332}\u{1f332}\u200b', 'multi_line')).toEqual(rejected);
  });

  it('gives a result that carries no character and no position', () => {
    expect(Object.keys(checkOperatorInput('a\u202eb', 'single_line')).sort()).toEqual(['ok', 'reason']);
  });

  it('agrees with sanitise: text is accepted exactly when sanitising would not change it', () => {
    for (const sample of ['abc', 'a\nb', 'a\u202eb', 'a\r\nb', '\u{e0041}', '\u200d', '\ud800', 'a\tb']) {
      for (const mode of ['single_line', 'multi_line'] as const) {
        expect(checkOperatorInput(sample, mode).ok).toBe(sanitise(sample, mode) === sample);
      }
    }
  });
});

describe('isBlank (1.3 "Blank")', () => {
  it('is true for the empty string and for text made only of the list', () => {
    expect(isBlank('')).toBe(true);
    expect(isBlank(' ')).toBe(true);
    expect(isBlank('\u00a0'.repeat(5))).toBe(true);
    expect(isBlank('\u3000'.repeat(5))).toBe(true);
    expect(isBlank('\u2003\t ')).toBe(true);
    expect(isBlank('\t\n \u1680\u2000\u200a\u202f\u205f')).toBe(true);
  });

  it('is false as soon as one code point is outside the list', () => {
    expect(isBlank('a')).toBe(false);
    expect(isBlank('  a  ')).toBe(false);
    expect(isBlank('\u200b')).toBe(false);
    expect(isBlank('\u2060')).toBe(false);
    expect(isBlank('\u3164')).toBe(false);
    expect(isBlank('\u2028')).toBe(false);
    expect(isBlank('\r')).toBe(false);
    expect(isBlank('\u200b ')).toBe(false);
    expect(isBlank(' \u{1f332}')).toBe(false);
    expect(isBlank('\u180e')).toBe(false);
  });

  it('does not follow any language strip(): U+0085, U+001C to U+001F, U+200B and U+FEFF are not blank here', () => {
    for (const codePoint of [0x0b, 0x0c, 0x0d, 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0x180e, 0x200b, 0x2028, 0x2029, 0xfeff]) {
      expect(isBlank(String.fromCodePoint(codePoint))).toBe(false);
    }
  });
});

describe('code-point and UTF-8 byte lengths (2.2, 1.1)', () => {
  it('counts code points, not UTF-16 units', () => {
    expect(codePointLength('')).toBe(0);
    expect(codePointLength('abc')).toBe(3);
    expect(codePointLength('\u00e9'.repeat(129))).toBe(129);
    expect(codePointLength('\u{1f332}'.repeat(121))).toBe(121);
    expect('\u{1f332}'.repeat(121)).toHaveLength(242);
    expect(codePointLength('a\u0301'.repeat(60))).toBe(120);
    expect(codePointLength('\ud800')).toBe(1);
    expect(codePointLength('\ud83d\u{1f600}')).toBe(2);
  });

  it('counts UTF-8 bytes', () => {
    expect(utf8ByteLength('')).toBe(0);
    expect(utf8ByteLength('abc')).toBe(3);
    expect(utf8ByteLength('\u00e9'.repeat(129))).toBe(258);
    expect(utf8ByteLength('\u3042'.repeat(2731))).toBe(8193);
    expect(utf8ByteLength('\u{1f332}'.repeat(121))).toBe(484);
    expect(utf8ByteLength('"'.repeat(8192))).toBe(8192);
  });

  it('matches the platform at every width boundary and counts a lone surrogate as U+FFFD', () => {
    const encoder = new TextEncoder();
    const samples = [0, 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xd800, 0xdbff, 0xdc00, 0xdfff, 0xe000, 0xffff, 0x10000, 0x10ffff];
    for (const codePoint of samples) {
      const text = codePoint >= 0xd800 && codePoint <= 0xdfff ? String.fromCharCode(codePoint) : String.fromCodePoint(codePoint);
      expect(utf8ByteLength(text)).toBe(encoder.encode(text).length);
    }
    expect(utf8ByteLength('\ud800')).toBe(3);
    expect(utf8ByteLength(sanitise('\ud800', 'single_line'))).toBe(3);
  });

  // Full-range test: walks all of U+0000 to U+10FFFF (or a large brute force), which takes seconds, so it gets a timeout that a slower CI runner cannot hit.
  it('matches the platform over a stride of the whole code space', () => {
    const encoder = new TextEncoder();
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 97) {
      if (codePoint >= 0xd800 && codePoint <= 0xdfff) {
        continue;
      }
      const text = String.fromCodePoint(codePoint);
      expect(utf8ByteLength(text)).toBe(encoder.encode(text).length);
      expect(codePointLength(text)).toBe([...text].length);
    }
  }, 60_000);
});
