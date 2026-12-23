// generated/ucs2length.ts is a copy of Ajv's own `ajv/dist/runtime/ucs2length` (WALKTHROUGH 2.3: "a copy of Ajv's 15-line function with a
// test against Ajv's own"). It must give the same count for every string, and that count is the code-point count the schema's
// maxLength and minLength mean (2.2: Python len(str), Rust chars().count()).
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import ucs2length from './ucs2length';

const ajvOwn = (createRequire(import.meta.url)('ajv/dist/runtime/ucs2length') as { default: (s: string) => number }).default;
const codePoints = (s: string): number => [...s].length;

const HI = '\ud83d';
const LO = '\ude00';
const CASES = [
  '', 'a', 'abc', 'café', '\u0000', '�', '￿', '\u{1F600}', '\u{1F600}\u{1F600}', 'a\u{1F600}b', '\u{10000}', '\u{10FFFF}',
  HI, LO, HI + HI, LO + LO, LO + HI, HI + 'a', 'a' + HI, HI + LO + LO, HI + HI + LO, 'x' + HI + LO + HI, '\ud800􏰀', '􏿿', '퟿'
];

describe('the vendored ucs2length', () => {
  it('counts a surrogate pair once, and a lone or reversed surrogate once each', () => {
    expect(ucs2length('\u{1F600}')).toBe(1);
    expect(ucs2length('\u{1F600}'.repeat(5))).toBe(5);
    expect(ucs2length(HI)).toBe(1);
    expect(ucs2length(LO)).toBe(1);
    expect(ucs2length(LO + HI)).toBe(2);
    expect(ucs2length(HI + HI + LO)).toBe(2);
    expect(ucs2length('a\u{1F600}b')).toBe(3);
    expect('\u{1F600}').toHaveLength(2); // what .length would have said
  });

  it('counts every lone and misordered surrogate as one, as the loop over UTF-16 units does', () => {
    const cases: [string, number, string][] = [
      [HI, 1, 'a lone high surrogate'],
      [LO, 1, 'a lone low surrogate'],
      ['abc' + HI, 4, 'a high surrogate at the end'],
      [HI + 'abc', 4, 'a high surrogate before a letter'],
      [LO + 'abc', 4, 'a low surrogate at the start'],
      [LO + HI, 2, 'a reversed pair'],
      ['a' + LO + HI + 'b', 4, 'a reversed pair in the middle'],
      [HI + HI, 2, 'two high surrogates'],
      [LO + LO, 2, 'two low surrogates'],
      [HI + HI + LO, 2, 'a high surrogate, then a pair'],
      [HI + LO + LO, 2, 'a pair, then a low surrogate'],
      [LO + HI + LO, 2, 'a low surrogate, then a pair'],
      [HI + LO + HI, 2, 'a pair, then a high surrogate'],
      [HI + LO + HI + LO, 2, 'two pairs'],
      ['\ud7ff\ue000', 2, 'the code units just outside the surrogate range'],
      ['', 0, 'the empty string']
    ];
    for (const [text, expected, why] of cases) {
      expect(ucs2length(text), why).toBe(expected);
      expect(ajvOwn(text), `${why} (Ajv)`).toBe(expected);
    }
  });

  it('equals Ajv own function, and the code-point count, on named cases', () => {
    for (const s of CASES) {
      expect(ucs2length(s), JSON.stringify(s)).toBe(ajvOwn(s));
      expect(ucs2length(s), JSON.stringify(s)).toBe(codePoints(s));
    }
  });

  it('equals Ajv own function on 20,000 pseudo-random strings drawn from the code units that matter', () => {
    const units = ['a', 'Z', '0', 'é', '中', '퟿', '\ud800', '\ud83d', '\udbff', '\udc00', '\ude00', '\udfff', '', '￿'];
    let seed = 20261201;
    const next = (n: number): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed % n;
    };
    for (let i = 0; i < 20000; i++) {
      let s = '';
      for (let j = next(12); j > 0; j--) s += units[next(units.length)];
      expect(ucs2length(s), JSON.stringify(s)).toBe(ajvOwn(s));
      expect(ucs2length(s), JSON.stringify(s)).toBe(codePoints(s));
    }
  });
});
