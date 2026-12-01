import { afterEach, describe, expect, it, vi } from 'vitest';
import { MAX_DEPTH, MAX_SAFE_INTEGER, WIRE_CODE, parseFrame, type ParseReason } from './parse';

const CAP = 1 << 20;
const encode = (text: string): Uint8Array => new TextEncoder().encode(text);

/**
 * Runs `parseFrame`. When the frame is rejected it runs it again with `JSON.parse` stubbed to accept
 * anything, and asserts the same failure: the scanner decides alone, and the `JSON.parse` fallback
 * cannot mask a scanner that is too lax.
 */
function run(input: Uint8Array, cap: number): ReturnType<typeof parseFrame> {
  const result = parseFrame(input, cap);
  if (!result.ok) {
    const stub = vi.spyOn(JSON, 'parse').mockReturnValue({});
    try {
      expect(parseFrame(input, cap)).toEqual(result);
    } finally {
      stub.mockRestore();
    }
  }
  return result;
}

const parse = (text: string, cap = CAP) => run(encode(text), cap);
const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);

function expectFailure(result: ReturnType<typeof parseFrame>, reason: ParseReason): void {
  expect(result).toEqual({ ok: false, reason, code: WIRE_CODE[reason] });
}

const nestedObjects = (levels: number): string =>
  `${'{"a":'.repeat(levels - 1)}{}${'}'.repeat(levels - 1)}`;

afterEach(() => {
  vi.restoreAllMocks();
});

describe('wire codes (2.5 table, 1.6)', () => {
  it('maps every reason to the wire code of the table', () => {
    expect(WIRE_CODE).toEqual({
      'parse.size': 'FRAME_TOO_LARGE',
      'parse.encoding': 'FRAME_INVALID',
      'parse.depth': 'FRAME_INVALID',
      'parse.syntax': 'FRAME_INVALID',
      'parse.duplicate_key': 'FRAME_INVALID',
      'parse.number': 'FRAME_INVALID',
      'parse.string': 'FRAME_INVALID'
    });
  });
});

describe('accepted frames', () => {
  it('parses an object with every JSON value type', () => {
    const result = parse(
      ' \t\r\n{"s":"x","n":-12,"z":0,"t":true,"f":false,"null":null,"a":[1,[],{}, "y"],"o":{"k":{}}}\n '
    );
    expect(result).toEqual({
      ok: true,
      value: { s: 'x', n: -12, z: 0, t: true, f: false, null: null, a: [1, [], {}, 'y'], o: { k: {} } }
    });
  });

  it('parses the empty object and whitespace inside containers', () => {
    expect(parse('{}')).toEqual({ ok: true, value: {} });
    expect(parse('{ "a" : [ ] , "b" : { } }')).toEqual({ ok: true, value: { a: [], b: {} } });
  });

  it('decodes every escape, and escaped surrogate pairs', () => {
    const result = parse('{"e":"\\" \\\\ \\/ \\b \\f \\n \\r \\t \\u0041 \\u00e9 \\ud83d\\ude00 \\uD83D\\uDE00"}');
    expect(result).toEqual({
      ok: true,
      value: { e: '" \\ / \b \f \n \r \t A \u00e9 \u{1f600} \u{1f600}' }
    });
  });

  it('accepts raw non-ASCII UTF-8 including astral characters, and U+FEFF inside a string', () => {
    expect(parse('{"k":"\u00e9\u{1f332}\u2028\ufeff"}')).toEqual({
      ok: true,
      value: { k: '\u00e9\u{1f332}\u2028\ufeff' }
    });
  });

  it('keeps __proto__ as an own data key and does not touch the prototype', () => {
    const result = parse('{"__proto__":{"polluted":1},"constructor":2}');
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(Object.keys(result.value)).toEqual(['__proto__', 'constructor']);
      expect(Object.getPrototypeOf(result.value)).toBe(Object.prototype);
      expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    }
  });

  it('accepts the same key in different objects and in nested arrays', () => {
    expect(parse('{"a":{"a":1},"b":[{"a":1},{"a":2}]}').ok).toBe(true);
  });

  it('accepts distinct keys that differ only by case or by an escaped neighbour', () => {
    expect(parse('{"a":1,"A":2,"a\\u0062":3}').ok).toBe(true);
  });
});

describe('parse.size (2.5, 1.1)', () => {
  it('rejects an empty frame', () => {
    expectFailure(run(new Uint8Array(0), CAP), 'parse.size');
  });

  it('accepts a frame of exactly the cap and rejects cap + 1', () => {
    const body = '{"k":"'.concat('x'.repeat(14), '"}');
    expect(body).toHaveLength(22);
    expect(parse(body, 22).ok).toBe(true);
    expectFailure(parse(body, 21), 'parse.size');
  });

  it('measures bytes, not characters', () => {
    const body = '{"k":"\u00e9"}'; // 9 characters, 10 bytes
    expect(body).toHaveLength(9);
    expect(parse(body, 10).ok).toBe(true);
    expectFailure(parse(body, 9), 'parse.size');
  });

  it('checks the size before the encoding', () => {
    expectFailure(run(bytes(0xff, 0xff, 0xff), 2), 'parse.size');
  });

  it('refuses a cap that is not a positive safe integer', () => {
    for (const cap of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
      expect(() => parseFrame(bytes(0x7b, 0x7d), cap)).toThrow(RangeError);
    }
  });
});

describe('parse.encoding (2.5)', () => {
  it('rejects a leading BOM', () => {
    expectFailure(run(bytes(0xef, 0xbb, 0xbf, 0x7b, 0x7d), CAP), 'parse.encoding');
  });

  it('rejects a BOM alone', () => {
    expectFailure(run(bytes(0xef, 0xbb, 0xbf), CAP), 'parse.encoding');
  });

  it('does not strip a BOM and then accept the frame', () => {
    expect(run(bytes(0xef, 0xbb, 0xbf, 0x7b, 0x7d), CAP).ok).toBe(false);
  });

  it.each([
    ['a lone continuation byte', [0x7b, 0x22, 0x80, 0x22, 0x7d]],
    ['a byte that never occurs (0xff)', [0x7b, 0xff, 0x7d]],
    ['an overlong NUL (C0 80)', [0x7b, 0x22, 0xc0, 0x80, 0x22, 0x7d]],
    ['an overlong slash (E0 80 AF)', [0x7b, 0x22, 0xe0, 0x80, 0xaf, 0x22, 0x7d]],
    ['an encoded surrogate (ED A0 80)', [0x7b, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x7d]],
    ['a code point above U+10FFFF (F4 90 80 80)', [0x7b, 0x22, 0xf4, 0x90, 0x80, 0x80, 0x22, 0x7d]],
    ['a truncated sequence at the end', [0x7b, 0x7d, 0xe2, 0x82]]
  ])('rejects invalid UTF-8: %s', (_name, values) => {
    expectFailure(run(Uint8Array.from(values), CAP), 'parse.encoding');
  });
});

describe('parse.depth (2.5, 2.2)', () => {
  it('accepts 16 nested containers and rejects 17', () => {
    expect(MAX_DEPTH).toBe(16);
    expect(parse(nestedObjects(16)).ok).toBe(true);
    expectFailure(parse(nestedObjects(17)), 'parse.depth');
  });

  it('counts arrays and objects together', () => {
    expect(parse(`{"a":${'['.repeat(15)}${']'.repeat(15)}}`).ok).toBe(true);
    expectFailure(parse(`{"a":${'['.repeat(16)}${']'.repeat(16)}}`), 'parse.depth');
  });

  it('counts depth by a pre-scan, so it wins over a later syntax error', () => {
    expectFailure(parse(`${nestedObjects(17).slice(0, -1)} garbage`), 'parse.depth');
    expectFailure(parse(`{"a":${'['.repeat(40)}`), 'parse.depth');
  });

  it('ignores brackets inside strings, including after an escaped quote', () => {
    expect(parse(`{"a":"${'['.repeat(40)}"}`).ok).toBe(true);
    expect(parse(`{"a":"\\"${'['.repeat(40)}"}`).ok).toBe(true);
    expect(parse(`{"a":"\\\\","b":"${'{'.repeat(40)}"}`).ok).toBe(true);
  });

  it('sees brackets after a string that ends in an escaped backslash', () => {
    expectFailure(parse(`{"a":"\\\\"${'['.repeat(17)}`), 'parse.depth');
  });

  it('never lets a stray closer lower the count below zero', () => {
    expectFailure(parse(`${']'.repeat(10)}${nestedObjects(17)}`), 'parse.depth');
    expectFailure(parse(`${'}'.repeat(10)}${nestedObjects(17)}`), 'parse.depth');
  });

  it('counts a closer that returns to a lower level', () => {
    expect(parse(`{"a":${'['.repeat(15)}${']'.repeat(15)},"b":${'['.repeat(15)}${']'.repeat(15)}}`).ok).toBe(true);
  });

  it('copes with an unterminated string and a trailing backslash in the pre-scan', () => {
    expectFailure(parse('{"a":"abc'), 'parse.syntax');
    expectFailure(parse('{"a":"abc\\'), 'parse.syntax');
  });
});

describe('parse.syntax (2.5)', () => {
  it.each([
    ['whitespace only', ' \n\t '],
    ['a top-level array', '[]'],
    ['a top-level string', '"x"'],
    ['a top-level number', '1'],
    ['a top-level literal', 'null'],
    ['text before the object', 'x{}'],
    ['an unterminated object', '{'],
    ['an unterminated object after a key', '{"a"'],
    ['a missing colon', '{"a" 1}'],
    ['a missing value', '{"a":}'],
    ['a missing value at the end', '{"a":'],
    ['a non-string key', '{1:2}'],
    ['a single-quoted key', "{'a':1}"],
    ['an unquoted key', '{a:1}'],
    ['a trailing comma in an object', '{"a":1,}'],
    ['a leading comma in an object', '{,"a":1}'],
    ['a missing comma in an object', '{"a":1 "b":2}'],
    ['a trailing comma in an array', '{"a":[1,]}'],
    ['a missing comma in an array', '{"a":[1 2]}'],
    ['an unterminated array', '{"a":[1'],
    ['an unterminated array after a comma', '{"a":[1,'],
    ['text after the object', '{} x'],
    ['a second object', '{}{}'],
    ['a comment', '{"a":1 /* c */}'],
    ['a misspelt true', '{"a":tru}'],
    ['a capital True', '{"a":True}'],
    ['a misspelt false', '{"a":fals}'],
    ['a misspelt null', '{"a":nul}'],
    ['an unknown letter', '{"a":x}'],
    ['a capital N that is not NaN', '{"a":Nope}'],
    ['a capital I that is not Infinity', '{"a":Inf}'],
    ['a plus sign', '{"a":+1}'],
    ['a bare minus', '{"a":-}'],
    ['a leading zero', '{"a":01}'],
    ['two zeros', '{"a":00}'],
    ['a hex number', '{"a":0x10}'],
    ['a minus inside a number', '{"a":1-2}'],
    ['a plus inside a number', '{"a":1+2}'],
    ['a minus after a minus', '{"a":--1}'],
    ['a trailing dot', '{"a":1.}'],
    ['a bare exponent letter', '{"a":1e}'],
    ['an exponent sign with no digits', '{"a":1e+}'],
    ['a dot with no integer part', '{"a":-.5}'],
    ['a leading zero before a fraction', '{"a":01.5}'],
    ['an exponent right after a dot', '{"a":0.e1}'],
    ['a raw LF in a string', '{"a":"x\ny"}'],
    ['a raw TAB in a string', '{"a":"x\ty"}'],
    ['a raw NUL in a string', '{"a":"x\u0000y"}'],
    ['a raw US (U+001F) in a string', '{"a":"x\u001fy"}'],
    ['a raw control character in a key', '{"a\nb":1}'],
    ['an unterminated string', '{"a":"x'],
    ['an unterminated key', '{"a'],
    ['an unknown escape', '{"a":"\\x"}'],
    ['an escaped single quote', "{\"a\":\"\\'\"}"],
    ['a backslash at the end of the text', '{"a":"\\'],
    ['a short unicode escape', '{"a":"\\u12"}'],
    ['a non-hex unicode escape', '{"a":"\\u12G4"}'],
    ['a unicode escape cut by the end', '{"a":"\\u12']
  ])('rejects %s', (_name, text) => {
    expectFailure(parse(text), 'parse.syntax');
  });

  it.each([0x0b, 0x0c, 0xa0, 0x85, 0x1680, 0x2028, 0x3000, 0xfeff])(
    'accepts only space, TAB, LF and CR as whitespace: code point %d is not',
    (codePoint) => {
      const odd = String.fromCodePoint(codePoint);
      expectFailure(parse(`${odd}{}`), codePoint === 0xfeff ? 'parse.encoding' : 'parse.syntax');
      expectFailure(parse(`{}${odd}`), 'parse.syntax');
      expectFailure(parse(`{${odd}"a":1}`), 'parse.syntax');
      expectFailure(parse(`{"a"${odd}:1}`), 'parse.syntax');
      expectFailure(parse(`{"a":${odd}1}`), 'parse.syntax');
      expectFailure(parse(`{"a":[1${odd}]}`), 'parse.syntax');
    }
  );

  it('reports a raw NUL as syntax, never as parse.string', () => {
    expectFailure(run(bytes(0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0x00, 0x22, 0x7d), CAP), 'parse.syntax');
  });

  it('falls back to parse.syntax if JSON.parse disagrees with the scanner (fail closed)', () => {
    vi.spyOn(JSON, 'parse').mockImplementation(() => {
      throw new SyntaxError('disagreement');
    });
    expectFailure(parseFrame(encode('{"a":1}'), CAP), 'parse.syntax');
  });

  it('never calls JSON.parse on text the scanner rejected', () => {
    const spy = vi.spyOn(JSON, 'parse');
    for (const text of ['{"a":1,"a":2}', '{"a":1.5}', '{"a":"\\ud800"}', '{"a":}', '[]']) {
      expect(parseFrame(encode(text), CAP).ok).toBe(false);
    }
    expect(spy).not.toHaveBeenCalled();
  });
});

describe('parse.duplicate_key (2.5)', () => {
  it('rejects a literal duplicate', () => {
    expectFailure(parse('{"a":1,"a":2}'), 'parse.duplicate_key');
  });

  it('rejects a duplicate after unescaping (a, written literally and as a unicode escape)', () => {
    expectFailure(parse('{"a":1,"\\u0061":2}'), 'parse.duplicate_key');
    expectFailure(parse('{"\\u0061":1,"a":2}'), 'parse.duplicate_key');
    expectFailure(parse('{"\\u0061":1,"\\u0061":2}'), 'parse.duplicate_key');
  });

  it('rejects a duplicate after every kind of escape', () => {
    expectFailure(parse('{"a/b":1,"a\\/b":2}'), 'parse.duplicate_key');
    expectFailure(parse('{"\\n":1,"\\u000a":2}'), 'parse.duplicate_key');
    expectFailure(parse('{"\u00e9":1,"\\u00e9":2}'), 'parse.duplicate_key');
    expectFailure(parse('{"\u{1f600}":1,"\\ud83d\\ude00":2}'), 'parse.duplicate_key');
  });

  it('rejects a duplicate that is not adjacent, and in a nested object', () => {
    expectFailure(parse('{"a":1,"b":2,"a":3}'), 'parse.duplicate_key');
    expectFailure(parse('{"x":{"a":1,"a":2}}'), 'parse.duplicate_key');
    expectFailure(parse('{"x":[{"a":1,"a":2}]}'), 'parse.duplicate_key');
  });

  it('rejects a duplicate __proto__', () => {
    expectFailure(parse('{"__proto__":1,"__proto__":2}'), 'parse.duplicate_key');
  });

  it('treats keys as exact strings: no case folding, no normalisation', () => {
    expect(parse('{"\u00e9":1,"e\u0301":2}').ok).toBe(true);
  });
});

describe('parse.number (2.5, 2.2)', () => {
  it.each([
    ['a float', '1.0'],
    ['a small float', '0.5'],
    ['a negative float', '-1.5'],
    ['an exponent', '1e2'],
    ['a capital exponent', '1E2'],
    ['a signed exponent', '1e+2'],
    ['a negative exponent', '1e-2'],
    ['1e400', '1e400'],
    ['-0', '-0'],
    ['-0.0', '-0.0'],
    ['-0e0', '-0e0'],
    ['NaN', 'NaN'],
    ['Infinity', 'Infinity'],
    ['-Infinity', '-Infinity'],
    ['2^53', '9007199254740992'],
    ['2^53 + 1', '9007199254740993'],
    ['-(2^53)', '-9007199254740992'],
    ['a 16-digit integer above the range', '9999999999999999'],
    ['a 5000-digit integer', '1'.repeat(5000)],
    ['a negative 5000-digit integer', `-${'9'.repeat(5000)}`]
  ])('rejects %s', (_name, token) => {
    expectFailure(parse(`{"a":${token}}`), 'parse.number');
    expectFailure(parse(`{"a":[${token}]}`), 'parse.number');
  });

  it.each([
    ['zero', '0', 0],
    ['one', '1', 1],
    ['minus one', '-1', -1],
    ['2^53 - 1', '9007199254740991', 9007199254740991],
    ['-(2^53 - 1)', '-9007199254740991', -9007199254740991]
  ])('accepts %s', (_name, token, value) => {
    expect(MAX_SAFE_INTEGER).toBe(9007199254740991);
    expect(parse(`{"a":${token}}`)).toEqual({ ok: true, value: { a: value } });
  });

  it('accepts a number before a comma, a bracket and whitespace', () => {
    expect(parse('{"a":[1,2 ,3\n],"b":4 }')).toEqual({ ok: true, value: { a: [1, 2, 3], b: 4 } });
  });

  it('ends a number at its longest valid prefix, and what follows is a syntax error', () => {
    for (const [tail, reason] of [
      ['1.', 'parse.syntax'],
      ['1e', 'parse.syntax'],
      ['1e+', 'parse.syntax'],
      ['-.5', 'parse.syntax'],
      ['01.5', 'parse.syntax'],
      ['0.e1', 'parse.syntax'],
      ['00', 'parse.syntax'],
      ['12a', 'parse.syntax']
    ] as const) {
      expectFailure(parse(`{"a":${tail}}`), reason);
    }
  });

  it('reads a NaN or Infinity literal as parse.number even when more text follows', () => {
    expectFailure(parse('{"a":Infinity,"b":1}'), 'parse.number');
  });
});

describe('parse.string (2.5)', () => {
  it.each([
    ['an escaped NUL', '\\u0000'],
    ['an escaped NUL among text', 'a\\u0000b'],
    ['a lone high surrogate', '\\ud800'],
    ['a lone high surrogate at the top of the range', '\\udbff'],
    ['a lone low surrogate', '\\udc00'],
    ['a lone low surrogate at the top of the range', '\\udfff'],
    ['a high surrogate then text', '\\ud83dx'],
    ['a high surrogate then a plain escape', '\\ud83d\\u0041'],
    ['a high surrogate then a high surrogate', '\\ud83d\\ud83d'],
    ['a high surrogate then a raw astral character', '\\ud83d\u{1f600}'],
    ['a high surrogate then the end of the string', '\\ud83d'],
    ['a low surrogate then a high surrogate (wrong order)', '\\ude00\\ud83d'],
    ['a pair, then a lone low surrogate', '\\ud83d\\ude00\\ude00']
  ])('rejects %s in a value', (_name, content) => {
    expectFailure(parse(`{"a":"${content}"}`), 'parse.string');
  });

  it('rejects the same in a key', () => {
    expectFailure(parse('{"\\ud800":1}'), 'parse.string');
    expectFailure(parse('{"\\u0000":1}'), 'parse.string');
    expectFailure(parse('{"a\\udc00":1}'), 'parse.string');
  });

  it('rejects them inside nested values and arrays', () => {
    expectFailure(parse('{"a":[{"b":"\\ud800"}]}'), 'parse.string');
  });

  it.each([
    ['non-hex digits', '\\ud800\\uZZZZ'],
    ['two digits', '\\ud800\\u12'],
    ['no digits at the end of the string', '\\ud800\\u'],
    ['three digits', '\\ud83d\\u123'],
    ['one bad digit in four', '\\ud83d\\u12G4'],
    ['a non-unicode escape', '\\ud83d\\x'],
    ['a lone low surrogate then a malformed escape', '\\udc00\\uZZZZ'],
    ['a high surrogate, a high surrogate, a malformed escape', '\\ud800\\ud800\\uZZZZ'],
    ['an escaped NUL then a malformed escape', '\\u0000\\uZZZZ'],
    ['a high surrogate then an unterminated escape', '\\ud800\\']
  ])('a malformed escape after a high surrogate is parse.syntax, not parse.string: %s', (_name, content) => {
    expectFailure(parse(`{"a":"${content}"}`), 'parse.syntax');
    expectFailure(parse(`{"\\ud800\\uZZZZ":1}`), 'parse.syntax');
  });

  it('accepts a surrogate pair and a boundary pair', () => {
    expect(parse('{"a":"\\ud800\\udc00\\udbff\\udfff"}')).toEqual({
      ok: true,
      value: { a: '\u{10000}\u{10ffff}' }
    });
  });

  it('accepts characters next to the surrogate range', () => {
    expect(parse('{"a":"\\ud7ff\\ue000"}')).toEqual({ ok: true, value: { a: '\ud7ff\ue000' } });
  });
});

describe('stage order (2.5: size, encoding, depth, then the parse)', () => {
  it('reports the depth pre-scan before anything the scanner would find', () => {
    expectFailure(parse(`{"a":1,"a":2,"b":${'['.repeat(17)}`), 'parse.depth');
  });
});

// These frames have more than one defect after the depth stage. The design does not order such
// defects and Python's `json.loads` hooks cannot reproduce this order, so these tests describe
// this TypeScript scanner only. Never export these frames to the shared corpus, `verdicts.json` or
// another language's runner: every shared `parse.*` case holds exactly one defect.
describe('TypeScript-only ordering of frames with several defects (never export to the shared corpus)', () => {
  it('a duplicate key and a float: the earlier one in the text is reported', () => {
    expectFailure(parse('{"a":1,"a":2,"b":1.5}'), 'parse.duplicate_key');
    expectFailure(parse('{"b":1.5,"a":1,"a":2}'), 'parse.number');
  });

  it('a lone surrogate and a later syntax error', () => {
    expectFailure(parse('{"a":"\\ud800","b":}'), 'parse.string');
  });

  it('a valid number prefix followed by more number characters: the lexers disagree, so no shared row', () => {
    // TypeScript and Python classify the prefix (`-0`, `1.5`); Rust's serde_json rejects the whole token
    // while lexing, as parse.syntax.
    for (const tail of ['-01', '1.5e', '1.5e+', '1.5.2', '1e5.2']) {
      expectFailure(parse(`{"a":${tail}}`), 'parse.number');
    }
  });

  it('a top level that is not an object and a float or NaN inside it: the top-level rule is first', () => {
    expectFailure(parse('[1.5]'), 'parse.syntax');
    expectFailure(parse('NaN'), 'parse.syntax');
  });
});
