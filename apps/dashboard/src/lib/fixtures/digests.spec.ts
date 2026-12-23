import { describe, expect, it } from 'vitest';
import { canonicalJson, payloadDigest, pyDumps, runParametersCanonical, runParametersDigest, sha256Hex, type Json } from './digests';
import { readFixture, type JsonObject } from './load';

const ascii = { ensureAscii: true };
const utf8 = { ensureAscii: false };

describe('pyDumps (Python json.dumps, sort_keys, compact separators)', () => {
  it('writes scalars, arrays and sorted objects', () => {
    expect(pyDumps(null, ascii)).toBe('null');
    expect(pyDumps(true, ascii)).toBe('true');
    expect(pyDumps(false, ascii)).toBe('false');
    expect(pyDumps(-7, ascii)).toBe('-7');
    expect(pyDumps([1, [2, null]], ascii)).toBe('[1,[2,null]]');
    expect(pyDumps({ b: 1, a: { d: 2, c: 3 } }, ascii)).toBe('{"a":{"c":3,"d":2},"b":1}');
    expect(pyDumps({}, ascii)).toBe('{}');
  });

  it('sorts keys by code point, not by UTF-16 unit', () => {
    // U+FFFF sorts before U+10000 by code point; the UTF-16 unit of U+10000 (0xD800) sorts before 0xFFFF.
    expect(pyDumps({ '\u{10000}': 1, '\uffff': 2 }, utf8)).toBe('{"\uffff":2,"\u{10000}":1}');
    expect(pyDumps({ ab: 1, a: 2 }, ascii)).toBe('{"a":2,"ab":1}');
    expect(pyDumps({ a: 1, a2: 3 }, ascii)).toBe('{"a":1,"a2":3}');
  });

  it('escapes the way ensure_ascii=True does, DEL and astral included', () => {
    expect(pyDumps('a"b\\c\n\r\t\b\f', ascii)).toBe('"a\\"b\\\\c\\n\\r\\t\\b\\f"');
    expect(pyDumps('\u0001\u001f', ascii)).toBe('"\\u0001\\u001f"');
    expect(pyDumps('caf\u00e9', ascii)).toBe('"caf\\u00e9"');
    expect(pyDumps('a\u007fb', ascii)).toBe('"a\\u007fb"');
    expect(pyDumps('\u2028', ascii)).toBe('"\\u2028"');
    expect(pyDumps('\u{1F332}', ascii)).toBe('"\\ud83c\\udf32"');
    expect(pyDumps('\ud800', ascii)).toBe('"\\ud800"');
  });

  it('keeps non-ASCII raw with ensure_ascii=False and escapes only controls and quotes', () => {
    expect(pyDumps('caf\u00e9 \u{1F332} \u2028 \u007f', utf8)).toBe('"caf\u00e9 \u{1F332} \u2028 \u007f"');
    expect(pyDumps('\u0000', utf8)).toBe('"\\u0000"');
    expect(pyDumps('x', utf8)).toBe('"x"');
  });

  it('refuses what cannot be written: floats, unsafe integers, lone surrogates in UTF-8 mode', () => {
    expect(() => pyDumps(1.5, ascii)).toThrow('safe integers');
    expect(() => pyDumps(2 ** 53, ascii)).toThrow('safe integers');
    expect(() => pyDumps('\ud800', utf8)).toThrow('lone surrogate');
    expect(() => pyDumps('\udc00', utf8)).toThrow('lone surrogate');
    expect(() => pyDumps('\ud800x', utf8)).toThrow('lone surrogate');
  });
});

interface Vectors {
  payload: { id: string; digest: string }[];
  canonical_json: { id: string; value: Json; canonical_ensure_ascii_false: string; sha256_ensure_ascii_false: string; canonical_ensure_ascii_true: string; sha256_ensure_ascii_true: string }[];
  run_parameters: { inputs: { [key: string]: Json }; canonical: string; digest: string; must_not_equal: { [name: string]: string } };
}
const vectors = (readFixture('host/digest-vectors.json') as JsonObject)['vectors'] as unknown as Vectors;

describe('host/digest-vectors.json (each vector also reproduced by Python hashlib and oc_controller.Payload.digest())', () => {
  it('Tier A Payload.digest() vectors: ASCII, non-ASCII, astral, U+2028, DEL', () => {
    const payloads = (readFixture('host/payloads.json') as JsonObject)['payloads'] as unknown as { id: string; payload: { [key: string]: Json } }[];
    expect(vectors.payload.map((v) => v.id)).toEqual(payloads.map((p) => p.id));
    for (const v of vectors.payload) {
      expect(payloadDigest(payloads.find((p) => p.id === v.id)!.payload)).toBe(v.digest);
      expect(v.digest).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(payloads.map((p) => p.id)).toEqual(expect.arrayContaining(['ascii', 'non-ascii', 'astral', 'u2028', 'del']));
  });

  it('canonical JSON vectors, both serialisations', () => {
    for (const v of vectors.canonical_json) {
      expect(canonicalJson(v.value)).toBe(v.canonical_ensure_ascii_false);
      expect(sha256Hex(canonicalJson(v.value))).toBe(v.sha256_ensure_ascii_false);
      expect(pyDumps(v.value, ascii)).toBe(v.canonical_ensure_ascii_true);
      expect(sha256Hex(pyDumps(v.value, ascii))).toBe(v.sha256_ensure_ascii_true);
    }
  });

  it('run_parameters vector (V16(d)): the hand-fixed digest and the wrong compositions', () => {
    const rp = vectors.run_parameters;
    expect(runParametersCanonical(rp.inputs)).toBe(rp.canonical);
    expect(runParametersDigest(rp.inputs)).toBe(rp.digest);
    // the digest is a literal from an independent computation (Python hashlib), reviewed once
    expect(rp.digest).toBe('86bcbbbd502c2a8d26f5a464d13739faaffef53b55c8872f24ab362046aa8cae');
    const domain = 'oc-wf-params-v1:';
    expect(sha256Hex(domain + pyDumps(rp.canonical, utf8))).toBe(rp.must_not_equal['canonical_through_json_dumps_twice']);
    expect(sha256Hex(domain + pyDumps(rp.inputs, ascii))).toBe(rp.must_not_equal['ensure_ascii_true']);
    expect(sha256Hex(rp.canonical)).toBe(rp.must_not_equal['no_domain_tag']);
    for (const wrong of Object.values(rp.must_not_equal)) {
      expect(wrong).not.toBe(rp.digest);
    }
  });

  it('hashes raw bytes as well as text', () => {
    expect(sha256Hex(new Uint8Array([97]))).toBe(sha256Hex('a'));
  });
});
