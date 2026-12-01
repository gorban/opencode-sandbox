import { describe, expect, it } from 'vitest';
import { applyPatch } from './patch';

const doc = { a: { list: [{ k: 'x', n: [1, 2, 3] }, { k: 'y', n: [4] }], 'b/c': 1 }, s: 'old' };

describe('applyPatch', () => {
  it('sets a member that is absent, and never touches the input', () => {
    const r = applyPatch(doc, [{ op: 'set', path: '/t', value: 'new' }, { op: 'set', path: '/a/list/*/z', value: 0 }]);
    expect(r.changed).toBe(true);
    expect(r.value).toMatchObject({ t: 'new', s: 'old', a: { list: [{ z: 0 }, { z: 0 }] } });
    expect(doc).not.toHaveProperty('t');
  });

  it('refuses a set that would overwrite a present member (a set may only add)', () => {
    expect(() => applyPatch(doc, [{ op: 'set', path: '/s', value: 'new' }])).toThrow('would overwrite a present member');
    expect(() => applyPatch(doc, [{ op: 'set', path: '/a/list/*/k', value: 'x' }])).toThrow('would overwrite');
  });

  it('relabels a present member, and refuses to relabel an absent one', () => {
    expect(applyPatch(doc, [{ op: 'relabel', path: '/s', value: 'new' }]).value).toMatchObject({ s: 'new' });
    expect(() => applyPatch(doc, [{ op: 'relabel', path: '/nothing', value: 1 }])).toThrow('absent member');
  });

  it('defaults only an absent member', () => {
    expect(applyPatch(doc, [{ op: 'default', path: '/s', value: 'x' }]).changed).toBe(false);
    const r = applyPatch(doc, [{ op: 'default', path: '/a/list/*/t', value: 'x' }]);
    expect(r.changed).toBe(true);
    expect((r.value as typeof doc).a.list.map((e) => (e as { t?: string }).t)).toEqual(['x', 'x']);
  });

  it('deletes a present member and ignores an absent one', () => {
    expect(applyPatch(doc, [{ op: 'delete', path: '/a/list/*/k' }]).value).toMatchObject({ a: { list: [{ n: [1, 2, 3] }, { n: [4] }] } });
    expect(applyPatch(doc, [{ op: 'delete', path: '/nothing' }]).changed).toBe(false);
  });

  it('maps string values through a table and leaves the rest', () => {
    const r = applyPatch(doc, [{ op: 'map', path: '/a/list/*/k', table: { x: 'X' } }, { op: 'map', path: '/a/b~1c', table: { 1: 'one' } }]);
    expect(r.value).toMatchObject({ a: { list: [{ k: 'X' }, { k: 'y' }], 'b/c': 1 } });
    expect(applyPatch(doc, [{ op: 'map', path: '/s', table: { other: 'z' } }]).changed).toBe(false);
  });

  it('truncates arrays longer than max, wildcard parents included', () => {
    expect(applyPatch(doc, [{ op: 'truncate', path: '/a/list/*/n', max: 1 }]).value).toMatchObject({ a: { list: [{ n: [1] }, { n: [4] }] } });
    expect(applyPatch(doc, [{ op: 'truncate', path: '/a/list', max: 5 }]).changed).toBe(false);
    expect(applyPatch(doc, [{ op: 'truncate', path: '/s', max: 1 }]).changed).toBe(false);
  });

  it('walks indices, skips missing branches and scalars, and uses the wildcard as a last token', () => {
    expect(applyPatch(doc, [{ op: 'relabel', path: '/a/list/1/k', value: 'Y' }]).value).toMatchObject({ a: { list: [{ k: 'x' }, { k: 'Y' }] } });
    expect(applyPatch(doc, [{ op: 'relabel', path: '/a/list/9/k', value: 'Y' }]).changed).toBe(false);
    expect(applyPatch(doc, [{ op: 'set', path: '/s/deeper/k', value: 'Y' }]).changed).toBe(false);
    expect(applyPatch(doc, [{ op: 'set', path: '/nope/deeper/k', value: 'Y' }]).changed).toBe(false);
    expect(applyPatch({ l: [null, 'a'] }, [{ op: 'set', path: '/l/*/k', value: 1 }]).changed).toBe(false);
    expect(applyPatch({ l: [1, 2] }, [{ op: 'map', path: '/l/*', table: { 1: 'x' } }]).changed).toBe(false);
    expect(applyPatch({ l: [1, 2] }, [{ op: 'relabel', path: '/l/1', value: 9 }]).value).toEqual({ l: [1, 9] });
    expect(applyPatch({ l: ['a', 'b'] }, [{ op: 'map', path: '/l/*', table: { a: 'z' } }]).value).toEqual({ l: ['z', 'b'] });
  });

  it('accepts on an array only * or a plain decimal index: 0x1, " 1", 1e0, 01, an empty token and a sign reach nothing (R6-2)', () => {
    const doc = { list: [{ k: 'a' }, { k: 'b' }] };
    for (const token of ['', '0x1', ' 1', '1 ', '1e0', '01', '+1', '-0', '1.0']) {
      expect(applyPatch(doc, [{ op: 'relabel', path: `/list/${token}/k`, value: 'x' }]).changed, JSON.stringify(token)).toBe(false);
      expect(applyPatch(doc, [{ op: 'relabel', path: `/list/${token}`, value: 'x' }]).changed, JSON.stringify(token)).toBe(false);
    }
    expect(applyPatch(doc, [{ op: 'set', path: '/list//k', value: 'x' }]).changed).toBe(false);
    expect(applyPatch(doc, [{ op: 'relabel', path: '/list/0/k', value: 'x' }]).value).toEqual({ list: [{ k: 'x' }, { k: 'b' }] });
    expect(applyPatch(doc, [{ op: 'relabel', path: '/list/1/k', value: 'y' }]).value).toEqual({ list: [{ k: 'a' }, { k: 'y' }] });
  });

  it('creates an own key even when it is named __proto__', () => {
    const r = applyPatch({ o: {} }, [{ op: 'set', path: '/o/__proto__', value: 1 }]);
    expect(Object.keys((r.value as { o: object }).o)).toEqual(['__proto__']);
  });

  it('reads and writes only own members: map and truncate ignore inherited names, and map writes an own key (S-P2-4)', () => {
    const base = { s: 'x', list: [1, 2, 3] };
    // `constructor`, `toString` and `__proto__` are inherited, never own members of a parsed frame
    for (const key of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
      expect(applyPatch(base, [{ op: 'map', path: `/${key}`, table: { x: 'y' } }]).changed, key).toBe(false);
      expect(applyPatch(base, [{ op: 'truncate', path: `/${key}`, max: 0 }]).changed, key).toBe(false);
      expect(applyPatch(base, [{ op: 'delete', path: `/${key}` }]).changed, key).toBe(false);
    }
    const mapped = applyPatch(JSON.parse('{"__proto__": "x", "k": "a"}') as never, [{ op: 'map', path: '/__proto__', table: { x: 'y' } }]);
    expect(Object.keys(mapped.value as object)).toEqual(['__proto__', 'k']);
    expect(Object.getPrototypeOf(mapped.value)).toBe(Object.prototype);
    expect(Object.getOwnPropertyDescriptor(mapped.value, '__proto__')?.value).toBe('y');
    expect(applyPatch(base, [{ op: 'map', path: '/s', table: { constructor: 'z', toString: 'z' } }]).changed).toBe(false);
  });
});
