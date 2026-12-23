import { describe, expect, it } from 'vitest';
import { applyPatch, byCodeUnit, checkDeclared, type PatchOp, type Touch } from './patch';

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

describe('array holes: no step leaves a null behind', () => {
  const list = { l: [10, 20] };

  it('refuses a set at an index past the end of an array, and appends at the end', () => {
    expect(() => applyPatch(list, [{ op: 'set', path: '/l/5', value: 1 }])).toThrow('past the end of an array (index 5, length 2)');
    expect(() => applyPatch(list, [{ op: 'set', path: '/l/3', value: 1 }])).toThrow('would leave a hole');
    expect(applyPatch(list, [{ op: 'set', path: '/l/2', value: 30 }]).value).toEqual({ l: [10, 20, 30] });
    expect(applyPatch({ l: [] }, [{ op: 'set', path: '/l/0', value: 1 }]).value).toEqual({ l: [1] });
    expect(applyPatch({ l: [{ a: 1 }] }, [{ op: 'set', path: '/l/*/b', value: 1 }]).value).toEqual({ l: [{ a: 1, b: 1 }] });
  });

  it('refuses a default past the end, which holes an array the same way, and a delete of an element', () => {
    expect(() => applyPatch(list, [{ op: 'default', path: '/l/4', value: 1 }])).toThrow('would leave a hole');
    expect(applyPatch(list, [{ op: 'default', path: '/l/2', value: 30 }]).value).toEqual({ l: [10, 20, 30] });
    expect(applyPatch(list, [{ op: 'default', path: '/l/1', value: 99 }]).changed).toBe(false);
    expect(() => applyPatch(list, [{ op: 'delete', path: '/l/0' }])).toThrow('an array element; that would leave a hole');
    expect(applyPatch(list, [{ op: 'delete', path: '/l/7' }]).changed).toBe(false);
  });

  it('serialises without a null in every result it accepts', () => {
    for (const step of [{ op: 'set', path: '/l/2', value: 3 }, { op: 'default', path: '/l/2', value: 3 }] as PatchOp[]) {
      expect(JSON.stringify(applyPatch(list, [step]).value)).not.toContain('null');
    }
  });
});

describe('a gap declaration (the paths and operations a patch may touch)', () => {
  const touches: Touch[] = [
    { op: 'map', path: '/a/*/kind', table: { terminal: 'plain', other: 'x' } },
    { op: 'relabel', path: '/a/0/label', from: 'l', to: 'L' },
    { op: 'set', path: '/b/title', values: ['t', { x: 1, y: 2 }] },
    { op: 'delete', path: '/b/old', from: [1, { n: 2, m: 3 }] },
    { op: 'default', path: '/b/dflt', values: [1] },
    { op: 'truncate', path: '/a', max: 2, dropped: [{ kind: 'plain' }] }
  ];
  const frame = { a: [{ kind: 'terminal', label: 'l' }, { kind: 'other' }, { kind: 'plain' }], b: { old: 1 } };

  it('accepts exactly the declared steps, and an instance of a declared wildcard path', () => {
    const ok: PatchOp[] = [
      { op: 'map', path: '/a/*/kind', table: { terminal: 'plain' } },
      { op: 'map', path: '/a/1/kind', table: { other: 'x' } },
      { op: 'relabel', path: '/a/0/label', value: 'L' },
      { op: 'set', path: '/b/title', value: 't' },
      { op: 'delete', path: '/b/old' },
      { op: 'default', path: '/b/dflt', value: 1 },
      { op: 'truncate', path: '/a', max: 2 }
    ];
    expect(() => checkDeclared(ok, touches)).not.toThrow();
    const r = applyPatch(frame, ok, touches);
    expect(r.changed).toBe(true);
    expect(r.value).toMatchObject({ a: [{ kind: 'plain', label: 'L' }, { kind: 'x' }], b: { title: 't', dflt: 1 } });
    expect(applyPatch(frame, [{ op: 'delete', path: '/nothing' }]).changed).toBe(false); // without a declaration nothing is checked
  });

  it('refuses a path that is not declared, also a sibling, a parent, a child and a longer or shorter path (mutant: an undeclared path)', () => {
    for (const path of ['/a/0/other', '/a/0', '/b/title/deeper', '/b', '/c', '/a/*/kind/x', '/a/kind', '/a/0/kind/x', '/B/title']) {
      expect(() => applyPatch(frame, [{ op: 'set', path, value: 1 }], touches), path).toThrow(`set at ${path} is not declared by its gap`);
    }
  });

  it('refuses an operation the path does not declare (mutant: an undeclared op, a relabel on a set path or a delete on a map path)', () => {
    const steps: PatchOp[] = [
      { op: 'relabel', path: '/b/title', value: 1 }, { op: 'delete', path: '/a/0/label' }, { op: 'set', path: '/a/0/label', value: 1 },
      { op: 'delete', path: '/a/*/kind' }, { op: 'relabel', path: '/a/*/kind', value: 'x' }, { op: 'default', path: '/b/title', value: 1 },
      { op: 'map', path: '/b/title', table: { a: 'b' } }, { op: 'truncate', path: '/b/old', max: 0 }, { op: 'set', path: '/b/old', value: 1 }
    ];
    for (const step of steps) expect(() => applyPatch(frame, [step], touches), `${step.op} ${step.path}`).toThrow(`${step.op} at ${step.path} is not declared by its gap`);
  });

  it('refuses a path broader than the declaration: a wildcard where one index is declared', () => {
    expect(() => applyPatch(frame, [{ op: 'relabel', path: '/a/*/label', value: 1 }], touches)).toThrow('is not declared by its gap');
    expect(() => applyPatch(frame, [{ op: 'relabel', path: '/a/1/label', value: 1 }], touches)).toThrow('is not declared by its gap');
    expect(() => applyPatch(frame, [{ op: 'map', path: '/a/x/kind', table: { terminal: 'plain' } }], touches)).toThrow('is not declared by its gap');
  });

  it('refuses a map that rewrites a value, or to a target, its gap does not declare (mutant: a map hiding a second defect)', () => {
    expect(() => applyPatch(frame, [{ op: 'map', path: '/a/*/kind', table: { terminal: 'plain', plain: 'terminal' } }], touches)).toThrow('rewrites "plain" to "terminal", which its gap does not declare');
    expect(() => applyPatch(frame, [{ op: 'map', path: '/a/*/kind', table: { terminal: 'other' } }], touches)).toThrow('rewrites "terminal" to "other"');
    expect(() => applyPatch(frame, [{ op: 'map', path: '/a/*/kind', table: { constructor: 'plain' } }], touches)).toThrow('rewrites "constructor"');
  });

  it('refuses a truncate to a length its gap does not declare', () => {
    expect(() => applyPatch(frame, [{ op: 'truncate', path: '/a', max: 1 }], touches)).toThrow('truncate at /a to 1 is not the length its gap declares');
    expect(() => applyPatch(frame, [{ op: 'truncate', path: '/a', max: 0 }], touches)).toThrow('not the length');
  });

  it('refuses before applying anything, so a refused patch changes nothing', () => {
    const before = structuredClone(frame);
    expect(() => applyPatch(frame, [{ op: 'set', path: '/b/title', value: 't' }, { op: 'set', path: '/b/sneaky', value: 1 }], touches)).toThrow('/b/sneaky');
    expect(frame).toEqual(before);
  });

  it('pins what a relabel writes and overwrites: a hidden second defect in the old or the new value is refused (P3-1)', () => {
    expect(() => applyPatch(frame, [{ op: 'relabel', path: '/a/0/label', value: 'Z' }], touches)).toThrow('relabel at /a/0/label writes "Z", which its gap does not declare');
    expect(() => applyPatch(frame, [{ op: 'relabel', path: '/a/0/label', value: 42 }], touches)).toThrow('writes 42');
    const hidden = { ...frame, a: [{ kind: 'terminal', label: 'hidden defect' }, ...frame.a.slice(1)] };
    expect(() => applyPatch(hidden, [{ op: 'relabel', path: '/a/0/label', value: 'L' }], touches)).toThrow('relabel at /a/0/label overwrites "hidden defect", which its gap does not declare');
    const wrongType = { ...frame, a: [{ kind: 'terminal', label: 42 }, ...frame.a.slice(1)] };
    expect(() => applyPatch(wrongType, [{ op: 'relabel', path: '/a/0/label', value: 'L' }], touches)).toThrow('overwrites 42');
    expect(applyPatch(frame, [{ op: 'relabel', path: '/a/0/label', value: 'L' }], touches).changed).toBe(true);
  });

  it('pins what a delete drops: only a declared value, whatever the order of its keys (P3-1)', () => {
    expect(() => applyPatch({ b: { old: { x: 1 } } }, [{ op: 'delete', path: '/b/old' }], touches)).toThrow('delete at /b/old drops {"x":1}, which its gap does not declare');
    expect(() => applyPatch({ b: { old: 2 } }, [{ op: 'delete', path: '/b/old' }], touches)).toThrow('drops 2');
    expect(applyPatch({ b: { old: { m: 3, n: 2 } } }, [{ op: 'delete', path: '/b/old' }], touches).value).toEqual({ b: {} });
    expect(applyPatch({ b: {} }, [{ op: 'delete', path: '/b/old' }], touches).changed).toBe(false); // nothing to drop
  });

  it('pins what a truncate drops: exactly the declared elements, and nothing is checked when nothing is cut (P3-1)', () => {
    const hidden = { a: [{ kind: 'terminal' }, { kind: 'other' }, { kind: 'a hidden defect' }] };
    expect(() => applyPatch(hidden, [{ op: 'truncate', path: '/a', max: 2 }], touches)).toThrow('truncate at /a drops [{"kind":"a hidden defect"}], which its gap does not declare');
    expect(() => applyPatch({ a: [{ kind: 'a' }, { kind: 'b' }, { kind: 'plain' }, { kind: 'plain' }] }, [{ op: 'truncate', path: '/a', max: 2 }], touches)).toThrow('drops [{"kind":"plain"},{"kind":"plain"}]');
    expect(applyPatch(frame, [{ op: 'truncate', path: '/a', max: 2 }], touches).value).toMatchObject({ a: [{ kind: 'terminal' }, { kind: 'other' }] });
    expect(applyPatch({ a: [1] }, [{ op: 'truncate', path: '/a', max: 2 }], touches).changed).toBe(false);
    expect(applyPatch({ a: 'text' }, [{ op: 'truncate', path: '/a', max: 2 }], touches).changed).toBe(false);
  });

  it('pins the value a set or default writes, whatever the order of the keys of an object (Note 2)', () => {
    expect(() => applyPatch(frame, [{ op: 'set', path: '/b/title', value: 'other' }], touches)).toThrow('set at /b/title writes "other", which its gap does not declare');
    expect(() => applyPatch(frame, [{ op: 'set', path: '/b/title', value: { x: 1 } }], touches)).toThrow('writes {"x":1}');
    expect(() => applyPatch(frame, [{ op: 'default', path: '/b/dflt', value: 2 }], touches)).toThrow('default at /b/dflt writes 2, which its gap does not declare');
    expect(applyPatch(frame, [{ op: 'set', path: '/b/title', value: { y: 2, x: 1 } }], touches).value).toMatchObject({ b: { title: { x: 1, y: 2 } } });
    expect(applyPatch(frame, [{ op: 'default', path: '/b/dflt', value: 1 }], touches).value).toMatchObject({ b: { dflt: 1 } });
  });

  it('checks a relabel as a pair: from matching one touch and to matching another is refused (Note 1)', () => {
    const two: Touch[] = [{ op: 'relabel', path: '/r', from: 'A', to: 'B' }, { op: 'relabel', path: '/r', from: 'C', to: 'D' }];
    expect(applyPatch({ r: 'A' }, [{ op: 'relabel', path: '/r', value: 'B' }], two).value).toEqual({ r: 'B' });
    expect(applyPatch({ r: 'C' }, [{ op: 'relabel', path: '/r', value: 'D' }], two).value).toEqual({ r: 'D' });
    expect(() => applyPatch({ r: 'A' }, [{ op: 'relabel', path: '/r', value: 'D' }], two)).toThrow('relabel at /r turns "A" into "D", which its gap does not declare as a pair');
    expect(() => applyPatch({ r: 'C' }, [{ op: 'relabel', path: '/r', value: 'B' }], two)).toThrow('as a pair');
    expect(() => applyPatch({ r: 'E' }, [{ op: 'relabel', path: '/r', value: 'B' }], two)).toThrow('overwrites "E"');
    expect(() => applyPatch({ r: 'A' }, [{ op: 'relabel', path: '/r', value: 'E' }], two)).toThrow('writes "E"');
  });

  it('checks a truncate as a pair: the length of one touch with the dropped elements of another is refused (S-P3-2)', () => {
    const two: Touch[] = [{ op: 'truncate', path: '/a', max: 1, dropped: [{ n: 2 }, { n: 3 }] }, { op: 'truncate', path: '/a', max: 2, dropped: [{ n: 3 }] }];
    expect(applyPatch({ a: [{ n: 1 }, { n: 2 }, { n: 3 }] }, [{ op: 'truncate', path: '/a', max: 1 }], two).value).toEqual({ a: [{ n: 1 }] });
    expect(applyPatch({ a: [{ n: 1 }, { n: 2 }, { n: 3 }] }, [{ op: 'truncate', path: '/a', max: 2 }], two).value).toEqual({ a: [{ n: 1 }, { n: 2 }] });
    expect(() => applyPatch({ a: [{ n: 1 }, { n: 3 }] }, [{ op: 'truncate', path: '/a', max: 1 }], two)).toThrow('truncate at /a drops [{"n":3}], which its gap does not declare'); // the elements of the max-2 touch
    expect(() => applyPatch({ a: [{ n: 1 }, { n: 1 }, { n: 2 }, { n: 3 }] }, [{ op: 'truncate', path: '/a', max: 2 }], two)).toThrow('drops [{"n":2},{"n":3}]'); // the elements of the max-1 touch
  });

  it('merges declarations of the same op and path: a step is allowed when any one of them covers it', () => {
    const two: Touch[] = [{ op: 'map', path: '/a/*/kind', table: { terminal: 'plain' } }, { op: 'map', path: '/a/*/kind', table: { other: 'x' } }, { op: 'truncate', path: '/a', max: 1, dropped: [] }, { op: 'truncate', path: '/a', max: 2, dropped: [] }];
    expect(() => checkDeclared([{ op: 'map', path: '/a/*/kind', table: { terminal: 'plain', other: 'x' } }], two)).not.toThrow();
    expect(() => checkDeclared([{ op: 'truncate', path: '/a', max: 2 }], two)).not.toThrow();
  });
});

describe('byCodeUnit (the order of the keys in a canonical comparison)', () => {
  it('orders by UTF-16 code unit, never by locale, and is zero only for equal strings', () => {
    expect(byCodeUnit('a', 'b')).toBe(-1);
    expect(byCodeUnit('b', 'a')).toBe(1);
    expect(byCodeUnit('a', 'a')).toBe(0);
    expect(['b', 'B', 'a', 'A', '\u00e4', 'z', '10', '9'].sort(byCodeUnit)).toEqual(['10', '9', 'A', 'B', 'a', 'b', 'z', '\u00e4']); // not localeCompare's order
    expect(['\ud83d\ude00', '\uffff'].sort(byCodeUnit)).toEqual(['\ud83d\ude00', '\uffff']); // by code unit, as Array#sort does: a surrogate sorts before U+FFFF
  });

  it('keeps the comparison of objects independent of the order of their keys', () => {
    const a = { z: 1, a: { y: 2, b: 3 }, \u00e4: [{ q: 1, p: 2 }] };
    const b = { \u00e4: [{ p: 2, q: 1 }], a: { b: 3, y: 2 }, z: 1 };
    const touches: Touch[] = [{ op: 'delete', path: '/x', from: [a] }];
    expect(applyPatch({ x: b }, [{ op: 'delete', path: '/x' }], touches).value).toEqual({});
  });
});
