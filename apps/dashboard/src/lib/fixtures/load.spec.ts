import { describe, expect, it } from 'vitest';
import { expandText, FIXTURE_MARKER, FIXTURES_DIR, frameOf, listJsonFiles, loadScenarios, pointer, readFixture, wallClock } from './load';

describe('load', () => {
  it('reads a fixture file by relative path', () => {
    const clock = readFixture('clock.json');
    expect(clock['_fixture_marker']).toBe(FIXTURE_MARKER);
    expect(clock['now_ms']).toBe(1795642200000);
    expect(FIXTURES_DIR.endsWith('fixtures')).toBe(true);
  });

  it('lists every JSON file under the fixtures directory, sorted, as relative paths', () => {
    const all = listJsonFiles();
    expect(all).toContain('manifest.json');
    expect(all).toContain('design/header.json');
    expect(all.every((rel) => !rel.startsWith('/') && rel.endsWith('.json'))).toBe(true);
    expect(all.filter((rel) => !rel.includes('/'))).toEqual([...all.filter((rel) => !rel.includes('/'))].sort());
  });

  it('loads the scenario table and one frame of one scenario', () => {
    const scenarios = loadScenarios();
    const design = scenarios.find((s) => s.id === 'design-triage')!;
    const header = frameOf(design, 'query.workspace.header');
    expect(header['kind']).toBe('response');
    expect(header['ok']).toBe(true);
  });

  it('names the scenario or file when a frame is missing', () => {
    const design = loadScenarios().find((s) => s.id === 'design-triage')!;
    expect(() => frameOf(design, 'query.nothing')).toThrow('design-triage has no frame query.nothing');
    const wrong = { ...design, frames: { 'query.workspace.header': 'design/workspace.json' } };
    expect(() => frameOf(wrong, 'query.workspace.header')).toThrow('design/workspace.json has no frame');
  });

  it('resolves JSON Pointers, escapes and misses', () => {
    const doc = { a: { 'b/c': [10, { 'd~e': 'x' }] }, n: 1 };
    expect(pointer(doc, '')).toEqual(doc);
    expect(pointer(doc, '/a/b~1c/0')).toBe(10);
    expect(pointer(doc, '/a/b~1c/1/d~0e')).toBe('x');
    expect(pointer(doc, '/a/missing')).toBeUndefined();
    expect(pointer(doc, '/n/deeper')).toBeUndefined();
    expect(pointer({ z: null }, '/z/deeper')).toBeUndefined();
    // an inherited name is not a member (S-P2-4)
    for (const ptr of ['/constructor', '/toString', '/__proto__', '/a/constructor', '/a/b~1c/length', '/a/b~1c/constructor']) expect(pointer(doc, ptr), ptr).toBeUndefined();
    expect(pointer(JSON.parse('{"__proto__": 7}'), '/__proto__')).toBe(7);
    expect(pointer(doc, '/a/b~1c/01')).toBeUndefined();
  });

  it('expands long catalogue strings', () => {
    expect(expandText({ unit: 'ab', count: 3 })).toBe('ababab');
    expect(expandText({ unit: 'a', count: 2, suffix: '.' })).toBe('aa.');
  });

  it('prints wall-clock time in a zone, as the design fixture does', () => {
    expect(wallClock(1795642200000)).toBe('15:30');
    expect(wallClock(1795642200000, 'UTC')).toBe('21:30');
  });
});
