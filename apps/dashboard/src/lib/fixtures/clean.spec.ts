import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanListed, resolveInside } from './clean';

const roots: string[] = [];
function scratch(): { root: string; outside: string } {
  const top = mkdtempSync(join(tmpdir(), 'oc-clean-'));
  roots.push(top);
  const root = join(top, 'fixtures');
  mkdirSync(join(root, 'crew'), { recursive: true });
  mkdirSync(join(top, 'outside'));
  return { root, outside: join(top, 'outside') };
}
afterEach(() => { for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });
const manifest = (root: string, files: string[]): void => writeFileSync(join(root, 'manifest.json'), JSON.stringify({ files: Object.fromEntries(files.map((f) => [f, {}])) }));

describe('cleanListed', () => {
  it('deletes the listed files and the manifest, and nothing else', () => {
    const { root } = scratch();
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    writeFileSync(join(root, 'crew', 'keep.ts'), '');
    writeFileSync(join(root, 'story.json'), '{}');
    manifest(root, ['crew/a.json', 'crew/missing.json']);
    const removed = cleanListed(root);
    expect(removed.map((p) => p.slice(p.indexOf('fixtures')))).toEqual(['fixtures/crew/a.json', 'fixtures/manifest.json']);
    expect(existsSync(join(root, 'crew', 'keep.ts'))).toBe(true);
    expect(existsSync(join(root, 'story.json'))).toBe(true);
  });

  it('does nothing without a manifest, and tolerates a manifest without files', () => {
    const { root } = scratch();
    expect(cleanListed(root)).toEqual([]);
    writeFileSync(join(root, 'manifest.json'), '{}');
    expect(cleanListed(root)).toHaveLength(1);
  });

  it('refuses a ../ key and deletes nothing, even the files listed before it', () => {
    const { root, outside } = scratch();
    writeFileSync(join(outside, 'victim.json'), '{}');
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    manifest(root, ['crew/a.json', '../outside/victim.json']);
    expect(() => cleanListed(root)).toThrow('not a plain fixture file path');
    expect(existsSync(join(outside, 'victim.json'))).toBe(true);
    expect(existsSync(join(root, 'crew', 'a.json'))).toBe(true);
  });

  it('refuses an absolute path, an odd name, a non-string key and a hidden-dot segment', () => {
    const { root, outside } = scratch();
    for (const bad of [join(outside, 'victim.json'), 'crew/../../outside/x.json', 'crew//a.json', 'Crew/a.json', 'crew/a.txt', '.hidden.json', 'crew/.a.json', '']) {
      expect(() => resolveInside(root, bad), bad).toThrow('not a plain fixture file path');
    }
    expect(() => resolveInside(root, 5 as unknown as string)).toThrow('not a plain fixture file path');
  });

  it('refuses a directory symlink that leaves the fixtures directory, and a symlinked file', () => {
    const { root, outside } = scratch();
    writeFileSync(join(outside, 'victim.json'), '{}');
    symlinkSync(outside, join(root, 'escape'));
    expect(() => resolveInside(root, 'escape/victim.json')).toThrow('outside the fixtures directory');
    symlinkSync(join(outside, 'victim.json'), join(root, 'crew', 'link.json'));
    expect(() => resolveInside(root, 'crew/link.json')).toThrow('a symbolic link');
    manifest(root, ['escape/victim.json']);
    expect(() => cleanListed(root)).toThrow();
    expect(existsSync(join(outside, 'victim.json'))).toBe(true);
  });

  it('refuses anything under conformance/, and deletes nothing when the manifest lists it', () => {
    const { root } = scratch();
    mkdirSync(join(root, 'conformance'));
    writeFileSync(join(root, 'conformance', 'case.json'), '{}');
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    expect(() => resolveInside(root, 'conformance/case.json')).toThrow('conformance/ belongs to another stream');
    manifest(root, ['crew/a.json', 'conformance/case.json']);
    expect(() => cleanListed(root)).toThrow('conformance/');
    expect(existsSync(join(root, 'conformance', 'case.json'))).toBe(true);
    expect(existsSync(join(root, 'crew', 'a.json'))).toBe(true);
    expect(resolveInside(root, 'conformance-notes.json').endsWith('conformance-notes.json')).toBe(true);
  });

  it('refuses a path whose directory is an in-root symlink into conformance/, and deletes nothing', () => {
    const { root } = scratch();
    mkdirSync(join(root, 'conformance', 'deep'), { recursive: true });
    writeFileSync(join(root, 'conformance', 'case.json'), '{}');
    writeFileSync(join(root, 'conformance', 'deep', 'case.json'), '{}');
    symlinkSync(join(root, 'conformance'), join(root, 'conf'));
    symlinkSync(join(root, 'conformance', 'deep'), join(root, 'conf-deep'));
    for (const rel of ['conf/case.json', 'conf-deep/case.json']) expect(() => resolveInside(root, rel), rel).toThrow('resolves into conformance/');
    manifest(root, ['conf/case.json']);
    expect(() => cleanListed(root)).toThrow('conformance/');
    expect(existsSync(join(root, 'conformance', 'case.json'))).toBe(true);
    expect(existsSync(join(root, 'conformance', 'deep', 'case.json'))).toBe(true);
  });

  it('accepts a normal nested path, existing or not', () => {
    const { root } = scratch();
    expect(resolveInside(root, 'crew/pl-gate-open.json').endsWith('fixtures/crew/pl-gate-open.json')).toBe(true);
    expect(resolveInside(root, 'session/session.gen1.json').endsWith('fixtures/session/session.gen1.json')).toBe(true);
  });
});
