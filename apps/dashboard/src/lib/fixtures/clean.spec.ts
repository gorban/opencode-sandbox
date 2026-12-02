import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, existsSync, lstatSync } from 'node:fs';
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
const present = (p: string): boolean => { try { lstatSync(p); return true; } catch { return false; } };

describe('cleanListed', () => {
  it('deletes the listed files and the manifest, and nothing else', () => {
    const { root } = scratch();
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    writeFileSync(join(root, 'crew', 'keep.ts'), '');
    writeFileSync(join(root, 'story.json'), '{}');
    manifest(root, ['crew/a.json', 'crew/missing.json']);
    const removed = cleanListed(root);
    expect(removed.map((p) => p.slice(p.indexOf('fixtures')))).toEqual(['fixtures/crew/a.json', 'fixtures/manifest.json']);
    expect(present(join(root, 'crew', 'keep.ts'))).toBe(true);
    expect(present(join(root, 'story.json'))).toBe(true);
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
    expect(present(join(outside, 'victim.json'))).toBe(true);
    expect(present(join(root, 'crew', 'a.json'))).toBe(true);
  });

  it('refuses an absolute path, an odd name, a non-string key and a hidden-dot segment', () => {
    const { root, outside } = scratch();
    for (const bad of [join(outside, 'victim.json'), 'crew/../../outside/x.json', 'crew//a.json', 'Crew/a.json', 'crew/a.txt', '.hidden.json', 'crew/.a.json', '']) {
      expect(() => resolveInside(root, bad), bad).toThrow('not a plain fixture file path');
    }
    expect(() => resolveInside(root, 5 as unknown as string)).toThrow('not a plain fixture file path');
  });

  it('lists each target once, and refuses manifest.json as a listed file before the first delete (R6-1)', () => {
    const { root } = scratch();
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    writeFileSync(join(root, 'manifest.json'), '{"files":{"crew/a.json":{},"crew/a.json":{}}}');
    expect(cleanListed(root).map((p) => p.slice(p.indexOf('fixtures')))).toEqual(['fixtures/crew/a.json', 'fixtures/manifest.json']);
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    manifest(root, ['crew/a.json', 'manifest.json']);
    expect(() => cleanListed(root)).toThrow('refusing manifest.json as a listed file');
    expect(present(join(root, 'crew', 'a.json'))).toBe(true);
    expect(present(join(root, 'manifest.json'))).toBe(true);
  });

  it('refuses a directory symlink that leaves the fixtures directory, a symlinked file, and a dangling symlink (S-P2-3)', () => {
    const { root, outside } = scratch();
    writeFileSync(join(outside, 'victim.json'), '{}');
    symlinkSync(outside, join(root, 'escape'));
    expect(() => resolveInside(root, 'escape/victim.json')).toThrow('a symbolic link at "escape"');
    symlinkSync(join(outside, 'victim.json'), join(root, 'crew', 'link.json'));
    expect(() => resolveInside(root, 'crew/link.json')).toThrow('a symbolic link at "crew/link.json"');
    symlinkSync(join(outside, 'nothing-here'), join(root, 'crew', 'dangling.json'));
    expect(present(join(root, 'crew', 'dangling.json'))).toBe(true);
    expect(() => resolveInside(root, 'crew/dangling.json')).toThrow('a symbolic link at "crew/dangling.json"');
    manifest(root, ['escape/victim.json']);
    expect(() => cleanListed(root)).toThrow('symbolic link');
    expect(present(join(outside, 'victim.json'))).toBe(true);
    manifest(root, ['crew/dangling.json']);
    expect(() => cleanListed(root)).toThrow('symbolic link');
    expect(present(join(root, 'crew', 'dangling.json'))).toBe(true);
  });

  it('refuses an ancestor symlink above a missing directory: ln -> outside, with ln/missing/foo.json', () => {
    const { root, outside } = scratch();
    symlinkSync(outside, join(root, 'ln'));
    expect(() => resolveInside(root, 'ln/missing/foo.json')).toThrow('a symbolic link at "ln"');
    manifest(root, ['ln/missing/foo.json']);
    expect(() => cleanListed(root)).toThrow('symbolic link');
    expect(present(join(outside, 'missing'))).toBe(false);
  });

  it('refuses a symlinked manifest.json before reading it, and a manifest that is not a file', () => {
    const { root, outside } = scratch();
    writeFileSync(join(outside, 'm.json'), JSON.stringify({ files: { 'crew/a.json': {} } }));
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    symlinkSync(join(outside, 'm.json'), join(root, 'manifest.json'));
    expect(() => cleanListed(root)).toThrow('a symbolic link at "manifest.json"');
    expect(present(join(root, 'crew', 'a.json'))).toBe(true);
    rmSync(join(root, 'manifest.json'));
    mkdirSync(join(root, 'manifest.json'));
    expect(() => cleanListed(root)).toThrow('manifest.json: not a regular file');
  });

  it('refuses a target that is a directory, and deletes nothing', () => {
    const { root } = scratch();
    mkdirSync(join(root, 'crew', 'dir.json'));
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    manifest(root, ['crew/a.json', 'crew/dir.json']);
    expect(() => cleanListed(root)).toThrow('not a regular file');
    expect(present(join(root, 'crew', 'a.json'))).toBe(true);
    expect(present(join(root, 'manifest.json'))).toBe(true);
  });

  it('refuses a path through a file where a directory is expected, and rethrows an unexpected lstat error', () => {
    const { root } = scratch();
    writeFileSync(join(root, 'crew', 'file.json'), '{}');
    expect(() => resolveInside(root, 'crew/file.json/x.json')).toThrow('"crew/file.json" is not a directory');
    const top = join(root, '..', 'rootfile');
    writeFileSync(top, '');
    expect(() => resolveInside(top, 'a.json')).toThrow(/ENOTDIR/);
  });

  it('refuses anything under conformance/, and deletes nothing when the manifest lists it', () => {
    const { root } = scratch();
    mkdirSync(join(root, 'conformance'));
    writeFileSync(join(root, 'conformance', 'case.json'), '{}');
    writeFileSync(join(root, 'crew', 'a.json'), '{}');
    expect(() => resolveInside(root, 'conformance/case.json')).toThrow('conformance/ belongs to another stream');
    manifest(root, ['crew/a.json', 'conformance/case.json']);
    expect(() => cleanListed(root)).toThrow('conformance/');
    expect(present(join(root, 'conformance', 'case.json'))).toBe(true);
    expect(present(join(root, 'crew', 'a.json'))).toBe(true);
    expect(resolveInside(root, 'conformance-notes.json').endsWith('conformance-notes.json')).toBe(true);
  });

  it('refuses a path through an in-root symlink into conformance/, and deletes nothing', () => {
    const { root } = scratch();
    mkdirSync(join(root, 'conformance', 'deep'), { recursive: true });
    writeFileSync(join(root, 'conformance', 'case.json'), '{}');
    writeFileSync(join(root, 'conformance', 'deep', 'case.json'), '{}');
    symlinkSync(join(root, 'conformance'), join(root, 'conf'));
    symlinkSync(join(root, 'conformance', 'deep'), join(root, 'conf-deep'));
    for (const rel of ['conf/case.json', 'conf-deep/case.json']) expect(() => resolveInside(root, rel), rel).toThrow('a symbolic link');
    manifest(root, ['conf/case.json']);
    expect(() => cleanListed(root)).toThrow('symbolic link');
    expect(present(join(root, 'conformance', 'case.json'))).toBe(true);
    expect(existsSync(join(root, 'conformance', 'deep', 'case.json'))).toBe(true);
  });

  it('accepts a normal nested path, existing or not', () => {
    const { root } = scratch();
    expect(resolveInside(root, 'crew/pl-gate-open.json').endsWith('fixtures/crew/pl-gate-open.json')).toBe(true);
    expect(resolveInside(root, 'session/session.gen1.json').endsWith('fixtures/session/session.gen1.json')).toBe(true);
  });
});
