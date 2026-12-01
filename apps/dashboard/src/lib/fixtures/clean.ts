// The generator deletes the files its previous run wrote, listed in the previous manifest.json. A manifest is data, so every
// listed path is resolved and refused unless it is a plain fixture file strictly inside the fixtures directory.
import { existsSync, lstatSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve, sep } from 'node:path';

const FIXTURE_FILE = /^[a-z0-9][a-z0-9._-]*(\/[a-z0-9][a-z0-9._-]*)*\.json$/;

/** The absolute path of a manifest entry, or a thrown error when it could leave `root` (absolute, `..`, odd name, symlink). */
export function resolveInside(root: string, rel: string): string {
  if (typeof rel !== 'string' || isAbsolute(rel) || rel.split('/').includes('..') || !FIXTURE_FILE.test(rel)) {
    throw new Error(`refusing manifest path ${JSON.stringify(rel)}: not a plain fixture file path`);
  }
  if (rel.startsWith('conformance/')) {
    throw new Error(`refusing manifest path ${JSON.stringify(rel)}: conformance/ belongs to another stream`);
  }
  const base = realpathSync(root);
  const target = resolve(base, rel); // the pattern above allows no `..`, so this stays inside `base`
  const parent = dirname(target);
  if (existsSync(parent) && !realpathSync(parent).startsWith(base + sep) && realpathSync(parent) !== base) {
    throw new Error(`refusing manifest path ${JSON.stringify(rel)}: its directory resolves outside the fixtures directory`);
  }
  if (existsSync(parent)) {
    const real = realpathSync(parent);
    if (real === join(base, 'conformance') || real.startsWith(join(base, 'conformance') + sep)) {
      throw new Error(`refusing manifest path ${JSON.stringify(rel)}: its directory resolves into conformance/, which belongs to another stream`);
    }
  }
  if (existsSync(target) && lstatSync(target).isSymbolicLink()) {
    throw new Error(`refusing manifest path ${JSON.stringify(rel)}: a symbolic link`);
  }
  return target;
}

/** Remove the files the previous run wrote and nothing else; every path is checked before the first delete. */
export function cleanListed(root: string): string[] {
  const manifest = join(root, 'manifest.json');
  if (!existsSync(manifest)) {
    return [];
  }
  const previous = JSON.parse(readFileSync(manifest, 'utf8')) as { files?: { [rel: string]: unknown } };
  const targets = [...Object.keys(previous.files ?? {}), 'manifest.json'].map((rel) => resolveInside(root, rel));
  const removed: string[] = [];
  for (const target of targets) {
    if (existsSync(target)) {
      rmSync(target);
      removed.push(target);
    }
  }
  return removed;
}
