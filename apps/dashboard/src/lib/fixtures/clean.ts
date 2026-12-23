// The generator deletes the files its previous run wrote, listed in the previous manifest.json. A manifest is data, so every
// listed path is walked component by component from the root with lstat, and refused if any component is a symbolic link (a
// dangling one included), if an ancestor is not a directory, or if the file is not a plain file. `existsSync` follows symlinks and
// is never used.
import { lstatSync, readFileSync, realpathSync, unlinkSync, type Stats } from 'node:fs';
import { isAbsolute, join } from 'node:path';

const FIXTURE_FILE = /^[a-z0-9][a-z0-9._-]*(\/[a-z0-9][a-z0-9._-]*)*\.json$/;

/** lstat, with a missing path (ENOENT) as an explicit null; every other error is rethrown. */
function lstatOrNull(path: string): Stats | null {
  try {
    return lstatSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw error;
  }
}

/** The absolute path of a manifest entry, or a thrown error when it could leave `root` or reach through a link. */
export function resolveInside(root: string, rel: string): string {
  if (typeof rel !== 'string' || isAbsolute(rel) || rel.split('/').includes('..') || !FIXTURE_FILE.test(rel)) {
    throw new Error(`refusing manifest path ${JSON.stringify(rel)}: not a plain fixture file path`);
  }
  if (rel.startsWith('conformance/')) {
    throw new Error(`refusing manifest path ${JSON.stringify(rel)}: conformance/ belongs to another stream`);
  }
  const base = realpathSync(root);
  const parts = rel.split('/');
  let current = base;
  for (const [index, part] of parts.entries()) {
    current = join(current, part);
    const stat = lstatOrNull(current);
    if (stat === null) {
      break; // nothing below a missing component can exist, so no symlink can hide there
    }
    if (stat.isSymbolicLink()) {
      throw new Error(`refusing manifest path ${JSON.stringify(rel)}: a symbolic link at ${JSON.stringify(parts.slice(0, index + 1).join('/'))}`);
    }
    if (index < parts.length - 1 && !stat.isDirectory()) {
      throw new Error(`refusing manifest path ${JSON.stringify(rel)}: ${JSON.stringify(parts.slice(0, index + 1).join('/'))} is not a directory`);
    }
  }
  return join(base, rel);
}

/** Remove the files the previous run wrote and nothing else; every path is checked before the first delete. */
export function cleanListed(root: string): string[] {
  const manifest = resolveInside(root, 'manifest.json');
  const manifestStat = lstatOrNull(manifest);
  if (manifestStat === null) {
    return [];
  }
  if (!manifestStat.isFile()) {
    throw new Error('refusing manifest.json: not a regular file');
  }
  const previous = JSON.parse(readFileSync(manifest, 'utf8')) as { files?: { [rel: string]: unknown } };
  const listed = Object.keys(previous.files ?? {});
  if (listed.includes('manifest.json')) {
    throw new Error('refusing manifest.json as a listed file: it is removed last, once, by the cleaner itself');
  }
  const targets = [...new Set([...listed, 'manifest.json'].map((rel) => resolveInside(root, rel)))];
  const present = targets.filter((target) => {
    const stat = lstatOrNull(target);
    if (stat !== null && !stat.isFile()) {
      throw new Error(`refusing to delete ${JSON.stringify(target)}: not a regular file`);
    }
    return stat !== null;
  });
  for (const target of present) {
    unlinkSync(target);
  }
  return present;
}
