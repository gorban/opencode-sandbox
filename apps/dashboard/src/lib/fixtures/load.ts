// Test-only fixture loader (3.3): reads the plain JSON files, never imported by a route.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Json } from './digests';

export const FIXTURES_DIR = dirname(fileURLToPath(import.meta.url));
export const FIXTURE_MARKER = 'OC-FIXTURE-DO-NOT-SHIP-6c1d';

export type JsonObject = { [key: string]: Json };

/** Read one fixture file by its path relative to the fixtures directory. */
export function readFixture(rel: string): JsonObject {
  return JSON.parse(readFileSync(join(FIXTURES_DIR, rel), 'utf8')) as JsonObject;
}

/** Every `.json` file under the fixtures directory (relative paths, sorted), `conformance/` included. */
export function listJsonFiles(dir: string = FIXTURES_DIR): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      out.push(...listJsonFiles(full));
    } else if (name.endsWith('.json')) {
      out.push(relative(FIXTURES_DIR, full));
    }
  }
  return out;
}

export interface Scenario {
  id: string;
  world: string;
  origin: string;
  wave: number;
  now: string;
  frames: { [frameName: string]: string };
  [key: string]: Json | undefined | { [frameName: string]: string };
}

/** The scenario table of `manifest.json`. */
export function loadScenarios(): Scenario[] {
  return readFixture('manifest.json')['scenarios'] as unknown as Scenario[];
}

/** One frame of one scenario: the wrapper file named by the manifest, then the frame by name. */
export function frameOf(scenario: Scenario, frameName: string): JsonObject {
  const rel = scenario.frames[frameName];
  if (rel === undefined) {
    throw new Error(`scenario ${scenario.id} has no frame ${frameName}`);
  }
  const frames = readFixture(rel)['frames'] as unknown as { [name: string]: JsonObject };
  const frame = frames[frameName];
  if (frame === undefined) {
    throw new Error(`file ${rel} has no frame ${frameName}`);
  }
  return frame;
}

/** A JSON Pointer (RFC 6901) lookup; `~1` is `/` and `~0` is `~`. */
export function pointer(root: Json, ptr: string): Json | undefined {
  let node: Json | undefined = root;
  for (const raw of ptr.split('/').slice(1)) {
    const key = raw.replaceAll('~1', '/').replaceAll('~0', '~');
    if (Array.isArray(node)) {
      node = Object.hasOwn(node, key) ? node[Number(key)] : undefined;
    } else if (node !== null && typeof node === 'object' && Object.hasOwn(node, key)) {
      node = node[key];
    } else {
      return undefined;
    }
  }
  return node;
}

/**
 * A catalogue string that is too long to write out: `{unit, count}` repeats a unit, and an optional
 * `suffix` follows it (G7, H15, H16, H22 and the auth rejects).
 */
export function expandText(spec: { unit: string; count: number; suffix?: string }): string {
  return spec.unit.repeat(spec.count) + (spec.suffix ?? '');
}

/** Wall-clock `HH:MM` of an epoch-millisecond time in a zone, as the design fixture prints it. */
export function wallClock(ms: number, timeZone = 'America/Chicago'): string {
  const parts = new Intl.DateTimeFormat('en-GB', { timeZone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(ms));
  const pick = (type: string): string => parts.find((part) => part.type === type)!.value;
  return `${pick('hour')}:${pick('minute')}`;
}
