import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';

test('generate the pinned fixture tree', async () => {
  await import('../../apps/dashboard/src/lib/fixtures/generate/main.mjs');
  const manifest = JSON.parse(await readFile('./apps/dashboard/src/lib/fixtures/manifest.json', 'utf8'));
  assert.equal(manifest.scenarios.length, 45);
  const resume = JSON.parse(await readFile('./apps/dashboard/src/lib/fixtures/commands/resume.pairs.json', 'utf8'));
  assert.equal(resume.pairs.length, 8);
  for (const pair of resume.pairs) assert.ok(typeof pair.note === "string" && pair.note.length > 0, pair.name);
});
