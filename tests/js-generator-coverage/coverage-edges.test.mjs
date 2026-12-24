import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildCrew, defs } from '../../apps/dashboard/src/lib/fixtures/generate/crew.mjs';
import { defDocs, runData, surfaceTimeline } from '../../apps/dashboard/src/lib/fixtures/generate/crew-views.mjs';
import { designSource, designSurfaces } from '../../apps/dashboard/src/lib/fixtures/generate/design.mjs';
import { buildSession } from '../../apps/dashboard/src/lib/fixtures/generate/host.mjs';
import { G, files, putFile, t, withheld } from '../../apps/dashboard/src/lib/fixtures/generate/lib.mjs';
import { buildMergeMap } from '../../apps/dashboard/src/lib/fixtures/generate/mergemap.mjs';
import { buildGaps, buildManifest } from '../../apps/dashboard/src/lib/fixtures/generate/meta.mjs';
import { annotateSchemaKeywords } from '../../apps/dashboard/src/lib/fixtures/generate/negative.mjs';
import { snapshot } from '../../docs/prds/spikes/m/web-ui/fixtures/workspace.mjs';

test('the revised docs workflow preserves its added stages and review gate', () => {
  const initial = defDocs(3);
  const revised = defDocs(4);
  assert.equal(initial.autonomy, 'observe_only');
  assert.equal(revised.autonomy, 'nudge_bounded');
  assert.equal(revised.stages.length, initial.stages.length + 2);
  assert.ok(revised.stages.some((stage) => stage.kind === 'human_gate_async'));
  assert.ok(revised.effects.some((effect) => effect.code === 'post_human_gate'));
  assert.ok(revised.triggers.includes('workflow_blocking_gate_changed'));
  assert.notDeepEqual(revised.description, initial.description);
  assert.notDeepEqual(revised.transitions, initial.transitions);
});

test('an unstarted run has no lanes, links, timeline events, or grant generation', () => {
  const run = { run_id: 'run-empty', instance: 'empty', status: 'queued', lease_state: 'released' };
  const result = runData(run);
  assert.equal(result.grant_generation, 0);
  assert.deepEqual(result.lanes, []);
  assert.deepEqual(result.step_log, []);
  assert.deepEqual(result.links, []);
  assert.deepEqual(surfaceTimeline(run).events, []);
});

test('a sparse crew scenario projects empty workspace collections', (t) => {
  const scenario = { id: 'coverage-sparse', parent: null, seq: 1, now: 0, wave: 1, feeds: 'sparse initial state', state: {} };
  const names = new Set(files.keys());
  defs.push(scenario);
  t.after(() => {
    defs.splice(defs.indexOf(scenario), 1);
    for (const name of files.keys()) if (!names.has(name)) files.delete(name);
  });
  const scenarios = [];
  buildCrew(scenarios);
  assert.ok(scenarios.some((item) => item.id === scenario.id));
  const frames = files.get('crew/coverage-sparse.json').frames;
  assert.equal(frames['query.workspace.header'].data.approval_inbox_pending, 0);
  assert.equal(frames['query.workspace.header'].data.human_inbox_open, 0);
  assert.deepEqual(frames['query.approvals.list'].data.approvals, []);
  assert.deepEqual(frames['query.inbox.list'].data.items, []);
  assert.deepEqual(frames['query.workflows.list'].data.runs, []);
  assert.ok(!Object.keys(frames).some((name) => name.startsWith('query.workflow.run:')));
});

test('both design projections refuse an unknown surface kind', (t) => {
  designSource.workflow_surfaces.push({ kind: 'coverage-unknown', provenance: 'Deterministic Workflow' });
  t.after(() => { designSource.workflow_surfaces.pop(); });
  assert.throws(() => designSurfaces(), { message: 'coverage-unknown' });
  assert.throws(() => buildMergeMap(snapshot(1)), { message: 'coverage-unknown' });
});

test('fixture registration rejects duplicates and preserves string clocks and placeholders', (t) => {
  const path = 'coverage-edge.json';
  const now = 'clock';
  const placeholders = ['placeholder'];
  t.after(() => files.delete(path));
  const payload = { scenario: 'coverage-edge', origin: 'neutral', now, placeholders };
  assert.equal(putFile(path, payload), path);
  assert.equal(files.get(path).now, now);
  assert.deepEqual(files.get(path)._placeholders, placeholders);
  assert.throws(() => putFile(path, payload), { message: `duplicate fixture file ${path}` });
});

test('auth fixture registration refuses a duplicate without changing the first entry', (t) => {
  const names = new Set(files.keys());
  t.after(() => { for (const name of files.keys()) if (!names.has(name)) files.delete(name); });
  buildSession();
  const original = files.get('session/session.gen1.json');
  assert.throws(() => buildSession(), { message: 'duplicate session/session.gen1.json' });
  assert.equal(files.get('session/session.gen1.json'), original);
});

test('clock and gap helpers reject missing descriptions and retain withheld reason', () => {
  assert.throws(() => t('sometime'), { message: 'bad time sometime' });
  assert.throws(() => G('coverage-unknown', {}, []), { message: 'gap coverage-unknown has no description' });
  assert.throws(() => buildGaps([{ gap: 'coverage-unknown' }]), { message: 'gap coverage-unknown has no description' });
  assert.deepEqual(withheld('self_check_failed'), { placeholder: 'WITHHELD', reason_code: 'self_check_failed' });
});

test('rebuilding the manifest omits the prior manifest from its own index', (t) => {
  t.after(() => { files.delete('manifest.json'); files.delete('coverage-index.json'); });
  putFile('coverage-index.json', { scenario: 'coverage-index', origin: 'neutral' });
  const locks = { designSha: 'design', wsSha: 'web', designPath: 'design.json', wsPath: 'web.json' };
  buildManifest([], locks);
  buildManifest([], locks);
  const manifest = files.get('manifest.json');
  assert.ok(Object.hasOwn(manifest.files, 'coverage-index.json'));
  assert.ok(!Object.hasOwn(manifest.files, 'manifest.json'));
});

test('a schema negative without a keyword is rejected before writing', () => {
  const path = '/data/title';
  const semantic = { name: 'semantic', stage: 'semantic', path };
  const invalid = { name: 'schema-without-keyword', stage: 'schema', path };
  assert.throws(() => annotateSchemaKeywords([semantic, invalid], {}), {
    message: 'schema negative schema-without-keyword has no keyword'
  });
  assert.deepEqual(semantic, { name: 'semantic', stage: 'semantic', path });
  assert.deepEqual(invalid, { name: 'schema-without-keyword', stage: 'schema', path });
});
