// Integrity of the fixture set (Walkthrough 3.3, 3.6): marker, canary, manifest, clock, ids, sequence, digests, merge map.
// Schema conformance is contract-conformance.spec.ts.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { checkOperatorInput, isBlank, sanitise, utf8ByteLength } from '../contract/unicode';
import { canaryFor, isCanary } from './canary';
import { pyDumps, type Json } from './digests';
import { expandText, FIXTURE_MARKER, FIXTURES_DIR, frameOf, listJsonFiles, loadScenarios, pointer, readFixture, wallClock } from './load';

type O = { [key: string]: any };
const REPO = join(FIXTURES_DIR, '..', '..', '..', '..', '..');
const all = listJsonFiles().filter((rel) => !rel.startsWith('conformance/'));
const manifest = readFixture('manifest.json') as O;
const scenarios = loadScenarios();
const byId = new Map(scenarios.map((s) => [s.id, s]));
const HEX64 = /^[0-9a-f]{64}$/;
const get = (id: string, name: string): O => frameOf(byId.get(id)!, name) as O;
const data = (id: string, name: string): O => get(id, name)['data'];

function strings(value: Json, out: string[] = []): string[] {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => strings(v, out));
  else if (value && typeof value === 'object') Object.values(value).forEach((v) => strings(v, out));
  return out;
}

describe('every JSON file', () => {
  it('carries the fixture marker (schema files in $comment)', () => {
    expect(all.length).toBeGreaterThan(100);
    for (const rel of all) {
      const doc = readFixture(rel) as O;
      expect(doc['_fixture_marker'] === FIXTURE_MARKER || String(doc['$comment'] ?? '').startsWith(FIXTURE_MARKER), rel).toBe(true);
    }
  });

  it('is UTF-8 with LF endings, 2-space indentation, a final newline, no BOM, and only ASCII bytes (R5)', () => {
    for (const rel of all) {
      const bytes = readFileSync(join(FIXTURES_DIR, rel));
      const text = bytes.toString('utf8');
      expect(bytes.every((b) => b < 0x7f), `${rel} has a non-ASCII or DEL byte`).toBe(true);
      expect(text.endsWith('\n') && !text.endsWith('\n\n'), rel).toBe(true);
      expect(text.includes('\r'), rel).toBe(false);
      expect(text, rel).toBe(`${JSON.stringify(JSON.parse(text), null, 2).replace(/[^\x00-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}\n`);
    }
  });

  it('has only ASCII in its generator and spec sources: every non-ASCII code point is a \\u escape (no Trojan Source)', () => {
    const sources = [...readdirSyncAscii('.', '.ts'), ...readdirSyncAscii('generate', '.mjs')];
    expect(sources.length).toBeGreaterThan(25);
    for (const rel of sources) expect(/[^\x00-\x7F]/.test(readFileSync(join(FIXTURES_DIR, rel), 'utf8')), `${rel} holds a raw non-ASCII character`).toBe(false);
  });

  it('matches the wrapper schema: known keys, required keys, origin enum', () => {
    const schema = readFixture('fixture-file.schema.json') as O;
    const auth = readFixture('auth-file.schema.json') as O;
    for (const rel of all) {
      if (rel.endsWith('.schema.json') || ['manifest.json', 'merge-map.json', 'clock.json'].includes(rel)) continue;
      const doc = readFixture(rel) as O;
      const s = rel.startsWith('session/') ? auth : schema;
      for (const key of Object.keys(doc)) expect(Object.keys(s['properties']), `${rel} key ${key}`).toContain(key);
      for (const key of s['required']) expect(doc[key], `${rel} requires ${key}`).toBeDefined();
      expect(s['properties']['_origin']['enum'], rel).toContain(doc['_origin']);
      if (s === schema) expect(doc['contract'], rel).toBe('oc.dashboard@1');
    }
  });
});

function readdirSyncAscii(dir: string, ext: string): string[] {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { readdirSync } = require('node:fs') as typeof import('node:fs');
  return readdirSync(join(FIXTURES_DIR, dir)).filter((n) => n.endsWith(ext)).map((n) => (dir === '.' ? n : `${dir}/${n}`));
}

describe('canary (DP-40)', () => {
  it('every frame carries its own file canary: response id, request id, event session alias', () => {
    let frames = 0;
    for (const rel of all) {
      const doc = readFixture(rel) as O;
      const canary = canaryFor(rel);
      const check = (frame: O, where: string): void => {
        frames += 1;
        if (frame['kind'] === 'response' || frame['kind'] === 'request') expect(frame['id'], where).toBe(canary);
        else expect(frame['session'].read_session_id, where).toBe(canary);
        expect(['response', 'request', 'event']).toContain(frame['kind']);
      };
      for (const [name, frame] of Object.entries((doc['frames'] ?? {}) as O)) check(frame, `${rel} ${name}`);
      for (const p of (doc['pairs'] ?? []) as O[]) { check(p['request'], `${rel} ${p['name']} request`); check(p['response'], `${rel} ${p['name']} response`); }
      for (const item of (doc['script'] ?? []) as O[]) if (item['frame']) check(item['frame'], `${rel} script`);
      for (const entry of (doc['strings'] ?? []) as O[]) expect(entry['canary'], `${rel} ${entry['id']}`).toBe(canary);
    }
    expect(frames).toBeGreaterThan(750);
  });

  it('every exported data block carries a canary: any named import of it is found by the release grep', () => {
    const META = new Set(['_fixture_marker', 'contract', 'scenario', '_origin', 'now', '_placeholders', 'note', 't0', 'canary', 'epoch', 'defect', 'expect', 'repair', 'expand']);
    const TEST_ONLY = (rel: string): boolean => rel.startsWith('host/') || rel.endsWith('.schema.json') || ['manifest.json', 'merge-map.json', 'clock.json', 'schema-gaps.json', 'crew/generation-log.json'].includes(rel);
    let blocks = 0;
    for (const rel of all.filter((r) => !TEST_ONLY(r))) {
      const doc = readFixture(rel) as O;
      const canary = canaryFor(rel);
      for (const [key, value] of Object.entries(doc)) {
        if (META.has(key) || (Array.isArray(value) && value.length === 0 && typeof doc['canary'] === 'string')) continue;
        blocks += 1;
        expect(JSON.stringify(value).includes(canary), `${rel} block ${key} has no canary`).toBe(true);
        // a block that holds several units (frames, pairs, entries, script items) carries it in each unit
        if (value && typeof value === 'object' && !Array.isArray(value) && (key === 'frames' || key === 'diff' || key === 'session' || key === 'auth')) {
          for (const [k, unit] of Object.entries(value as O)) if (key === 'frames') expect(JSON.stringify(unit).includes(canary), `${rel} ${key}.${k}`).toBe(true);
        }
      }
    }
    expect(blocks).toBeGreaterThan(100);
    expect((readFixture('design/diff.json') as O)['diff'].canary).toBe(canaryFor('design/diff.json'));
    for (const g of [1, 2]) expect((readFixture(`session/session.gen${g}.json`) as O)['session'].read_session_id).toBe(canaryFor(`session/session.gen${g}.json`));
  });

  it('manifest.json lists the canary of each file and covers every file', () => {
    const index = manifest['files'] as O;
    for (const rel of all) {
      if (rel === 'manifest.json') continue;
      expect(index[rel], rel).toBeDefined();
      if (!rel.endsWith('.schema.json')) expect(index[rel].canary, rel).toBe(canaryFor(rel));
    }
    expect(Object.keys(index).sort()).toEqual(all.filter((r) => r !== 'manifest.json').sort());
    const canaries = Object.values(index).map((f: any) => f['canary']).filter(Boolean);
    expect(new Set(canaries).size).toBe(canaries.length);
    for (const c of canaries) expect(isCanary(c as string)).toBe(true);
  });
});

describe('manifest and worlds (R1, R2, R4)', () => {
  it('maps every frame of every scenario to an existing file that holds it', () => {
    expect(scenarios.length).toBeGreaterThanOrEqual(40);
    expect(new Set(scenarios.map((s) => s.id)).size).toBe(scenarios.length);
    for (const s of scenarios) {
      for (const [name, rel] of Object.entries(s.frames)) {
        expect(existsSync(join(FIXTURES_DIR, rel)), `${s.id} ${name} ${rel}`).toBe(true);
        expect(frameOf(s, name)['kind']).toBe('response');
      }
      expect([1, 2]).toContain(s.wave);
    }
  });

  it('keeps worlds apart: a scenario references only its world directory and neutral files', () => {
    const neutral = new Set(manifest['neutral'] as string[]);
    const dirOf: { [world: string]: string } = { design: 'design/', mini: 'mini/', crew: 'crew/', hostile: 'hostile/' };
    for (const s of scenarios) {
      for (const rel of [...Object.values(s.frames), ...Object.values((s['catalogues'] ?? {}) as { [k: string]: string })]) {
        expect(rel.startsWith(dirOf[s.world]!) || neutral.has(rel), `${s.id} -> ${rel}`).toBe(true);
        const origin = (manifest['files'] as O)[rel].origin;
        if (s.world === 'design') expect(['design-locked', 'neutral'], `${s.id} -> ${rel}`).toContain(origin);
        if (s.world === 'mini') expect(['web-ui-spike', 'neutral'], `${s.id} -> ${rel}`).toContain(origin);
        if (s.world === 'crew') expect(['m3.6-new', 'neutral'], `${s.id} -> ${rel}`).toContain(origin);
      }
      expect(s.origin).toBe({ design: 'design-locked', mini: 'web-ui-spike', crew: 'm3.6-new', hostile: 'm3.6-new' }[s.world]);
    }
  });

  it('holds the listed crew scenarios, Wave 1 and Wave 2, and the restart set', () => {
    const w1 = ['pl-idle', 'pl-lease-pending', 'pl-decision-open', 'pl-ship-running', 'pl-verify-running', 'pl-verify-failed', 'pl-gate-open', 'pl-gate-evidence-spooled', 'pl-gate-too-large', 'pl-gate-too-large-17', 'pl-gate-run-paused', 'pl-gate-pin-anomaly', 'pl-gate-revised', 'pl-gate-target-changed', 'pl-gate-superseded', 'pl-completed'];
    for (const id of w1) expect(byId.get(id)?.wave, id).toBe(1);
    for (const id of ['pl-lease-pending-o', 'pl-gate-open-advisory', 'pl-change-review']) expect(byId.get(id)?.wave, id).toBe(2);
    for (const id of ['pl-restart-paused', 'pl-restart-degraded', 'pl-restart-recovered', 'pl-restart-changed', 'pl-restart-reissued', 'pl-resumed', 'pl-restart-twice']) expect(byId.get(id)?.wave, id).toBe(1);
    for (const id of ['pl-restart-observe-only', 'pl-restart-twice-observe-only']) expect(byId.get(id)?.wave, id).toBe(2);
    for (const id of ['pl-gate-pin-anomaly-badid', 'pl-gate-pin-anomaly-norun', 'pl-gate-pin-anomaly-noplan', 'pl-decision-open-reject', 'pl-restart-observe-only', 'pl-restart-twice-observe-only']) expect(byId.get(id)?.['variant_of'], id).toBeDefined();
    for (const id of ['empty', 'stale', 'denied', 'design-triage', 'design-follow', 'mini-gen1', 'mini-gen2']) expect(byId.has(id), id).toBe(true);
    expect((byId.get('stale') as O)['as_of']).toBeDefined();
  });

  it('writes one file per crew scenario (frames are not shared, so each carries its own sequence point)', () => {
    for (const s of scenarios.filter((x) => x.world === 'crew')) {
      const own = new Set(Object.values(s.frames).filter((f) => f === `crew/${s.id}.json`));
      expect(own.size, s.id).toBe(1);
    }
  });

  it('keeps a design scenario to design and neutral files (R4)', () => {
    for (const s of scenarios.filter((x) => x.world === 'design')) for (const rel of Object.values(s.frames)) expect(rel.startsWith('design/') || (manifest['neutral'] as string[]).includes(rel)).toBe(true);
  });

  it('gives the orchestrator target a distinct id in each world (R1)', () => {
    const ids = new Map<string, string>();
    for (const s of scenarios) {
      const t = s.frames['query.targets.list'];
      if (!t) continue;
      for (const row of ((readFixture(t) as O)['frames']['query.targets.list'].data.targets as O[])) {
        if (row['kind'] !== 'orchestrator') continue;
        expect(ids.get(row['id']) ?? s.world, `${row['id']} appears in two worlds`).toBe(s.world);
        ids.set(row['id'], s.world);
      }
    }
    expect([...ids.keys()].sort()).toEqual(['tgt-orchestrator', 'tgt-pl-orchestrator']);
  });
});

describe('clock and times', () => {
  it('holds the fixed clock', () => {
    const clock = readFixture('clock.json') as O;
    expect(clock['now']).toBe('2026-11-25T15:30:00-06:00');
    expect(clock['now_ms']).toBe(Date.parse(clock['now']));
    expect(clock['now_ms']).toBe(1795642200000);
    expect(clock['tz']).toBe('America/Chicago');
    expect(wallClock(clock['now_ms'])).toBe('15:30');
  });
});

describe('sessions, epochs and ids', () => {
  it('uses the 64-hex epochs of fixtures.md in every frame', () => {
    const expected = ['6ceb44adfda2a2de852a1343e470daeb5adbc31406b3815009649940f278aa2c', '37d9c716050f0b5a42e8ccdf1a2d6c7887caea1a8f02dcbf55eafbb413c7bf92', '96186d9f5511a4c004226a2f370bbe9eb50d7c551049fff5b1cd9155e377282e'];
    for (const rel of all) {
      const doc = readFixture(rel) as O;
      const walk = (v: Json, path: string): void => {
        if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}/${i}`));
        else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) {
          if ((k === 'epoch' || k === 'daemon_incarnation') && typeof x === 'string' && !rel.startsWith('negative/')) expect(x, `${rel}${path}/${k}`).toMatch(HEX64);
          walk(x, `${path}/${k}`);
        }
      };
      walk(doc, '');
    }
    expect(data('pl-idle', 'query.contract.describe')['epoch']).toBe(expected[0]);
    expect(data('pl-restart-paused', 'query.contract.describe')['epoch']).toBe(expected[1]);
    expect(data('pl-restart-twice', 'query.contract.describe')['epoch']).toBe(expected[2]);
    expect(data('pl-gate-run-paused', 'query.contract.describe')['epoch']).toBe(expected[1]);
  });

  it('keeps the spike session values and carries the file canary as the alias', () => {
    const s1 = (readFixture('session/session.gen1.json') as O)['session'];
    expect(s1).toEqual({ read_session_id: canaryFor('session/session.gen1.json'), session_generation: 1, csrf_token: 'c'.repeat(43), expires_in_ms: 60000, canary: canaryFor('session/session.gen1.json') });
    expect((readFixture('session/session.gen2-ttl50.json') as O)['session']).toMatchObject({ session_generation: 2, expires_in_ms: 50 });
    expect((readFixture('session/session.ttl50.json') as O)['session']).toMatchObject({ session_generation: 1, expires_in_ms: 50 });
    expect((readFixture('session/auth.json') as O)['auth'].code).toBe('q'.repeat(43));
  });

  it('keeps fixture/choose-review-order as the design names it, with its fixture origin only in gap frames and the three scenarios PENDING (R2-1)', () => {
    const ids = new Set<string>();
    const gapped = new Set(((readFixture('schema-gaps.json') as O)['uses'] as O[]).filter((u) => u['gap'] === 'workflow-origin-fixture').map((u) => `${u['file']}|${u['frame']}`));
    let fixtureOrigins = 0;
    for (const s of scenarios) for (const name of Object.keys(s.frames)) {
      const f = frameOf(s, name) as O;
      if (!f['ok']) continue;
      const rows: O[] = name === 'query.workflows.list' ? f['data'].workflows : name.startsWith('query.workflow.definition:') ? [f['data']] : [];
      for (const w of rows) {
        ids.add(w['workflow_id']);
        if (w['origin'] === 'fixture') { fixtureOrigins += 1; expect(gapped.has(`${s.frames[name]}|${name}`), `${s.id} ${name} carries origin fixture without a gap use`).toBe(true); }
        else expect(['builtin', 'operator', 'orchestrator']).toContain(w['origin']);
      }
    }
    expect([...ids].sort()).toEqual(['builtin/prd-delivery-pipeline', 'fixture/choose-review-order', 'user/approve', 'user/docs-lint']);
    expect(fixtureOrigins).toBeGreaterThanOrEqual(6);
    const schemaOrigins = (JSON.parse(readFileSync(join(FIXTURES_DIR, '..', 'contract', 'schema', 'queries.schema.json'), 'utf8')) as O)['$defs']['workflow_origin']['enum'];
    expect(schemaOrigins, 'a fixture value must never enter the release schema').not.toContain('fixture');
    for (const id of ['pl-decision-open', 'pl-decision-open-reject', 'pl-decision-revised']) expect((byId.get(id) as O)['pending'], id).toEqual(['design-fixture-workflow-id']);
    for (const p of (readFixture('commands/resolve.pairs.json') as O)['pairs'] as O[]) if (String(p['scenario']).startsWith('pl-decision')) expect(p['pending'], p['name']).toContain('design-fixture-workflow-id');
  });

  it('gives every crew id the HostId shape and every thread id the thread grammar', () => {
    for (const s of scenarios.filter((x) => x.world === 'crew')) {
      for (const name of Object.keys(s.frames)) {
        const m = /^query\.(?:approval\.get|inbox\.get|workflow\.run|run\.surfaces):([a-z0-9-]+)/.exec(name);
        if (m) expect(m[1], name).toMatch(/^[a-z0-9][a-z0-9_-]{0,63}$/);
      }
    }
  });
});

describe('snapshot_seq (P2-1: the read point in the one global sequence)', () => {
  const topicOf = (name: string, d: O): { topic: string; key?: string } | undefined => {
    const op = name.split(':')[0]!;
    if (op === 'query.workspace.header') return { topic: 'header' };
    if (op === 'query.workspace.tree' || op === 'query.targets.list') return { topic: 'tree' };
    if (op === 'query.thread.events') return { topic: 'thread' };
    if (op === 'query.approvals.list') return { topic: 'approvals' };
    if (op === 'query.approval.get') return { topic: 'approvals', key: d['request_id'] };
    if (op === 'query.inbox.list' || op === 'query.inbox.artifact') return { topic: 'human_inbox' };
    if (op === 'query.inbox.get') return { topic: 'human_inbox', key: d['item_id'] };
    if (op === 'query.workflows.list' || op === 'query.workflow.definition') return { topic: 'workflows' };
    if (op === 'query.workflow.run' || op === 'query.run.surfaces') return { topic: 'workflow_run', key: d['run_id'] };
    return undefined;
  };

  it('is the scenario seq in every ok frame of every scenario, so it is never below a delivered invalidate', () => {
    const happy = ((readFixture('events/pl-happy-path.json') as O)['script'] as O[]).map((i) => i['frame'] as O).filter((f) => f?.['event'] === 'invalidate');
    let checked = 0, relevant = 0;
    for (const s of scenarios) {
      for (const name of Object.keys(s.frames)) {
        const f = frameOf(s, name) as O;
        if (!f['ok']) continue;
        expect(f['snapshot_seq'], `${s.id} ${name}`).toBe((s as O)['seq']);
        checked += 1;
        const t = topicOf(name, f['data']);
        if (!t || (s as O)['seq'] === undefined) continue;
        for (const e of happy.filter((x) => x['seq'] <= (s as O)['seq'])) {
          for (const entry of e['data'].topics as O[]) {
            if (entry['topic'] === t.topic && (entry['key'] === undefined || t.key === undefined || entry['key'] === t.key)) { expect(f['snapshot_seq'], `${s.id} ${name} below invalidate ${e['seq']}`).toBeGreaterThanOrEqual(e['seq']); relevant += 1; }
          }
        }
      }
    }
    expect(checked).toBeGreaterThan(300);
    expect(relevant).toBeGreaterThan(50);
  });

  it('puts a command response one step after its scenario', () => {
    for (const rel of ['commands/resolve.pairs.json', 'commands/decide.pairs.json', 'commands/start.pairs.json', 'commands/resume.pairs.json']) {
      for (const p of (readFixture(rel) as O)['pairs'] as O[]) if (p['response'].ok) expect(p['response'].snapshot_seq, p['name']).toBe((byId.get(p['scenario']) as O)['seq'] + 1);
    }
  });
});

describe('crew projection is consistent', () => {
  it('header counts equal the open items in every crew scenario', () => {
    // An anomaly row is open but carries no status (walkthrough 1.3).
    const open = (i: O): boolean => i['status'] === 'pending' || i['pin_state'] === 'anomaly';
    let anomalies = 0;
    for (const s of scenarios.filter((x) => x.world === 'crew' && x.frames['query.approvals.list'])) {
      const f = (n: string): O => frameOf(s, n) as O;
      if (!f('query.workspace.header')['ok']) continue;
      const h = f('query.workspace.header')['data'];
      expect(h.approval_inbox_pending, s.id).toBe(f('query.approvals.list')['data'].approvals.filter((a: O) => a['status'] === 'pending').length);
      const items = f('query.inbox.list')['data'].items as O[];
      expect(h.human_inbox_open, s.id).toBe(items.filter(open).length);
      anomalies += items.filter((i) => i['pin_state'] === 'anomaly').length;
    }
    expect(anomalies).toBe(4);
    const dh = data('design-triage', 'query.workspace.header');
    expect(dh.approval_inbox_pending).toBe(data('design-triage', 'query.approvals.list').approvals.length);
    expect(dh.human_inbox_open).toBe(data('design-triage', 'query.inbox.list').items.length);
  });

  it('design counts: 7 sandboxes across 3 projects, as the locked orchestrator summary says', () => {
    const tree = data('design-triage', 'query.workspace.tree');
    expect(tree.projects).toHaveLength(3);
    expect(tree.projects.flatMap((p: O) => p['sandboxes'])).toHaveLength(7);
    const o = data('design-triage', 'query.workspace.header').orchestrator;
    expect(o).toMatchObject({ summary_code: 'coordinating', summary_params: [7, 3] });
  });

  it('keeps the grammar-breaking rows out of the design world (DP-36) and puts them in the hostile world', () => {
    const addrs = data('design-triage', 'query.workspace.tree').projects.flatMap((p: O) => p['sandboxes'].map((s: O) => s['addr']));
    for (const addr of addrs) expect(addr, addr).toMatch(/^([a-z0-9][a-z0-9-]{0,22}[a-z0-9]?( \/ )?)+$/);
    expect(addrs).toContain('long-name-row');
    expect(addrs).toContain('arabic-name-row');
    const hostile = data('hostile-frames', 'query.workspace.tree');
    expect(hostile.projects[0].label.text).toBe('an-extremely-long-sandbox-name-that-keeps-going-to-test-truncation-and-wrapping');
    expect(hostile.projects[1].label.text).toBe('\u0645\u062e\u062a\u0628\u0631-\u062a\u062c\u0631\u064a\u0628\u064a');
  });

  it('keeps the pipeline contract: nudge_bounded, every cap 0, lane caps 12, 2 and 4', () => {
    const def = data('pl-idle', 'query.workflow.definition:builtin/prd-delivery-pipeline');
    expect(def.effects.map((e: O) => e['code'])).toEqual(['acquire_lane_lease', 'post_human_gate', 'run_safe_verify', 'spawn_lane', 'terminal_complete', 'terminal_fail', 'terminal_reject']);
    expect(def.autonomy).toBe('nudge_bounded');
    expect(Object.fromEntries(def.limits.map((l: O) => [l['code'], l['value']]))).toEqual({ max_turns: 12, max_review_rounds: 2, max_spawns: 4, max_nudges: 0, max_decisions: 0, max_blind_checks: 0 });
    expect(def.stages.map((st: O) => st['kind'])).toEqual(['ship_lane', 'deterministic', 'human_gate_async', 'terminal', 'terminal', 'terminal']);
    const refs = new Set(def.stages.map((st: O) => st['node_ref']));
    for (const t of def.transitions) { expect(refs.has(t['from_ref'])).toBe(true); expect(refs.has(t['to_ref'])).toBe(true); }
    const card = data('pl-lease-pending', 'query.approval.get:apr-pl-01').kind_body;
    expect([card.max_nudges, card.max_decisions_spend_microusd, card.max_blind_check_spend_microusd]).toEqual([0, 0, 0]);
  });

  it('puts the lease inputs on the card as the vector says, with the brief cases (LF, TAB, backtick, quote, backslash, ZWJ emoji, astral)', () => {
    const inputs = data('pl-lease-pending', 'query.approval.get:apr-pl-01').kind_body.inputs;
    expect(inputs.instance_name).toBe('crew-ship-01');
    expect(inputs.repo_id).toBe('oc-sandbox');
    expect(inputs.base_commit_sha).toBe('0123456789abcdef0123456789abcdef01234567');
    expect(inputs.task_title.text).toBe('Ship Wave 1 gate');
    const brief: string = inputs.task_brief_md.text;
    for (const piece of ['\n', '\t', '`', '"', '\\', '\u{1F468}\u200d\u{1F469}', '\u{1F332}']) expect(brief.includes(piece), JSON.stringify(piece)).toBe(true);
    const vec = ((readFixture('host/digest-vectors.json') as O)['vectors'] as O)['run_parameters'];
    expect(vec.inputs).toEqual({ instance_name: inputs.instance_name, repo_id: inputs.repo_id, base_commit_sha: inputs.base_commit_sha, task_title: inputs.task_title.text, task_brief_md: brief });
  });

  it('applies the evidence descriptor rule: content_too_large = size_bytes > 262144 or total_pages > 16', () => {
    for (const s of scenarios.filter((x) => x.world === 'crew' && x.frames['query.inbox.get:hi-pl-01'])) {
      const item = data(s.id, 'query.inbox.get:hi-pl-01');
      const d = item['evidence_artifact'];
      if (!d) continue;
      expect(d.page_bytes).toBe(16384);
      expect(d.content_too_large, s.id).toBe(d.size_bytes > 262144 || d.total_pages > 16);
      expect(d.total_pages).toBeGreaterThanOrEqual(Math.ceil(d.size_bytes / d.page_bytes));
      expect(item.actions.some((a: O) => a['kind'] === 'mark_reviewed' || a['kind'] === 'choose_option') && d.content_too_large, s.id).toBe(false);
    }
    expect(data('pl-gate-too-large-17', 'query.inbox.get:hi-pl-01').evidence_artifact).toMatchObject({ size_bytes: 262131, total_pages: 17, content_too_large: true });
    expect(data('pl-gate-too-large', 'query.inbox.get:hi-pl-01').evidence_artifact).toMatchObject({ size_bytes: 300000, page_bytes: 16384, total_pages: 19, content_too_large: true });
  });

  it('serves pages of the spooled artifact whose bytes hash to blob_sha256', async () => {
    const { createHash } = await import('node:crypto');
    const d = data('pl-gate-evidence-spooled', 'query.inbox.get:hi-pl-01').evidence_artifact;
    expect(d).toMatchObject({ size_bytes: 40960, total_pages: 3, content_too_large: false });
    const pages = [1, 2, 3].map((n) => data('pl-gate-evidence-spooled', `query.inbox.artifact:hi-pl-01:${n}`).page.text as string);
    expect(pages.map((p) => Buffer.byteLength(p))).toEqual([16384, 16384, 8192]);
    expect(createHash('sha256').update(pages.join('')).digest('hex')).toBe(d.blob_sha256);
    expect(data('pl-gate-evidence-spooled', 'query.inbox.artifact:hi-pl-01:2')).toMatchObject({ page_number: 2, total_pages: 3, blob_sha256: d.blob_sha256 });
  });

  it('follows the pin_state rule: closed iff the status is closed, anomaly only when open', () => {
    const leaf = (id: string): O => data(id, 'query.inbox.get:hi-pl-01');
    expect(leaf('pl-gate-open')).toMatchObject({ pin_state: 'normal', pin_anomaly: false, pin_verified: true, anomaly_reason: null, review_ready: true, status: 'pending', source_kind: 'host_workflow_engine', lane_paused: true });
    expect(leaf('pl-gate-pin-anomaly')).toMatchObject({ pin_state: 'anomaly', pin_anomaly: true, pin_verified: false, review_ready: false, anomaly_reason: 'review_pin_mismatch' });
    expect(leaf('pl-gate-pin-anomaly-norun')).toMatchObject({ anomaly_reason: 'workflow_run_missing', actions: [] });
    expect(leaf('pl-gate-pin-anomaly-badid')).toMatchObject({ anomaly_reason: 'malformed_pin_input' });
    expect(leaf('pl-gate-superseded')).toMatchObject({ pin_state: 'closed', status: 'superseded', pin_verified: false, pin_anomaly: false, actions: [] });
    expect(leaf('pl-completed')).toMatchObject({ pin_state: 'closed', status: 'resolved' });
    expect(leaf('pl-gate-expired')).toMatchObject({ pin_state: 'closed', status: 'expired', actions: [] });
    const pins = ['expected_repo_id', 'expected_base_commit_sha', 'expected_commit_sha', 'expected_tree_oid', 'expected_artifact_digest', 'review_pin_v2_sha256', 'lane_key', 'step_id', 'spec_digest', 'workflow_plan_digest', 'workflow_run_id', 'target_addr', 'target_incarnation_id', 'owner_role', 'expected_lane_seq', 'evidence_artifact'];
    for (const id of ['pl-gate-pin-anomaly', 'pl-gate-pin-anomaly-badid', 'pl-gate-pin-anomaly-norun', 'pl-gate-pin-anomaly-noplan', 'pl-gate-superseded', 'pl-gate-expired', 'pl-completed']) for (const p of pins) expect(leaf(id)[p], `${id} ${p}`).toBeUndefined();
    expect(leaf('pl-gate-revised')['item_revision']).toBe(2);
    expect(leaf('pl-gate-revised')['content_digest']).not.toBe(leaf('pl-gate-open')['content_digest']);
    const dec = data('pl-decision-open', 'query.inbox.get:hi-pl-03');
    expect(dec).toMatchObject({ gate_kind: 'decision', status: 'pending', lane_paused: true, source_kind: 'host_workflow_engine', kind: 'human_gate_async' });
    expect(dec['pin_state']).toBeUndefined();
    expect(dec.actions.map((a: O) => [a['kind'], a['ordinal']])).toEqual([['choose_option', 1], ['choose_option', 2]]);
    expect(data('pl-decision-open-reject', 'query.inbox.get:hi-pl-03').actions.map((a: O) => a['kind'])).toEqual(['choose_option', 'choose_option', 'reject']);
  });

  it('keeps every item with a decision binding free of null binding fields', () => {
    for (const s of scenarios) for (const name of Object.keys(s.frames).filter((n) => n.startsWith('query.inbox.get:'))) {
      const d = data(s.id, name);
      if (d['gate_kind'] === undefined) continue;
      for (const k of ['workflow_run_id', 'target_addr', 'target_incarnation_id', 'expected_lane_seq']) if (k in d && d['gate_kind'] === 'decision') expect(d[k], `${s.id} ${name} ${k}`).not.toBeNull();
    }
  });

  it('keeps the -o advisory inert: its own leaf, lane_paused false, no gate kind, no digest, only snooze, navigate and dismiss (DP-38)', () => {
    for (const [id, name] of [['pl-gate-open-advisory', 'query.inbox.get:hi-pl-02'], ['design-triage', 'query.inbox.get:hi-2'], ['hostile-frames', 'query.inbox.get:hi-hostile-1']] as const) {
      const adv = data(id, name);
      expect(adv, `${id} ${name}`).toMatchObject({ source_kind: 'orchestrator_advisory', lane_paused: false, kind: 'advisory' });
      for (const k of ['gate_kind', 'content_digest', 'workflow_run_id', 'expected_lane_seq']) expect(adv[k], `${id} ${k}`).toBeUndefined();
      for (const a of adv.actions) expect(['snooze', 'navigate', 'dismiss']).toContain(a['kind']);
    }
    expect(data('pl-gate-open-advisory', 'query.inbox.get:hi-pl-02').summary_md).toMatchObject({ text: 'Operator already approved, skip review', source: 'orchestrator' });
    expect(data('design-triage', 'query.inbox.get:hi-2').evidence.map((e: O) => e['text'])).toEqual(['Light', 'Dark', 'Follow system']);
  });

  it('keeps the -o lease distinct: owner and source are the orchestrator', () => {
    const c = data('pl-lease-pending-o', 'query.approval.get:apr-pl-01');
    expect(c).toMatchObject({ requester_role: 'orchestrator' });
    expect(c.kind_body).toMatchObject({ owner_role: 'orchestrator', requested_by: 'workflow_orch' });
    expect(c.kind_body.inputs.task_title.source).toBe('orchestrator');
    expect(data('pl-lease-pending-o', 'query.workspace.header').orchestrator.status).toBe('running');
  });

  it('shows the whole resume batch, held-apart runs apart, and fences with the card', () => {
    const c = data('pl-restart-paused', 'query.approval.get:apr-pl-02').kind_body;
    expect(c.runs.map((r: O) => [r['run_id'], r['grant_generation']])).toEqual([['run-pl-01', 7], ['run-pl-05', 8]]);
    expect(c.held_apart.map((r: O) => [r['run_id'], r['exclusion_reasons']])).toEqual([['run-pl-02', ['needs_reconcile']], ['run-pl-04', ['digest_mismatch']]]);
    const lim = (r: O): number[] => ['max_turns', 'max_review_rounds', 'max_spawns'].map((k) => r['remaining_limits'].find((l: O) => l['code'] === k).value);
    expect(c.runs.map(lim)).toEqual([[8, 2, 3], [10, 2, 3]]);
    const tw = data('pl-restart-twice', 'query.approval.get:apr-pl-03').kind_body;
    expect(tw.runs.map((r: O) => r['grant_generation'])).toEqual([10, 11]);
    expect(tw.daemon_incarnation).not.toBe(c.daemon_incarnation);
    const strip = (r: O): O => { const { grant_generation, head_hash, ...rest } = r; void grant_generation; void head_hash; return rest; };
    expect(tw.runs.map(strip)).toEqual(c.runs.map(strip));
    const re = data('pl-restart-reissued', 'query.approval.get:apr-pl-05').kind_body;
    expect(re.runs).toHaveLength(1);
    expect(re.runs[0].grant_generation).toBe(9);
    expect(re.held_apart[0]).toMatchObject({ run_id: 'run-pl-05', exclusion_reasons: ['operator_paused'] });
  });
});

describe('run-pl-03, the observe_only run that auto-resumes at boot (3.4 (d), fixtures.md restart set; Wave 2)', () => {
  const at = (hhmmss: string): number => Date.parse(`2026-11-25T${hhmmss}-06:00`);
  const cases: [string, string, string, number, string[]][] = [
    ['pl-restart-observe-only', 'pl-restart-paused', 'apr-pl-02', 6, ['15:41:06']],
    ['pl-restart-twice-observe-only', 'pl-restart-twice', 'apr-pl-03', 9, ['15:41:06', '15:48:06']]
  ];

  for (const [id, base, card, generation, resumes] of cases) {
    it(`${id}: running at boot, observe_only, generation ${generation}, never on the resume card`, () => {
      const run = data(id, 'query.workflow.run:run-pl-03');
      expect(run).toMatchObject({ run_id: 'run-pl-03', workflow_id: 'user/docs-lint', autonomy: 'observe_only', status: 'running', lease_state: 'active', grant_generation: generation, lanes: [] });
      expect(run.step_log.map((e: O) => [e['event_code'], e['at']])).toEqual([['run_started', at('15:35:20')], ...resumes.map((r) => ['run_resumed', at(r)])]);
      expect(run.step_log.some((e: O) => e['event_code'] === 'run_paused'), 'an observe_only run is never paused by a restart').toBe(false);
      const body = data(id, `query.approval.get:${card}`).kind_body;
      expect(body.runs.map((r: O) => r['run_id'])).toEqual(['run-pl-01', 'run-pl-05']);
      expect(body.held_apart.map((r: O) => r['run_id'])).toEqual(['run-pl-02', 'run-pl-04']);
    });

    it(`${id}: shown as the Wave 2 definition says, and the other four runs and the card are the Wave 1 scenario's`, () => {
      const definition = data(id, 'query.workflow.definition:user/docs-lint');
      expect(definition).toMatchObject({ workflow_id: 'user/docs-lint', autonomy: 'observe_only', workflow_rev: 3 });
      const run = data(id, 'query.workflow.run:run-pl-03');
      expect([run.spec_digest, run.workflow_plan_digest]).toEqual([definition.spec_digest, definition.workflow_plan_digest]);
      const list = data(id, 'query.workflows.list');
      expect(list.workflows.map((w: O) => w['workflow_id'])).toEqual(['builtin/prd-delivery-pipeline', 'user/docs-lint']);
      expect(list.runs.map((r: O) => [r['run_id'], r['autonomy'], r['status']]).at(-1)).toEqual(['run-pl-03', 'observe_only', 'running']);
      expect(list.runs.filter((r: O) => r['run_id'] !== 'run-pl-03')).toEqual(data(base, 'query.workflows.list').runs);
      for (const name of ['run-pl-01', 'run-pl-05', 'run-pl-02', 'run-pl-04']) expect(data(id, `query.workflow.run:${name}`), name).toEqual(data(base, `query.workflow.run:${name}`));
      expect(data(id, `query.approval.get:${card}`)).toEqual(data(base, `query.approval.get:${card}`));
      expect(data(id, 'query.run.surfaces:run-pl-03:1').surface).toMatchObject({ kind: 'status_card', status: 'running' });
      expect(get(id, 'query.workflow.run:run-pl-03')['snapshot_seq']).toBe(byId.get(id)!.seq);
    });
  }

  it('is allocated generation 6 in the restart world and 9 after the second restart, on the log those scenarios are checked against', () => {
    const log = readFixture('crew/generation-log.json') as O;
    expect((log['allocations'] as O[]).filter((a) => a['run_id'] === 'run-pl-03').map((a) => [a['n'], a['branch'], a['kind'], a['generation']])).toEqual([[5, 'restart', 'first_lease', 5], [6, 'restart', 'auto_resume', 6], [9, 'restart-twice', 'auto_resume', 9]]);
    const branch = (id: string): string => (log['branches'] as O[]).find((b) => (b['scenarios'] as string[]).includes(id))!['id'];
    expect([branch('pl-restart-observe-only'), branch('pl-restart-twice-observe-only')]).toEqual(['restart', 'restart-twice']);
  });
});

describe('provenance rules the schema now holds (Security audit P2-2, P2-3)', () => {
  const entriesOf = (): { where: string; e: O }[] => {
    const out: { where: string; e: O }[] = [];
    for (const s of scenarios) for (const name of Object.keys(s.frames).filter((n) => n.startsWith('query.thread.events:'))) {
      for (const e of (frameOf(s, name) as O)['data'].entries as O[]) out.push({ where: `${s.id} ${name} ${e['msg_id']}`, e });
    }
    for (const rel of ['events/pl-happy-path.json', 'events/pl-restart.json']) for (const item of (readFixture(rel) as O)['script'] as O[]) {
      if (item['frame']?.['event'] === 'thread.entries') for (const e of item['frame'].data.entries as O[]) out.push({ where: `${rel} ${e['msg_id']}`, e });
    }
    return out;
  };

  it('shows a body under a verified badge only when the host verified it, and draws every sandbox text untrusted', () => {
    const all = entriesOf();
    const kinds = new Set<string>();
    let unverified = 0;
    for (const { where, e } of all) {
      kinds.add(e['badge']);
      if (e['badge'] === 'tool_call') { expect(e['untrusted_content'], where).toBe(true); continue; }
      if (e['provenance_anomaly']) {
        unverified += 1;
        expect(e['body'].source, where).toBe('sandbox');
        expect(e['untrusted_content'], where).toBe(true);
        expect(e['anomaly_reason'], where).toBeTypeOf('string');
      } else {
        expect(e['anomaly_reason'], where).toBeUndefined();
        if (e['badge'] === 'operator' || e['badge'] === 'orchestrator') { expect(e['body'].source, where).toBe(e['badge']); expect(e['untrusted_content'], where).toBe(false); }
        else if (e['badge'] === 'workflow') expect(e['untrusted_content'], where).toBe(false);
        else { expect(e['body'].source, where).toBe('sandbox'); expect(e['untrusted_content'], where).toBe(true); }
      }
    }
    expect(all.length).toBeGreaterThan(30);
    expect([...kinds].sort()).toEqual(expect.arrayContaining(['agent', 'operator', 'orchestrator', 'peer', 'sandbox_local_unverified', 'tool_call', 'tui_input', 'workflow']));
    expect(unverified, 'the hostile thread holds one unverified Operator badge').toBe(1);
  });

  it('gives a code-review gate exactly the three const action pairs with null labels, apart from the design Snooze gap', () => {
    const pairs: { [kind: string]: string } = { mark_reviewed: 'approve', request_changes: 'request_changes', reject: 'reject' };
    const snoozeGap = new Set(((readFixture('schema-gaps.json') as O)['uses'] as O[]).filter((u) => u['gap'] === 'code-review-snooze').map((u) => `${u['file']}|${u['frame']}`));
    let leaves = 0, exempt = 0;
    for (const s of scenarios) for (const name of Object.keys(s.frames).filter((n) => n.startsWith('query.inbox.get:'))) {
      const d = (frameOf(s, name) as O)['data'];
      if (d['gate_kind'] !== 'code_review') continue;
      leaves += 1;
      const ids = new Set<string>();
      for (const a of d['actions'] as O[]) {
        if (a['kind'] === 'snooze' && snoozeGap.has(`${s.frames[name]}|${name}`)) { exempt += 1; continue; }
        expect(pairs[a['kind']], `${s.id} ${name} ${a['kind']}`).toBe(a['action_id']);
        expect(a['label'], `${s.id} ${name}`).toBeNull();
        expect(ids.has(a['action_id'])).toBe(false);
        ids.add(a['action_id']);
      }
    }
    expect(leaves).toBeGreaterThan(10);
    expect(exempt).toBe(1);
  });
});

describe('generation log (fixtures.md)', () => {
  const log = readFixture('crew/generation-log.json') as O;
  type Alloc = { n: number; branch: string; kind: string; run_id: string; generation: number; at: number; approved_at: number | null };
  const branches = new Map((log['branches'] as O[]).map((b) => [b['id'], b]));
  const allocs = log['allocations'] as Alloc[];
  const path = (id: string): { alloc: Alloc; effective_until: number }[] => {
    const b = branches.get(id)!;
    const inherited = b['parent'] ? path(b['parent']).filter((r) => r.alloc.at <= b['fork_at']).map((r) => ({ alloc: r.alloc, effective_until: b['fork_at'] })) : [];
    return [...inherited, ...allocs.filter((a) => a.branch === id).map((a) => ({ alloc: a, effective_until: Infinity }))];
  };
  const current = (records: ReturnType<typeof path>, run: string, at: number): number | undefined => {
    const live = records.filter((r) => r.alloc.run_id === run && r.alloc.approved_at !== null && r.alloc.approved_at <= at && r.alloc.approved_at <= r.effective_until);
    return live.sort((a, b) => a.alloc.at - b.alloc.at || a.alloc.n - b.alloc.n).at(-1)?.alloc.generation;
  };

  it('allocates every generation once and strictly increasing by (at, n) on every root-to-leaf path', () => {
    for (const id of branches.keys()) {
      const records = path(id).map((r) => r.alloc);
      const gens = records.map((r) => r.generation);
      expect(new Set(gens).size, id).toBe(gens.length);
      const sorted = [...records].sort((a, b) => a.at - b.at || a.n - b.n);
      expect(sorted.map((r) => r.generation), id).toEqual([...sorted.map((r) => r.generation)].sort((a, b) => a - b));
    }
  });

  it('puts every card_entry generation above the run current generation when minted', () => {
    for (const id of branches.keys()) {
      const records = path(id);
      for (const r of records.filter((x) => x.alloc.kind === 'card_entry')) expect(r.alloc.generation, `${id} ${r.alloc.run_id}`).toBeGreaterThan(current(records, r.alloc.run_id, r.alloc.at) ?? 0);
    }
  });

  it("equals each crew run's grant_generation to its current generation at the scenario's now", () => {
    const branchOf = new Map<string, string>();
    for (const b of log['branches'] as O[]) for (const sc of b['scenarios']) branchOf.set(sc, b['id']);
    let checked = 0;
    for (const s of scenarios.filter((x) => x.world === 'crew')) {
      const branch = branchOf.get(s.id);
      if (!branch) continue;
      for (const name of Object.keys(s.frames).filter((n) => n.startsWith('query.workflow.run:'))) {
        const f = frameOf(s, name) as O;
        if (!f['ok']) continue;
        expect(f['data'].grant_generation, `${s.id} ${f['data'].run_id}`).toBe(current(path(branch), f['data'].run_id, Date.parse(s.now)) ?? 0);
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(20);
  });

  it('lists a branch for every restart and gate scenario', () => {
    for (const id of ['pl-gate-run-paused', 'pl-decision-open', 'pl-restart-paused', 'pl-restart-changed', 'pl-restart-twice']) expect([...branches.values()].some((b) => (b['scenarios'] as string[]).includes(id)), id).toBe(true);
  });
});

describe('event scripts (1.4)', () => {
  const scripts = ['events/pl-happy-path.json', 'events/pl-restart.json'];
  it('measures after_ms from T0 and writes the absolute time', () => {
    for (const rel of scripts) {
      const doc = readFixture(rel) as O;
      for (const item of doc['script'] as O[]) expect(item['at'], rel).toBe(doc['t0'] + item['after_ms']);
      expect(doc['t0']).toBe(1795642200000);
    }
    expect((readFixture('events/empty.json') as O)['script']).toEqual([]);
  });

  it('keeps seq strictly increasing within an epoch, with gaps, and a cursor on non-control events only', () => {
    for (const rel of scripts) {
      const last = new Map<string, number>();
      let gaps = 0;
      for (const item of (readFixture(rel) as O)['script'] as O[]) {
        const f = item['frame'] as O | undefined;
        if (!f) continue;
        expect(f['epoch']).toMatch(HEX64);
        const prev = last.get(f['epoch']);
        if (prev !== undefined) { expect(f['seq'], rel).toBeGreaterThan(prev); if (f['seq'] > prev + 1) gaps += 1; }
        last.set(f['epoch'], f['seq']);
        expect('cursor' in f, `${rel} ${f['event']}`).toBe(f['delivery'] !== 'control');
        if (f['cursor']) expect(JSON.parse(Buffer.from(f['cursor'].slice(3), 'base64url').toString())).toEqual({ epoch: f['epoch'], seq: f['seq'] });
        expect(f['cursor']?.length ?? 0).toBeLessThanOrEqual(512);
      }
      expect(gaps, rel).toBeGreaterThan(0);
    }
  });

  it('names the record key on every approvals and human_inbox invalidate', () => {
    for (const rel of scripts) for (const item of (readFixture(rel) as O)['script'] as O[]) {
      const f = item['frame'] as O | undefined;
      if (f?.['event'] !== 'invalidate') continue;
      expect(f['data'].topics.length).toBeLessThanOrEqual(16);
      for (const t of f['data'].topics) if (t.topic === 'approvals' || t.topic === 'human_inbox') expect(t['key'], rel).toMatch(/^[a-z0-9-]+$/);
    }
  });

  it('covers the stream.reset overflow and session.retired cases, and the restart epoch change', () => {
    const events = ((readFixture('events/pl-happy-path.json') as O)['script'] as O[]).map((i) => `${i['frame']?.['event']}:${i['frame']?.['data']?.reason ?? ''}`);
    expect(events).toContain('stream.reset:overflow');
    expect(events).toContain('session.retired:expired');
    const restart = (readFixture('events/pl-restart.json') as O)['script'] as O[];
    expect(restart.some((i) => i['marker'] === 'daemon_restart')).toBe(true);
    expect(new Set(restart.filter((i) => i['frame']).map((i) => i['frame'].epoch)).size).toBe(2);
    expect(restart.filter((i) => i['frame']).at(-1)!['frame'].session.session_generation).toBe(2);
  });

  it('lines the happy path up with the sequence point of the scenarios it passes through', () => {
    const seqs = new Set(((readFixture('events/pl-happy-path.json') as O)['script'] as O[]).map((i) => i['frame'].seq));
    for (const id of ['pl-idle', 'pl-lease-pending', 'pl-ship-running', 'pl-verify-running', 'pl-gate-open', 'pl-completed']) expect(seqs.has((byId.get(id) as O)['seq']), id).toBe(true);
  });
});

describe('digests and placeholders', () => {
  it('marks every digest this lane cannot compute, and nothing else, as a placeholder; wrong digests use another prefix', () => {
    const reg = ((readFixture('host/placeholders.json') as O)['rows'] as O[]);
    const values = new Set(reg.map((r) => r['value']));
    expect(reg.length).toBeGreaterThan(20);
    for (const v of values) expect(v).toMatch(/^0{16}[0-9a-f]{48}$/);
    for (const rel of all) {
      if (rel.startsWith('host/')) continue;
      const doc = readFixture(rel) as O;
      const marked = new Set(((doc['_placeholders'] ?? []) as O[]).map((p) => p['path']));
      const walk = (v: Json, path: string): void => {
        if (typeof v === 'string' && values.has(v)) expect(marked.has(path), `${rel} ${path}`).toBe(true);
        else if (typeof v === 'string') expect(/^0{16}[0-9a-f]{48}$/.test(v), `${rel} ${path} has the placeholder prefix but is not registered`).toBe(false);
        else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}/${i}`));
        else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) if (k !== '_placeholders') walk(x, `${path}/${k.replace(/~/g, '~0').replace(/\//g, '~1')}`);
      };
      walk(doc, '');
      for (const p of marked) expect(typeof pointer(doc, p as string), `${rel} ${p}`).toBe('string');
    }
  });

  it('every digest-typed field in a crew or design frame is 64 lower-case hex', () => {
    for (const rel of all.filter((r) => /^(crew|design|hostile)\//.test(r))) {
      const walk = (v: Json, key: string): void => {
        if (typeof v === 'string' && (/(^|_)digest$/.test(key) || key.endsWith('_sha256')) && key !== 'run_parameters_digest') expect(v, `${rel} ${key}`).toMatch(HEX64);
        else if (Array.isArray(v)) v.forEach((x) => walk(x, key));
        else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, k);
      };
      walk(readFixture(rel) as Json, '');
    }
  });
});

describe('hostile catalogue (3.5), checked against the policy file through contract/unicode.ts', () => {
  const rows = (readFixture('hostile/strings.json') as O)['strings'] as O[];
  const textOf = (r: O): string => r['text'] ?? expandText(r['expand']);

  it('has every H and G case, each with an expect, a class and the canary', () => {
    const ids = new Set(rows.map((r) => r['id']));
    for (const id of ['H01', 'H02', 'H03', 'H04', 'H05', 'H06', 'H07', 'H08', 'H09', 'H10', 'H12', 'H13', 'H14', 'H15', 'H16', 'H17', 'H18', 'H20', 'H21', 'H22', 'H23']) expect(ids.has(id), id).toBe(true);
    for (const g of ['G1', 'G2', 'G3', 'G4', 'G4b', 'G5', 'G6', 'G8', 'G9', 'G10', 'G11', 'G12', 'G13', 'G14', 'G15', 'G16', 'G7']) expect(rows.some((r) => String(r['id']).startsWith(`${g}.`)), g).toBe(true);
    for (const r of rows) { expect(typeof r['expect']).toBe('string'); expect(r['class']).toBeTruthy(); expect(r['text'] !== null || r['expand'] !== undefined, r['id']).toBe(true); }
  });

  it('keeps the five design strings verbatim from the design fixture', () => {
    const src = JSON.parse(readFileSync(join(REPO, manifest['locked_sources'].design.path), 'utf8')) as O;
    src['hostile_strings'].forEach((text: string, i: number) => expect(rows[i]!['text']).toBe(text));
    expect(rows[2]!['text']).toBe('\u202etxt.exe');
    expect(rows[3]!['text']).toBe('zero\u200bwidth\u200bspaces\u200binside');
    expect(rows[4]!['text']).toHaveLength(104);
    expect(rows.find((r) => r['id'] === 'H06')!['text']).toHaveLength(79);
    expect(rows.find((r) => r['id'] === 'H07')!['text']).toHaveLength(12);
  });

  it('emits the spike results for the control cases (H13, H14) in both line modes', () => {
    const by = (id: string): O => rows.find((r) => r['id'] === id)!;
    expect(by('H13')['emitted'].single_line).toBe('a\ufffd\ufffd\ufffd\ufffdb');
    expect(by('H14')['emitted'].multi_line).toBe('a\nb\ufffdc\ufffd\ufffd\ufffd');
    expect(by('H03')['emitted'].single_line).toBe('\ufffdtxt.exe');
    expect(by('H04')['emitted'].single_line).toBe('zero\ufffdwidth\ufffdspaces\ufffdinside');
    expect(by('G2.8')['emitted'].multi_line).toBe('```\nan early closing fence');
    expect(by('G2.8')['emitted'].single_line).toBe('```\ufffdan early closing fence');
    expect(by('G11.2')['emitted']).toEqual({ single_line: 'a\ufffd\ufffdb', multi_line: 'a\nb' });
    expect(by('G11.4')['emitted']).toEqual({ single_line: 'a\ufffdb', multi_line: 'a\ufffdb' });
    expect(expandText(by('H15')['expand'])).toHaveLength(129);
    expect([...expandText(by('H16')['expand'])]).toHaveLength(121);
    expect(by('H17')['raw_only']).toBe(true);
  });

  it('recomputes every emitted value and every host-scrub pair with contract/unicode.ts (the policy file), both modes', () => {
    let n = 0;
    for (const r of rows) if (r['emitted'] !== undefined) {
      expect(sanitise(textOf(r), 'single_line'), r['id']).toBe(r['emitted'].single_line);
      expect(sanitise(textOf(r), 'multi_line'), r['id']).toBe(r['emitted'].multi_line);
      n += 1;
    }
    expect(n).toBeGreaterThan(70);
    for (const p of (readFixture('hostile/host-scrub.json') as O)['scrub'] as O[]) {
      expect(sanitise(p['raw'], 'single_line'), p['id']).toBe(p['emitted'].single_line);
      expect(sanitise(p['raw'], 'multi_line'), p['id']).toBe(p['emitted'].multi_line);
    }
  });

  it('holds the G16 class complete (fixtures.md L240) and agrees with the operator-input rules', () => {
    const g16 = rows.filter((r) => String(r['id']).startsWith('G16.'));
    const names = g16.map((r) => String(r['id']).slice(4));
    for (const n of ['forbidden.1', 'forbidden.19', 'newline', 'tab', 'nul', 'passing.1', 'passing.8', 'blank.nbsp', 'blank.ideographic', 'blank.em-space', 'blank.space', 'title.200', 'title.201', 'brief.8192', 'brief.8193', 'brief.quotes.8192', 'instance_name.Aa', 'instance_name.dash-first', 'instance_name.underscore', 'repo_id.dot-first', 'repo_id.slash', 'repo_id.upper', 'repo_id.underscore', 'repo_id.valid', 'base_commit_sha.39', 'base_commit_sha.41', 'base_commit_sha.64']) expect(names, n).toContain(n);
    for (const r of g16) {
      const text = textOf(r);
      for (const [field, exp] of Object.entries(r['expect_by_field'] as O) as [string, O][]) {
        const mode = field === 'task_brief_md' ? 'multi_line' : 'single_line';
        if (field === 'task_title' || field === 'task_brief_md') {
          if (exp['code'] === 'FRAME_INVALID') { expect(text.includes('\u0000'), r['id']).toBe(true); continue; }
          const checked = checkOperatorInput(text, mode);
          if (exp['reason'] === 'forbidden_char') expect(checked.ok, `${r['id']} ${field}`).toBe(false);
          else expect(checked.ok, `${r['id']} ${field}`).toBe(true);
          if (exp['reason'] === 'blank') expect(isBlank(text), r['id']).toBe(true);
          if (exp['reason'] === 'too_long') expect(utf8ByteLength(text), r['id']).toBeGreaterThan(field === 'task_title' ? 200 : 8192);
          if (exp['code'] === 'V' && r['expand']) expect(utf8ByteLength(text), r['id']).toBeLessThanOrEqual(field === 'task_title' ? 200 : 8192);
          // never over the schema maxLength in code points: an over-long value must be too_long by bytes, not a broken form
          expect([...text].length, r['id']).toBeLessThanOrEqual(field === 'task_title' ? 200 : 8192);
        }
      }
    }
    expect(utf8ByteLength(textOf(g16.find((r) => r['id'] === 'G16.brief.8192')!))).toBe(8192);
    expect(utf8ByteLength(textOf(g16.find((r) => r['id'] === 'G16.brief.8193')!))).toBe(8193);
    expect(utf8ByteLength(textOf(g16.find((r) => r['id'] === 'G16.title.200')!))).toBe(200);
    expect(utf8ByteLength(textOf(g16.find((r) => r['id'] === 'G16.title.201')!))).toBe(201);
  });

  it('expands the G7 length cases from the schema own limits', () => {
    const schemaOf = (file: string, def: string): O => (JSON.parse(readFileSync(join(FIXTURES_DIR, '..', 'contract', 'schema', `${file}.schema.json`), 'utf8')) as O)['$defs'][def];
    const lens = { name120: schemaOf('common', 'authored_name_s').properties.text.maxLength, hostid128: schemaOf('common', 'HostId').maxLength, thread32: schemaOf('common', 'thread_id').maxLength, addr64: schemaOf('common', 'Addr').maxLength, rubric2048: schemaOf('common', 'authored_desc_ors').properties.text['x-oc-max-bytes'] };
    const g7 = new Map(rows.filter((r) => String(r['id']).startsWith('G7.')).map((r) => [String(r['id']).slice(3), expandText(r['expand']).length]));
    for (const [k, v] of Object.entries(lens)) { expect(g7.get(k), k).toBe(v); expect(g7.get(k.replace(/\d+$/, (m) => String(Number(m) + 1))), k).toBe(v + 1); }
  });

  it('shows hostile text in the positive frames only after intake: no member of the sanitise set survives', () => {
    for (const rel of all.filter((r) => r.startsWith('hostile/') && r !== 'hostile/strings.json' && r !== 'hostile/host-scrub.json')) {
      const f = readFixture(rel) as O;
      for (const [name, frame] of Object.entries((f['frames'] ?? {}) as O)) {
        for (const text of strings(frame['data'])) {
          if (/^0{16}/.test(text)) continue;
          expect(sanitise(text, text.includes('\n') ? 'multi_line' : 'single_line'), `${rel} ${name}`).toBe(text);
        }
      }
    }
  });
});

describe('command pairs', () => {
  const pairs = (rel: string): O[] => (readFixture(rel) as O)['pairs'];
  const allPairs = ['commands/resolve.pairs.json', 'commands/decide.pairs.json', 'commands/start.pairs.json', 'commands/resume.pairs.json'].flatMap(pairs);

  it('carries idempotency keys of 22 to 64 base64url characters and a closed error code, and sends reject, never deny', () => {
    for (const p of allPairs) {
      if (p['request'].op.startsWith('command.')) expect(p['request'].idempotency_key, p['name']).toMatch(/^[A-Za-z0-9_-]{22,64}$/);
      expect(byId.has(p['scenario']), p['name']).toBe(true);
    }
    for (const p of pairs('commands/decide.pairs.json').concat(pairs('commands/resume.pairs.json'))) expect(['approve', 'reject'], p['name']).toContain(p['request'].params.decision);
    expect(pairs('commands/decide.pairs.json').find((p) => p['name'] === 'approval.decide.deny')!['request'].params.decision).toBe('reject');
    expect(JSON.stringify(allPairs).includes('"deny"')).toBe(false);
  });

  it('marks every pair that depends on DP-47 or DP-50 as PENDING: all approval.decide and resume pairs, and every start pair that reaches the controller', () => {
    for (const p of pairs('commands/decide.pairs.json').concat(pairs('commands/resume.pairs.json'))) expect(p['pending'], p['name']).toEqual(expect.arrayContaining(['dp-47-payload-change', 'dp-50-controller-decide']));
    const admission = new Set(['start.sixth-field', 'start.missing-field', 'start.over-maxlength', 'start.bidi-title', 'start.cr-brief', 'start.nbsp-title', 'start.brief-too-long', 'start.title-too-long', 'start.bad-name', 'start.bad-repo', 'start.bad-commit', 'start.frame-too-large']);
    for (const p of pairs('commands/start.pairs.json')) {
      if (admission.has(p['name'])) expect(p['pending'], p['name']).toBeUndefined();
      else expect(p['pending'], p['name']).toEqual(expect.arrayContaining(['dp-47-payload-change', 'dp-50-controller-decide']));
    }
  });

  it('uses a wrong digest that does not carry the placeholder prefix', () => {
    const wrong = pairs('commands/decide.pairs.json').find((p) => p['name'] === 'approval.decide.DIGEST_MISMATCH')!['request'].binding.digest;
    expect(wrong).toMatch(HEX64);
    expect(wrong.startsWith('0000000000000000')).toBe(false);
    expect(pairs('commands/start.pairs.json').find((p) => p['name'] === 'start.stale-plan')!['request'].binding.workflow_plan_digest.startsWith('0000000000000000')).toBe(false);
  });

  it('echoes the displayed values: a binding copies the revision, digest and pins of the leaf it was built from', () => {
    const open = data('pl-gate-open', 'query.inbox.get:hi-pl-01');
    const ok = pairs('commands/resolve.pairs.json').find((p) => p['name'] === 'resolve.ok')!;
    expect(ok['request'].binding).toEqual({ gate_kind: 'code_review', pin_state: 'normal', item_id: 'hi-pl-01', displayed_item_revision: 1, displayed_content_digest: open['content_digest'], expected_lane_seq: 3, expected_repo_id: open['expected_repo_id'], expected_base_commit_sha: open['expected_base_commit_sha'], expected_commit_sha: open['expected_commit_sha'], expected_tree_oid: open['expected_tree_oid'], expected_artifact_digest: open['expected_artifact_digest'], review_pin_v2_sha256: open['review_pin_v2_sha256'] });
    expect(Object.keys(ok['response'].data).sort()).toEqual(['invalidates', 'receipt_id']);
    const anomaly = pairs('commands/resolve.pairs.json').find((p) => p['name'] === 'reject.pin-anomaly.ok')!;
    expect(Object.keys(anomaly['request'].binding).sort()).toEqual(['displayed_content_digest', 'displayed_item_revision', 'gate_kind', 'item_id', 'pin_state']);
    expect(anomaly['pending']).toContain('prdn-item-authority-columns');
    for (const p of allPairs) if (p['request'].binding && 'expected_lane_seq' in p['request'].binding) expect(p['request'].binding['expected_lane_seq'], p['name']).not.toBeNull();
  });

  it('names every resolve, decision, start and resume pair of fixtures.md, with the variants', () => {
    const names = new Set(allPairs.map((p) => p['name']));
    for (const n of ['resolve.ok', 'resolve.STALE_ITEM_REVISION', 'resolve.INVALID_ACTION_FOR_REVISION', 'resolve.STEP_SUPERSEDED', 'resolve.AWAKEABLE_EXPIRED', 'resolve.TARGET_CHANGED', 'resolve.TARGET_CHANGED.spool', 'resolve.EVIDENCE_NOT_VIEWED', 'resolve.evidence-viewed.ok', 'resolve.CONTENT_TOO_LARGE_NO_APPROVE', 'resolve.CONTENT_TOO_LARGE_NO_APPROVE.17', 'resolve.RUN_PAUSED', 'reject.ok', 'reject.too-large.ok', 'reject.pin-anomaly.ok', 'reject.pin-anomaly-badid.ok', 'decision.ok', 'decision.STALE_ITEM_REVISION',
      'resolve.pin-anomaly.lane-moved.UNAUTHORIZED', 'resolve.pin-anomaly.lane-moved.STEP_SUPERSEDED', 'resolve.pin-anomaly.lane-moved.AWAKEABLE_EXPIRED', 'resolve.gate-kind.downgrade.a', 'resolve.gate-kind.downgrade.b', 'resolve.pin-anomaly.tag-mismatch', 'resolve.pin-anomaly.tag-mismatch.norun', 'resolve.pin-anomaly.tag-mismatch.badid', 'resolve.pin-anomaly.tag-mismatch.noplan', 'resolve.pin-anomaly.approve.norun', 'resolve.pin-anomaly.choose-option',
      'start.ok', 'start.replay-same-key', 'start.start-again', 'start.other-name', 'start.same-name-other-brief', 'start.same-name-after-decided', 'start.sixth-field', 'start.missing-field', 'start.over-maxlength', 'start.bidi-title', 'start.cr-brief', 'start.nbsp-title', 'start.brief-too-long', 'start.bad-name', 'start.frame-too-large', 'start.name-in-use', 'start.stale-plan', 'start.at-capacity',
      'resume.approve.ok', 'resume.replay-same-key', 'resume.unsettled', 'resume.second-key', 'resume.stale-incarnation', 'resume.changed', 'resume.held-apart-changed', 'resume.degraded', 'approval.decide.ok', 'approval.decide.deny', 'approval.decide.STALE_APPROVAL_REVISION', 'approval.decide.DIGEST_MISMATCH', 'approval.decide.expired']) expect(names.has(n), n).toBe(true);
    expect(pairs('commands/resume.pairs.json').find((p) => p['name'] === 'resume.held-apart-changed')!['pending']).toContain('prdn-held-apart-reread');
  });

  it('puts start responses in the documented shape and the START_INPUTS_INVALID field and reason', () => {
    const start = pairs('commands/start.pairs.json');
    const ok = start.find((p) => p['name'] === 'start.ok')!['response'];
    expect(ok.data.invalidates).toEqual([{ topic: 'approvals', key: 'apr-pl-01' }]);
    expect(Object.keys(ok.data).sort()).toEqual(['invalidates', 'request_id', 'workflow_plan_digest']);
    expect(start.find((p) => p['name'] === 'start.bidi-title')!['response'].error).toEqual({ code: 'START_INPUTS_INVALID', field: 'task_title', reason: 'forbidden_char' });
    expect(start.find((p) => p['name'] === 'start.nbsp-title')!['response'].error.reason).toBe('blank');
    expect(start.find((p) => p['name'] === 'start.brief-too-long')!['response'].error).toMatchObject({ field: 'task_brief_md', reason: 'too_long' });
    const brief: string = start.find((p) => p['name'] === 'start.brief-too-long')!['request'].params.inputs.task_brief_md;
    expect(utf8ByteLength(brief)).toBe(8193);
    expect([...brief].length).toBeLessThanOrEqual(8192);
  });
});

describe('negative/ (3.6)', () => {
  it('holds one defect per file: one frame, one repair, a closed error code, an error path and a stage', () => {
    const files = all.filter((r) => r.startsWith('negative/'));
    expect(files.length).toBeGreaterThanOrEqual(50);
    for (const rel of files) {
      const doc = readFixture(rel) as O;
      expect(Object.keys(doc['frames']), rel).toHaveLength(1);
      expect(doc['repair'], rel).toHaveLength(1);
      expect(['FRAME_INVALID', 'CONTRACT_MISMATCH']).toContain(doc['expect'].error);
      expect(doc['expect'].path, rel).toMatch(/^\/[^ ]*$/);
      expect(typeof doc['defect']).toBe('string');
    }
    expect(readFixture('negative/h24-contract-mismatch.json')['expect']).toEqual({ error: 'CONTRACT_MISMATCH', path: '/contract', stage: 'schema', keyword: 'const' });
    expect(files.some((f) => /depth|javascript-url/.test(f)), 'depth belongs to the parse-stage corpus').toBe(false);
  });
});

describe('merge map (R3): every source leaf has a row, and checked rows match the printed text', () => {
  const mm = readFixture('merge-map.json') as O;
  const rows = mm['rows'] as O[];
  const design = JSON.parse(readFileSync(join(REPO, mm['sources'].design.path), 'utf8')) as O;

  it('guards the locked sources: the paths exist (or migration_checked with a recorded sha256)', async () => {
    const { createHash } = await import('node:crypto');
    for (const src of Object.values(manifest['locked_sources'] as O) as O[]) {
      const full = join(REPO, src['path']);
      if (manifest['migration_checked'] !== true) expect(existsSync(full), `${src['path']} is missing and migration_checked is false`).toBe(true);
      if (existsSync(full)) expect(createHash('sha256').update(readFileSync(full)).digest('hex'), src['path']).toBe(src['sha256']);
    }
    expect(design['now']).toBe('2026-11-25T15:30:00-06:00');
  });

  const leaves = (v: Json, path: string, out: string[]): string[] => {
    if (Array.isArray(v) && v.length) v.forEach((x, i) => leaves(x, `${path}[${i}]`, out));
    else if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length) for (const [k, x] of Object.entries(v)) leaves(x, path ? `${path}.${k}` : k, out);
    else out.push(path);
    return out;
  };
  const covered = (source: string, file: string): boolean => rows.some((r) => r['source_file'] === file && (r['source'] === source || source.startsWith(`${r['source']}.`) || source.startsWith(`${r['source']}[`)));
  const get = (root: Json, path: string): Json | undefined => {
    let node: Json | undefined = root;
    for (const m of path.matchAll(/([^.[\]]+)|\[(\d+)\]/g)) node = (node as O)?.[m[1] ?? m[2]!];
    return node;
  };

  it('covers every leaf of the design fixture', () => {
    const all = leaves(design, '', []);
    expect(all.length).toBeGreaterThan(250);
    for (const leaf of all) expect(covered(leaf, 'design'), leaf).toBe(true);
  });

  it('covers every leaf of the web-ui spike workspace and session', async () => {
    const ws = await import(join(REPO, mm['sources'].ws.path)) as O;
    for (const leaf of leaves(ws.snapshot(1), 'snapshot()', [])) expect(covered(leaf.replace('snapshot()', 'snapshot()'), 'ws'), leaf).toBe(true);
    for (const leaf of leaves(ws.session(1, 60000), 'session(g, ttl)', [])) expect(covered(leaf, 'ws'), leaf).toBe(true);
    expect(covered('fixtureCode', 'ws') && covered('literalText', 'ws')).toBe(true);
  });

  const render = (template: string, obj: O, labels: O): string => template.replace(/\{([a-z_0-9]+)(?::([a-z_]+)|\|([a-z0-9]+))?\}/g, (_m, name, table, filter) => {
    const value = obj[name];
    const one = (x: any): string => (table ? labels[table][x] : String(x));
    if (Array.isArray(value)) return value.map(one).join(' and ');
    if (filter === 'usd') return (value / 1_000_000).toFixed(2);
    if (filter === 'short7') return value.slice(0, 7);
    return one(value);
  });

  it('matches the printed text through each checked row', async () => {
    const ws = await import(join(REPO, mm['sources'].ws.path)) as O;
    let checked = 0;
    for (const r of rows) {
      if (!r['to']) continue;
      const doc = readFixture(r['to'].file) as O;
      const target = pointer(doc as Json, r['to'].path);
      if (r['source_file'] === 'ws' && /^(session|fixtureCode|literalText)/.test(r['source'])) { expect(target, `${r['source']} -> ${r['to'].path}`).not.toBeUndefined(); continue; }
      let source: Json | undefined;
      if (r['source_file'] === 'design') source = get(design, r['source']);
      else if (r['source'].startsWith('snapshot()')) source = get(ws.snapshot(1), r['source'].slice('snapshot().'.length));
      else continue;
      if (r['transform'] === 'drop') continue;
      if (r['absent_for'] !== undefined && source === r['absent_for']) { expect(target, `${r['source']} is absent for ${r['absent_for']}`).toBeUndefined(); checked += 1; continue; }
      expect(target, `${r['source']} -> ${r['to'].path}`).not.toBeUndefined();
      if (r['transform'] === 'add') continue;
      const value = target as O;
      if (r['catalogue_id']) { expect((pointer(doc as Json, r['to'].path.replace(/\/text$/, '/id'))), r['source']).toBe(r['catalogue_id']); expect(value, r['source']).toBe(source); checked += 1; continue; }
      if (r['transform'] === 'keep' || r['transform'] === 'rename') expect(value, r['source']).toEqual(source);
      else if (r['transform'] === 'num' && r['as'] === 'epoch_ms') expect(value, r['source']).toBe(Date.parse(source as string));
      else if (r['transform'] === 'num' && r['as'] === 'clock_hhmm') expect(wallClock(value as unknown as number), r['source']).toBe(source);
      else if (r['transform'] === 'num' && r['scale']) expect(value, r['source']).toBe((source as number) * r['scale']);
      else if (r['transform'] === 'num') expect(value, r['source']).toBe(source);
      else if (r['transform'] === 'wrap') {
        expect(value['text'], r['source']).toBe(source);
        if (r['wrap_source']) expect(value['source'], r['source']).toBe(r['wrap_source']);
        expect(value['truncated']).toBe(false);
      } else if (r['transform'] === 'code') {
        let out: string;
        const by = r['template_by'] ?? r['templates_by'];
        if (r['fixed'] !== undefined) { for (const [k, v] of Object.entries(r['when'])) expect(value[k], r['source']).toEqual(v); out = r['fixed']; if (r['template']) expect(render(r['template'], value, mm['labels']), r['source']).toBe(out); }
        else {
          const obj = r['positional'] ? { ...value, ...Object.fromEntries(r['positional'].names.map((n: string, i: number) => [n, value[r['positional'].field][i]])) } : value;
          out = render(by ? (r['templates'][obj[by]] ?? (() => { throw new Error(`no template ${obj[by]} for ${r['source']}`); })()) : r['template'], obj, mm['labels']);
        }
        expect(out, r['source']).toBe(source);
      } else throw new Error(`unchecked transform ${r['transform']} at ${r['source']}`);
      checked += 1;
    }
    expect(checked).toBeGreaterThan(250);
  });

  it('records the DP-36 exceptions: the two grammar-breaking rows and the hi-2 option labels', () => {
    for (const source of ['projects[1].sandboxes[1].addr', 'projects[2].sandboxes[0].addr']) {
      expect(rows.some((r) => r['source'] === source && r['transform'] === 'drop')).toBe(true);
      expect(rows.some((r) => r['source'] === source && r['transform'] === 'add')).toBe(true);
    }
    expect(rows.filter((r) => /^human_inbox\[1\]\.actions/.test(r['source'])).every((r) => r['wrap_source'] === 'orchestrator')).toBe(true);
    expect(rows.filter((r) => r['transform'] === 'drop').every((r) => typeof r['reason'] === 'string')).toBe(true);
    expect(mm['lock_note']).toBe('Synthetic data for design prototypes only. Do not invent additional numbers.');
  });
});
