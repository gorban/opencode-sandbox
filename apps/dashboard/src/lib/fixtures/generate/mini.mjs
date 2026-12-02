// World `mini` (origin web-ui-spike): the web-ui spike workspace, merged to oc.dashboard@1.
import { ok, putFile, t } from './lib.mjs';
import { A, describeFrame } from './common.mjs';

const ORIGIN = 'web-ui-spike';
export const literalText = '<b>fixture literal</b>\nhttps://example.invalid/';
const LAST = t('15:00');

// The schema's sandbox_summary has no label member, so the spike's sandbox labels are dropped (listed in the report).
function sandbox(id, status, threads) {
  return {
    id, addr: id, worker_ref: 'local', incarnation_id: `inc-${id}`, status, attention: 0, grants: [],
    last_meaningful_change: LAST, health: status === 'running' ? { code: 'on_track' } : { code: 'offline' }, threads
  };
}
const thread = (id, label) => ({ thread_id: id, kind: 'side', unread: 0, title: A(label, 'sandbox') });

export function miniTree(variant = 'base') {
  const sb1 = sandbox('synthetic-sandbox-1', 'running', [thread('synthetic-thread-1', 'Build thread'), thread('synthetic-thread-2', 'Review thread')]);
  const projects = [
    { id: 'synthetic-project-1', label: A('Fixture Workshop', 'operator'), sandboxes: [sb1] },
    { id: 'synthetic-project-2', label: A('Fixture Archive', 'operator'), sandboxes: [sandbox('synthetic-sandbox-2', 'offline', [])] }
  ];
  const reused = { ...sb1.threads[1], title: A('Reused thread ID', 'sandbox') };
  const first = { ...sb1.threads[0], thread_id: 'new-thread', title: A('First replacement thread', 'sandbox') };
  if (variant === 'replace-sandbox') {
    projects[0].sandboxes = [{ ...sb1, id: 'new-sandbox', addr: 'new-sandbox', incarnation_id: 'inc-new-sandbox', threads: [first, reused] }];
  } else if (variant === 'replace-project') {
    projects[0].id = 'new-project';
    projects[0].sandboxes = [{ ...sb1, id: 'new-sandbox', addr: 'new-sandbox', incarnation_id: 'inc-new-sandbox', threads: [first] }, { ...sb1, threads: [reused] }];
  }
  return { projects };
}

export function miniThread() {
  const e = (n, text) => ({
    msg_id: `m${n}`, seq: n, msg_kind: 'status_report', badge: 'sandbox_local_unverified', authority_rank: 0, provenance_anomaly: false, untrusted_content: true,
    time: LAST + n * 1000, body: A(text, 'sandbox')
  });
  return { sandbox_addr: 'synthetic-sandbox-1', thread_id: 'synthetic-thread-1', incarnation_id: 'inc-synthetic-sandbox-1', entries: [e(1, literalText), e(2, 'Synthetic worker report'), e(3, 'Workspace ready for review')] };
}

export function buildMini(scenarios) {
  const mk = (rel, scenario, frames) => putFile(rel, { scenario, origin: ORIGIN, now: Date.parse('2026-11-25T15:30:00-06:00'), frames });
  const T = 'query.thread.events:synthetic-sandbox-1:synthetic-thread-1';
  const D = 'query.contract.describe';
  const spec = [
    ['mini-gen1', 20, 1, 'mini/workspace.gen1.json', 'follow work, session generation 1', miniTree(), true],
    ['mini-gen2', 21, 2, 'mini/workspace.gen2.json', 'follow work after a re-exchange, session generation 2', miniTree(), true],
    ['mini-replace-sandbox', 22, 2, 'mini/replace-sandbox.json', 'selected sandbox disappears (dashboard.spec.mjs)', miniTree('replace-sandbox'), false],
    ['mini-replace-project', 23, 2, 'mini/replace-project.json', 'selected project disappears (dashboard.spec.mjs)', miniTree('replace-project'), false]
  ];
  for (const [id, seq, generation, rel, feeds, tree, withThread] of spec) {
    const frames = { [D]: describeFrame({ seq, generation }), 'query.workspace.tree': ok(tree, { seq, generation }) };
    const map = Object.fromEntries(Object.keys(frames).map((k) => [k, rel]));
    mk(rel, id, frames);
    if (withThread) {
      const trel = id === 'mini-gen1' ? 'mini/thread.synthetic-thread-1.json' : 'mini/thread.synthetic-thread-1.gen2.json';
      mk(trel, id, { [T]: ok(miniThread(), { seq, generation }) });
      map[T] = trel;
    }
    scenarios.push({ id, world: 'mini', origin: ORIGIN, wave: 1, now: 'clock', seq, feeds, frames: map });
  }
}
