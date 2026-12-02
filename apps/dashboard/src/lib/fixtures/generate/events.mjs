// Event scripts (1.4): pl-happy-path and pl-restart.
import { canaryFor, CONTRACT, MINOR, CANARY_TOKEN, putFile, T0_MS, t, G } from './lib.mjs';
import { E1, E2, streamCursor } from './common.mjs';
import { crewThreadEntries, entryGap } from './crew-views.mjs';

function ev(epoch, seq, event, delivery, data, generation = 1) {
  const f = { contract: CONTRACT, minor: MINOR, kind: 'event', event, delivery, epoch, seq, session: { read_session_id: CANARY_TOKEN, session_generation: generation } };
  if (delivery !== 'control') f.cursor = streamCursor(epoch, seq);
  f.data = data;
  return f;
}
const inv = (epoch, seq, topics, g) => ev(epoch, seq, 'invalidate', 'invalidate', { topics }, g);
const item = (at, frame, marker) => (frame ? { after_ms: at - T0_MS, at, frame } : { after_ms: at - T0_MS, at, marker });

export function happyPath() {
  const th = crewThreadEntries();
  const S = [
    item(t('15:30:00'), ev(E1, 100, 'stream.open', 'control', { epoch: E1, seq: 100, resumed: false })),
    item(t('15:30:05'), inv(E1, 110, [{ topic: 'approvals', key: 'apr-pl-01' }, { topic: 'header' }])),
    item(t('15:30:15'), ev(E1, 111, 'stream.heartbeat', 'control', {})),
    item(t('15:33:10'), inv(E1, 114, [{ topic: 'approvals', key: 'apr-pl-01' }, { topic: 'workflows' }, { topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'header' }])),
    item(t('15:33:40'), inv(E1, 117, [{ topic: 'tree' }, { topic: 'header' }])),
    item(t('15:33:40'), G('workflow-entry-body-source', ev(E1, 118, 'thread.entries', 'payload', { sandbox_addr: 'crew-impl', thread_id: 'pl-th-impl', incarnation_id: 'inc-pl-impl-01', first_entry_seq: 1, entries: [th[0]] }), entryGap)),
    item(t('15:38:45'), ev(E1, 119, 'thread.entries', 'payload', { sandbox_addr: 'crew-impl', thread_id: 'pl-th-impl', incarnation_id: 'inc-pl-impl-01', first_entry_seq: 2, entries: [th[1]] })),
    item(t('15:38:45'), inv(E1, 120, [{ topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'tree' }])),
    item(t('15:43:00'), inv(E1, 125, [{ topic: 'workflow_run', key: 'run-pl-01' }])),
    item(t('15:49:35'), inv(E1, 130, [{ topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'tree' }])),
    item(t('15:53:12'), inv(E1, 150, [{ topic: 'human_inbox', key: 'hi-pl-01' }, { topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'header' }, { topic: 'tree' }])),
    item(t('15:56:00'), ev(E1, 151, 'stream.reset', 'control', { reason: 'overflow' })),
    item(t('16:08:30'), inv(E1, 171, [{ topic: 'human_inbox', key: 'hi-pl-01' }, { topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'workflows' }, { topic: 'header' }, { topic: 'tree' }])),
    item(t('16:09:30'), ev(E1, 172, 'session.expiring', 'control', { in_ms: 30000 })),
    item(t('16:10:00'), ev(E1, 173, 'session.retired', 'control', { reason: 'expired' }))
  ];
  return S;
}

export function restartPath() {
  const S = [
    item(t('15:30:00'), ev(E1, 250, 'stream.open', 'control', { epoch: E1, seq: 250, resumed: false })),
    item(t('15:33:10'), inv(E1, 260, [{ topic: 'workflows' }, { topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'header' }])),
    item(t('15:34:10'), inv(E1, 265, [{ topic: 'workflows' }, { topic: 'workflow_run', key: 'run-pl-05' }])),
    item(t('15:35:20'), inv(E1, 270, [{ topic: 'workflows' }, { topic: 'workflow_run', key: 'run-pl-02' }, { topic: 'workflow_run', key: 'run-pl-04' }])),
    item(t('15:41:00'), null, 'daemon_restart'),
    item(t('15:41:01'), ev(E2, 290, 'stream.reset', 'control', { reason: 'epoch_changed' }, 2)),
    item(t('15:41:01'), ev(E2, 291, 'stream.open', 'control', { epoch: E2, seq: 291, resumed: false }, 2)),
    item(t('15:41:30'), inv(E2, 300, [{ topic: 'approvals', key: 'apr-pl-02' }, { topic: 'workflows' }, { topic: 'workflow_run', key: 'run-pl-01' }, { topic: 'workflow_run', key: 'run-pl-05' }, { topic: 'header' }, { topic: 'tree' }], 2))
  ];
  return S;
}

export function buildEvents() {
  const base = { scenario: 'event-scripts', origin: 'm3.6-new', now: T0_MS };
  putFile('events/pl-happy-path.json', { ...base, extra: { t0: T0_MS, epoch: E1, note: 'from pl-lease-pending to pl-completed; gaps are normal, 120 to 125 and 130 to 150; includes stream.reset overflow and session.retired', script: happyPath() } });
  putFile('events/pl-restart.json', { ...base, extra: { t0: T0_MS, note: 'ends at the daemon restart (marker item) and resumes with a new epoch and session generation 2', script: restartPath() } });
  putFile('events/empty.json', { scenario: 'event-scripts', origin: 'neutral', now: T0_MS, extra: { t0: T0_MS, canary: canaryFor('events/empty.json'), script: [] } });
}
