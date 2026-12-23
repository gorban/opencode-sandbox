// merge-map.json: every source leaf of the design fixture and the web-ui spike workspace, with a typed transform (3.2).
import { putFile } from './lib.mjs';
import { designSource, DESIGN_SRC, WEBUI_SRC } from './design.mjs';

const esc = (s) => s.replaceAll('~', '~0').replaceAll('/', '~1');
const ptr = (...parts) => parts.map((p) => `/${esc(String(p))}`).join('');
const F = (file, frame, ...path) => ({ file, path: ptr('frames', frame, ...path) });

export const LABELS = {
  window: { five_hour: '5h', seven_day: '7d' },
  kind: { paid_fallback_grant: 'PaidFallbackGrant', sandbox_launch_plan: 'Sandbox launch plan', prd_human_review: 'PRD Human review', captain_hold: 'captain_hold', stuck_lane_escalation: 'Stuck-lane escalation' },
  role: { orchestrator: '-o' },
  capabilities: { 'cap:postgres': 'Postgres', 'cap:browser.chromium@1.0': 'Chromium' },
  suggested_check: { inspect_test_runner_output: 'inspect test runner output' },
  delta: { new_paid_route: 'new paid route', new_sandbox: 'new sandbox', browser_capability: 'browser capability' },
  chip: { open_thread: 'Open thread', open_diff: 'Open diff', open_inbox_item: 'Open inbox item' },
  badge: { operator: 'Operator', agent: 'Agent', tool_call: 'Tool call', orchestrator: 'Orchestrator -o', tui_input: 'TUI Input \u00b7 In-Sandbox', sandbox_local_unverified: 'Sandbox-Local / Unverified' },
  action: { mark_reviewed: 'Mark reviewed', request_changes: 'Request changes', snooze: 'Snooze', navigate: 'Open thread', dismiss: 'Dismiss' }
};
export const HEALTH_TEMPLATES = {
  on_track: 'on track', possible_stall: 'possible stall \u00b7 {minutes} min without progress', unknown_telemetry_stale: 'unknown \u00b7 telemetry stale', idle: 'idle', exited: 'exited with code {exit_code}', offline: 'offline'
};

/** The author of each design thread message by index: the operator wrote the first, the orchestrator the fourth, a sandbox the rest. */
const THREAD_SOURCE = { 0: 'operator', 3: 'orchestrator' };

export function buildMergeMap(wsSnapshot) {
  const rows = [];
  const R = (source_file, source, transform, to, extra = {}) => rows.push({ source_file, source, transform, ...(to ? { to } : {}), ...extra });
  const D = (source, transform, to, extra) => R('design', source, transform, to, extra);
  const src = designSource;
  // lock text and clock
  D('version', 'drop', null, { reason: 'the contract id replaces it' });
  D('note', 'keep', { file: 'merge-map.json', path: '/lock_note' }, {});
  D('now', 'keep', { file: 'clock.json', path: '/now' }, {});
  // header
  const H = (...p) => F('design/header.json', 'query.workspace.header', ...p);
  D('header.approval_inbox_pending', 'keep', H('data', 'approval_inbox_pending'));
  D('header.human_inbox_open', 'keep', H('data', 'human_inbox_open'));
  const ribbon = [
    ['{provider_id} {window:window} quota {percent}%'], ['{subject} auto-nudged {count}/{cap}'], ['{subject} reconnecting']
  ];
  src.header.health_ribbon.forEach((r, i) => {
    D(`header.health_ribbon[${i}].id`, 'drop', null, { reason: 'the schema pill has no id member' });
    D(`header.health_ribbon[${i}].level`, 'keep', H('data', 'health_ribbon', i, 'level'));
    D(`header.health_ribbon[${i}].text`, 'code', H('data', 'health_ribbon', i), { template: ribbon[i][0], reason: 'a oneOf tagged by code with typed parameters' });
  });
  src.header.quota.forEach((q, i) => {
    D(`header.quota[${i}].account`, 'keep', H('data', 'quota', i, 'provider_id'), { reason: 'provider_id' });
    D(`header.quota[${i}].account`, 'wrap', H('data', 'quota', i, 'label'), { wrap_source: 'operator' });
    for (const k of ['window_5h_pct', 'window_7d_pct']) D(`header.quota[${i}].${k}`, 'num', H('data', 'quota', i, k));
    for (const k of ['resets_5h', 'resets_7d']) D(`header.quota[${i}].${k}`, 'num', H('data', 'quota', i, k), { as: 'epoch_ms' });
  });
  D('header.paid_fallback.locked', 'keep', H('data', 'paid_fallback', 'locked'));
  D('header.paid_fallback.label', 'code', H('data', 'paid_fallback'), { fixed: 'Paid fallback locked', when: { locked: true }, reason: 'a client string' });
  D('orchestrator.addr', 'code', H('data', 'orchestrator'), { fixed: '-o', when: { kind: 'orchestrator' } });
  D('orchestrator.status', 'keep', H('data', 'orchestrator', 'status'));
  D('orchestrator.model', 'code', H('data', 'orchestrator', 'model'), { template: '{alias} \u00b7 {variant}' });
  D('orchestrator.last_activity', 'num', H('data', 'orchestrator', 'last_activity'), { as: 'epoch_ms' });
  D('orchestrator.summary', 'code', H('data', 'orchestrator'), { template: 'Coordinating {sandboxes} sandboxes across {projects} projects.', positional: { field: 'summary_params', names: ['sandboxes', 'projects'] } });
  // projects, sandboxes, threads
  const T = (...p) => F('design/workspace.json', 'query.workspace.tree', ...p);
  const EXC = new Set(['projects[1].sandboxes[1]', 'projects[2].sandboxes[0]']);
  const thread = (srcPath, th, fpBase, counter, parent) => {
    const fp = [...fpBase, 'threads', counter.n];
    counter.n += 1;
    D(`${srcPath}.id`, 'keep', T(...fp, 'thread_id'));
    D(`${srcPath}.label`, th.label === '#main' ? 'code' : 'wrap', th.label === '#main' ? T(...fp) : T(...fp, 'title'), th.label === '#main' ? { fixed: '#main', when: { kind: 'main' } } : { wrap_source: th.label === '#review' ? 'orchestrator' : 'sandbox' });
    if ('unread' in th) D(`${srcPath}.unread`, 'keep', T(...fp, 'unread'));
    else rows.push({ source_file: 'design', source: `${srcPath}.unread`, transform: 'add', to: T(...fp, 'unread'), reason: 'child nodes get unread 0' });
    if (parent) rows.push({ source_file: 'design', source: `${srcPath}.id`, transform: 'add', to: T(...fp, 'parent_id'), reason: 'the schema tree is flat: a child thread names its parent_id' });
    (th.children ?? []).forEach((c, m) => thread(`${srcPath}.children[${m}]`, c, fpBase, counter, th.id));
    D(`${srcPath}.children`, 'drop', null, { reason: 'flattened: the schema thread_node has no children member' });
  };
  src.projects.forEach((p, i) => {
    D(`projects[${i}].id`, 'keep', T('data', 'projects', i, 'id'));
    D(`projects[${i}].label`, 'wrap', T('data', 'projects', i, 'label'), { wrap_source: 'operator' });
    p.sandboxes.forEach((s, j) => {
      const base = `projects[${i}].sandboxes[${j}]`, fp = ['data', 'projects', i, 'sandboxes', j];
      if (EXC.has(`projects[${i}].sandboxes[${j}]`)) {
        D(`${base}.addr`, 'drop', null, { reason: 'DP-36: the name breaks the address grammar; it moves to the hostile world (H06, H07); a synthetic addr is added' });
        rows.push({ source_file: 'design', source: `${base}.addr`, transform: 'add', to: T(...fp, 'addr'), reason: 'valid synthetic addr, recorded exception to the locked rendering' });
      } else D(`${base}.addr`, 'keep', T(...fp, 'addr'));
      D(`${base}.worker`, 'rename', T(...fp, 'worker_ref'));
      D(`${base}.status`, 'keep', T(...fp, 'status'));
      D(`${base}.attention`, 'keep', T(...fp, 'attention'));
      D(`${base}.model`, 'code', T(...fp, 'model'), { template: '{alias} \u00b7 {variant}', absent_for: '\u2014' });
      D(`${base}.branch`, 'wrap', T(...fp, 'branch'), { wrap_source: 'sandbox', absent_for: '\u2014' });
      D(`${base}.last_meaningful_change`, 'num', T(...fp, 'last_meaningful_change'), { as: 'epoch_ms' });
      D(`${base}.health`, 'code', T(...fp, 'health'), { templates_by: 'code', templates: HEALTH_TEMPLATES });
      if (s.grants.length) s.grants.forEach((g, k) => D(`${base}.grants[${k}]`, 'code', T(...fp, 'grants', k), { template: '{kind}:{name}' }));
      else D(`${base}.grants`, 'keep', T(...fp, 'grants'));
      if (s.threads.length) { const counter = { n: 0 }; s.threads.forEach((th, k) => thread(`${base}.threads[${k}]`, th, fp, counter)); }
      else D(`${base}.threads`, 'keep', T(...fp, 'threads'));
    });
  });
  // thread example
  const TH = (...p) => F('design/thread.feat-dashboard.main.json', 'query.thread.events:feat-dashboard:t1', 'data', ...p);
  D('thread_example.sandbox', 'keep', TH('sandbox_addr'));
  D('thread_example.thread', 'code', TH(), { fixed: '#main', when: { thread_id: 't1' }, reason: 'the main thread renders its own name' });
  src.thread_example.messages.forEach((m, i) => {
    const b = `thread_example.messages[${i}]`;
    D(`${b}.id`, 'keep', TH('entries', i, 'msg_id'));
    D(`${b}.badge`, 'code', TH('entries', i), m.badge.startsWith('Peer: ') ? { fixed: m.badge, when: { badge: 'peer' }, template: 'Peer: {sender}' } : { template_by: 'badge', templates: LABELS.badge });
    D(`${b}.time`, 'num', TH('entries', i, 'time'), { as: 'clock_hhmm' });
    for (const k of ['text', 'tool', 'summary']) if (k in m) D(`${b}.${k}`, 'wrap', TH('entries', i, k === 'text' ? 'body' : k), { wrap_source: THREAD_SOURCE[i] ?? 'sandbox' });
    if ('collapsed' in m) D(`${b}.collapsed`, 'keep', TH('entries', i, 'collapsed'));
  });
  src.thread_example.composer_targets.forEach((c, i) => D(`thread_example.composer_targets[${i}]`, 'code', F('design/composer-targets.json', 'query.targets.list', 'data', 'targets', i), c === '-o' ? { fixed: '-o', when: { kind: 'orchestrator' } } : { template: '{addr}' }));
  // approvals
  const A = (id, ...p) => F('design/approvals.json', `query.approval.get:${id}`, 'data', ...p);
  src.approval_inbox.forEach((a, i) => {
    const b = `approval_inbox[${i}]`, id = a.request_id;
    D(`${b}.request_id`, 'keep', A(id, 'request_id'));
    D(`${b}.revision`, 'keep', A(id, 'revision'));
    D(`${b}.kind`, 'code', A(id), { template_by: 'kind', templates: LABELS.kind });
    D(`${b}.requested_by`, 'code', A(id), { template_by: 'requester_role', templates: LABELS.role });
    D(`${b}.target`, 'keep', A(id, 'pin', 'target'));
    D(`${b}.operation`, 'wrap', A(id, 'intent'), { wrap_source: 'orchestrator', reason: 'the schema carries the operation sentence as the Authored intent, not as a code with parameters (listed contradiction)' });
    for (const k of Object.keys(a.scope)) {
      if (k === 'max_spend_usd') D(`${b}.scope.${k}`, 'num', A(id, 'scope', 'max_spend_microusd'), { scale: 1000000, reason: 'R6: money is micro-USD' });
      else if (k === 'model') D(`${b}.scope.${k}`, 'code', A(id, 'scope', 'model'), { template: '{alias} \u00b7 {variant}' });
      else D(`${b}.scope.${k}`, 'keep', A(id, 'scope', k));
    }
    D(`${b}.expires_at`, 'num', A(id, 'expires_at_ms'), { as: 'epoch_ms' });
    a.security_delta.forEach((d, k) => D(`${b}.security_delta[${k}]`, 'code', A(id, 'kind_body', 'security_delta', k), { template_by: 'code', templates: { new_paid_route: 'new paid route', spend_cap: 'spend up to ${max_spend_microusd|usd}', new_sandbox: 'new sandbox', browser_capability: 'browser capability' } }));
    rows.push({ source_file: 'design', source: b, transform: 'add', to: A(id, 'digest'), reason: 'digest and target_kind are added (placeholder digest, DP-47)' });
  });
  // human inbox
  const I = (id, ...p) => F('design/human-inbox.json', `query.inbox.get:${id}`, 'data', ...p);
  src.human_inbox.forEach((h, i) => {
    const b = `human_inbox[${i}]`, id = h.item_id;
    D(`${b}.item_id`, 'keep', I(id, 'item_id'));
    if (i === 1) D(`${b}.kind`, 'drop', null, { reason: 'PENDING(design-advisory-leaf): the -o advisory leaf has its own kind advisory; captain_hold is a host gate kind', pending: 'design-advisory-leaf' });
    else D(`${b}.kind`, 'code', I(id), { template_by: 'kind', templates: LABELS.kind });
    D(`${b}.severity`, 'keep', I(id, 'severity'));
    if (i === 0) {
      D(`${b}.title`, 'code', I(id, 'text_template'), { template: '{prd_id} ready for human review' });
      D(`${b}.summary`, 'code', I(id, 'text_template'), { template: 'All checkboxes complete except Human review. Commit {commit|short7}.', reason: 'the locked text prints a 7 character commit; the wire carries the whole object id' });
    } else if (i === 1) {
      D(`${b}.title`, 'wrap', I(id, 'title'), { wrap_source: 'orchestrator' });
      D(`${b}.summary`, 'wrap', I(id, 'summary_md'), { wrap_source: 'orchestrator' });
    } else {
      D(`${b}.title`, 'code', I(id, 'text_template'), { template: '{subject}: no progress after {nudges} nudges' });
      D(`${b}.summary`, 'code', I(id, 'text_template'), { template: 'Last meaningful change {minutes} min ago. Suggested check: {suggested_check:suggested_check}.' });
    }
    h.actions.forEach((a, k) => {
      if (i === 1) D(`${b}.actions[${k}]`, 'wrap', I(id, 'evidence', k), { wrap_source: 'orchestrator', pending: 'design-advisory-leaf', reason: 'PENDING(design-advisory-leaf): the advisory leaf has no choose_option, so the option text is an evidence line' });
      else D(`${b}.actions[${k}]`, 'code', I(id, 'actions', k), { template_by: 'kind', templates: { ...LABELS.action, snooze: i === 2 ? 'Snooze {minutes} min' : 'Snooze' } });
    });
    rows.push({ source_file: 'design', source: b, transform: 'add', to: I(id, 'item_revision'), reason: 'item_revision, status, source_kind, lane_paused added; gate leaves add gate_kind and a placeholder content_digest; an advisory has neither' });
  });
  // diff
  const DF = (...p) => ({ file: 'design/diff.json', path: ptr('diff', ...p) });
  D('diff_example.file', 'keep', DF('file'));
  D('diff_example.added', 'num', DF('added'));
  D('diff_example.removed', 'num', DF('removed'));
  src.diff_example.hunks.forEach((h, i) => {
    D(`diff_example.hunks[${i}].header`, 'wrap', DF('hunks', i, 'header'), { wrap_source: 'sandbox' });
    h.lines.forEach((_, k) => D(`diff_example.hunks[${i}].lines[${k}]`, 'wrap', DF('hunks', i, 'lines', k), { wrap_source: 'sandbox' }));
  });
  // surfaces
  src.workflow_surfaces.forEach((s, i) => {
    const b = `workflow_surfaces[${i}]`, SF = (...p) => F('design/surfaces.catalog.json', `query.run.surfaces:wf-0192:${i + 1}`, 'data', 'surface', ...p);
    const own = s.provenance === 'Deterministic Workflow' ? 'builtin' : 'orchestrator';
    D(`${b}.kind`, 'keep', SF('kind'));
    D(`${b}.provenance`, 'drop', null, { reason: 'derived from the added owner_kind' });
    const W = (path, ...fp) => D(`${b}.${path}`, 'wrap', SF(...fp), { wrap_source: own });
    switch (s.kind) {
      case 'status_card': W('title', 'title'); D(`${b}.status`, 'keep', SF('status')); W('detail', 'detail'); break;
      case 'metric_kpi': W('label', 'label'); D(`${b}.value`, 'code', SF(), { template: '{value} / {of}' }); break;
      case 'kv_table': s.rows.forEach((r, k) => { W(`rows[${k}][0]`, 'rows', k, 'key'); W(`rows[${k}][1]`, 'rows', k, 'value'); }); break;
      case 'lane_health_matrix': s.lanes.forEach((_, k) => { D(`${b}.lanes[${k}].lane`, 'keep', SF('lanes', k, 'lane_ref')); D(`${b}.lanes[${k}].state`, 'keep', SF('lanes', k, 'state')); }); break;
      case 'timeline_log': s.events.forEach((_, k) => { D(`${b}.events[${k}][0]`, 'num', SF('events', k, 'at'), { as: 'clock_hhmm' }); W(`events[${k}][1]`, 'events', k, 'text'); }); break;
      case 'checklist_progress': W('title', 'title'); s.items.forEach((_, k) => { W(`items[${k}][0]`, 'items', k, 'text'); D(`${b}.items[${k}][1]`, 'keep', SF('items', k, 'done')); }); break;
      case 'sparkline_series': W('label', 'label'); s.values.forEach((_, k) => D(`${b}.values[${k}]`, 'num', SF('values', k))); break;
      case 'action_chips': s.chips.forEach((_, k) => D(`${b}.chips[${k}]`, 'code', SF('chips', k), { template_by: 'chip_kind', templates: LABELS.chip })); break;
      default: throw new Error(s.kind);
    }
  });
  // hostile strings
  const hostIdx = { 0: 'H01', 1: 'H02', 2: 'H03', 3: 'H04', 4: 'H05' };
  src.hostile_strings.forEach((_, i) => D(`hostile_strings[${i}]`, 'keep', { file: 'hostile/strings.json', path: ptr('strings', i, 'text') }, { catalogue_id: hostIdx[i] }));

  // web-ui spike
  const W = (source, transform, to, extra) => R('ws', source, transform, to, extra);
  const M = (...p) => F('mini/workspace.gen1.json', 'query.workspace.tree', 'data', ...p);
  const MT = (...p) => F('mini/thread.synthetic-thread-1.json', 'query.thread.events:synthetic-sandbox-1:synthetic-thread-1', 'data', ...p);
  W('snapshot().version', 'drop', null, { reason: 'the contract id replaces it' });
  W('snapshot().read_session_id', 'drop', null, { reason: 'the session echo is in the envelope; fixture session ids are in session/' });
  W('snapshot().session_generation', 'drop', null, { reason: 'the session echo is in the envelope' });
  wsSnapshot.projects.forEach((p, i) => {
    const b = `snapshot().projects[${i}]`;
    W(`${b}.id`, 'keep', M('projects', i, 'id'));
    W(`${b}.label`, 'wrap', M('projects', i, 'label'), { wrap_source: 'operator' });
    p.sandboxes.forEach((s, j) => {
      const sb = `${b}.sandboxes[${j}]`, fp = ['projects', i, 'sandboxes', j];
      W(`${sb}.id`, 'keep', M(...fp, 'id'));
      W(`${sb}.label`, 'drop', null, { reason: 'the schema sandbox_summary has no label member (listed contradiction)' });
      W(`${sb}.status`, 'keep', M(...fp, 'status'));
      if (s.threads.length === 0) W(`${sb}.threads`, 'keep', M(...fp, 'threads'));
      s.threads.forEach((th, k) => {
        const tb = `${sb}.threads[${k}]`;
        W(`${tb}.id`, 'keep', M(...fp, 'threads', k, 'thread_id'));
        W(`${tb}.label`, 'wrap', M(...fp, 'threads', k, 'title'), { wrap_source: 'sandbox' });
        const lists = { mailbox: 0, provenance: 1, events: 2 };
        for (const [name, idx] of Object.entries(lists)) {
          if (th[name].length) {
            W(`${tb}.${name}[0].text`, 'wrap', MT('entries', idx, 'body'), { wrap_source: 'sandbox' });
            if (name !== 'mailbox') W(`${tb}.${name}[0].label`, 'drop', null, { reason: 'a free-text label on the wire is a host-voice slot' });
          } else W(`${tb}.${name}`, 'keep', null, { reason: 'an empty list has no entry' });
        }
      });
    });
  });
  W('session(g, ttl).read_session_id', 'drop', null, { reason: 'replaced by the file canary (R7): a 32 character [a-z2-7] value is a valid read_session_id' });
  W('session(g, ttl).session_generation', 'keep', { file: 'session/session.gen1.json', path: '/session/session_generation' });
  W('session(g, ttl).csrf_token', 'keep', { file: 'session/session.gen1.json', path: '/session/csrf_token' });
  W('session(g, ttl).expires_in_ms', 'keep', { file: 'session/session.gen1.json', path: '/session/expires_in_ms' });
  W('fixtureCode', 'keep', { file: 'session/auth.json', path: '/auth/code' });
  W('literalText', 'keep', { file: 'hostile/strings.json', path: ptr('strings', 10, 'text'), catalogue_id: 'H12' }, {});
  W('mutators', 'drop', null, { reason: 'test mutators become mini/replace-sandbox.json, replace-project.json and negative/ files (code to data)' });
  W('bootstrap.html', 'drop', null, { reason: 'left in the spike: it fixtures scripts/csp.mjs over HTML bytes, a foundation-lane check (3.2)' });
  W('csp-manifest.json', 'drop', null, { reason: 'left in the spike (3.2)' });
  return rows;
}

export function buildMergeMapFile(wsSnapshot, wsSha, designSha) {
  const rows = buildMergeMap(wsSnapshot);
  putFile('merge-map.json', { scenario: 'merge-map', origin: 'neutral', extra: {
    lock_note: designSource.note,
    sources: { design: { path: DESIGN_SRC, sha256: designSha }, ws: { path: WEBUI_SRC, sha256: wsSha } },
    labels: LABELS, rows
  } });
  return rows;
}
