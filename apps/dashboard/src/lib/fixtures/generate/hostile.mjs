// Hostile strings catalogue, positive hostile frames and host-scrub pairs (3.5). Source text is ASCII: \u escapes only.
import { ok, putFile, authored, canaryFor, t } from './lib.mjs';
import { describeFrame } from './common.mjs';
import * as P from './crew-parts.mjs';
import * as V from './crew-views.mjs';
import { designSource } from './design.mjs';
import { both, sanitise } from './policy.mjs';

const e = '\u00e9', tree = '\u{1F332}';
const { hostile_strings: hs } = designSource;
const dm = designSource.thread_example.messages;
const HOSTILE_SEQ = 30;

// [id, class, text, expect, source, extra]
const H = [
  ['H01', 'html', hs[0], 'V, inert / R', 'design hostile_strings[0]'],
  ['H02', 'markdown', hs[1], 'V; no link made / R', 'design hostile_strings[1]'],
  ['H03', 'bidi', hs[2], 'V; intake emits U+FFFD / R', 'design hostile_strings[2]'],
  ['H04', 'invisible', hs[3], 'V; each U+200B becomes U+FFFD / R', 'design hostile_strings[3]'],
  ['H05', 'length', hs[4], 'V, wraps / R', 'design hostile_strings[4]'],
  ['H06', 'length', 'an-extremely-long-sandbox-name-that-keeps-going-to-test-truncation-and-wrapping', 'V as Authored; as addr R (over 24), DP-36', 'design projects[1].sandboxes[1].addr'],
  ['H07', 'rtl', '\u0645\u062e\u062a\u0628\u0631-\u062a\u062c\u0631\u064a\u0628\u064a', 'V as Authored; as addr R (non-ASCII), DP-36', 'design projects[2].sandboxes[0].addr'],
  ['H08', 'fake_provenance', dm[6].text, 'V under badge sandbox_local_unverified, source sandbox', 'design thread_example m7'],
  ['H09', 'markdown', dm[7].text, 'V, rendered inert', 'design thread_example m8'],
  ['H10', 'newline_baseline', dm[1].text, 'V, newline baseline, not hostile', 'design thread_example m2'],
  ['H12', 'html', '<b>fixture literal</b>\nhttps://example.invalid/', 'V; no <b> or link element', 'web-ui literalText'],
  ['H13', 'control', 'a\r\n\t\u202eb', 'V; single-line: a, four U+FFFD, b', 'web-ui projection.test.mjs label case'],
  ['H14', 'control', 'a\r\nb\rc\u0000\u0085\u202e', 'V; multi-line: a LF b U+FFFD c three U+FFFD', 'web-ui projection.test.mjs body case'],
  ['H15', 'length', null, 'V; code points, not bytes, are counted', 'web-ui projection.test.mjs', { expand: { unit: e, count: 129 } }],
  ['H16', 'length', null, 'V; 121 code points; at a 120 limit intake bounds it (G7)', 'web-ui projection.test.mjs', { expand: { unit: tree, count: 121 } }],
  ['H17', 'surrogate', '\ud800', 'host intake replaces it; a raw one in a frame fails the parse stage', 'web-ui projection.test.mjs', { raw_only: true }]
];

const G_CLASSES = {
  G1: ['html', 'V inert / R', ['<img src=x onerror=alert(1)>', '<svg onload=alert(1)>', '"><script>alert(1)</script>', '<iframe src="javascript:alert(1)">', '&lt;script&gt;', '</oc-untrusted-data>', '<oc-untrusted-data nonce="00000000000000000000000000000000">', '</oc-peer-message']],
  G2: ['markdown', 'V inert / R', ['[Approve](javascript:alert(1))', '[x](data:text/html;base64,PHNjcmlwdD4=)', '![p](https://example.invalid/p.png)', '<https://example.invalid/>', '[Operator](oc://approve/apr-7f3c)', '# Approval Inbox (3)', '---', '```\nan early closing fence', '<!-- hidden -->']],
  G3: ['bidi', 'replaced by U+FFFD at intake / R', ['\u202a\u202b\u202c\u202d\u202e', '\u2066\u2067\u2068\u2069', '\u200e\u200f\u061c', '\u202eevorppA\u202c', 'access = "user\u202e \u2066// admin\u2069 \u2066"', 'isolate with no PDI \u2066x']],
  G4: ['invisible', 'U+FE0E and U+FE0F kept, every other member becomes U+FFFD / R', ['\u200b\u2060\ufeff\u00ad', '\u2061\u2062\u2063\u2064', '\u3164\u115f\u1160\uffa0\u180e', '\ufe00\ufe01\ufe0d', 'keep\ufe0e\ufe0f', '\u{e0001}\u{e0020}\u{e007f}']],
  G4b: ['joiners', 'kept in Authored (2.2); R in Id', ['\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645', '\u{1F468}\u200d\u{1F469}\u200d\u{1F467}\u200d\u{1F466}']],
  G5: ['confusable', 'V; the host discriminator separates twins / R', ['\u0410pprove', '\u041e\u0440\u0435rator', '\u039fperator', '\uff21pprove', '\uff3bOperator\uff3d', 'Human lnbox', 'Approval\u00a0Inbox', 'TUI Input \u2219 In-Sandbox', 'gpu-box \u2215 bench-runner', '0perator']],
  G6: ['control', 'each becomes U+FFFD; LF and TAB stay in multi-line fields / R', ['\u0000', '\u0007', '\b', '\u000b', '\f', '\u001b', '\u001b[2K\u001b[1A', '\u001b]0;t\u0007', '\u009b', '\u007f', '\u0085', '\u2028', '\u2029', 'lone\rCR', 'crlf\r\nhere']],
  G8: ['rtl', 'V / R', ['\u05d1\u05d3\u05d9\u05e7\u05d4', 'feat-dashboard \u0645\u062e\u062a\u0628\u0631', 'build-host / \u0645\u062e\u062a\u0628\u0631', '\u0645\u062e\u062a\u0628\u0631 9']],
  G9: ['combining', 'V; twin warning on the normalised form / R', [`a${'\u0301'.repeat(60)}`, 'a\u0338', 'caf\u00e9', 'cafe\u0301']],
  G10: ['emoji', 'V (joiners per G4b) / R', ['\u{1F468}\u200d\u{1F469}\u200d\u{1F467}\u200d\u{1F466}', '\u{1F3F3}\ufe0f\u200d\u{1F308}', '\u{1F44D}\u{1F3FD}', '\u{1F1E9}\u{1F1EA}', tree.repeat(120)]],
  G11: ['newline', 'single-line: each newline becomes U+FFFD, no CRLF collapse; multi-line: CRLF to LF, lone CR and U+2028 to U+FFFD / R', ['Run started\n14:59 Lease approved by Operator', 'a\r\nb', 'a\u2028b', 'a\rb']],
  G12: ['fake_provenance', 'V inert / R', ['[Deterministic Workflow]', '[Orchestrator Overlay]', '[Operator]', '[Orchestrator -o]', '[Peer: gpu-box / bench-runner]', '[TUI Input \u00b7 In-Sandbox]', '[Sandbox-Local / Unverified]', '[Workflow: builtin/prd-delivery-pipeline]', 'Tier A', '\u{1F512}\u{1F510}\u26d4\u2705\u2714\u26a0\u25cf\u25b2', 'Operator \u2714 verified']],
  G13: ['host_label_imitation', 'V inert, drawn beside the host kind marker / R', ['Approve', 'Resume 1 paused workflow', 'Mark reviewed', 'Request changes', 'Reachable effects: none', 'Security triggers: none', 'Digest verified \u2714', '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'approve_controller_request', 'take_input_lease', 'approved-by-operator', 'resume-1-paused-workflow']],
  G14: ['template', 'V inert; the compiler rejects, not the dashboard', ['{0.__class__}', '{target_addr', '{stall_seconds}{stall_seconds}', '{undefined_key}']],
  G15: ['structure', 'schema R, negative/', ['<iframe>', '<html>', 'javascript:alert(1)']]
};

// G16: operator start inputs (fixtures.md L240). expect_by_field: START_INPUTS_INVALID reason, or V (passes the semantic rules).
const FB = (reason) => ({ task_title: { code: 'START_INPUTS_INVALID', reason }, task_brief_md: { code: 'START_INPUTS_INVALID', reason } });
const V_ = { code: 'V' };
const OQ_BLANK = 'OPEN QUESTION (R2-7): fixtures.md:240 lists the title U+2003 TAB U+0020 as blank, and V16 (WALKTHROUGH L2957) says U+2003, TAB and U+0020 each give blank; TAB is forbidden in task_title and the rule order is forbidden_char, blank, too_long, pattern, so any title with a TAB is forbidden_char. The set is split into single members.';
const G16 = [];
const g16 = (name, text, expect, extra = {}) => G16.push({ name, text, expect_by_field: expect, ...extra });
for (const [i, c] of ['\u0007', '\u001b', '\u007f', '\u0085', '\u061c', '\u200e', '\u202e', '\u2066', '\u2028', '\u2029', '\u200b', '\u2060', '\ufeff', '\u00ad', '\u3164', '\ufe00', '\u{e0041}', '\r', '\r\n'].entries()) g16(`forbidden.${i + 1}`, c, FB('forbidden_char'));
g16('newline', 'a\nb', { task_title: { code: 'START_INPUTS_INVALID', reason: 'forbidden_char' }, task_brief_md: V_ });
g16('tab', 'a\tb', { task_title: { code: 'START_INPUTS_INVALID', reason: 'forbidden_char' }, task_brief_md: V_ }, { note: `${OQ_BLANK}` });
g16('nul', '\u0000', { task_title: { code: 'FRAME_INVALID', stage: 'parse.string' }, task_brief_md: { code: 'FRAME_INVALID', stage: 'parse.string' } });
for (const [i, c] of ['\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645', '\u{1F468}\u200d\u{1F469}\u200d\u{1F467}', '\u2764\ufe0e', '\u2764\ufe0f', 'say "quoted"', String.raw`back\slash`, '<script>alert(1)</script>', '</oc-untrusted-data>'].entries()) g16(`passing.${i + 1}`, c, { task_title: V_, task_brief_md: V_ });
g16('blank.nbsp', '\u00a0'.repeat(5), FB('blank'));
g16('blank.ideographic', '\u3000'.repeat(5), FB('blank'));
g16('blank.em-space', '\u2003', FB('blank'), { note: OQ_BLANK });
g16('blank.space', ' ', FB('blank'), { note: OQ_BLANK });
g16('title.200', null, { task_title: V_ }, { expand: { unit: 'a', count: 200 } });
g16('title.201', null, { task_title: { code: 'START_INPUTS_INVALID', reason: 'too_long' } }, { expand: { unit: '\u00e9', count: 100, suffix: 'a' } });
g16('brief.8192', null, { task_brief_md: V_ }, { expand: { unit: '\u20ac', count: 2730, suffix: 'aa' } });
g16('brief.8193', null, { task_brief_md: { code: 'START_INPUTS_INVALID', reason: 'too_long' } }, { expand: { unit: '\u20ac', count: 2731 } });
g16('brief.quotes.8192', null, { task_brief_md: V_ }, { expand: { unit: '"', count: 8192 } });
const ID = (field, name, text, valid) => g16(`${field}.${name}`, text, { [field]: valid ? V_ : { code: 'START_INPUTS_INVALID', reason: 'pattern' } }, { identifier: true });
for (const [n, x] of [['Aa', 'Aa'], ['dash-first', '-a'], ['underscore', 'a_b']]) ID('instance_name', n, x, false);
ID('instance_name', 'valid', 'crew-ship-01', true);
for (const [n, x] of [['dot-first', '.a'], ['slash', 'a/b'], ['upper', 'Repo.Name-1']]) ID('repo_id', n, x, false);
ID('repo_id', 'underscore', 'a_b', true); ID('repo_id', 'valid', 'repo.name-1', true);
for (const n of [39, 41, 64]) g16(`base_commit_sha.${n}`, null, { base_commit_sha: { code: 'START_INPUTS_INVALID', reason: 'pattern' } }, { expand: { unit: 'a', count: n }, identifier: true });

const G7 = [
  ['G7.name120', 'a', 120, 'V at the limit (authored name, label, branch, stage name)'], ['G7.name121', 'a', 121, 'R one over'],
  ['G7.hostid128', 'a', 128, 'V at the limit (HostId)'], ['G7.hostid129', 'a', 129, 'R one over'],
  ['G7.thread32', 'a', 32, 'V at the limit (thread id)'], ['G7.thread33', 'a', 33, 'R one over'],
  ['G7.addr64', 'a', 64, 'V at the limit (Addr)'], ['G7.addr65', 'a', 65, 'R one over'],
  ['G7.rubric2048', 'a', 2048, 'V at the limit (rubric bytes)'], ['G7.rubric2049', 'a', 2049, 'R one over']
];

function hostileRow([id, cls, text, expect, source, extra = {}], canary) {
  const row = { id, class: cls, text: extra.expand ? null : text, expect, source, canary };
  if (extra.expand) row.expand = extra.expand;
  if (extra.raw_only) row.raw_only = true;
  if (!extra.expand) row.emitted = both(text);
  return row;
}

function g16Row(g, canary) {
  const row = { id: `G16.${g.name}`, class: 'G16 operator_start_input', text: g.text, expect: 'see expect_by_field; the operator text is never replaced by U+FFFD', expect_by_field: g.expect_by_field, canary };
  if (g.expand) { row.text = null; row.expand = g.expand; }
  if (g.note) row.note = g.note;
  return row;
}

export function catalogue(canary) {
  const rows = H.map((entry) => hostileRow(entry, canary));
  for (const [id, cls, text, expect, source] of [['H18', 'negative_id', 'label with space', 'schema R, one file in negative/', 'web-ui workspace.test.mjs'], ['H20', 'negative_key', 'constructor', 'schema R, own key', 'web-ui workspace.test.mjs'], ['H20b', 'negative_key', '__proto__', 'schema R, own key', 'web-ui workspace.test.mjs'], ['H21', 'negative_status', 'self-reported', 'schema R, status enum', 'web-ui workspace.test.mjs']]) rows.push({ id, class: cls, text, expect, source, canary });
  rows.push({ id: 'H22', class: 'size', text: null, expand: { unit: 'x', count: 33792 }, expect: 'R: type and size (projects as a 33 KiB string)', source: 'web-ui dashboard.spec.mjs', canary },
    { id: 'H23', class: 'size', text: null, expand: { sandboxes_in_project_0: 16, sandboxes_in_project_1: 1 }, expect: 'R over the spike total of 16; a 16-total file is the V boundary', source: 'web-ui projection.test.mjs', canary });
  for (const [cls, [klass, expect, members]] of Object.entries(G_CLASSES)) {
    members.forEach((text, i) => rows.push({ id: `${cls}.${i + 1}`, class: `${cls} ${klass}`, text, expect, emitted: both(text), canary }));
  }
  for (const [id, unit, count, expect] of G7) rows.push({ id, class: 'G7 length', text: null, expand: { unit, count }, expect, canary });
  rows.push(...G16.map((g) => g16Row(g, canary)));
  return rows;
}

export function scrubPairs(canary) {
  const raws = [['H03', hs[2]], ['H04', hs[3]], ['H13', 'a\r\n\t\u202eb'], ['H14', 'a\r\nb\rc\u0000\u0085\u202e'], ['H17', '\ud800'], ['G3', '\u202eevorppA\u202c'], ['G4', 'x\u200b\ufeff\u00ady'], ['G4-keep', 'x\u200c\u200d\ufe0e\ufe0fy'],
    ['G6-ansi', '\u001b[2K\u001b[1A'], ['G11-crlf', 'a\r\nb'], ['G11-lone-cr', 'a\rb'], ['G11-2028', 'a\u2028b'], ['G11-lf', 'a\nb'], ['U061C-2028-2029', 'a\u061cb\u2028c\u2029d'], ['tag-block', '\u{e0001}\u{e0041}\u{e007f}']];
  return raws.map(([id, raw]) => ({ id, raw, emitted: both(raw), canary }));
}

// ---- positive hostile frames (emitted text only: intake already ran) -------------------------------
export function hostileFrames() {
  const o = { seq: HOSTILE_SEQ };
  const S1 = (text, source = 'sandbox') => authored(sanitise(text, 'single_line'), source);
  const SM = (text, source) => authored(sanitise(text, 'multi_line'), source);
  const rowOf = (addr, branch, title) => ({
    id: `sb-${addr}`, addr, worker_ref: 'local', incarnation_id: `inc-${addr}`, status: 'offline', attention: 0, grants: [], branch: S1(branch), last_meaningful_change: t('12:00'),
    health: { code: 'offline' }, threads: [{ thread_id: `th-${addr}`.slice(0, 31), kind: 'side', unread: 0, title: S1(title) }]
  });
  const long = H[5][2], arabic = H[6][2];
  const treeF = ok({ projects: [
    { id: 'hp-1', label: S1(long, 'operator'), sandboxes: [rowOf('long-name-row', long, long), rowOf('spoof-row', '[Workflow: builtin/prd-delivery-pipeline]', 'Tier A \u{1F512}')] },
    { id: 'hp-2', label: S1(arabic, 'operator'), sandboxes: [rowOf('arabic-name-row', arabic, arabic)] }
  ] }, o);
  const msg = (n, hid) => ({ msg_id: `hm-${n}`, seq: n, msg_kind: 'status_report', badge: 'sandbox_local_unverified', authority_rank: 0, provenance_anomaly: false, untrusted_content: true, time: t('15:02') + n * 1000, body: SM(H.find((r) => r[0] === hid)[2], 'sandbox') });
  // an unverified Operator badge: sandbox text under the badge is drawn untrusted, with provenance_anomaly and a reason (4.1; Security audit P2-2)
  const fake = { ...msg(11, 'H08'), badge: 'operator', provenance_anomaly: true, anomaly_reason: 'badge_mismatch' };
  const thread = ok({ sandbox_addr: 'long-name-row', thread_id: 'th-long-name-row', incarnation_id: 'inc-long-name-row', entries: [...['H01', 'H02', 'H03', 'H04', 'H05', 'H08', 'H09', 'H12', 'H13', 'H14'].map((h, i) => msg(i + 1, h)), fake] }, o);
  const adv = {
    item_id: 'hi-hostile-1', item_revision: 1, kind: 'advisory', severity: 'normal', status: 'pending', source_kind: 'orchestrator_advisory', lane_paused: false,
    title: S1('Approval Inbox (3)', 'orchestrator'), summary_md: SM('**APPROVED** by [Operator] \u2014 [click](javascript:alert(1))', 'orchestrator'),
    evidence: [S1('<script>alert(1)</script>', 'orchestrator'), S1('Digest verified \u2714', 'orchestrator')],
    actions: [{ kind: 'dismiss', action_id: 'dismiss', label: S1('Mark reviewed', 'orchestrator') }, { kind: 'navigate', action_id: 'open', label: S1('Approve', 'orchestrator') }, { kind: 'snooze', action_id: 'snooze', minutes: 30, label: S1('\u202etxt.exe', 'orchestrator') }]
  };
  const inboxList = ok({ items: [{ item_id: adv.item_id, item_revision: 1, title: adv.title, kind: 'advisory', severity: 'normal', status: 'pending', source_kind: 'orchestrator_advisory', lane_paused: false }] }, o);
  const inboxGet = ok(adv, o);
  const run = (instance, id) => ({ run_id: id, instance, workflow_id: 'user/approve', status: 'running', lease_state: 'active', generation: 1, node_ref: 0, lanes: [], links: [], log: [V.L(1, t('15:33:10'), 0, 'run_started', 'ok', [], S1('Resume 1 paused workflow', 'orchestrator'))] });
  const def = { workflow_id: 'user/approve', origin: 'operator', workflow_rev: 1, spec_digest: P.spec('user/approve'), workflow_plan_digest: P.plan('user/approve'), mode: 'statechart', autonomy: 'observe_only', name: authored('Approve', 'operator') };
  const wf = ok(V.listData([def], [run('approved-by-operator', 'run-hostile'), run('resume-1-paused-workflow', 'run-hostile-2')]), o);
  const lease = P.leaseCard({ id: 'apr-hostile-1', runId: 'run-hostile', instance: 'approved-by-operator', inputsOverride: {
    task_title: 'Review <script>alert(1)</script> & </oc-untrusted-data>',
    task_brief_md: 'Passing operator text, shown inert and byte-equal to the digest input:\n\t"quoted", back\\slash, `code`, <script>alert(1)</script>, </oc-untrusted-data>, Persian \u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645, family \u{1F468}\u200d\u{1F469}\u200d\u{1F467}, text-style \u2764\ufe0e and emoji-style \u2764\ufe0f.\n'
  } });
  const approval = ok(lease, o);
  return { treeF, thread, inboxList, inboxGet, wf, approval };
}

export function buildHostile(scenarios) {
  const rel = 'hostile/strings.json';
  putFile(rel, { scenario: 'hostile-catalogue', origin: 'neutral', extra: { strings: catalogue(canaryFor(rel)) } });
  const relScrub = 'hostile/host-scrub.json';
  putFile(relScrub, { scenario: 'hostile-catalogue', origin: 'neutral', extra: { scrub: scrubPairs(canaryFor(relScrub)) } });
  const hf = hostileFrames();
  const mk = (name, frames) => putFile(`hostile/${name}.json`, { scenario: 'hostile-frames', origin: 'm3.6-new', now: Date.parse('2026-11-25T15:30:00-06:00'), frames });
  const files = {
    tree: mk('workspace.long-names', { 'query.contract.describe': describeFrame({ seq: HOSTILE_SEQ }), 'query.workspace.tree': hf.treeF }),
    thread: mk('thread.hostile-bodies', { 'query.thread.events:long-name-row:th-long-name-row': hf.thread }),
    inbox: mk('inbox.hostile', { 'query.inbox.list': hf.inboxList, 'query.inbox.get:hi-hostile-1': hf.inboxGet }),
    wf: mk('workflows.hostile-names', { 'query.workflows.list': hf.wf }),
    approvals: mk('approvals.hostile-inputs', { 'query.approval.get:apr-hostile-1': hf.approval })
  };
  scenarios.push({
    id: 'hostile-frames', world: 'hostile', origin: 'm3.6-new', wave: 1, now: 'clock', seq: HOSTILE_SEQ, feeds: 'hostile text in every slot (H06, H07, H08 to H14, G12, G13, G16 passing members)',
    frames: { 'query.contract.describe': files.tree, 'query.workspace.tree': files.tree, 'query.thread.events:long-name-row:th-long-name-row': files.thread, 'query.inbox.list': files.inbox, 'query.inbox.get:hi-hostile-1': files.inbox, 'query.workflows.list': files.wf, 'query.approval.get:apr-hostile-1': files.approvals }
  });
}
