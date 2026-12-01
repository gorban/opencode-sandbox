// manifest.json, clock.json, schemas, placeholders.
import { createHash } from 'node:crypto';
import { files, putFile, MARKER, CONTRACT, placeholders, canaryFor, T0_MS, iso } from './lib.mjs';

export function buildClock() {
  files.set('clock.json', { _fixture_marker: MARKER, _origin: 'neutral', now: '2026-11-25T15:30:00-06:00', now_ms: T0_MS, tz: 'America/Chicago', note: 'Tests install one controlled clock that the re-arm dwell also reads; Playwright and Storybook pin timezoneId America/Chicago and a locale.' });
}

const frameSchema = { type: 'object', additionalProperties: { type: 'object' } };
export function buildSchemas() {
  const origin = ['design-locked', 'web-ui-spike', 'm3.6-new', 'neutral'];
  files.set('fixture-file.schema.json', {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $comment: `${MARKER}: wrapper of every contract fixture file (3.3); loaded only by test tooling, never by the contract loaders`,
    title: 'Fixture file wrapper', type: 'object',
    properties: {
      _fixture_marker: { const: MARKER }, contract: { const: CONTRACT }, scenario: { type: 'string', minLength: 1, maxLength: 64 },
      _origin: { enum: origin }, now: { type: 'string', minLength: 1, maxLength: 40 }, _placeholders: { type: 'array', maxItems: 512, items: { type: 'object' } },
      frames: frameSchema,
      strings: { type: 'array', maxItems: 512, items: { type: 'object' } }, scrub: { type: 'array', maxItems: 64, items: { type: 'object' } },
      pairs: { type: 'array', maxItems: 128, items: { type: 'object' } }, script: { type: 'array', maxItems: 512, items: { type: 'object' } },
      diff: { type: 'object' }, expect: { type: 'object' }, defect: { type: 'string' }, expand: { type: 'object' }, repair: { type: 'array', maxItems: 8, items: { type: 'object' } },
      gaps: { type: 'array', maxItems: 64, items: { type: 'object' } }, uses: { type: 'array', maxItems: 512, items: { type: 'object' } },
      note: { type: 'string' }, canary: { type: 'string', minLength: 32, maxLength: 32 }, t0: { type: 'integer', minimum: 0, maximum: 9007199254740991 }, epoch: { type: 'string', minLength: 64, maxLength: 64 },
      payloads: { type: 'array', maxItems: 32, items: { type: 'object' } }, vectors: { type: 'object' }, rows: { type: 'array', maxItems: 64, items: { type: 'object' } },
      branches: { type: 'array', maxItems: 16, items: { type: 'object' } }, allocations: { type: 'array', maxItems: 64, items: { type: 'object' } },
      bad_proofs: { type: 'array', maxItems: 16, items: { type: 'object' } }, host_cases: { type: 'array', maxItems: 16, items: { type: 'object' } },
      lock_note: { type: 'string' }, sources: { type: 'object' }, labels: { type: 'object' }
    },
    required: ['_fixture_marker', 'contract', 'scenario', '_origin'], additionalProperties: false
  });
  files.set('auth-file.schema.json', {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $comment: `${MARKER}: wrapper of the auth-plane fixtures (session/*.json); not a contract frame, never loaded by the contract loaders (3.3; the foundation lane owns the final form)`,
    title: 'Auth-plane fixture file', type: 'object',
    properties: {
      _fixture_marker: { const: MARKER }, scenario: { type: 'string', minLength: 1, maxLength: 64 }, _origin: { enum: ['web-ui-spike', 'neutral'] },
      session: { type: 'object', properties: { read_session_id: { type: 'string', minLength: 32, maxLength: 32 }, session_generation: { type: 'integer', minimum: 1, maximum: 9007199254740991 }, csrf_token: { type: 'string', minLength: 43, maxLength: 43 }, expires_in_ms: { type: 'integer', minimum: 1, maximum: 1800000 }, canary: { type: 'string', minLength: 32, maxLength: 32 } }, required: ['read_session_id', 'session_generation', 'csrf_token', 'expires_in_ms', 'canary'], additionalProperties: false },
      auth: { type: 'object', properties: { code: { type: 'string', minLength: 43, maxLength: 43 }, canary: { type: 'string', minLength: 32, maxLength: 32 }, note: { type: 'string' } }, required: ['code', 'canary'], additionalProperties: false },
      rejects: { type: 'array', maxItems: 64, items: { type: 'object' } }
    },
    required: ['_fixture_marker', 'scenario', '_origin'], additionalProperties: false
  });
}

/** Replace every placeholder digest value by a record of where it sits, and write host/placeholders.json. */
export function annotatePlaceholders() {
  const byValue = new Map();
  for (const p of placeholders) byValue.set(p.value, p);
  for (const [rel, obj] of files) {
    const found = [];
    (function walk(v, path) {
      if (typeof v === 'string') { const p = byValue.get(v); if (p) found.push({ path, label: p.label }); }
      else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}/${i}`));
      else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, `${path}/${k.replace(/~/g, '~0').replace(/\//g, '~1')}`);
    })(obj, '');
    if (found.length && !rel.startsWith('host/')) obj._placeholders = found;
  }
  const seen = new Map();
  for (const p of placeholders) seen.set(p.label, p);
  files.set('host/placeholders.json', { _fixture_marker: MARKER, contract: CONTRACT, scenario: 'host-vectors', _origin: 'm3.6-new',
    note: 'Every digest value that a host function must produce and that this lane cannot compute yet. Each is 16 zero hex characters then 48 characters derived from the label. A spec test lists them; replace each by the host function output and delete the entry.',
    rows: [...seen.values()].sort((a, b) => a.label.localeCompare(b.label)).map((p) => ({ label: p.label, value: p.value, why: p.why })) });
}

export function buildManifest(scenarios, { designSha, wsSha, designPath, wsPath }) {
  const sha = (s) => createHash('sha256').update(s).digest('hex');
  void sha;
  const neutral = [...files.entries()].filter(([, o]) => o._origin === 'neutral').map(([r]) => r).concat(['clock.json', 'manifest.json']).sort();
  const index = {};
  for (const [rel, o] of [...files.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    if (rel === 'manifest.json') continue;
    index[rel] = { origin: o._origin ?? 'neutral', ...(rel.endsWith('.schema.json') ? { schema: true } : { canary: canaryFor(rel) }) };
  }
  files.set('manifest.json', {
    _fixture_marker: MARKER, contract: CONTRACT, _origin: 'neutral',
    migration_checked: false,
    migration_note: 'The spike paths below must exist until migration_checked is true; after that a recorded sha256 of each locked file guards them (R3).',
    locked_sources: { design: { path: designPath, sha256: designSha }, ws: { path: wsPath, sha256: wsSha } },
    neutral, wave_note: 'A scenario carries wave 1 or 2. now is an ISO time or "clock" (clock.json).',
    scenarios: scenarios.map((s) => ({ ...s, now: typeof s.now === 'number' ? iso(s.now) : s.now, ...(s.as_of ? { as_of: iso(s.as_of) } : {}) })),
    files: index
  });
}

// ---- schema gaps (frames that follow the design where the schema cannot hold it) ----------------------
const GAP_INFO = {
  'code-review-snooze': ['Design hi-1 (a code_review gate) offers Snooze beside Mark reviewed and Request changes (merge-map hi-1 row; 1.3 L663 lists snooze as a kind). Open question for the design owner: may a Wave 1 code_review gate carry Snooze?', 'queries.schema.json $defs/code_review_action allows exactly approve/mark_reviewed, request_changes and reject, each with label null.'],
  'workflow-origin-fixture': ['The decision gate runs in the fixture-server-only workflow fixture/choose-review-order (3.4 (a) L2038-2042; fixtures.md L19). Whether 3.3 L1995 ((builtin|user)/<slug>) applies to it, and which origin it carries, is an open question: the fixtures keep the design name and origin fixture.', 'queries.schema.json $defs/workflow_origin holds builtin, operator and orchestrator. A fixture value must never enter the release schema, so the patch (fixture to builtin) exists only to prove the rest of the frame valid.'],
  'stage-kind-terminal': ['The pipeline has terminal stages completed, rejected and failed (3.4 (a) L2031-2033).', 'queries.schema.json $defs/stage_kind has no terminal kind (deterministic, ship_lane, scout_lane, parallel_lanes, wait_signal, human_gate_async, human_gate_blocking).'],
  'workflow-entry-body-source': ['The crew thread carries the [Workflow: id] badge, a host-voice builtin line (3.4 L2182).', 'queries.schema.json $defs/thread_entry (workflow leaf): body sources are operator, orchestrator and sandbox, never builtin.'],
  'surface-title-required': ['Design surfaces kv_table, lane_health_matrix, timeline_log, sparkline_series, action_chips and metric_kpi have no title (merge-map workflow_surfaces row).', 'surface.schema.json: every surface requires title.'],
  'text-template': ['Design hi-1 and hi-3 are filled templates: a code with typed parameters, never one builtin string (4.1 L2428-2433, merge-map hi-1 and hi-3 rows).', 'queries.schema.json inbox leaves carry title and summary_md as Authored only; there is no code-plus-parameters member.'],
  'supervision-escalation-leaf': ['Design hi-3 is a host supervision escalation (source_kind supervision_escalation) that does not pause a lane (merge-map hi-3 row).', 'queries.schema.json $defs/inbox_get_decision requires source_kind host_workflow_engine, lane_paused true and the run fields; no leaf carries a host escalation. The patch relabels source_kind and lane_paused (the gap subject) and adds fabricated run fields only to prove the rest valid.'],
  'replayed-flag': ['A replay returns the stored result with replayed true (1.3 L788, L937; 1.10 L1361).', 'commands.schema.json response data is closed and has no replayed member.']
};
export function buildGaps(gapUses) {
  const ids = [...new Set(gapUses.map((u) => u.gap))].sort();
  for (const id of ids) if (!GAP_INFO[id]) throw new Error(`gap ${id} has no description`);
  files.set('schema-gaps.json', { _fixture_marker: MARKER, contract: CONTRACT, scenario: 'schema-gaps', _origin: 'neutral',
    note: 'Each use is a frame that follows the design where the schema cannot hold it. The patch is the smallest change that makes the frame valid; contract-conformance.spec.ts proves the frame is invalid without it and valid with it, and that every gap is still needed. Delete a use when the schema or the design changes.',
    gaps: ids.map((id) => ({ id, design: GAP_INFO[id][0], schema: GAP_INFO[id][1] })),
    uses: gapUses.map((u) => ({ gap: u.gap, file: u.file, frame: u.frame, patch: u.patch })).sort((a, b) => (a.file + a.frame + a.gap).localeCompare(b.file + b.frame + b.gap)) });
}
