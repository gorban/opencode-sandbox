// What each schema gap says and what it may touch. `touches` is the declaration that the patch language enforces (patch.ts
// `checkDeclared`): a patch under a gap may use only these operations on these paths (`*` is any array index), a `map` only the
// listed rewrites and a `truncate` only the listed length, so a `relabel`, `delete` or `map` cannot hide a second defect.
// It is written by hand, never derived from the uses: a use outside it fails the generator and the conformance spec.
export const GAP_INFO = {
  'code-review-snooze': {
    design: 'Design hi-1 (a code_review gate) offers Snooze beside Mark reviewed and Request changes (merge-map hi-1 row; 1.3 L663 lists snooze as a kind). Open question for the design owner: may a Wave 1 code_review gate carry Snooze?',
    schema: 'queries.schema.json $defs/code_review_action allows exactly approve/mark_reviewed, request_changes and reject, each with label null.',
    touches: [{ op: 'truncate', path: '/data/actions', max: 2, dropped: [{ kind: 'snooze', action_id: 'snooze', label: null }] }]
  },
  'workflow-origin-fixture': {
    design: 'The decision gate runs in the fixture-server-only workflow fixture/choose-review-order (3.4 (a) L2038-2042; fixtures.md L19). Whether 3.3 L1995 ((builtin|user)/<slug>) applies to it, and which origin it carries, is an open question: the fixtures keep the design name and origin fixture.',
    schema: 'queries.schema.json $defs/workflow_origin holds builtin, operator and orchestrator. A fixture value must never enter the release schema, so the patch (fixture to builtin) exists only to prove the rest of the frame valid.',
    touches: [{ op: 'map', path: '/data/origin', table: { fixture: 'builtin' } }, { op: 'map', path: '/data/workflows/*/origin', table: { fixture: 'builtin' } }]
  },
  'stage-kind-terminal': {
    design: 'The pipeline has terminal stages completed, rejected and failed (3.4 (a) L2031-2033).',
    schema: 'queries.schema.json $defs/stage_kind has no terminal kind (deterministic, ship_lane, scout_lane, parallel_lanes, wait_signal, human_gate_async, human_gate_blocking).',
    touches: [{ op: 'map', path: '/data/stages/*/kind', table: { terminal: 'deterministic' } }]
  },
  'workflow-entry-body-source': {
    design: 'The crew thread carries the [Workflow: id] badge, a host-voice builtin line (3.4 L2182).',
    schema: 'queries.schema.json $defs/thread_entry (workflow leaf): body sources are operator, orchestrator and sandbox, never builtin.',
    touches: [{ op: 'map', path: '/data/entries/*/body/source', table: { builtin: 'orchestrator' } }]
  },
  'surface-title-required': {
    design: 'Design surfaces kv_table, lane_health_matrix, timeline_log, sparkline_series, action_chips and metric_kpi have no title (merge-map workflow_surfaces row).',
    schema: 'surface.schema.json: every surface requires title.',
    touches: [{ op: 'set', path: '/data/surface/title', values: [{ source: 'builtin', text: 'title', truncated: false }, { source: 'orchestrator', text: 'title', truncated: false }] }]
  },
  'text-template': {
    design: 'Design hi-1 and hi-3 are filled templates: a code with typed parameters, never one builtin string (4.1 L2428-2433, merge-map hi-1 and hi-3 rows).',
    schema: 'queries.schema.json inbox leaves carry title and summary_md as Authored only; there is no code-plus-parameters member.',
    touches: [{ op: 'delete', path: '/data/text_template', from: [{ code: 'prd_ready_for_review', prd_id: 'prd_m3a1', commit: '4be19c22917564a22776b28c278bc3989c3ac8e4' }, { code: 'stuck_lane', subject: 'review-auth', nudges: 2, minutes: 38, suggested_check: 'inspect_test_runner_output' }] }, { op: 'set', path: '/data/title', values: [{ source: 'builtin', text: 'prd_m3a1 ready for human review', truncated: false }, { source: 'builtin', text: 'review-auth: no progress after 2 nudges', truncated: false }] }, { op: 'set', path: '/data/summary_md', values: [{ source: 'builtin', text: 'All checkboxes complete except Human review. Commit 4be19c2.', truncated: false }, { source: 'builtin', text: 'Last meaningful change 38 min ago. Suggested check: inspect test runner output.', truncated: false }] }, { op: 'set', path: '/data/items/*/title', values: [{ source: 'builtin', text: 'prd_m3a1 ready for human review', truncated: false }, { source: 'builtin', text: 'review-auth: no progress after 2 nudges', truncated: false }] }]
  },
  'supervision-escalation-leaf': {
    design: 'Design hi-3 is a host supervision escalation (source_kind supervision_escalation) that does not pause a lane (merge-map hi-3 row).',
    schema: 'queries.schema.json $defs/inbox_get_decision requires source_kind host_workflow_engine, lane_paused true and the run fields; no leaf carries a host escalation. The patch relabels source_kind and lane_paused (the gap subject) and adds fabricated run fields only to prove the rest valid.',
    touches: [{ op: 'relabel', path: '/data/source_kind', from: 'supervision_escalation', to: 'host_workflow_engine' }, { op: 'relabel', path: '/data/lane_paused', from: false, to: true }, { op: 'set', path: '/data/workflow_run_id', values: ['wf-0192'] }, { op: 'set', path: '/data/expected_lane_seq', values: [1] }, { op: 'relabel', path: '/data/items/*/source_kind', from: 'supervision_escalation', to: 'host_workflow_engine' }, { op: 'relabel', path: '/data/items/*/lane_paused', from: false, to: true }, { op: 'set', path: '/data/items/*/workflow_run_id', values: ['wf-0192'] }]
  },
};
