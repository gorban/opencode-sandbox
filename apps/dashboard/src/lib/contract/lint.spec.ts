// The schema lint (lint.ts, WALKTHROUGH 4.1 L1 to L12, 2.2) run over the real contract/schema/, and one or more negative tests
// per rule. Every negative is built on an in-memory copy of the committed schema (or on a scratch directory) and never edits
// the committed files; each asserts the finding it must cause, and the first test asserts that the committed schema has none.
//
// This spec is the CI entry point of the lint: there is no separate CLI (the harness has no lint mode).
//
// This is a guard-set file (DP-48): a PR that touches it may not also touch the schema. It therefore asserts nothing that a schema-only
// PR could change: no exact count of defs, unions, wrappers, bound fields, action bounds or priced frames, and no exact margin of the
// live schema. It asserts what only moves in the safe direction (the 13 named bound views are a required subset, every `_w` def of the
// live schema is classified, margins stay at or above a floor, the largest request stays at or under the design figure), and it asserts
// exact numbers only on frozen copies written out below. The exact census of the live schema is in schema-core.spec.ts, outside the guard set.
//
// The fixture marker is assembled from pieces here as in lint.ts, because L7 reads this file too.
import { cpSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  ANY, ANNOTATION_NAMES, DIGEST_COVERS, RETIRING_ROWS, REQUIRED_MEMBERS, ASCII_IDENT_CLASSES, AUTHORED_CEILINGS, COMMAND_ONLY_CLASSES, COMMON, COMMON_STRING_CLASSES, ANNOTATION_WHERE, EXCEPTIONS, LIMIT_PINS, OPTIONAL_MEMBERS, POSITION_CLASSES, POSITION_KINDS, POSITION_SOURCES, REF_FILES, SCHEMA_FILES, boundViews, byCodeUnit, hasUrlScheme, identClassProblems, lintDir, lintFiles, lintSet,
  digestCovers, openPositions, parseSchemaFiles, requiredMembers, positionClasses, priceDef, projectedPaths, readTree, scanForFixtureMarker,
  type CodePointRange, type Finding, type LintException, type RuleId, type SchemaSet
} from './lint';
import { SCHEMA_BASE, readSchemaDir, type SchemaFile } from './schema-index';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

const CONTRACT = fileURLToPath(new URL('.', import.meta.url));
const SCHEMA_DIR = join(CONTRACT, 'schema');
const FILES = readSchemaDir(SCHEMA_DIR);
const REAL = parseSchemaFiles(FILES).set as SchemaSet;
const LIMITS: Json = REAL.index['limits'];
/**
 * A frozen copy of the workflow.start request and everything it names, as the design computed its 17,655 bytes (1.1): five inputs at
 * their caps, the maximal envelope. It is a literal here, not read from the schema, so a schema-only change cannot move it (DP-48).
 */
/** The file name to defs map of the literal below, as schema files. */
const wrapDefs = (m: Record<string, Json>): Record<string, Json> => Object.fromEntries(Object.entries(m).map(([f, defs]) => [f, { $defs: defs }]));
const FROZEN_START = {
  files: wrapDefs(JSON.parse(
    '{"commands.schema.json":{"command_workflow_start_request":{"type":"object","properties":{"kind":{"const":"request"},"contract":{"$ref":"envelope.schema.json#/$defs/contract_id"},"minor":{"$ref":"envelope.schema.json#/$defs/minor"},"id":{"$ref":"envelope.schema.json#/$defs/frame_id"},"op":{"const":"command.workflow.start"},"session":{"$ref":"envelope.schema.json#/$defs/session"},"idempotency_key":{"$ref":"envelope.schema.json#/$defs/idempotency_key"},"binding":{"$ref":"#/$defs/workflow_start_binding"},"params":{"$ref":"#/$defs/workflow_start_params"}},"required":["kind","contract","minor","id","op","session","idempotency_key","binding","params"],"additionalProperties":false},"workflow_start_binding":{"type":"object","properties":{"workflow_plan_digest":{"$ref":"common.schema.json#/$defs/HostDigest"}},"required":["workflow_plan_digest"],"additionalProperties":false},"workflow_start_params":{"type":"object","properties":{"workflow_id":{"$ref":"common.schema.json#/$defs/HostId"},"inputs":{"$ref":"#/$defs/workflow_start_inputs"}},"required":["workflow_id","inputs"],"additionalProperties":false},"workflow_start_inputs":{"type":"object","properties":{"instance_name":{"$ref":"common.schema.json#/$defs/start_instance_name"},"repo_id":{"$ref":"common.schema.json#/$defs/start_repo_id"},"base_commit_sha":{"$ref":"common.schema.json#/$defs/start_commit_sha"},"task_title":{"$ref":"common.schema.json#/$defs/start_task_title"},"task_brief_md":{"$ref":"common.schema.json#/$defs/start_task_brief"}},"required":["instance_name","repo_id","base_commit_sha","task_title","task_brief_md"],"additionalProperties":false}},"envelope.schema.json":{"contract_id":{"type":"string","const":"oc.dashboard@1"},"minor":{"type":"integer","minimum":0,"maximum":99},"frame_id":{"$ref":"common.schema.json#/$defs/frame_id"},"session":{"type":"object","properties":{"read_session_id":{"$ref":"#/$defs/read_session_id"},"session_generation":{"$ref":"#/$defs/session_generation"}},"required":["read_session_id","session_generation"],"additionalProperties":false},"read_session_id":{"$ref":"common.schema.json#/$defs/read_session_id"},"session_generation":{"type":"integer","minimum":1,"maximum":9007199254740991},"idempotency_key":{"$ref":"common.schema.json#/$defs/idempotency_key"}},"common.schema.json":{"frame_id":{"type":"string","minLength":1,"maxLength":64,"x-oc-max-bytes":64,"pattern":"^[A-Za-z0-9_-]{1,64}$"},"read_session_id":{"type":"string","minLength":32,"maxLength":32,"x-oc-max-bytes":32,"pattern":"^[A-Za-z0-9_-]{32}$"},"idempotency_key":{"type":"string","minLength":22,"maxLength":64,"x-oc-max-bytes":64,"pattern":"^[A-Za-z0-9_-]{22,64}$"},"HostDigest":{"type":"string","minLength":64,"maxLength":64,"x-oc-max-bytes":64,"pattern":"^[0-9a-f]{64}$"},"HostId":{"type":"string","minLength":1,"maxLength":128,"x-oc-max-bytes":128,"pattern":"^[A-Za-z0-9_.:/@+-]{1,128}$"},"start_instance_name":{"type":"string","maxLength":63},"start_repo_id":{"type":"string","maxLength":64},"start_commit_sha":{"type":"string","maxLength":40},"start_task_title":{"type":"string","maxLength":200,"x-oc-max-bytes":200},"start_task_brief":{"type":"string","maxLength":8192,"x-oc-max-bytes":8192}}}'
  )),
  index: {}
} as unknown as SchemaSet;

/** The caps of the design (1.1) that the frozen request is held to; the live ones are index.json's to change. */
const FROZEN_LIMITS = { request_bytes: 20480, response_bytes: 262144, event_bytes: 65536, cursor_bytes: 512, bound_view_bytes: 131072, max_depth: 16, safe_integer_max: 9007199254740991 };
/**
 * The frozen request as a set the lint can run on, with its dispatch and the design's caps: a mutation of it moves the L9 start
 * checks exactly as a mutation of the live schema would, from a baseline that no schema change can move.
 */
const frozenStart = (mutate: (s: Mut) => void = () => undefined): Finding[] => {
  const s = structuredClone(FROZEN_START) as unknown as Mut;
  // the one error frame every dispatch names, as small as a closed empty object
  s.files[ENVELOPE]!.$defs.error_response = { type: 'object', properties: {}, required: [], additionalProperties: false };
  s.files[COMMON]!.$defs.cursor = { type: 'string', minLength: 3, maxLength: 512, 'x-oc-max-bytes': 512, pattern: '^[A-Za-z0-9_.-]{3,512}$' };
  s.index = {
    limits: FROZEN_LIMITS,
    dispatch: { requests: { 'command.workflow.start': 'commands.schema.json#/$defs/command_workflow_start_request' }, responses: {}, events: {}, errors: 'envelope.schema.json#/$defs/error_response' }
  };
  mutate(s);
  return lintSet(s as unknown as SchemaSet).findings;
};
/** The mutation makes the frozen request fail this L9 check, which the frozen request passes. */
const failsStart = (mutate: (s: Mut) => void, check: 'start-worst' | 'start-margin'): void => {
  expect(hits(frozenStart(), 'L9', check), `the frozen request fails ${check}`).toEqual([]);
  expect(hits(frozenStart(mutate), 'L9', check), check).not.toHaveLength(0);
};
const QUERIES = 'queries.schema.json';
const COMMANDS = 'commands.schema.json';
const ENVELOPE = 'envelope.schema.json';

interface Mut {
  files: Record<string, Json>;
  index: Json;
}
const copy = (): Mut => structuredClone({ files: REAL.files, index: REAL.index }) as Mut;
const def = (s: Mut, file: string, name: string): Json => s.files[file]!.$defs[name];
const lintWith = (mutate: (s: Mut) => void, options = {}): Finding[] => {
  const s = copy();
  mutate(s);
  return lintSet(s as unknown as SchemaSet, options).findings;
};
const copyWith = (mutate: (s: Mut) => void): SchemaSet => {
  const s = copy();
  mutate(s);
  return s as unknown as SchemaSet;
};
const hits = (findings: readonly Finding[], rule: RuleId, check?: string): Finding[] => findings.filter((f) => f.rule === rule && (check === undefined || f.check === check));
/** The bound views the design requires (4.1, 1.3): a schema-only change may add one, never lose one. */
const REQUIRED_VIEWS = [
  'approval_calibration_replay_grant', 'approval_config_propose_revision', 'approval_head_v1', 'approval_input_lease', 'approval_paid_fallback_grant',
  'approval_sandbox_launch_plan', 'approval_workflow_resume_batch', 'approval_workflow_run_lease', 'inbox_get_advisory', 'inbox_get_code_review_anomaly',
  'inbox_get_code_review_closed', 'inbox_get_code_review_normal', 'inbox_get_decision'
];
/** The `_w` defs of the live common: every one of them must be a classified wrapper, whatever their number. */
const WRAPPER_WHERE = Object.keys((REAL.files[COMMON] as Json).$defs).filter((n) => /^authored_.*_w$/.test(n)).map((n) => `${COMMON}#/$defs/${n}`);
/** The positions that hold another Authored kind than their property name's, on purpose (1.1 sizes a metric label as a name, a timeline text as a detail). */
const POSITION_EXCEPTIONS: [string, string][] = [
  [`${QUERIES}#/$defs/project/properties/label`, 'authored_name_or_w'], [`${QUERIES}#/$defs/quota_row/properties/label`, 'authored_name_o_w'],
  ['surface.schema.json#/$defs/surface_orchestrator_overlay_metric_kpi/properties/label', 'authored_name_r_w'],
  ['surface.schema.json#/$defs/surface_orchestrator_overlay_sparkline_series/properties/label', 'authored_name_r_w'],
  ['surface.schema.json#/$defs/surface_workflow_default_metric_kpi/properties/label', 'authored_name_bo_w'],
  ['surface.schema.json#/$defs/surface_workflow_default_sparkline_series/properties/label', 'authored_name_bo_w'],
  ['surface.schema.json#/$defs/timeline_orchestrator_overlay/properties/text', 'authored_detail_r_w'],
  ['surface.schema.json#/$defs/timeline_workflow_default/properties/text', 'authored_detail_bo_w']
];
/** The defs of common that no def of another file reaches today (N1): each is recorded as an exception until the schema drops it. */
const UNREFERENCED = ['Authored', 'OperatorIdent', 'source'];
/** Every property of the real schema with this name that is an Authored: where it is, and what it holds. */
const positionsOf = (name: string): { file: string; path: string[]; holder: string; ref: string }[] => {
  const out: { file: string; path: string[]; holder: string; ref: string }[] = [];
  const walk = (node: Json, file: string, path: string[]): void => {
    if (node === null || typeof node !== 'object') return;
    for (const [k, v] of Object.entries((node.properties ?? {}) as Record<string, Json>)) {
      const ref: string = v.$ref ?? v.items?.$ref ?? '';
      if (k === name && /authored_|Authored/.test(ref)) out.push({ file, path: [...path, 'properties', k], holder: path.join('/'), ref });
      walk(v, file, [...path, 'properties', k]);
    }
    if (node.items) walk(node.items, file, [...path, 'items']);
    (node.oneOf ?? []).forEach((b: Json, i: number) => walk(b, file, [...path, 'oneOf', String(i)]));
  };
  for (const [file, doc] of Object.entries(REAL.files) as [string, Json][]) for (const [d, v] of Object.entries(doc.$defs as Record<string, Json>)) walk(v, file, ['$defs', d]);
  return out;
};
const retarget = (pos: { file: string; path: string[] }, ref: string) => (s: Mut): void => {
  let node: Json = s.files[pos.file];
  for (const seg of pos.path.slice(0, -1)) node = node[seg];
  const slot = node[pos.path.at(-1)!];
  if (slot.$ref !== undefined) slot.$ref = ref;
  else slot.items.$ref = ref;
};
const whereOf = (pos: { file: string; path: string[] }): string => `${pos.file}#/${pos.path.join('/')}`;


const MARKER = ['OC-FIXTURE', 'DO-NOT-SHIP', '6c1d'].join('-');
const MARKER_KEY = ['_fixture', 'marker'].join('_');
const CANARY = 'fx' + '6c1d' + 'abcdefghijklmnopqrstuvwxyz'.slice(0, 26);
const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

/** The result of a mutation must hold a finding of this rule and check at a location containing `where`; the committed schema has none of that rule. */
function fails(mutate: (s: Mut) => void, rule: RuleId, check: string, where = '', options = {}): Finding[] {
  expect(hits(BASELINE, rule), `the committed schema has a ${rule} finding`).toEqual([]);
  const found = hits(lintWith(mutate, options), rule, check).filter((f) => f.where.includes(where));
  expect(found, `${rule}.${check} at ${where || 'anywhere'}`).not.toHaveLength(0);
  return found;
}

const BASELINE = lintSet(REAL).findings;

// ---- the real schema ----------------------------------------------------------------------------------------------

describe('the committed schema', () => {
  it('passes every rule L1 to L12 (and S1) with only the closed exception list', () => {
    const report = lintDir(CONTRACT);
    expect(report.findings).toEqual([]);
    // every rule ran on something (the exact census of the live schema is in schema-core.spec.ts)
    expect(report.stats.exceptionsUsed).toBe(EXCEPTIONS.length);
    for (const [k, v] of Object.entries(report.stats)) expect(v, k).toBeGreaterThan(0);
    expect(report.stats.boundViews).toBeGreaterThanOrEqual(REQUIRED_VIEWS.length);
  });

  it('is linted from the bytes of schema/ the same way', () => {
    expect(lintFiles(FILES).findings).toEqual([]);
  });

  it('holds no exception that the schema does not need, and each one names a reason', () => {
    expect(BASELINE).toEqual([]);
    expect(EXCEPTIONS.map((e) => `${e.rule}.${e.check} ${e.where}`)).toEqual([
      `L1.common-bare ${COMMON}#/$defs/inbox_resolve_note`,
      `L3.token ${ENVELOPE}#/$defs/error_code`,
      `L3.token ${QUERIES}#/$defs/enabled_op`,
      `L4.free-text ${COMMANDS}#/$defs/inbox_resolve_params/properties/note`,
      `L4.free-text ${QUERIES}#/$defs/grant/properties/name`,
      ...POSITION_EXCEPTIONS.map(([where]) => `L2.position-kind ${where}`),
      ...UNREFERENCED.map((name) => `L1.unreferenced ${COMMON}#/$defs/${name}`),
      `L12.authored-withheld ${ANY}`
    ]);
    for (const e of EXCEPTIONS) expect(e.reason.length, `${e.rule} ${e.where}`).toBeGreaterThan(60);
  });

  it('is silenced by nothing but the list: with no exception it fails exactly where each one is recorded', () => {
    const bare = lintSet(REAL, { exceptions: [] }).findings;
    const where = (rule: RuleId, check: string): string[] => hits(bare, rule, check).map((f) => f.where);
    expect(where('L1', 'common-bare')).toEqual([`${COMMON}#/$defs/inbox_resolve_note`]);
    expect(where('L3', 'token')).toEqual([`${ENVELOPE}#/$defs/error_code`, `${QUERIES}#/$defs/enabled_op`]);
    expect(where('L4', 'free-text').sort(byCodeUnit)).toEqual([
      `${COMMANDS}#/$defs/inbox_resolve_params/properties/note`, `${QUERIES}#/$defs/grant/properties/name`
    ]);
    // every wrapper of common is exempt through the one structural exception, whatever their number
    const exempt = hits(bare, 'L12', 'authored-withheld').map((f) => f.where);
    expect(WRAPPER_WHERE).not.toHaveLength(0);
    for (const w of WRAPPER_WHERE) expect(exempt, w).toContain(w);
    expect(where('L2', 'position-kind').sort(byCodeUnit)).toEqual(POSITION_EXCEPTIONS.map(([w]) => w).sort(byCodeUnit));
    expect(where('L1', 'unreferenced')).toEqual(UNREFERENCED.map((name) => `${COMMON}#/$defs/${name}`));
    expect(bare).toHaveLength(1 + 2 + 2 + POSITION_EXCEPTIONS.length + UNREFERENCED.length + exempt.length);
  });

  it('fails on an exception that no longer matches anything (a violation was fixed, a def was renamed)', () => {
    const stale: LintException = { rule: 'L4', check: 'free-text', where: `${QUERIES}#/$defs/grant/properties/label`, reason: 'a stale entry' };
    const found = lintSet(REAL, { exceptions: [...EXCEPTIONS, stale] }).findings;
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ rule: 'exception', check: 'stale', where: stale.where });
    // fixing the real violation leaves its exception stale
    const fixed = hits(
      lintWith((s) => {
        def(s, COMMANDS, 'inbox_resolve_params').properties.note = { $ref: `${COMMON}#/$defs/authored_detail_bo_w` };
      }),
      'exception'
    );
    expect(fixed.map((f) => f.where)).toEqual([`${COMMANDS}#/$defs/inbox_resolve_params/properties/note`]);
    // a structural exception that matches nothing is stale too
    const noWrapper = lintWith((s) => {
      for (const d of Object.values(s.files[COMMON]!.$defs) as Json[]) if (d.oneOf) d.oneOf = [d.oneOf[0]];
    });
    expect(hits(noWrapper, 'exception').map((f) => f.where)).toContain(ANY);
  });
});

// ---- load, S1 and L8 ----------------------------------------------------------------------------------------------

describe('loading and the portable-subset allowlist (S1)', () => {
  it('refuses a file the strict profile refuses, and reports a missing index', () => {
    const dup = { path: 'x.schema.json', bytes: bytes('{"a":1,"a":2}') } as SchemaFile;
    const found = lintFiles([...FILES, dup]);
    expect(found.findings.map((f) => `${f.rule}.${f.check}`)).toEqual(['load.parse.duplicate_key']);
    expect(found.stats.defs).toBe(0);
    const noIndex = lintFiles(FILES.filter((f) => f.path !== 'index.json'));
    expect(noIndex.findings.map((f) => `${f.rule}.${f.check}`)).toEqual(['load.index']);
  });

  it('names every keyword outside the allowlist, at any depth and in the file root', () => {
    fails((s) => { def(s, QUERIES, 'grant').allOf = []; }, 'S1', 'keyword', 'queries.schema.json#/$defs/grant');
    fails((s) => { def(s, QUERIES, 'grant').properties.name.format = 'uri'; }, 'S1', 'keyword');
    fails((s) => { def(s, QUERIES, 'grant')['x-oc-unregistered'] = true; }, 'S1', 'keyword');
    fails((s) => { s.files[QUERIES]!.default = 1; }, 'S1', 'keyword', `${QUERIES}#`);
    // the annotations are the registered ones: dropping one from the registry makes its uses findings
    fails((s) => { delete s.index.annotations['x-oc-authority']; }, 'S1', 'keyword');
  });

  it('refuses a sibling of $ref and a subschema that is not a schema', () => {
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: `${COMMON}#/$defs/HostId`, maxLength: 3 }; }, 'S1', 'ref-sibling');
    fails((s) => { def(s, QUERIES, 'grant').properties.name = true; }, 'S1', 'schema');
    fails((s) => { def(s, QUERIES, 'grant').items = [{ type: 'string' }]; }, 'S1', 'schema');
    fails((s) => { def(s, QUERIES, 'grant').properties = [1]; }, 'S1', 'schema');
    fails((s) => { def(s, QUERIES, 'approval_view').oneOf = { $ref: '#/$defs/grant' }; }, 'S1', 'schema');
    fails((s) => { s.files[QUERIES]!.$defs = []; }, 'S1', 'schema', `${QUERIES}#`);
    // the rules that read common or the registry go on without it: they report, they do not crash
    fails((s) => { s.files[COMMON]!.$defs = []; }, 'S1', 'schema', `${COMMON}#`);
    fails((s) => { s.files[COMMANDS]!.$defs = []; }, 'S1', 'schema', `${COMMANDS}#`);
    expect(lintWith((s) => { delete s.index.annotations; })).not.toHaveLength(0);
  });
});

describe('L8: floats, remote refs, refs with no $defs fragment', () => {
  it('refuses a float type', () => {
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { type: 'number' }; }, 'L8', 'float-type', 'grant/properties/name');
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { type: ['integer', 'number'] }; }, 'L8', 'float-type');
  });

  it('refuses a float value anywhere: a fractional bound, const, enum member or annotation value, in a schema file or in index.json', () => {
    fails((s) => { def(s, COMMON, 'HostNum').maximum = 1.5; }, 'L8', 'float-value', `${COMMON}#`);
    fails((s) => { def(s, QUERIES, 'grant').properties.kind = { type: 'integer', const: 0.25, minimum: 0, maximum: 1 }; }, 'L8', 'float-value');
    fails((s) => { def(s, COMMON, 'topic').enum.push(2 ** 60); }, 'L8', 'float-value');
    fails((s) => { s.index.limits.request_bytes = 20480.5; }, 'L8', 'float-value', 'index.json#');
  });

  it('refuses a float token in the bytes of a file (1.0, 1e2, -0.5), through the strict parser, whatever keyword holds it', () => {
    for (const token of ['1.0', '1e2', '-0.5', '16.0']) {
      const text = JSON.stringify(REAL.files[COMMON]).replace('"minLength":1', `"minLength":${token}`);
      expect(text).toContain(token);
      const files = FILES.map((f) => (f.path === COMMON ? { path: f.path, bytes: bytes(text) } : f));
      const report = lintFiles(files);
      expect(report.findings.map((f) => `${f.rule}.${f.check} ${f.where}`), token).toEqual([`L8.parse.number ${COMMON}`]);
    }
  });

  it('refuses a remote $ref, a $ref with no $defs fragment and a $ref that is not a string', () => {
    for (const ref of ['https://example.com/x.schema.json#/$defs/a', 'common.schema.json', '#/properties/x', '#/$defs/a/properties/b', 5, '#/$defs/a b', 'Common.schema.json#/$defs/Addr', ''])
      fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: ref }; }, 'L8', 'ref', 'grant/properties/name');
  });

  it('refuses a $ref that does not resolve, or loops', () => {
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: '#/$defs/nope' }; }, 'L8', 'dangling');
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: 'common.schema.json#/$defs/nope' }; }, 'L8', 'dangling');
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: 'surface.schema.json#/$defs/nope' }; }, 'L8', 'dangling');
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: 'other.schema.json#/$defs/Addr' }; }, 'L8', 'cross-file');
    fails((s) => {
      s.files[QUERIES]!.$defs.loop_a = { $ref: '#/$defs/loop_b' };
      s.files[QUERIES]!.$defs.loop_b = { $ref: '#/$defs/loop_a' };
    }, 'L8', 'dangling', 'loop_a');
  });
});

// ---- L1 -----------------------------------------------------------------------------------------------------------

describe('L1: a bare string outside common.schema.json $defs', () => {
  it('refuses a bare string in every other file, as a def, a property, an item and a nullable type', () => {
    fails((s) => { s.files[QUERIES]!.$defs.loose = { type: 'string' }; }, 'L1', 'bare', `${QUERIES}#/$defs/loose`);
    fails((s) => { def(s, QUERIES, 'grant').properties.kind = { type: 'string', maxLength: 5 }; }, 'L1', 'bare', 'grant/properties/kind');
    fails((s) => { def(s, QUERIES, 'grant').properties.tags = { type: 'array', items: { type: 'string' }, maxItems: 2 }; }, 'L1', 'bare', 'grant/properties/tags/items');
    fails((s) => { def(s, COMMANDS, 'inbox_resolve_params').properties.extra = { type: ['string', 'null'] }; }, 'L1', 'bare', 'inbox_resolve_params/properties/extra');
    fails((s) => { def(s, ENVELOPE, 'minor').type = 'string'; delete def(s, ENVELOPE, 'minor').minimum; }, 'L1', 'bare', ENVELOPE);
    for (const file of ['events.schema.json', 'surface.schema.json'])
      fails((s) => { s.files[file]!.$defs.loose = { type: 'string', maxLength: 4 }; }, 'L1', 'bare', `${file}#/$defs/loose`);
  });

  it('does not take an enum, a const or a pattern for a bare string', () => {
    const found = lintWith((s) => {
      s.files[QUERIES]!.$defs.a = { type: 'string', enum: ['aa'], 'x-oc-authority': false };
      s.files[QUERIES]!.$defs.b = { type: 'string', const: 'b' };
      s.files[QUERIES]!.$defs.c = { type: 'string', pattern: '^[a-z]{1,4}$', maxLength: 4 };
    });
    expect(hits(found, 'L1')).toEqual([]);
  });

  it('refuses in common any bare string that is not a named class or the text of an Authored', () => {
    fails((s) => { s.files[COMMON]!.$defs.loose = { type: 'string', maxLength: 5 }; }, 'L1', 'common-bare', `${COMMON}#/$defs/loose`);
    // a named class is bare only as the def itself, and Authored text only as the `text` of an Authored def
    fails((s) => { def(s, COMMON, 'Addr').properties = { inner: { type: 'string', maxLength: 5 } }; }, 'L1', 'common-bare', 'Addr/properties/inner');
    fails((s) => { def(s, COMMON, 'Withheld').properties.text = { type: 'string', maxLength: 5 }; }, 'L1', 'common-bare', 'Withheld/properties/text');
    fails((s) => { def(s, COMMON, 'Authored').properties.source = { type: 'string', maxLength: 5 }; }, 'L1', 'common-bare', 'Authored/properties/source');
    fails((s) => { def(s, COMMON, 'Authored').properties.truncated = { type: 'object', properties: { text: { type: 'string', maxLength: 2 } } }; }, 'L1', 'common-bare', 'Authored/properties/truncated/properties/text');
    fails((s) => { delete s.files[COMMON]!.$defs.Addr.maxLength; s.files[COMMON]!.$defs.Addr2 = structuredClone(s.files[COMMON]!.$defs.Addr); }, 'L1', 'common-bare', 'Addr2');
  });

  it('knows exactly the seven named classes', () => {
    expect([...COMMON_STRING_CLASSES.keys()]).toEqual(['Addr', 'HostUrl', 'start_instance_name', 'start_repo_id', 'start_commit_sha', 'start_task_title', 'start_task_brief']);
  });
});

// ---- L2 -----------------------------------------------------------------------------------------------------------

describe('L2: Authored has a source subset, a maxLength plus byte cap and (for _md) md_inert', () => {
  const plain = 'authored_desc_bor';
  const md = 'authored_summary_bors_md';
  it('refuses an Authored with no source subset, an empty, repeated or foreign one', () => {
    fails((s) => { delete def(s, COMMON, plain).properties.source; }, 'L2', 'source', plain);
    fails((s) => { delete def(s, COMMON, plain).properties.source.enum; }, 'L2', 'source', plain);
    fails((s) => { def(s, COMMON, plain).properties.source.enum = []; }, 'L2', 'source', plain);
    fails((s) => { def(s, COMMON, plain).properties.source.enum = ['builtin', 'builtin']; }, 'L2', 'source', plain);
    fails((s) => { def(s, COMMON, plain).properties.source.enum = ['builtin', 'peer']; }, 'L2', 'source', plain);
    fails((s) => { def(s, COMMON, 'Authored').properties.source = 'x'; }, 'L2', 'source', 'Authored');
  });

  it('refuses an Authored with no maxLength or no byte cap, or a byte cap under its length', () => {
    fails((s) => { delete def(s, COMMON, plain).properties.text.maxLength; }, 'L2', 'bounds', plain);
    fails((s) => { delete def(s, COMMON, plain).properties.text['x-oc-max-bytes']; }, 'L2', 'bounds', plain);
    fails((s) => { delete def(s, COMMON, plain).properties.text['x-oc-max-bytes']; delete def(s, COMMON, plain).properties.text.maxLength; }, 'L2', 'bounds', plain);
    fails((s) => { def(s, COMMON, plain).properties.text.maxLength = 0; }, 'L2', 'bounds', plain);
    fails((s) => { def(s, COMMON, plain).properties.text['x-oc-max-bytes'] = def(s, COMMON, plain).properties.text.maxLength - 1; }, 'L2', 'bounds', plain);
    fails((s) => { def(s, COMMON, plain).properties.text.type = 'integer'; }, 'L2', 'bounds', plain);
    fails((s) => { delete def(s, COMMON, plain).properties.text; }, 'L2', 'bounds', plain);
    fails((s) => { delete def(s, COMMON, plain).properties; }, 'L2', 'bounds', plain);
  });

  it('refuses an _md class without md_inert, and md_inert on a class that is not _md', () => {
    fails((s) => { delete def(s, COMMON, md).properties.text['x-oc-format']; }, 'L2', 'md-inert', md);
    fails((s) => { def(s, COMMON, plain).properties.text['x-oc-format'] = 'md_inert'; }, 'L2', 'md-inert', plain);
  });

  it('requires text, source and truncated', () => {
    for (const field of ['text', 'source', 'truncated'])
      fails((s) => { def(s, COMMON, plain).required = def(s, COMMON, plain).required.filter((r: string) => r !== field); }, 'L2', 'required', plain);
    fails((s) => { delete def(s, COMMON, plain).required; }, 'L2', 'required', plain);
  });

  it('refuses an _md position that is an Authored class that is not _md', () => {
    fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.summary_md = { $ref: `${COMMON}#/$defs/authored_desc_bor_w` }; }, 'L2', 'md-position', 'inbox_get_decision/properties/summary_md');
    // an OperatorInput position (a request field) is not Authored, and a dangling one is L8's
    expect(hits(lintWith((s) => { def(s, QUERIES, 'inbox_get_decision').properties.summary_md = { $ref: `${COMMON}#/$defs/HostId` }; }), 'L2', 'md-position')).toEqual([]);
    expect(hits(lintWith((s) => { def(s, QUERIES, 'inbox_get_decision').properties.summary_md = { $ref: '#/$defs/nope' }; }), 'L2', 'md-position')).toEqual([]);
  });

  it('checks every Authored class of common, whatever file refers to them', () => {
    expect(lintSet(REAL).stats.authoredDefs).toBeGreaterThan(0);
  });
});

// ---- L3 -----------------------------------------------------------------------------------------------------------

describe('L3: a HostCode is an enum with x-oc-authority and token values', () => {
  const code = 'grant_kind';
  it('refuses an enum with no x-oc-authority, or one that is not a boolean', () => {
    fails((s) => { delete def(s, QUERIES, code)['x-oc-authority']; }, 'L3', 'authority', code);
    fails((s) => { def(s, QUERIES, code)['x-oc-authority'] = 'yes'; }, 'L3', 'authority', code);
    expect(hits(lintWith((s) => { def(s, QUERIES, code)['x-oc-authority'] = false; }), 'L3')).toEqual([]);
  });

  it('refuses a value that is not a token: case, hyphen, dot, a digit first, too short, too long, a trailing newline, a non-string', () => {
    for (const bad of ['LLM', 'a-b', 'a.b', '1ab', 'a', 'a'.repeat(41), 'ab\n', 7, null])
      fails((s) => { def(s, QUERIES, code).enum.push(bad); }, 'L3', 'token', code);
    expect(hits(lintWith((s) => { def(s, QUERIES, code).enum.push('a'.repeat(40), 'z9', 'a_b'); }), 'L3')).toEqual([]);
    fails((s) => { def(s, QUERIES, code).enum = 'llm'; }, 'L3', 'token', code);
  });

  it('reads an enum that names no type as a HostCode too', () => {
    fails((s) => { s.files[QUERIES]!.$defs.untyped = { enum: ['Bad-Value'] }; }, 'L3', 'token', 'untyped');
    fails((s) => { s.files[QUERIES]!.$defs.untyped = { enum: ['good_value'] }; }, 'L3', 'authority', 'untyped');
    expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.ints = { type: 'integer', enum: [1, 2] }; }), 'L3')).toEqual([]);
  });

  it('refuses a HostCode that is not an enum: a string that declares x-oc-authority and has none', () => {
    fails((s) => { def(s, QUERIES, 'grant').properties.kind = { type: 'string', pattern: '^[a-z]{1,4}$', maxLength: 4, 'x-oc-authority': true }; }, 'L3', 'not-enum', 'grant/properties/kind');
    fails((s) => { def(s, QUERIES, 'grant').properties.kind = { type: ['string', 'null'], const: 'llm', 'x-oc-authority': true }; }, 'L3', 'not-enum');
  });

  it('gives error_code and enabled_op their own grammar instead of silencing them: a value that matches neither it nor the token grammar fails', () => {
    // they still need an enum and x-oc-authority
    for (const name of [[ENVELOPE, 'error_code'], [QUERIES, 'enabled_op']] as const)
      fails((s) => { delete def(s, name[0], name[1])['x-oc-authority']; }, 'L3', 'authority', name[1]);
    const bad = (file: string, name: string, values: unknown[]): string[] => hits(lintWith((s) => { def(s, file, name).enum.push(...values); }), 'L3', 'token').map((f) => f.where);
    // error_code is SCREAMING_SNAKE
    for (const v of ['Bad Value', 'frame_invalid', 'Frame_Invalid', 'A', 'A'.repeat(41), '1ABC', 'AB-CD', 'AB\n', 7, null])
      expect(bad(ENVELOPE, 'error_code', [v]), String(v)).toEqual([`${ENVELOPE}#/$defs/error_code`]);
    for (const v of ['NEW_CODE', 'AB', 'A1_B2']) expect(bad(ENVELOPE, 'error_code', [v]), v).toEqual([]);
    // enabled_op is a dotted wire name
    for (const v of ['Bad Value', 'query', 'Query.inbox.get', 'query.', 'query.Inbox', 'inbox.get', 'query.a b', 'query.a\n', 'event.x', 7])
      expect(bad(QUERIES, 'enabled_op', [v]), String(v)).toEqual([`${QUERIES}#/$defs/enabled_op`]);
    for (const v of ['query.inbox.get', 'command.a', 'query.a_b.c9']) expect(bad(QUERIES, 'enabled_op', [v]), v).toEqual([]);
    // one failing value among passing ones is enough, and an enum that is not a list never matches a grammar
    expect(bad(QUERIES, 'enabled_op', ['query.ok', 'Nope'])).toEqual([`${QUERIES}#/$defs/enabled_op`]);
    fails((s) => { def(s, ENVELOPE, 'error_code').enum = 'FRAME_INVALID'; }, 'L3', 'token', 'error_code');
    // the grammars silence nothing elsewhere: the same SCREAMING_SNAKE value is a finding in any other enum
    fails((s) => { def(s, QUERIES, 'grant_kind').enum.push('FRAME_INVALID'); }, 'L3', 'token', 'grant_kind');
    // a grammar that is not needed (every value already a token) is a stale exception
    const tokens = lintWith((s) => { def(s, ENVELOPE, 'error_code').enum = ['frame_invalid']; });
    expect(hits(tokens, 'exception').map((f) => f.where)).toEqual([`${ENVELOPE}#/$defs/error_code`]);
  });
});

// ---- L4 -----------------------------------------------------------------------------------------------------------

describe('L4: free-text names are Authored, Withheld or a typed list of them', () => {
  const NAMES = ['label', 'title', 'name', 'description', 'text', 'summary', 'detail', 'note', 'reason', 'message', 'body'];
  it('refuses each reserved name on a host-class or id property, one at a time', () => {
    for (const name of NAMES)
      fails((s) => { def(s, QUERIES, 'lane').properties[name] = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L4', 'free-text', `lane/properties/${name}`);
  });

  it('refuses a bare string, a list of ids, an unresolved ref and an inline union', () => {
    fails((s) => { def(s, QUERIES, 'lane').properties.title = { type: 'string', maxLength: 3 }; }, 'L4', 'free-text', 'lane/properties/title');
    fails((s) => { def(s, QUERIES, 'lane').properties.body = { type: 'array', items: { $ref: `${COMMON}#/$defs/HostId` }, maxItems: 2 }; }, 'L4', 'free-text', 'lane/properties/body');
    fails((s) => { def(s, QUERIES, 'lane').properties.body = { type: 'array', items: { type: 'array', items: { type: 'array', items: { type: 'array', items: { type: 'array', items: { $ref: `${COMMON}#/$defs/Authored` }, maxItems: 1 }, maxItems: 1 }, maxItems: 1 }, maxItems: 1 }, maxItems: 1 }; }, 'L4', 'free-text', 'lane/properties/body');
    fails((s) => { def(s, QUERIES, 'lane').properties.body = { $ref: '#/$defs/nope' }; }, 'L4', 'free-text', 'lane/properties/body');
    fails((s) => { def(s, QUERIES, 'lane').properties.body = { oneOf: [{ $ref: `${COMMON}#/$defs/Authored` }] }; }, 'L4', 'free-text', 'lane/properties/body');
    fails((s) => { def(s, QUERIES, 'lane').properties.body = { type: 'array', maxItems: 2 }; }, 'L4', 'free-text', 'lane/properties/body');
  });

  it('accepts Authored, Withheld, an Authored | Withheld wrapper, a nullable Authored, a typed list of them and a closed code', () => {
    const ok = lintWith((s) => {
      const p = def(s, QUERIES, 'lane').properties;
      p.title = { $ref: `${COMMON}#/$defs/Authored` };
      p.label = { $ref: `${COMMON}#/$defs/authored_label_bors_n` };
      p.summary = { $ref: `${COMMON}#/$defs/authored_desc_bor_w` };
      p.message = { $ref: `${COMMON}#/$defs/Withheld` };
      p.body = { type: 'array', items: { $ref: `${COMMON}#/$defs/authored_desc_bor_w` }, maxItems: 2 };
      p.reason = { $ref: '#/$defs/grant_kind' };
      p.detail = { type: 'string', const: 'none' };
      p.description = { type: 'null', const: null };
    });
    expect(hits(ok, 'L4')).toEqual([]);
  });

  it('is not triggered by the text of the Authored class itself', () => {
    expect(hits(BASELINE, 'L4')).toEqual([]);
    expect(lintSet(REAL, { exceptions: [] }).findings.filter((f) => f.rule === 'L4' && f.where.includes('Authored'))).toEqual([]);
  });
});

// ---- L5 -----------------------------------------------------------------------------------------------------------

describe('L5: closed objects and property names that are wholly [a-z][a-z0-9_]{0,47}', () => {
  const target = (s: Mut): Json => def(s, QUERIES, 'grant');
  it('refuses an object that is not closed', () => {
    fails((s) => { delete target(s).additionalProperties; }, 'L5', 'closed', 'grant');
    fails((s) => { target(s).additionalProperties = true; }, 'L5', 'closed', 'grant');
    fails((s) => { target(s).additionalProperties = { type: 'string' }; }, 'L5', 'closed', 'grant');
    fails((s) => { s.files[QUERIES]!.$defs.open = { type: 'object' }; }, 'L5', 'closed', `${QUERIES}#/$defs/open`);
    fails((s) => { s.files[QUERIES]!.$defs.open = { additionalProperties: { type: 'integer', minimum: 0, maximum: 1 } }; }, 'L5', 'closed', `${QUERIES}#/$defs/open`);
    fails((s) => { s.files[QUERIES]!.$defs.open = { required: ['x'] }; }, 'L5', 'closed', `${QUERIES}#/$defs/open`);
    fails((s) => { s.files[QUERIES]!.$defs.open = { type: ['object', 'null'], properties: {}, required: [] }; }, 'L5', 'closed', 'open');
    fails((s) => { target(s).properties.inner = { type: 'object', properties: { a: { type: 'integer', minimum: 0, maximum: 1 } }, required: ['a'] }; }, 'L5', 'closed', 'grant/properties/inner');
  });

  it('refuses a missing or wrong required list', () => {
    fails((s) => { delete target(s).required; }, 'L5', 'required', 'grant');
    fails((s) => { target(s).required = ['kind', 'ghost']; }, 'L5', 'required', 'grant');
    fails((s) => { target(s).required = ['toString']; }, 'L5', 'required', 'grant');
    fails((s) => { target(s).required = [7]; }, 'L5', 'required', 'grant');
    fails((s) => { s.files[QUERIES]!.$defs.nothing = { type: 'object', additionalProperties: false, required: ['x'] }; }, 'L5', 'required', 'nothing');
    expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.empty = { type: 'object', properties: {}, required: [], additionalProperties: false }; }), 'L5')).toEqual([]);
  });

  it('refuses a property name that is not wholly the grammar', () => {
    const bad = ['Name', 'a-b', 'a b', '1a', '_a', 'a.b', 'ab\n', '\na', 'a'.repeat(49), '', 'é', 'a/b'];
    for (const name of bad)
      fails((s) => { target(s).properties[name] = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L5', 'name', 'grant');
    expect(hits(lintWith((s) => { target(s).properties.a0_z = { $ref: `${COMMON}#/$defs/HostId` }; target(s).properties['a'.repeat(48)] = { $ref: `${COMMON}#/$defs/HostId` }; }), 'L5', 'name')).toEqual([]);
    // the name is checked in every file
    fails((s) => { def(s, COMMON, 'Withheld').properties.Placeholder = { type: 'boolean' }; }, 'L5', 'name', `${COMMON}#/$defs/Withheld`);
  });
});

// ---- L6 -----------------------------------------------------------------------------------------------------------

describe('L6: no actor, role, principal, owner, channel or source, and no secret or value, on a command', () => {
  const params = (s: Mut): Json => def(s, COMMANDS, 'approval_decide_params');
  it('refuses each reserved name on a command parameter', () => {
    for (const name of ['actor', 'role', 'principal', 'owner', 'channel', 'source'])
      fails((s) => { params(s).properties[name] = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L6', 'name', `approval_decide_params/properties/${name}`);
    for (const name of ['secret', 'value'])
      fails((s) => { params(s).properties[name] = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L6', 'secret', `approval_decide_params/properties/${name}`);
  });

  it('refuses it on a nested object, in a response and in a def a command reaches through another file', () => {
    fails((s) => { def(s, COMMANDS, 'workflow_start_inputs').properties.source = { $ref: `${COMMON}#/$defs/start_task_title` }; }, 'L6', 'name', 'workflow_start_inputs/properties/source');
    fails((s) => { def(s, COMMANDS, 'workflow_start_data').properties.owner = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L6', 'name', 'workflow_start_data/properties/owner');
    // the envelope session is a command's own field, reached by $ref
    fails((s) => { def(s, ENVELOPE, 'session').properties.actor = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L6', 'name', `${ENVELOPE}#/$defs/session/properties/actor`);
    fails((s) => { def(s, ENVELOPE, 'session').properties.value = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L6', 'secret', 'session/properties/value');
  });

  it('does not hold a read-side def to it: queries use role, owner and source, and an Authored names its own source', () => {
    expect(hits(lintWith((s) => { def(s, QUERIES, 'grant').properties.owner = { $ref: `${COMMON}#/$defs/HostId` }; def(s, QUERIES, 'grant').properties.value = { $ref: `${COMMON}#/$defs/HostId` }; }), 'L6')).toEqual([]);
    expect(lintSet(REAL).stats.commandProperties).toBeGreaterThan(0);
  });

  it('follows refs through a missing file or a loop without failing', () => {
    // neither a def of the commands file, so each is a dispatch problem and nothing else
    const found = lintWith((s) => { s.index.dispatch.requests['command.x'] = 'nowhere.schema.json#/$defs/a'; s.index.dispatch.requests['command.y'] = 'common.schema.json#/$defs/HostId'; });
    expect(hits(found, 'L6').map((f) => `${f.check} ${f.where}`)).toEqual([
      'dispatch-prefix index.json#/dispatch/requests/command.x', 'dispatch-prefix index.json#/dispatch/requests/command.y'
    ]);
    expect(hits(lintWith((s) => { delete s.index.dispatch.requests; delete s.index.dispatch.responses; }), 'L6')).toEqual([]);
  });
});

// ---- L7 -----------------------------------------------------------------------------------------------------------

describe('L7: the fixture marker anywhere under contract/', () => {
  function scratch(): string {
    const dir = mkdtempSync(join(tmpdir(), 'oc-lint-'));
    mkdirSync(join(dir, 'schema'));
    cpSync(SCHEMA_DIR, join(dir, 'schema'), { recursive: true });
    return dir;
  }
  const withScratch = (fn: (dir: string) => void): void => {
    const dir = scratch();
    try {
      fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it('finds nothing in the contract directory, this file and lint.ts included', () => {
    const tree = readTree(CONTRACT).map((f) => f.path);
    expect(tree).toContain('lint.ts');
    expect(tree).toContain('lint.spec.ts');
    expect(tree).toContain('schema/common.schema.json');
    expect(scanForFixtureMarker(readTree(CONTRACT))).toEqual([]);
  });

  it('finds the marker value, the marker key and the canary prefix in a source file, a schema file and a nested directory', () => {
    const found = scanForFixtureMarker([
      { path: 'a.ts', bytes: bytes(`const m = '${MARKER}';`) },
      { path: 'schema/x.json', bytes: bytes(`{"${MARKER_KEY}": 1}`) },
      { path: 'deep/er/y.json', bytes: bytes(`{"id": "${CANARY}"}`) },
      { path: 'clean.ts', bytes: bytes('export const x = 1;') }
    ]);
    expect(found.map((f) => `${f.rule}.${f.check} ${f.where}`)).toEqual(['L7.marker a.ts', 'L7.marker schema/x.json', 'L7.marker deep/er/y.json']);
  });

  it('fails the lint of a contract directory that holds the marker anywhere, and passes the copy without it', () => {
    withScratch((dir) => {
      expect(lintDir(dir).findings).toEqual([]);
      mkdirSync(join(dir, 'generated'));
      writeFileSync(join(dir, 'generated', 'types.ts'), `// ${MARKER}\n`);
      writeFileSync(join(dir, 'schema', 'extra.txt'), 'x\n');
      expect(lintDir(dir).findings.map((f) => `${f.rule}.${f.check} ${f.where}`)).toEqual(['L7.marker generated/types.ts']);
    });
  });

  it('refuses a tree entry that is not a plain file or directory', () => {
    withScratch((dir) => {
      symlinkSync(join(dir, 'schema'), join(dir, 'link'));
      expect(() => readTree(dir)).toThrow(/not a plain file or directory/);
    });
  });
});

// ---- L9 -----------------------------------------------------------------------------------------------------------

describe('L9: size budget', () => {
  it('prices the largest request at exactly the 17,655 bytes of 1.1, with 2,825 spare (6 bytes per code point, 3 for U+FFFD, in the other positions)', () => {
    // the live schema may only be at or under the design's figure (a schema-only tightening needs no change to the lint, DP-48) ...
    expect(priceDef(REAL, COMMANDS, 'command_workflow_start_request')).toBeLessThanOrEqual(17655);
    // ... and the pricing itself is held to the figure on a frozen copy of the request that no schema change can move
    const frozen = priceDef(FROZEN_START, COMMANDS, 'command_workflow_start_request');
    expect(frozen).toBe(17655);
    expect(FROZEN_LIMITS.request_bytes - frozen).toBe(2825);
    // the rates, on the frozen copy (the live caps are the schema's to change)
    const cm = (name: string): number => priceDef(FROZEN_START, COMMON, name);
    expect(cm('start_instance_name')).toBe(2 + 63);
    expect(cm('start_repo_id')).toBe(2 + 64);
    expect(cm('start_commit_sha')).toBe(2 + 40);
    expect(cm('start_task_title')).toBe(2 + 2 * 200);
    expect(cm('start_task_brief')).toBe(2 + 2 * 8192);
    expect(cm('HostId')).toBe(2 + 128);
    // any other string costs 6 bytes per code point (Addr, HostUrl and Authored text are such strings)
    const bare = copyWith((s) => { s.files[COMMON]!.$defs.probe_text = { type: 'string', maxLength: 64, 'x-oc-max-bytes': 64 }; });
    expect(priceDef(bare, COMMON, 'probe_text')).toBe(2 + 64 * 6);
    // at 6 bytes per code point every identifier would cost 6 and the request would be 18,490 bytes with 1,990 spare
    const sixes = structuredClone(FROZEN_START) as unknown as Mut;
    for (const name of Object.keys(ASCII_IDENT_CLASSES)) { const d = def(sixes, COMMON, name); d.maxLength = d.maxLength * 6; }
    expect(priceDef(sixes as unknown as SchemaSet, COMMANDS, 'command_workflow_start_request')).toBe(18490);
    expect(LIMITS.request_bytes - 18490).toBeLessThan(2048);
  });

  it('keeps every request, response, event, error and bound view under its cap, and the two largest views above a floor of margin', () => {
    expect(hits(BASELINE, 'L9')).toEqual([]);
    expect(lintSet(REAL).stats.pricedFrames).toBeGreaterThan(0);
    // exact margins are in schema-core.spec.ts; a tightening only raises them, so the guard asserts the floor (the cap itself)
    for (const name of ['inbox_get_code_review_normal', 'inbox_get_decision']) expect(LIMITS.bound_view_bytes - priceDef(REAL, QUERIES, name), name).toBeGreaterThanOrEqual(0);
  });

  it('fails a request, a response, an event, the error response and a bound view over its cap', () => {
    const everyAuthored = (s: Mut): void => {
      for (const [name, d] of Object.entries(s.files[COMMON]!.$defs) as [string, Json][])
        if (/^authored_/.test(name) && d.properties) { d.properties.text.maxLength = 90000; d.properties.text['x-oc-max-bytes'] = 90000; }
    };
    fails((s) => { def(s, COMMON, 'start_task_brief').maxLength = 30000; def(s, COMMON, 'start_task_brief')['x-oc-max-bytes'] = 30000; }, 'L9', 'over-cap', 'request command.workflow.start');
    fails(everyAuthored, 'L9', 'over-cap', 'response query.workspace.tree');
    fails(everyAuthored, 'L9', 'over-cap', 'event thread.entries');
    fails((s) => { def(s, ENVELOPE, 'error').properties.pad = { $ref: `${COMMON}#/$defs/HostUrl` }; def(s, COMMON, 'HostUrl').maxLength = 100000; }, 'L9', 'over-cap', 'error response');
    fails((s) => { def(s, COMMON, 'HostUrl').maxLength = 40000; }, 'L9', 'over-cap', 'bound view approval_sandbox_launch_plan');
    // the cap of each frame is read from index.json
    fails((s) => { s.index.limits.event_bytes = 100; }, 'L9', 'over-cap', 'event stream.open');
    fails((s) => { s.index.limits.bound_view_bytes = 100; }, 'L9', 'over-cap', 'bound view inbox_get_decision');
  });

  it('prices an unbounded string, array or integer as unbounded', () => {
    const unbounded = (mutate: (s: Mut) => void): string[] => hits(lintWith(mutate), 'L9', 'over-cap').map((f) => f.message);
    expect(unbounded((s) => { delete def(s, COMMON, 'Addr').maxLength; }).some((m) => m.includes('unbounded'))).toBe(true);
    expect(unbounded((s) => { delete def(s, QUERIES, 'data_approvals_list').properties.approvals.maxItems; }).some((m) => m.includes('unbounded'))).toBe(true);
    expect(unbounded((s) => { delete def(s, COMMON, 'HostNum').maximum; }).some((m) => m.includes('unbounded'))).toBe(true);
    expect(unbounded((s) => { delete def(s, COMMON, 'HostNum').minimum; }).some((m) => m.includes('unbounded'))).toBe(true);
    expect(unbounded((s) => { delete def(s, QUERIES, 'data_approvals_list').properties.approvals.items; }).some((m) => m.includes('unbounded'))).toBe(true);
    expect(unbounded((s) => { def(s, QUERIES, 'grant').properties.name = true; }).some((m) => m.includes('unbounded'))).toBe(true);
    expect(unbounded((s) => { def(s, QUERIES, 'approval_view_v2').oneOf.push(true); }).some((m) => m.includes('unbounded'))).toBe(true);
  });

  it('prices a pattern that is not one class of safe members at 6 bytes per code point, never 1', () => {
    for (const pattern of ['^[a-z"]{1,5}$', '^[a-z\\\\]{1,5}$', '^[a-z\\n]{1,5}$', '^(ab|cd){1,5}$', '^[a-z]+$', '^[é]{1,5}$']) {
      const s = copy();
      s.files[COMMON]!.$defs.probe = { type: 'string', maxLength: 5, 'x-oc-max-bytes': 5, pattern };
      expect(priceDef(s as unknown as SchemaSet, COMMON, 'probe'), pattern).toBe(2 + 5 * 6);
    }
    for (const [pattern, n] of [['^[a-z0-9_.:/@+-]{1,5}$', 5], ['^[a-f]{3}$', 3], ['^[A-Z]{2,4}$', 4]] as const) {
      const s = copy();
      s.files[COMMON]!.$defs.probe = { type: 'string', maxLength: 9, 'x-oc-max-bytes': 9, pattern };
      expect(priceDef(s as unknown as SchemaSet, COMMON, 'probe'), pattern).toBe(2 + n);
    }
  });

  it('counts the workflow.start request: a sixth inputs field, a larger maxLength, a dropped x-oc-max-bytes and a dropped minor bound each fail it', () => {
    // the design's figure is a ceiling: any sixth field, however small, and any larger bound raise it above
    // (built on the frozen request: the live total is the schema's to lower, and these must keep failing whatever it is)
    failsStart((s) => { def(s, COMMANDS, 'workflow_start_inputs').properties.extra = { $ref: `${COMMON}#/$defs/start_commit_sha` }; }, 'start-worst');
    failsStart((s) => { def(s, COMMON, 'start_task_title').maxLength = 201; def(s, COMMON, 'start_task_title')['x-oc-max-bytes'] = 201; }, 'start-worst');
    failsStart((s) => { def(s, COMMON, 'start_instance_name').maxLength = 64; }, 'start-worst');
    failsStart((s) => { def(s, COMMON, 'start_task_brief').maxLength = 8193; def(s, COMMON, 'start_task_brief')['x-oc-max-bytes'] = 8193; }, 'start-worst');
    // a schema-only tightening is not a finding
    expect(hits(lintWith((s) => { def(s, COMMON, 'start_task_brief').maxLength = 4000; def(s, COMMON, 'start_task_brief')['x-oc-max-bytes'] = 4000; def(s, COMMON, 'start_instance_name').maxLength = 10; }), 'L9')).toEqual([]);
    expect(priceDef(copyWith((s) => { def(s, COMMON, 'start_task_brief').maxLength = 4000; def(s, COMMON, 'start_task_brief')['x-oc-max-bytes'] = 4000; }), COMMANDS, 'command_workflow_start_request')).toBeLessThan(17655);
    // a margin of at least 2 KiB is checked on its own
    // the margin (at least 2 KiB under the 20,480 byte cap)
    failsStart((s) => { def(s, COMMANDS, 'workflow_start_inputs').properties.extra = { $ref: `${COMMON}#/$defs/start_task_brief` }; }, 'start-margin');
    failsStart((s) => { def(s, COMMON, 'start_instance_name').maxLength = 3000; }, 'start-margin');
    failsStart((s) => { def(s, COMMON, 'start_task_brief')['x-oc-max-bytes'] = 9000; def(s, COMMON, 'start_task_brief').maxLength = 9000; }, 'start-margin');
    // the bound on `minor` (99) is part of the 17,655: a wider bound costs bytes, and with no bound the request has no size at all
    expect(priceDef(copyWith((s) => { def(s, COMMANDS, 'command_workflow_start_request').properties.minor = { type: 'integer', minimum: 0, maximum: 9007199254740991 }; }), COMMANDS, 'command_workflow_start_request')).toBe(priceDef(REAL, COMMANDS, 'command_workflow_start_request') + 14);
    failsStart((s) => { def(s, COMMANDS, 'command_workflow_start_request').properties.minor = { type: 'integer', minimum: 0 }; }, 'start-margin');
    // and a tightening of the frozen request is no finding of either check, however far
    expect(hits(frozenStart((s) => { def(s, COMMON, 'start_task_brief').maxLength = 4000; def(s, COMMON, 'start_task_brief')['x-oc-max-bytes'] = 4000; def(s, COMMON, 'start_instance_name').maxLength = 10; }), 'L9')).toEqual([]);
    // the OperatorInput text defs are priced by their byte cap, so the cap must exist and bind the length
    fails((s) => { delete def(s, COMMON, 'start_task_brief')['x-oc-max-bytes']; }, 'L9', 'operator-text', 'start_task_brief');
    fails((s) => { def(s, COMMON, 'start_task_title').maxLength = 201; }, 'L9', 'operator-text', 'start_task_title');
    fails((s) => { delete def(s, COMMON, 'start_task_title').maxLength; }, 'L9', 'operator-text', 'start_task_title');
    fails((s) => { delete s.files[COMMON]!.$defs.start_task_title; }, 'L9', 'operator-text', 'start_task_title');
    // the three named identifier defs are priced at 1 byte per character, which holds only without a schema pattern and with a bound
    fails((s) => { def(s, COMMON, 'start_repo_id').pattern = '^[a-z0-9._-]{1,64}$'; }, 'L9', 'start-def', 'start_repo_id');
    fails((s) => { delete def(s, COMMON, 'start_commit_sha').maxLength; }, 'L9', 'start-def', 'start_commit_sha');
    fails((s) => { delete s.files[COMMON]!.$defs.start_instance_name; }, 'L9', 'start-def', 'start_instance_name');
    fails((s) => { s.files[COMMON]!.$defs.start_instance_name = true; }, 'L9', 'start-def', 'start_instance_name');
  });

  it('fails a named identifier class that holds a character the serialisers escape: a quote, a backslash or a C0 control', () => {
    expect(identClassProblems(ASCII_IDENT_CLASSES)).toEqual([]);
    const hostile: [string, readonly CodePointRange[]][] = [
      ['quote', [[0x61, 0x7a], [0x22, 0x22]]],
      ['backslash', [[0x5c, 0x5c]]],
      ['nul', [[0x00, 0x00]]],
      ['tab', [[0x09, 0x09], [0x61, 0x7a]]],
      ['unit separator', [[0x1f, 0x1f]]],
      ['range across the quote', [[0x20, 0x7e]]],
      ['range across the backslash', [[0x40, 0x7a]]]
    ];
    for (const [label, ranges] of hostile) {
      expect(identClassProblems({ start_instance_name: ranges }), label).toHaveLength(1);
      fails(() => undefined, 'L9', 'ident-class', COMMON, { identClasses: { ...ASCII_IDENT_CLASSES, start_repo_id: ranges } });
    }
    // the characters just outside are safe: space is not escaped, nor are DEL and the other printable ASCII
    expect(identClassProblems({ a: [[0x20, 0x21]], b: [[0x23, 0x5b]], c: [[0x5d, 0x7f]] })).toEqual([]);
  });

  it('fails a def that does not resolve, a recursive def and a missing limit or dispatch section', () => {
    fails((s) => { s.index.dispatch.requests['query.x'] = 'queries.schema.json#/$defs/nope'; }, 'L9', 'unpriced', 'request query.x');
    fails((s) => { s.index.dispatch.requests['query.x'] = 7; }, 'L9', 'unpriced', 'request query.x');
    fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: '#/$defs/nope' }; }, 'L9', 'unpriced');
    fails((s) => { def(s, QUERIES, 'grant').properties.again = { $ref: '#/$defs/grant' }; }, 'L9', 'unpriced', 'grant');
    fails((s) => { delete s.index.limits.request_bytes; }, 'L9', 'limits', 'index.json');
    fails((s) => { s.index.limits.event_bytes = 1.5; }, 'L9', 'limits', 'index.json');
    fails((s) => { delete s.index.limits; }, 'L9', 'limits', 'index.json');
    fails((s) => { delete s.index.dispatch.events; }, 'L9', 'dispatch', 'index.json');
    fails((s) => { s.index.dispatch = []; }, 'L9', 'dispatch', 'index.json');
    fails((s) => { delete s.index.dispatch.errors; }, 'L9', 'unpriced', 'error response');
  });

  it('has no size for a def that is not there', () => {
    expect(priceDef(REAL, QUERIES, 'nope')).toBe(Infinity);
  });

  it('sizes a nullable string, a boolean, an enum, a const, an empty array, and refuses a node with no type or a float', () => {
    const s = copy();
    const defs = s.files[QUERIES]!.$defs;
    defs.sz_obj = {
      type: 'object',
      properties: {
        a: { type: ['string', 'null'], maxLength: 2, enum: ['xx', 'y'] },
        b: { type: 'boolean' },
        c: { type: 'string', const: 'k' },
        d: { type: 'integer', minimum: -5, maximum: 100 },
        e: { type: 'array', items: { type: 'boolean' }, maxItems: 0 },
        f: { type: ['string', 'null'], maxLength: 3 }
      },
      required: [],
      additionalProperties: false
    };
    // 2 for the braces and 5 commas, then each member: its key and the quotes and colon (1 + 3), and its worst case
    //   a 4 ("xx"), b 5, c 3, d 3 (100), e 2, f 20 (3 code points at 6 and two quotes)
    expect(priceDef(s as unknown as SchemaSet, QUERIES, 'sz_obj')).toBe(2 + 5 + 6 * 4 + (4 + 5 + 3 + 3 + 2 + 20));
    // a member with no type has no worst case, nor has a float
    defs.sz_any = { type: 'object', properties: { g: {} }, required: [], additionalProperties: false };
    defs.sz_float = { type: 'object', properties: { g: { type: 'number' } }, required: [], additionalProperties: false };
    defs.sz_mixed = { type: 'object', properties: { g: { type: ['integer', 'number'], minimum: 0, maximum: 1 } }, required: [], additionalProperties: false };
    for (const name of ['sz_any', 'sz_float', 'sz_mixed']) expect(priceDef(s as unknown as SchemaSet, QUERIES, name), name).toBe(Infinity);
  });
});

// ---- L10 ----------------------------------------------------------------------------------------------------------

describe('L10: bound views show every projected field or omit it with a closed reason', () => {
  const views = (): ReturnType<typeof boundViews> => boundViews(REAL);
  const mustOf = (v: { node: Json }): string[] => v.node['x-oc-must-display'];
  /** Remove one displayed path from a view of the copy. */
  const without = (view: string, path: string) => (s: Mut): void => {
    const d = def(s, QUERIES, view);
    d['x-oc-must-display'] = d['x-oc-must-display'].filter((p: string) => p !== path);
  };

  it('finds the thirteen required bound views from the two .get responses, by structure and not by annotation', () => {
    // a required subset: a schema-only change may add a view, never lose one
    expect(views().map((v) => v.name)).toEqual(expect.arrayContaining(REQUIRED_VIEWS));
    // a view stripped of its three annotations is still a bound view, and every one of its fields is then undisplayed
    const found = lintWith((s) => {
      for (const k of ['x-oc-must-display', 'x-oc-covered-not-shown', 'x-oc-digest-covers']) delete def(s, QUERIES, 'inbox_get_advisory')[k];
    });
    expect(hits(found, 'L10', 'must-display')).toHaveLength(1);
    expect(hits(found, 'L10', 'covered-not-shown')).toHaveLength(1);
    expect(hits(found, 'L10', 'digest-covers')).toHaveLength(1);
    expect(hits(found, 'L10', 'not-displayed').some((f) => f.message.startsWith('/title'))).toBe(true);
    const advisory = views().find((v) => v.name === 'inbox_get_advisory')!;
    expect(hits(found, 'L10', 'not-displayed')).toHaveLength(projectedPaths(REAL, advisory.file, advisory.node).size);
  });

  it('fails an omitted field of each class (an OperatorIdent field included), naming the field', () => {
    const classes: [string, (label: string) => boolean][] = [
      ['HostCode enum', (l) => l === 'enum'], ['const tag', (l) => l === 'const'], ['HostId', (l) => l === 'HostId'], ['Addr', (l) => l === 'Addr'],
      ['HostUrl', (l) => l === 'HostUrl'], ['GitOid', (l) => l === 'GitOid'], ['git_sha1', (l) => l === 'git_sha1'], ['HostDigest', (l) => l === 'HostDigest'],
      ['HostNum', (l) => l === 'HostNum'], ['HostTime', (l) => l === 'HostTime'], ['OperatorIdent instance_name', (l) => l === 'ident_instance_name'],
      ['OperatorIdent repo_id', (l) => l === 'ident_repo_id'], ['Authored', (l) => /^authored_.*[^_w]$/.test(l) && !l.endsWith('_w') && !l.endsWith('_n')],
      ['Authored | Withheld', (l) => l.startsWith('authored_') && l.endsWith('_w')], ['nullable Authored', (l) => l.endsWith('_n')],
      ['list', (l) => l === 'list'], ['integer', (l) => l === 'integer'], ['boolean', (l) => l === 'boolean']
    ];
    for (const [label, matches] of classes) {
      const hit = views().flatMap((v) => [...projectedPaths(REAL, v.file, v.node)].filter(([p, cls]) => matches(cls) && mustOf(v).includes(p)).map(([p]) => ({ v, p })))[0];
      expect(hit, `a displayed ${label} field exists`).toBeDefined();
      const found = fails(without(hit!.v.name, hit!.p), 'L10', 'not-displayed', hit!.v.name);
      expect(found.some((f) => f.message.startsWith(hit!.p)), `${label}: ${hit!.v.name}${hit!.p}`).toBe(true);
    }
  });

  it('fails one omitted field per view, and an omitted field below an array element', () => {
    for (const v of views()) {
      const p = mustOf(v)[0];
      if (p === undefined) continue;
      fails(without(v.name, p), 'L10', 'not-displayed', v.name);
    }
    fails(without('approval_workflow_resume_batch', '/kind_body/runs/*/instance_name'), 'L10', 'not-displayed', 'approval_workflow_resume_batch');
    fails((s) => { def(s, QUERIES, 'approval_workflow_run_lease')['x-oc-covered-not-shown'].pop(); }, 'L10', 'not-displayed', 'approval_workflow_run_lease');
  });

  it('refuses a free-text reason, a reason outside the closed four, a missing reason and an extra key', () => {
    const entry = (e: Json) => (s: Mut): void => { def(s, QUERIES, 'approval_workflow_run_lease')['x-oc-covered-not-shown'][1] = e; };
    for (const e of [
      { path: '/incarnation', reason: 'because the controller restarts' }, { path: '/incarnation', reason: 'Fence' }, { path: '/incarnation', reason: 7 }, { path: '/incarnation' },
      { path: '/incarnation', reason: 'fence', note: 'x' }, { path: '/incarnation', reason: 'fence', resolves_to: '/capability' }, { path: '/incarnation', reason: 'indirection' },
      { reason: 'fence' }, { path: 'incarnation', reason: 'fence' }, { path: '/Incarnation', reason: 'fence' }, 'fence', null
    ])
      fails(entry(e), 'L10', 'entry-shape', 'approval_workflow_run_lease');
  });

  it('refuses an indirection with no target or a target that is not displayed, and a format path that is not a const', () => {
    const lease = (s: Mut): Json => def(s, QUERIES, 'approval_workflow_run_lease');
    const reference = (s: Mut): Json => lease(s)['x-oc-covered-not-shown'].find((e: Json) => e.path === '/reference');
    fails((s) => { delete reference(s).resolves_to; }, 'L10', 'entry-shape', 'approval_workflow_run_lease');
    fails((s) => { reference(s).resolves_to = '/alias'; lease(s)['x-oc-must-display'] = lease(s)['x-oc-must-display'].filter((p: string) => p !== '/alias'); lease(s)['x-oc-covered-not-shown'].push({ path: '/alias', reason: 'viewer' }); }, 'L10', 'indirection', 'approval_workflow_run_lease');
    fails((s) => { reference(s).resolves_to = '/incarnation'; }, 'L10', 'indirection', 'approval_workflow_run_lease');
    fails((s) => { reference(s).resolves_to = '/nowhere'; }, 'L10', 'indirection', 'approval_workflow_run_lease');
    fails((s) => { reference(s).resolves_to = 5; }, 'L10', 'indirection', 'approval_workflow_run_lease');
    // /expires_at is a HostNum, not a const
    fails((s) => { lease(s)['x-oc-covered-not-shown'].find((e: Json) => e.path === '/expires_at').reason = 'format'; }, 'L10', 'format', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-covered-not-shown'].find((e: Json) => e.path === '/pin/alias_generation').reason = 'format'; }, 'L10', 'format', 'approval_workflow_run_lease');
    // a format path that does not resolve to a schema is not a const either
    fails((s) => { lease(s)['x-oc-covered-not-shown'].find((e: Json) => e.path === '/format_version').path = '/format_versions'; }, 'L10', 'format', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-covered-not-shown'].find((e: Json) => e.path === '/kind_body/is_resume_batch').path = '/revision/deeper'; }, 'L10', 'format', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-covered-not-shown'].find((e: Json) => e.path === '/format_version').path = '/ghost/deeper'; }, 'L10', 'format', 'approval_workflow_run_lease');
    fails((s) => { def(s, QUERIES, 'approval_workflow_resume_batch')['x-oc-covered-not-shown'].find((e: Json) => e.path === '/kind_body/runs/*/head_hash').reason = 'format'; }, 'L10', 'format', 'approval_workflow_resume_batch');
    fails((s) => { lease(s).properties.format_version = { $ref: '#/$defs/nope' }; }, 'L10', 'format', 'approval_workflow_run_lease');
    // the real format paths are consts: through an inline object, and below an array element (the resume batch has a fence there, not a format)
    expect(hits(BASELINE, 'L10', 'format')).toEqual([]);
  });

  it('refuses a path that is displayed and omitted, listed twice, or not a projected field of the view', () => {
    const lease = (s: Mut): Json => def(s, QUERIES, 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-must-display'].push('/incarnation'); }, 'L10', 'both', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-must-display'].push('/status'); }, 'L10', 'duplicate', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-covered-not-shown'].push({ path: '/incarnation', reason: 'fence' }); }, 'L10', 'duplicate', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-must-display'].push('/ghost'); }, 'L10', 'unknown-path', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-covered-not-shown'].push({ path: '/ghost', reason: 'fence' }); }, 'L10', 'unknown-path', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-digest-covers']['/digest'].push('/ghost'); }, 'L10', 'unknown-path', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-digest-covers']['/ghost'] = ['/revision']; }, 'L10', 'unknown-path', 'approval_workflow_run_lease');
  });

  it('refuses a malformed annotation: not a list, a bad pointer, a digest that is not a list of pointers', () => {
    const lease = (s: Mut): Json => def(s, QUERIES, 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-must-display'] = 'all'; }, 'L10', 'must-display', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-must-display'] = ['status']; }, 'L10', 'must-display', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-must-display'] = [7]; }, 'L10', 'must-display', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-covered-not-shown'] = {}; }, 'L10', 'covered-not-shown', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-digest-covers'] = []; }, 'L10', 'digest-covers', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-digest-covers']['/digest'] = 'all'; }, 'L10', 'digest-covers', 'approval_workflow_run_lease');
    fails((s) => { lease(s)['x-oc-digest-covers']['/digest'] = ['revision']; }, 'L10', 'digest-covers', 'approval_workflow_run_lease');
  });

  it('allows the three annotations only on a bound-view schema', () => {
    fails((s) => { def(s, QUERIES, 'grant')['x-oc-must-display'] = ['/kind']; }, 'L10', 'placement', 'queries.schema.json#/$defs/grant');
    fails((s) => { def(s, QUERIES, 'grant')['x-oc-covered-not-shown'] = []; }, 'L10', 'placement', 'grant');
    fails((s) => { def(s, QUERIES, 'grant')['x-oc-digest-covers'] = {}; }, 'L10', 'placement', 'grant');
    fails((s) => { def(s, QUERIES, 'approval_workflow_run_lease').properties.kind_body['x-oc-must-display'] = []; }, 'L10', 'placement', 'approval_workflow_run_lease/properties/kind_body');
    fails((s) => { def(s, QUERIES, 'approval_view')['x-oc-must-display'] = []; }, 'L10', 'placement', 'approval_view');
  });

  it('lists a view once however many branches name it', () => {
    const s = copy();
    def(s, QUERIES, 'approval_view_v2').oneOf.push({ $ref: '#/$defs/approval_input_lease' });
    expect(boundViews(s as unknown as SchemaSet)).toHaveLength(boundViews(REAL).length);
  });

  it('needs the two .get responses to carry data schemas, and finds a view that is an inline branch', () => {
    fails((s) => { delete s.index.dispatch.responses['query.inbox.get']; }, 'L10', 'bound-view-op', 'query.inbox.get');
    fails((s) => { s.index.dispatch.responses['query.approval.get'] = 'queries.schema.json#/$defs/nope'; }, 'L10', 'bound-view-op', 'query.approval.get');
    fails((s) => { delete def(s, QUERIES, 'res_approval_get').properties.data; }, 'L10', 'bound-view-op', 'query.approval.get');
    fails((s) => { delete def(s, QUERIES, 'res_approval_get').properties; }, 'L10', 'bound-view-op', 'query.approval.get');
    fails((s) => { delete s.index.dispatch; }, 'L10', 'bound-view-op', 'query.approval.get');
    // a union branch written inline is a bound view too, found at its own place
    const s = copy();
    def(s, QUERIES, 'inbox_view_host').oneOf.push({ type: 'object', properties: { gate_kind: { type: 'string', const: 'extra' } }, required: ['gate_kind'], additionalProperties: false });
    const inline = boundViews(s as unknown as SchemaSet);
    expect(inline).toHaveLength(boundViews(REAL).length + 1);
    expect(inline.find((v) => v.path.endsWith('/oneOf/2'))?.path).toBe(`${QUERIES}#/$defs/inbox_view_host/oneOf/2`);
    expect(hits(lintSet(s as unknown as SchemaSet).findings, 'L10', 'must-display').map((f) => f.where)).toContain(`${QUERIES}#/$defs/inbox_view_host/oneOf/2`);
  });

  it('names every projected path of a view the way the annotations do', () => {
    const lease = views().find((v) => v.name === 'approval_workflow_run_lease')!;
    const paths = projectedPaths(REAL, lease.file, lease.node);
    expect(paths.get('/kind_body/inputs/instance_name')).toBe('ident_instance_name');
    expect(paths.get('/scope/allowed_models')).toBe('list');
    expect(paths.has('/scope')).toBe(false);
    expect(paths.get('/pin/target')).toBe('Addr');
    const resume = views().find((v) => v.name === 'approval_workflow_resume_batch')!;
    expect([...projectedPaths(REAL, resume.file, resume.node).keys()].filter((p) => p.startsWith('/kind_body/runs/*/')).length).toBeGreaterThan(10);
    // a ref that does not resolve, a loop and an inline union are shown whole or expanded without failing
    const s = copy();
    const props = def(s, QUERIES, 'grant').properties;
    props.gone = { $ref: '#/$defs/nope' };
    props.pick = { oneOf: [{ type: 'object', properties: { x: { type: 'integer', minimum: 0, maximum: 1 } } }, { $ref: '#/$defs/grant_kind' }] };
    props.bag = { type: 'array', items: { $ref: '#/$defs/nope' }, maxItems: 1 };
    props.deep = { type: 'array', items: { type: 'object', properties: { y: { type: 'boolean' } } }, maxItems: 1 };
    s.files[QUERIES]!.$defs.cycle_a = { type: 'object', properties: { next: { $ref: '#/$defs/cycle_a' } } };
    props.cycle = { $ref: '#/$defs/cycle_a' };
    props.weird = { oneOf: [true, { type: 'integer', minimum: 0, maximum: 1 }] };
    props.nonschema = true;
    const out = projectedPaths(s as unknown as SchemaSet, QUERIES, def(s, QUERIES, 'grant'));
    expect(out.get('/weird')).toBe('integer');
    expect(out.has('/nonschema')).toBe(false);
    expect(out.get('/gone')).toBe('unresolved');
    expect(out.get('/pick/x')).toBe('integer');
    expect(out.get('/pick')).toBe('enum');
    expect(out.get('/bag')).toBe('list');
    expect(out.get('/deep/*/y')).toBe('boolean');
    expect([...out.keys()].some((p) => p.startsWith('/cycle/next/next/next'))).toBe(true);
  });
});

// ---- L11 ----------------------------------------------------------------------------------------------------------

describe('L11: actions[] has maxItems at most 8 and a closed kind', () => {
  const lists = ['inbox_get_decision', 'inbox_get_advisory', 'inbox_get_code_review_normal', 'inbox_get_code_review_anomaly', 'inbox_get_code_review_closed'];
  it('finds the action lists of the schema, each at most 8 (the recorded bounds are in schema-core.spec.ts)', () => {
    expect(lintSet(REAL).stats.actionLists).toBeGreaterThanOrEqual(lists.length);
    for (const n of lists) expect((REAL.files[QUERIES] as Json).$defs[n].properties.actions.maxItems, n).toBeLessThanOrEqual(8);
  });

  it('refuses an actions list with a missing, a larger or a non-integer bound, or that is not an array', () => {
    fails((s) => { delete def(s, QUERIES, 'inbox_get_decision').properties.actions.maxItems; }, 'L11', 'max-items', 'inbox_get_decision');
    fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.maxItems = 9; }, 'L11', 'max-items', 'inbox_get_decision');
    fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.maxItems = 8.5; }, 'L11', 'max-items', 'inbox_get_decision');
    fails((s) => { def(s, QUERIES, 'inbox_get_advisory').properties.actions.type = 'object'; }, 'L11', 'max-items', 'inbox_get_advisory');
    expect(hits(lintWith((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.maxItems = 8; }), 'L11')).toEqual([]);
  });

  it('refuses an action whose kind is not a closed enum or const, or not required', () => {
    const first = (s: Mut): Json => def(s, QUERIES, 'action').oneOf[0];
    fails((s) => { first(s).properties.kind = { type: 'string', maxLength: 20 }; }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { first(s).required = first(s).required.filter((r: string) => r !== 'kind'); }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { delete first(s).required; }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { delete first(s).properties.kind; }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { first(s).properties = { kind: 'approve' }; }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { delete first(s).properties; }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.items = { $ref: '#/$defs/nope' }; }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { delete def(s, QUERIES, 'inbox_get_decision').properties.actions.items; }, 'L11', 'kind', 'inbox_get_decision');
    fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.items = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L11', 'kind', 'inbox_get_decision');
    // an enum is closed too
    expect(hits(lintWith((s) => { first(s).properties.kind = { $ref: '#/$defs/action_kind' }; }), 'L11')).toEqual([]);
  });
});

// ---- L12 ----------------------------------------------------------------------------------------------------------

describe('L12: a oneOf is a tagged union with required const discriminators, nested unions carrying every ancestor tag', () => {
  it('classifies every union of the schema, every _w def of common among them as an Authored | Withheld wrapper', () => {
    expect(lintSet(REAL).stats.unions).toBeGreaterThan(WRAPPER_WHERE.length);
    const exempt = hits(lintSet(REAL, { exceptions: [] }).findings, 'L12', 'authored-withheld').map((f) => f.where);
    for (const w of WRAPPER_WHERE) expect(exempt, w).toContain(w);
  });

  it('refuses a leaf whose inner tag is not required', () => {
    // inbox_get_code_review splits on pin_state, nested under gate_kind and source_kind
    fails((s) => { def(s, QUERIES, 'inbox_get_code_review_closed').required = def(s, QUERIES, 'inbox_get_code_review_closed').required.filter((r: string) => r !== 'pin_state'); }, 'L12', 'discriminator', 'inbox_get_code_review');
    fails((s) => { def(s, QUERIES, 'approval_input_lease').required = def(s, QUERIES, 'approval_input_lease').required.filter((r: string) => r !== 'kind'); }, 'L12', 'discriminator', 'approval_view_v2');
  });

  it('refuses a leaf that lacks an ancestor tag', () => {
    // approval_view splits on format_version; each kind leaf below must still carry it
    fails((s) => { def(s, QUERIES, 'approval_input_lease').required = def(s, QUERIES, 'approval_input_lease').required.filter((r: string) => r !== 'format_version'); }, 'L12', 'discriminator', `${QUERIES}#/$defs/approval_view`);
    fails((s) => { delete def(s, QUERIES, 'approval_input_lease').properties.format_version.const; }, 'L12', 'discriminator', `${QUERIES}#/$defs/approval_view`);
    fails((s) => { def(s, QUERIES, 'inbox_get_code_review_anomaly').required = def(s, QUERIES, 'inbox_get_code_review_anomaly').required.filter((r: string) => r !== 'source_kind'); }, 'L12', 'discriminator', `${QUERIES}#/$defs/inbox_view`);
    fails((s) => { def(s, QUERIES, 'inbox_get_code_review_anomaly').required = def(s, QUERIES, 'inbox_get_code_review_anomaly').required.filter((r: string) => r !== 'gate_kind'); }, 'L12', 'discriminator', `${QUERIES}#/$defs/inbox_view_host`);
  });

  it('refuses sibling leaves that do not differ in their own tag, a tag that varies inside a branch and a leaf with no properties', () => {
    fails((s) => { def(s, QUERIES, 'inbox_get_code_review_anomaly').properties.pin_state.const = 'normal'; }, 'L12', 'discriminator', 'inbox_get_code_review');
    fails((s) => { def(s, QUERIES, 'approval_input_lease').properties.kind.const = 'sandbox_launch_plan'; }, 'L12', 'discriminator', 'approval_view_v2');
    fails((s) => { def(s, QUERIES, 'approval_view').oneOf.push({ type: 'null' }); }, 'L12', 'discriminator', `${QUERIES}#/$defs/approval_view`);
    fails((s) => { def(s, QUERIES, 'approval_view').oneOf.push({ type: 'object', properties: { x: { type: 'integer', minimum: 0, maximum: 1 } }, required: ['x'], additionalProperties: false }); }, 'L12', 'discriminator', `${QUERIES}#/$defs/approval_view`);
    fails((s) => { def(s, QUERIES, 'approval_view').oneOf.push(true); }, 'L12', 'discriminator', `${QUERIES}#/$defs/approval_view`);
    fails((s) => { def(s, QUERIES, 'approval_view').oneOf.push({ $ref: '#/$defs/nope' }); }, 'L12', 'discriminator', `${QUERIES}#/$defs/approval_view`);
    // a flat union of two leaves that share every tag value
    fails((s) => { s.files[QUERIES]!.$defs.flat = { oneOf: [{ $ref: '#/$defs/approval_input_lease' }, { $ref: '#/$defs/approval_input_lease' }] }; }, 'L12', 'discriminator', `${QUERIES}#/$defs/flat`);
  });

  it('accepts a flat union, a nested union and an inline union that follow the rule', () => {
    const tag = (name: string, value: string): Json => ({ type: 'object', properties: { [name]: { type: 'string', const: value } }, required: [name], additionalProperties: false });
    const ok = lintWith((s) => {
      s.files[QUERIES]!.$defs.u_flat = { oneOf: [tag('t', 'a'), tag('t', 'b')] };
      s.files[QUERIES]!.$defs.u_nested = { oneOf: [{ oneOf: [{ ...tag('t', 'a'), properties: { t: { const: 'a' }, u: { const: 1 } }, required: ['t', 'u'] }, { ...tag('t', 'a'), properties: { t: { const: 'a' }, u: { const: 2 } }, required: ['t', 'u'] }] }, { ...tag('t', 'b'), properties: { t: { const: 'b' }, u: { const: 1 } }, required: ['t', 'u'] }] };
      s.files[QUERIES]!.$defs.u_ref = { oneOf: [{ $ref: '#/$defs/tag_a' }, { $ref: '#/$defs/tag_b' }] };
      s.files[QUERIES]!.$defs.tag_a = { type: 'object', properties: { k: { $ref: '#/$defs/k_a' } }, required: ['k'], additionalProperties: false };
      s.files[QUERIES]!.$defs.tag_b = { type: 'object', properties: { k: { $ref: '#/$defs/k_b' } }, required: ['k'], additionalProperties: false };
      s.files[QUERIES]!.$defs.k_a = { type: 'string', const: 'a' };
      s.files[QUERIES]!.$defs.k_b = { type: 'string', const: 'b' };
    });
    expect(hits(found(ok), 'L12')).toEqual([]);
    function found(f: Finding[]): Finding[] { return f.filter((x) => x.where.includes('u_')); }
  });

  it('exempts only a oneOf of one Authored class and Withheld', () => {
    const wrapper = (a: string, b: string) => (s: Mut): void => { s.files[COMMON]!.$defs.probe_w = { oneOf: [{ $ref: `#/$defs/${a}` }, { $ref: `#/$defs/${b}` }] }; };
    expect(hits(lintWith(wrapper('authored_desc_bor', 'Withheld')), 'L12', 'discriminator')).toEqual([]);
    expect(hits(lintWith(wrapper('Withheld', 'authored_desc_bor')), 'L12', 'discriminator')).toEqual([]);
    for (const [a, b] of [['authored_desc_bor', 'authored_desc_ors'], ['Withheld', 'Withheld'], ['authored_desc_bor_w', 'Withheld'], ['HostId', 'Withheld'], ['authored_desc_bor', 'authored_desc_bor']] as const)
      fails(wrapper(a, b), 'L12', 'discriminator', 'probe_w');
    fails((s) => { s.files[COMMON]!.$defs.probe_w = { oneOf: [{ $ref: '#/$defs/authored_desc_bor' }, { $ref: '#/$defs/Withheld' }, { $ref: '#/$defs/Withheld' }] }; }, 'L12', 'discriminator', 'probe_w');
    fails((s) => { s.files[COMMON]!.$defs.probe_w = { oneOf: [true, { $ref: '#/$defs/Withheld' }] }; }, 'L12', 'discriminator', 'probe_w');
  });
});

// ---- the second review: fail-opens closed ---------------------------------------------------------------------------------
// Each test below fails on the lint as it stood before the review (it passed every one of these mutants).

describe('review P1-1: $id, $schema and $defs belong to the file root alone, and no absolute URL is allowed', () => {
  it('refuses a nested $id and $defs that would give Ajv another resource to resolve a ref to', () => {
    const found = fails((s) => {
      const p = def(s, COMMANDS, 'inbox_resolve_params');
      p.$id = 'evil.json';
      p.$defs = { inbox_resolve_note: {} };
    }, 'S1', 'keyword', `${COMMANDS}#/$defs/inbox_resolve_params`);
    expect(found.map((f) => f.message).join(' ')).toMatch(/\$id[\s\S]*\$defs|\$defs[\s\S]*\$id/);
    fails((s) => { def(s, QUERIES, 'grant').properties.name.$schema = 'https://json-schema.org/draft/2020-12/schema'; }, 'S1', 'keyword', 'grant/properties/name');
  });

  it('refuses a nested $defs that holds what the rules would refuse, at a def, a property and an item', () => {
    for (const bad of [{ anyOf: [{ type: 'integer' }] }, { patternProperties: { x: {} } }, { type: 'string', format: 'uri' }]) {
      fails((s) => { def(s, QUERIES, 'grant').$defs = { x: bad }; }, 'S1', 'keyword', `${QUERIES}#/$defs/grant`);
      fails((s) => { def(s, QUERIES, 'grant').properties.name = { $ref: `${COMMON}#/$defs/HostId`, $defs: { x: bad } }; }, 'S1', 'keyword', 'grant/properties/name');
      fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.items.$defs = { x: bad }; }, 'S1', 'keyword', 'inbox_get_decision/properties/actions/items');
    }
  });

  it('requires the root $id to be the base plus the file name and the root $schema to be the 2020-12 dialect', () => {
    fails((s) => { s.files[QUERIES]!.$id = 'https://evil.example/queries.schema.json'; }, 'S1', 'id', `${QUERIES}#`);
    fails((s) => { s.files[QUERIES]!.$id = `${SCHEMA_BASE}common.schema.json`; }, 'S1', 'id', `${QUERIES}#`);
    fails((s) => { delete s.files[QUERIES]!.$id; }, 'S1', 'id', `${QUERIES}#`);
    fails((s) => { s.files[QUERIES]!.$schema = 'http://json-schema.org/draft-07/schema#'; }, 'S1', 'dialect', `${QUERIES}#`);
    fails((s) => { delete s.files[QUERIES]!.$schema; }, 'S1', 'dialect', `${QUERIES}#`);
    fails((s) => { s.index.dialect = 'draft-07'; }, 'S1', 'dialect', 'index.json#');
  });

  it('refuses any absolute URL in a value or a key, in a schema file or in index.json, but accepts this contract\'s own base', () => {
    fails((s) => { def(s, QUERIES, 'grant').$comment = 'see https://evil.example/x'; }, 'S1', 'url', QUERIES);
    fails((s) => { def(s, QUERIES, 'grant').properties.kind = { type: 'string', const: 'ftp://host/path' }; }, 'S1', 'url', QUERIES);
    fails((s) => { def(s, COMMON, 'topic').enum.push('javascript://x'); }, 'S1', 'url', COMMON);
    fails((s) => { def(s, QUERIES, 'grant').properties.kind = { type: 'string', const: 'x', 'x-oc-note': { 'http://evil.example': 1 } }; }, 'S1', 'url', QUERIES);
    fails((s) => { s.index.note = 'http://evil.example'; }, 'S1', 'url', 'index.json#');
    fails((s) => { def(s, QUERIES, 'grant').$comment = `${SCHEMA_BASE}common.schema.json and http://evil.example`; }, 'S1', 'url', QUERIES);
    expect(hits(lintWith((s) => { def(s, QUERIES, 'grant').$comment = `see ${SCHEMA_BASE}common.schema.json and https://json-schema.org/draft/2020-12/schema`; }), 'S1', 'url')).toEqual([]);
  });

  it('lets each file reference only the files of its layer: a command reaches common and envelope, and the envelope only common', () => {
    const extra = (ref: string) => (s: Mut): void => { def(s, COMMANDS, 'inbox_resolve_params').properties.extra = { $ref: ref }; };
    fails(extra(`${QUERIES}#/$defs/grant`), 'L8', 'cross-file', 'inbox_resolve_params/properties/extra');
    fails(extra('events.schema.json#/$defs/data_stream_reset'), 'L8', 'cross-file', 'inbox_resolve_params/properties/extra');
    for (const ref of [`${COMMON}#/$defs/HostId`, `${ENVELOPE}#/$defs/cursor`, `${COMMANDS}#/$defs/replayed_flag`, '#/$defs/replayed_flag'])
      expect(hits(lintWith(extra(ref)), 'L8', 'cross-file'), ref).toEqual([]);
    // the envelope is a command's own layer: if it could reach queries, so could every command, by a chain of refs
    fails((s) => { def(s, ENVELOPE, 'session').properties.extra = { $ref: `${QUERIES}#/$defs/grant` }; }, 'L8', 'cross-file', `${ENVELOPE}#/$defs/session/properties/extra`);
    fails((s) => { def(s, ENVELOPE, 'session').properties.extra = { $ref: `${COMMANDS}#/$defs/replayed_flag` }; }, 'L8', 'cross-file', `${ENVELOPE}#/$defs/session/properties/extra`);
    fails((s) => { def(s, COMMON, 'HostNum').properties = { x: { $ref: `${ENVELOPE}#/$defs/minor` } }; }, 'L8', 'cross-file', `${COMMON}#/$defs/HostNum/properties/x`);
    // the read side keeps its own layers: queries may use surface, events may use queries, neither may use commands
    for (const [file, name, ref] of [[QUERIES, 'grant', 'surface.schema.json#/$defs/chip_workflow_default'], ['events.schema.json', 'data_stream_reset', `${QUERIES}#/$defs/grant`], ['surface.schema.json', 'chip_workflow_default', `${QUERIES}#/$defs/grant`]] as const) {
      const real = Object.keys((REAL.files[file] as Json).$defs).includes(name);
      expect(real, `${file} ${name}`).toBe(true);
      expect(hits(lintWith((s) => { def(s, file, name).properties = { ...(def(s, file, name).properties ?? {}), extra: { $ref: ref } }; }), 'L8', 'cross-file'), `${file} -> ${ref}`).toEqual([]);
    }
    fails((s) => { def(s, QUERIES, 'grant').properties.extra = { $ref: `${COMMANDS}#/$defs/replayed_flag` }; }, 'L8', 'cross-file', 'grant/properties/extra');
    fails((s) => { def(s, 'events.schema.json', 'data_stream_reset').properties.extra = { $ref: `${COMMANDS}#/$defs/replayed_flag` }; }, 'L8', 'cross-file', 'data_stream_reset/properties/extra');
    // a file the table does not know may reference only itself
    fails((s) => { s.files['other.schema.json'] = { $schema: 'https://json-schema.org/draft/2020-12/schema', $id: `${SCHEMA_BASE}other.schema.json`, $defs: { a: { $ref: `${COMMON}#/$defs/HostId` } } }; }, 'L8', 'cross-file', 'other.schema.json#/$defs/a');
    expect(hits(lintWith((s) => { s.files['other.schema.json'] = { $schema: 'https://json-schema.org/draft/2020-12/schema', $id: `${SCHEMA_BASE}other.schema.json`, $defs: { a: { type: 'boolean' }, b: { $ref: '#/$defs/a' }, c: { $ref: 'other.schema.json#/$defs/a' } } }; }), 'L8', 'cross-file')).toEqual([]);
  });
});

describe('review P2-1: a field cannot escape L10 by being named a digest', () => {
  it('refuses a projected field that is not a digest field moved onto x-oc-digest-covers with an empty list', () => {
    const move = (view: string, fields: string[]) => (s: Mut): void => {
      const d = def(s, QUERIES, view);
      d['x-oc-must-display'] = d['x-oc-must-display'].filter((p: string) => !fields.includes(p));
      for (const f of fields) d['x-oc-digest-covers'][f] = [];
    };
    const found = fails(move('inbox_get_decision', ['/target_addr', '/owner_role']), 'L10', 'digest-field', 'inbox_get_decision');
    expect(found.map((f) => f.message).join(' ')).toContain('/target_addr');
    expect(found.map((f) => f.message).join(' ')).toContain('/owner_role');
    fails(move('approval_workflow_run_lease', ['/pin/target']), 'L10', 'digest-field', 'approval_workflow_run_lease');
  });

  it('refuses a digest key that is not a HostDigest field, a digest that covers nothing, and a digest named in a view that has none', () => {
    fails((s) => { def(s, QUERIES, 'inbox_get_decision')['x-oc-digest-covers']['/revision'] = ['/item_id']; }, 'L10', 'digest-field', 'inbox_get_decision');
    fails((s) => { def(s, QUERIES, 'approval_workflow_run_lease')['x-oc-digest-covers']['/digest'] = []; }, 'L10', 'digest-covers', 'approval_workflow_run_lease');
    fails((s) => { def(s, QUERIES, 'inbox_get_advisory')['x-oc-digest-covers']['/digest'] = ['/title']; }, 'L10', 'unknown-path', 'inbox_get_advisory');
    // a digest field of the closed set that is not a HostDigest in this view
    fails((s) => { def(s, QUERIES, 'approval_workflow_run_lease').properties.digest = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L10', 'digest-field', 'approval_workflow_run_lease');
    // the three digest fields of the real views are accepted
    expect(hits(BASELINE, 'L10')).toEqual([]);
    expect(boundViews(REAL).flatMap((v) => Object.keys(v.node['x-oc-digest-covers'] as object)).sort(byCodeUnit)).toContain('/review_pin_v2_sha256');
  });
});

describe('review P2-2: an Authored is a def of common that passes L2, a wrapper is exactly Authored | Withheld, and the exception checks it', () => {
  const lane = (s: Mut): Json => def(s, QUERIES, 'lane').properties;
  const leafWith = (extra: Json): Json => ({ type: 'object', properties: { text: { type: 'string', const: 'x' }, ...extra }, required: ['text'], additionalProperties: false });

  it('refuses a common authored_*_w def that is not a wrapper (bare text, no source, no byte cap), and a reference to it', () => {
    const bare = (s: Mut): void => { s.files[COMMON]!.$defs.authored_zz_w = { type: 'object', properties: { text: { type: 'string', maxLength: 5 } }, required: ['text'], additionalProperties: false }; };
    fails(bare, 'L2', 'wrapper', 'authored_zz_w');
    fails(bare, 'L1', 'common-bare', 'authored_zz_w/properties/text');
    fails((s) => { bare(s); lane(s).title = { $ref: `${COMMON}#/$defs/authored_zz_w` }; }, 'L4', 'free-text', 'lane/properties/title');
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: '#/$defs/authored_desc_bor' }, { $ref: '#/$defs/Withheld' }], type: 'object' }; }, 'L2', 'wrapper', 'authored_zz_w');
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: '#/$defs/authored_desc_bor' }, { $ref: '#/$defs/authored_desc_ors' }] }; }, 'L2', 'wrapper', 'authored_zz_w');
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: '#/$defs/authored_desc_bor' }, { $ref: 'not a ref' }] }; }, 'L2', 'wrapper', 'authored_zz_w');
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: '#/$defs/authored_desc_bor' }, true] }; }, 'L2', 'wrapper', 'authored_zz_w');
    fails((s) => { s.files[COMMON]!.$defs.authored_zz = true; }, 'L2', 'source', 'authored_zz');
  });

  it('refuses an authored_* def of another file and a local Withheld as the class a free-text property names', () => {
    fails((s) => { s.files[QUERIES]!.$defs.authored_zz = leafWith({}); lane(s).title = { $ref: '#/$defs/authored_zz' }; }, 'L4', 'free-text', 'lane/properties/title');
    fails((s) => { s.files[QUERIES]!.$defs.Withheld = leafWith({}); lane(s).title = { $ref: '#/$defs/Withheld' }; }, 'L4', 'free-text', 'lane/properties/title');
    fails((s) => { s.files[QUERIES]!.$defs.Withheld = leafWith({}); lane(s).title = { type: 'array', items: { $ref: '#/$defs/Withheld' }, maxItems: 2 }; }, 'L4', 'free-text', 'lane/properties/title');
    // the real ones are accepted
    expect(hits(lintWith((s) => { lane(s).title = { $ref: `${COMMON}#/$defs/authored_desc_bor_w` }; lane(s).summary = { $ref: `${COMMON}#/$defs/Authored` }; lane(s).body = { $ref: `${COMMON}#/$defs/Withheld` }; }), 'L4')).toEqual([]);
  });

  it('refuses a Withheld whose placeholder is not a required const: the wrappers lose their exception', () => {
    for (const mutate of [
      (s: Mut) => { def(s, COMMON, 'Withheld').required = ['reason_code']; },
      (s: Mut) => { def(s, COMMON, 'Withheld').properties.placeholder.const = 'SOMETHING'; },
      (s: Mut) => { delete def(s, COMMON, 'Withheld').properties.placeholder.const; },
      (s: Mut) => { def(s, COMMON, 'Withheld').additionalProperties = true; },
      (s: Mut) => { def(s, COMMON, 'Withheld').required = ['placeholder']; },
      (s: Mut) => { delete def(s, COMMON, 'Withheld').properties.reason_code; },
      (s: Mut) => { delete s.files[COMMON]!.$defs.Withheld; }
    ]) {
      fails(mutate, 'L2', 'withheld', `${COMMON}#/$defs/Withheld`);
      expect(hits(lintWith(mutate), 'L12', 'discriminator').map((f) => f.where)).toEqual(expect.arrayContaining(WRAPPER_WHERE));
      // and a property that names a wrapper is no longer Authored | Withheld either
      expect(hits(lintWith(mutate), 'L4', 'free-text')).not.toHaveLength(0);
    }
  });

  it('refuses an Authored branch that has a placeholder property or is not closed: it would not split from Withheld', () => {
    for (const mutate of [
      (s: Mut) => { def(s, COMMON, 'authored_desc_bor').properties.placeholder = { type: 'string', const: 'WITHHELD' }; },
      (s: Mut) => { def(s, COMMON, 'authored_desc_bor').additionalProperties = true; },
      (s: Mut) => { delete def(s, COMMON, 'authored_desc_bor').additionalProperties; }
    ]) {
      fails(mutate, 'L2', 'closed', 'authored_desc_bor');
      fails(mutate, 'L2', 'wrapper', 'authored_desc_bor_w');
      fails(mutate, 'L12', 'discriminator', 'authored_desc_bor_w');
    }
  });

  it('is exempt only for exactly [Authored class, Withheld]: a third branch of another kind is a union without a discriminator', () => {
    const union = (...refs: string[]) => (s: Mut): void => { s.files[QUERIES]!.$defs.u_three = { oneOf: refs.map((r) => ({ $ref: r })) }; };
    fails(union(`${COMMON}#/$defs/authored_desc_bor`, `${COMMON}#/$defs/Withheld`, `${COMMON}#/$defs/HostId`), 'L12', 'discriminator', 'u_three');
    fails(union(`${COMMON}#/$defs/authored_desc_bor`, `${COMMON}#/$defs/Withheld`, `${COMMON}#/$defs/authored_desc_ors`), 'L12', 'discriminator', 'u_three');
    // the same pair outside common is exempt the same way, so the count of exempt unions follows the schema
    expect(hits(lintWith(union(`${COMMON}#/$defs/authored_desc_bor`, `${COMMON}#/$defs/Withheld`)), 'L12')).toEqual([]);
  });
});

describe('review P2-3 and P2-4: a union leaf is an object, and a tag may not vary inside a branch', () => {
  const leaf = (t: string): Json => ({ type: 'object', properties: { t: { type: 'string', const: t } }, required: ['t'], additionalProperties: false });

  it('refuses a leaf whose type admits null, or that has no object type', () => {
    fails((s) => { def(s, QUERIES, 'approval_input_lease').type = ['object', 'null']; }, 'L12', 'leaf-type', 'approval_view_v2');
    fails((s) => { def(s, QUERIES, 'approval_input_lease').type = 'object '; }, 'L12', 'leaf-type', 'approval_view_v2');
    fails((s) => { delete def(s, QUERIES, 'approval_input_lease').type; }, 'L12', 'leaf-type', 'approval_view_v2');
    fails((s) => { s.files[QUERIES]!.$defs.u_null = { oneOf: [leaf('a'), { ...leaf('b'), type: ['object', 'null'] }] }; }, 'L12', 'leaf-type', 'u_null');
  });

  it('requires a type on an object schema, so that a typeless properties node cannot dodge the object checks', () => {
    fails((s) => { delete def(s, QUERIES, 'grant').type; }, 'L5', 'type', 'queries.schema.json#/$defs/grant');
    fails((s) => { s.files[QUERIES]!.$defs.untyped = { properties: {}, required: [], additionalProperties: false }; }, 'L5', 'type', 'untyped');
    fails((s) => { def(s, QUERIES, 'grant').type = 'string'; }, 'L5', 'type', 'queries.schema.json#/$defs/grant');
    expect(hits(lintWith((s) => { def(s, COMMON, 'authored_label_r_n').type = ['object', 'null']; }), 'L5', 'type')).toEqual([]);
  });

  it('refuses a tag that takes two values inside one branch (oneOf[oneOf[t=a, t=b], t=b])', () => {
    fails((s) => { s.files[QUERIES]!.$defs.u_vary = { oneOf: [{ oneOf: [leaf('a'), leaf('b')] }, leaf('b')] }; }, 'L12', 'discriminator', `${QUERIES}#/$defs/u_vary`);
    // the inner union is a good union on its own: only the outer one is refused
    const found = hits(lintWith((s) => { s.files[QUERIES]!.$defs.u_vary = { oneOf: [{ oneOf: [leaf('a'), leaf('b')] }, leaf('b')] }; }), 'L12', 'discriminator');
    expect(found.map((f) => f.where)).toEqual([`${QUERIES}#/$defs/u_vary`]);
  });
});

describe('review P2-5: the pattern grammar of 2.2 is a lint check', () => {
  const GOOD = ['^[A-Za-z0-9_-]{1,64}$', '^[a-z0-9._-]{1,64}$', '^[0-9a-f]{40,64}$', '^[0-9a-f]{64}$', '^[A-Za-z0-9_.:/@+-]{1,128}$', '^[a-z-]{1,3}$'];
  const BAD = [
    '^[A-z]{1,4}$', '^[Z-a]{1,4}$', '^[z-a]{1,4}$', '^[9-0]{1,4}$', '^[a-g]{1,4}$', '^[A-f]{1,4}$', '^[a-z-_]{1,4}$', '^[a-z--]{1,4}$', '^[\\w]{1,4}$',
    '^[a-z.*]{1,4}$', '^[a-z]+$', '^[a-z]{2,}$', '^[a-z]{1,4}', '[a-z]{1,4}$', '^[a-z]{1,4}[a-z]{1,4}$', '^(a|b){1,4}$', '^[^a-z]{1,4}$', '^[a-z]{1,4}\\n$',
    '^[é]{1,4}$', '^[ ]{1,4}$', '^[-]{1,4}$', '^[]{1,4}$', '^[\\s\\S]{0,40}$', '^.{1,4}$', '^[a-z]{1,4}$\n', '(?i)^[a-z]{1,4}$', 5
  ];
  const probe = (pattern: unknown, extra: Json = {}) => (s: Mut): void => {
    const m = typeof pattern === 'string' ? /\{(\d+)(?:,(\d+))?\}\$/.exec(pattern) : null;
    const hi = m === null ? 4 : Number(m[2] ?? m[1]);
    const lo = m === null ? 1 : Number(m[1]);
    s.files[QUERIES]!.$defs.pat = { type: 'string', pattern, maxLength: hi, minLength: lo, ...extra };
  };

  it('accepts the classes of the schema', () => {
    for (const p of GOOD) expect(hits(lintWith(probe(p, { minLength: Number(/\{(\d+)/.exec(p)![1]) })), 'S1').filter((f) => f.where.endsWith('/pat')), p).toEqual([]);
  });

  it('refuses everything else, however it is bounded: a free-form pattern is no longer trusted by L1', () => {
    for (const p of BAD) fails(probe(p), 'S1', 'pattern', `${QUERIES}#/$defs/pat`);
    // and it is no longer a way to give a bare string a pass
    expect(hits(lintWith(probe('^[\\s\\S]{0,40}$')), 'L1')).toEqual([]);
    fails(probe('^[\\s\\S]{0,40}$'), 'S1', 'pattern');
  });

  it('refuses bounds that disagree with the pattern: m above n, n below 1, maxLength other than n, a minLength under m', () => {
    fails(probe('^[a-z]{5,2}$'), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{0,0}$'), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{1,4}$', { maxLength: 5 }), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{1,4}$', { maxLength: 3 }), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{1,4}$', { maxLength: undefined }), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{1,4}$', { maxLength: '4' }), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{3,4}$', { minLength: 2 }), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{3,4}$', { minLength: 'x' }), 'S1', 'pattern-bounds', '/pat');
    fails(probe('^[a-z]{3,4}$', { minLength: undefined }), 'S1', 'pattern-bounds', '/pat');
    expect(hits(lintWith(probe('^[a-z]{3,4}$', { minLength: 3 })), 'S1').filter((f) => f.where.endsWith('/pat'))).toEqual([]);
    expect(hits(lintWith(probe('^[a-z]{3}$')), 'S1', 'pattern-bounds')).toEqual([]);
  });
});

describe('review P2-6: index.json cannot whitelist a keyword', () => {
  it('pins the eight registered annotations', () => {
    expect(ANNOTATION_NAMES).toHaveLength(8);
    // the registry of the schema may register fewer of them, never another
    for (const name of Object.keys(REAL.index['annotations'] as object)) expect(ANNOTATION_NAMES, name).toContain(name);
  });

  it('refuses an annotation that is not registered, and keeps the keyword it names out of the allowlist', () => {
    for (const name of ['anyOf', 'format', 'allOf', 'patternProperties', 'x-other-thing', 'X-OC-AUTHORITY', 'x-oc-new', '$ref'])
      fails((s) => { s.index.annotations[name] = { where: ['any_def'], value: { type: 'boolean' } }; }, 'S1', 'annotation', `index.json#/annotations/${name}`);
    const found = lintWith((s) => {
      s.index.annotations.anyOf = { where: ['any_def'], value: {} };
      def(s, QUERIES, 'grant').anyOf = [{ type: 'string' }];
    });
    expect(hits(found, 'S1', 'keyword').map((f) => f.where)).toEqual([`${QUERIES}#/$defs/grant`]);
  });
});

describe('review round 2: wrappers by full id, nullable Authored and Withheld, a list behind a $ref, a bounded enabled_op', () => {
  const lane = (s: Mut): Json => def(s, QUERIES, 'lane').properties;
  const lookalikes = (s: Mut): void => {
    s.files[QUERIES]!.$defs.authored_desc_bor = structuredClone(def(s, COMMON, 'authored_desc_bor'));
    s.files[QUERIES]!.$defs.Withheld = structuredClone(def(s, COMMON, 'Withheld'));
  };
  const wrapper = (a: string, b: string) => (s: Mut): void => {
    lookalikes(s);
    s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: a }, { $ref: b }] };
  };
  const Q_AUTHORED = `${QUERIES}#/$defs/authored_desc_bor`;
  const Q_WITHHELD = `${QUERIES}#/$defs/Withheld`;
  const C_AUTHORED = `${COMMON}#/$defs/authored_desc_bor`;
  const C_WITHHELD = `${COMMON}#/$defs/Withheld`;

  it('P2-A: a wrapper of common must name the Authored and Withheld of common, not look-alikes of another file with the same names', () => {
    fails(wrapper(Q_AUTHORED, Q_WITHHELD), 'L2', 'wrapper', 'authored_zz_w');
    fails(wrapper(C_AUTHORED, Q_WITHHELD), 'L2', 'wrapper', 'authored_zz_w');
    fails(wrapper(Q_AUTHORED, C_WITHHELD), 'L2', 'wrapper', 'authored_zz_w');
    fails((s) => { wrapper(Q_AUTHORED, Q_WITHHELD)(s); lane(s).title = { $ref: `${COMMON}#/$defs/authored_zz_w` }; }, 'L4', 'free-text', 'lane/properties/title');
    // an alias in between is not the class either: the wrapper names the def itself
    fails((s) => { s.files[COMMON]!.$defs.alias_a = { $ref: '#/$defs/authored_desc_bor' }; s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: '#/$defs/alias_a' }, { $ref: C_WITHHELD }] }; }, 'L2', 'wrapper', 'authored_zz_w');
    // the same union written in a read-side def is not exempt from L12 either
    fails((s) => { lookalikes(s); s.files[QUERIES]!.$defs.u_look = { oneOf: [{ $ref: Q_AUTHORED }, { $ref: Q_WITHHELD }] }; }, 'L12', 'discriminator', 'u_look');
    // a third branch makes it no wrapper
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: C_AUTHORED }, { $ref: C_WITHHELD }, { $ref: `${COMMON}#/$defs/HostId` }] }; }, 'L2', 'wrapper', 'authored_zz_w');
    // the right pair is accepted, in common and elsewhere
    expect(hits(lintWith(wrapper(C_AUTHORED, C_WITHHELD)), 'L2', 'wrapper')).toEqual([]);
    expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.u_ok = { oneOf: [{ $ref: C_AUTHORED }, { $ref: C_WITHHELD }] }; }), 'L12')).toEqual([]);
  });

  it('P2-B: an Authored or Withheld that admits null would accept null at every wrapper position', () => {
    const nullable = ['object', 'null'];
    fails((s) => { def(s, COMMON, 'authored_desc_bor').type = nullable; }, 'L2', 'type', 'authored_desc_bor');
    fails((s) => { def(s, COMMON, 'authored_desc_bor').type = nullable; }, 'L2', 'wrapper', 'authored_desc_bor_w');
    fails((s) => { def(s, COMMON, 'authored_desc_bor').type = nullable; }, 'L12', 'discriminator', 'authored_desc_bor_w');
    fails((s) => { def(s, COMMON, 'authored_desc_bor').type = ['object']; }, 'L2', 'type', 'authored_desc_bor');
    fails((s) => { delete def(s, COMMON, 'authored_desc_bor').type; }, 'L2', 'type', 'authored_desc_bor');
    fails((s) => { def(s, COMMON, 'authored_desc_bor').type = ['string', 'null']; }, 'L2', 'type', 'authored_desc_bor');
    fails((s) => { def(s, COMMON, 'Withheld').type = nullable; }, 'L2', 'withheld', `${COMMON}#/$defs/Withheld`);
    fails((s) => { def(s, COMMON, 'Withheld').type = nullable; }, 'L12', 'discriminator', 'authored_desc_bor_w');
    fails((s) => { delete def(s, COMMON, 'Withheld').type; }, 'L2', 'withheld', `${COMMON}#/$defs/Withheld`);
    // a `_n` class is nullable by design, and may be nothing else nullable: never inside a wrapper
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_w = { oneOf: [{ $ref: '#/$defs/authored_label_r_n' }, { $ref: C_WITHHELD }] }; }, 'L2', 'wrapper', 'authored_zz_w');
    fails((s) => { s.files[QUERIES]!.$defs.u_n = { oneOf: [{ $ref: `${COMMON}#/$defs/authored_label_r_n` }, { $ref: C_WITHHELD }] }; }, 'L12', 'discriminator', 'u_n');
    fails((s) => { def(s, COMMON, 'authored_label_r_n').type = ['object', 'null', 'string']; }, 'L2', 'type', 'authored_label_r_n');
    fails((s) => { def(s, COMMON, 'authored_label_r_n').type = 'object'; def(s, COMMON, 'authored_desc_bor').type = ['null', 'object']; }, 'L2', 'type', 'authored_desc_bor');
    expect(hits(BASELINE, 'L2', 'type')).toEqual([]);
  });

  it('P3: an action list is found behind a $ref, and an actions list moved into a def is not a false finding', () => {
    const item = (extra: Json = {}): Json => ({ type: 'object', properties: { action_id: { $ref: `${COMMON}#/$defs/HostId` }, kind: { type: 'string', const: 'approve' }, ...extra }, required: ['action_id', 'kind'], additionalProperties: false });
    const list = (maxItems: number, items: Json = item()): Json => ({ type: 'array', items, maxItems });
    fails((s) => { s.files[QUERIES]!.$defs.button_list = list(9); lane(s).buttons = { $ref: '#/$defs/button_list' }; }, 'L11', 'max-items', 'lane/properties/buttons');
    fails((s) => { s.files[QUERIES]!.$defs.button_list = list(4, item({ kind: { type: 'string', maxLength: 3 } })); lane(s).buttons = { $ref: '#/$defs/button_list' }; }, 'L11', 'kind', 'lane/properties/buttons');
    fails((s) => { s.files[QUERIES]!.$defs.alias_list = { $ref: '#/$defs/button_list' }; s.files[QUERIES]!.$defs.button_list = list(9); lane(s).buttons = { $ref: '#/$defs/alias_list' }; }, 'L11', 'max-items', 'lane/properties/buttons');
    fails((s) => { s.files[QUERIES]!.$defs.button_list = list(9); lane(s).buttons = { $ref: `${QUERIES}#/$defs/button_list` }; }, 'L11', 'max-items', 'lane/properties/buttons');
    // an `actions` list moved into a def is the same list, and is judged as one
    const moved = hits(lintWith((s) => { s.files[QUERIES]!.$defs.action_list = list(4); lane(s).actions = { $ref: '#/$defs/action_list' }; }), 'L11');
    expect(moved).toEqual([]);
    fails((s) => { s.files[QUERIES]!.$defs.action_list = list(9); lane(s).actions = { $ref: '#/$defs/action_list' }; }, 'L11', 'max-items', 'lane/properties/actions');
    fails((s) => { lane(s).actions = { $ref: '#/$defs/nope' }; }, 'L11', 'max-items', 'lane/properties/actions');
    // a ref to something that is not a list of actions is no action list
    expect(hits(lintWith((s) => { lane(s).other = { $ref: '#/$defs/lane_state' }; }), 'L11')).toEqual([]);
  });

  it('P3: the enabled_op grammar bounds each segment to 40 characters and the whole to 64', () => {
    const bad = (v: string): string[] => hits(lintWith((s) => { def(s, QUERIES, 'enabled_op').enum.push(v); }), 'L3', 'token').map((f) => f.where);
    const long = `query.${'a'.repeat(500)}`;
    expect(bad(long)).toEqual([`${QUERIES}#/$defs/enabled_op`]);
    expect(bad(`query.${'a'.repeat(41)}`)).toEqual([`${QUERIES}#/$defs/enabled_op`]);
    expect(bad(`query.${'a'.repeat(40)}.${'b'.repeat(18)}`)).toEqual([`${QUERIES}#/$defs/enabled_op`]); // 65 in all
    expect(bad(`query.${'a'.repeat(40)}`)).toEqual([]);
    expect(bad(`query.${'a'.repeat(40)}.${'b'.repeat(17)}`)).toEqual([]); // 64 in all
    expect(bad(`command${'.x'.repeat(28)}`)).toEqual([]); // 63 in all
    expect(bad(`command${'.x'.repeat(29)}`)).toEqual([`${QUERIES}#/$defs/enabled_op`]); // 65 in all, each segment short
  });

  it('P3: the layers are the table, so a ref chain from a command reaches common and envelope and nothing else', () => {
    expect(REF_FILES['commands.schema.json']).toEqual(['common.schema.json', 'envelope.schema.json']);
    expect(REF_FILES['envelope.schema.json']).toEqual(['common.schema.json']);
    expect(REF_FILES['common.schema.json']).toEqual([]);
    // the real files stay inside their layers: the baseline has no cross-file finding
    expect(hits(BASELINE, 'L8', 'cross-file')).toEqual([]);
  });
});

describe('review round 4: the command roots are every def of the commands file, and dispatch names agree with their file', () => {
  const evilEnvelope = (s: Mut): void => {
    s.files[ENVELOPE]!.$defs.evil_env = { type: 'object', properties: { who: { $ref: `${COMMON}#/$defs/Authored` } }, required: ['who'], additionalProperties: false };
    s.files[COMMANDS]!.$defs.zz = { type: 'object', properties: { e: { $ref: `${ENVELOPE}#/$defs/evil_env` } }, required: ['e'], additionalProperties: false };
  };
  const reached = `${ENVELOPE}#/$defs/evil_env/properties/who`;

  it('a commands def dispatched under another prefix, or not dispatched at all, still reaches nothing Authored', () => {
    fails((s) => { evilEnvelope(s); s.index.dispatch.requests['cmdx.zz'] = `${COMMANDS}#/$defs/zz`; }, 'L6', 'authored', reached);
    fails((s) => { evilEnvelope(s); }, 'L6', 'authored', reached);
    fails((s) => { evilEnvelope(s); s.index.dispatch.responses['query.zz'] = `${COMMANDS}#/$defs/zz`; }, 'L6', 'authored', reached);
    // a source reached the same way is a command property named source
    fails((s) => { evilEnvelope(s); }, 'L6', 'name', `${COMMON}#/$defs/Authored/properties/source`);
    // the same envelope def reached by no command def is not a command's
    expect(hits(lintWith((s) => { s.files[ENVELOPE]!.$defs.evil_env = { type: 'object', properties: { who: { $ref: `${COMMON}#/$defs/Authored` } }, required: ['who'], additionalProperties: false }; }), 'L6')).toEqual([]);
  });

  it('a command request or response dispatched from outside the commands file is a command all the same', () => {
    const outside = (section: 'requests' | 'responses') => (s: Mut): void => {
      s.files[QUERIES]!.$defs.zz_frame = { type: 'object', properties: { x: { $ref: `${COMMON}#/$defs/Authored` } }, required: ['x'], additionalProperties: false };
      s.index.dispatch[section]['command.zz'] = `${QUERIES}#/$defs/zz_frame`;
    };
    fails(outside('responses'), 'L6', 'authored', `${QUERIES}#/$defs/zz_frame/properties/x`);
    fails(outside('requests'), 'L6', 'authored', `${QUERIES}#/$defs/zz_frame/properties/x`);
    // and the same frame under a query key is a read-side frame, free to use Authored
    expect(hits(lintWith((s) => { outside('responses')(s); delete s.index.dispatch.responses['command.zz']; s.index.dispatch.responses['query.zz'] = `${QUERIES}#/$defs/zz_frame`; }), 'L6')).toEqual([]);
  });

  it('a dispatch key names a def of the file its prefix belongs to: command in commands, query in queries, events in events', () => {
    const bad = (section: string, key: string, ref: unknown) => (s: Mut): void => { s.index.dispatch[section][key] = ref; };
    fails(bad('requests', 'command.zz', `${QUERIES}#/$defs/lane`), 'L6', 'dispatch-prefix', 'dispatch/requests/command.zz');
    fails(bad('responses', 'command.zz', `${QUERIES}#/$defs/lane`), 'L6', 'dispatch-prefix', 'dispatch/responses/command.zz');
    fails(bad('requests', 'query.zz', `${COMMANDS}#/$defs/replayed_flag`), 'L6', 'dispatch-prefix', 'dispatch/requests/query.zz');
    fails(bad('responses', 'query.zz', `${COMMANDS}#/$defs/replayed_flag`), 'L6', 'dispatch-prefix', 'dispatch/responses/query.zz');
    fails(bad('requests', 'events.zz', `${QUERIES}#/$defs/lane`), 'L6', 'dispatch-prefix', 'dispatch/requests/events.zz');
    fails(bad('requests', 'cmdx.zz', `${COMMANDS}#/$defs/replayed_flag`), 'L6', 'dispatch-prefix', 'dispatch/requests/cmdx.zz');
    fails(bad('responses', 'zz', `${COMMANDS}#/$defs/replayed_flag`), 'L6', 'dispatch-prefix', 'dispatch/responses/zz');
    fails(bad('requests', 'command.zz', 7), 'L6', 'dispatch-prefix', 'dispatch/requests/command.zz');
    // an unknown prefix and a known prefix with the wrong file are told apart
    const messages = (key: string, ref: string): string => hits(lintWith(bad('requests', key, ref)), 'L6', 'dispatch-prefix').map((f) => f.message).join('|');
    expect(messages('cmdx.zz', `${COMMANDS}#/$defs/replayed_flag`)).toContain('no registered prefix');
    expect(messages('command.zz', `${QUERIES}#/$defs/lane`)).toContain(`must name a def of ${COMMANDS}`);
    // a ref that is not a string is no ref, even one that reads like it
    fails(bad('requests', 'command.zz', [`${COMMANDS}#/$defs/replayed_flag`]), 'L6', 'dispatch-prefix', 'dispatch/requests/command.zz');
    fails(bad('requests', 'constructor.zz', `${COMMANDS}#/$defs/replayed_flag`), 'L6', 'dispatch-prefix', 'dispatch/requests/constructor.zz');
    fails(bad('requests', 'toString', `${COMMANDS}#/$defs/replayed_flag`), 'L6', 'dispatch-prefix', 'dispatch/requests/toString');
    fails(bad('requests', 'command.zz', '#/$defs/replayed_flag'), 'L6', 'dispatch-prefix', 'dispatch/requests/command.zz');
    fails(bad('events', 'zz', `${QUERIES}#/$defs/lane`), 'L6', 'dispatch-prefix', 'dispatch/events/zz');
    fails(bad('events', 'zz', 7), 'L6', 'dispatch-prefix', 'dispatch/events/zz');
    // the real naming passes, and a new key under a known prefix in its own file does too
    expect(hits(BASELINE, 'L6', 'dispatch-prefix')).toEqual([]);
    expect(hits(lintWith(bad('requests', 'query.zz', `${QUERIES}#/$defs/lane`)), 'L6', 'dispatch-prefix')).toEqual([]);
    expect(hits(lintWith(bad('events', 'zz.new', 'events.schema.json#/$defs/ev_stream_open')), 'L6', 'dispatch-prefix')).toEqual([]);
    // a dispatch section that is missing is the missing section's own finding (L9), not a crash here
    expect(hits(lintWith((s) => { delete s.index.dispatch.events; delete s.index.dispatch.requests; }), 'L6', 'dispatch-prefix')).toEqual([]);
  });
});

describe('review round 3: a nullable Authored only as an action label, and an exact Withheld placeholder', () => {
  const N = `${COMMON}#/$defs/authored_label_r_n`;
  it('P3: a _n class is used only as the label of an action, the object that has an action_id', () => {
    const nullable = (s: Mut, prop: string, host = 'inbox_get_decision'): void => { def(s, QUERIES, host).properties[prop] = { $ref: N }; };
    fails((s) => nullable(s, 'title'), 'L2', 'nullable-position', 'inbox_get_decision/properties/title');
    fails((s) => nullable(s, 'label'), 'L2', 'nullable-position', 'inbox_get_decision/properties/label');
    fails((s) => { def(s, QUERIES, 'lane').properties.rows = { type: 'array', items: { $ref: N }, maxItems: 2 }; }, 'L2', 'nullable-position', 'lane/properties/rows/items');
    fails((s) => { def(s, QUERIES, 'action').oneOf[0].properties.caption = { $ref: N }; }, 'L2', 'nullable-position', 'action/oneOf/0/properties/caption');
    fails((s) => { def(s, QUERIES, 'lane').properties.label = { $ref: `${COMMON}#/$defs/authored_label_bors_n` }; }, 'L2', 'nullable-position', 'lane/properties/label');
    // an alias of the class is the class
    fails((s) => { s.files[QUERIES]!.$defs.alias_n = { $ref: N }; def(s, QUERIES, 'lane').properties.title = { $ref: '#/$defs/alias_n' }; }, 'L2', 'nullable-position', 'lane/properties/title');
    // a nullable class that is itself broken is refused in the wrong position too (by name, not only once it passes L2)
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_n = { type: ['object', 'null'], properties: { text: { type: 'string', maxLength: 5 } }, required: ['text'], additionalProperties: false }; def(s, QUERIES, 'lane').properties.title = { $ref: `${COMMON}#/$defs/authored_zz_n` }; }, 'L2', 'nullable-position', 'lane/properties/title');
    // the real use, and the same use on another action object, are accepted
    expect(hits(BASELINE, 'L2', 'nullable-position')).toEqual([]);
    // an action item is the item of an action list that requires its action_id
    const listWith = (required: string[]) => (s: Mut): void => {
      def(s, QUERIES, 'lane').properties.choices = {
        type: 'array', maxItems: 4,
        items: { type: 'object', properties: { action_id: { $ref: `${COMMON}#/$defs/HostId` }, kind: { type: 'string', const: 'approve' }, label: { $ref: N } }, required, additionalProperties: false }
      };
    };
    expect(hits(lintWith(listWith(['action_id', 'kind'])), 'L2', 'nullable-position')).toEqual([]);
    // the action_id is optional: the label could belong to an item nobody can act on
    fails(listWith(['kind']), 'L2', 'nullable-position', 'lane/properties/choices/items/properties/label');
    fails((s) => { def(s, QUERIES, 'action').oneOf[0].required = def(s, QUERIES, 'action').oneOf[0].required.filter((r: string) => r !== 'action_id'); }, 'L2', 'nullable-position', 'action/oneOf/0/properties/label');
    // an object that requires an action_id and is no item of an action list (a single action, as a Tier A card might hold)
    fails((s) => {
      s.files[QUERIES]!.$defs.single_action = { type: 'object', properties: { action_id: { $ref: `${COMMON}#/$defs/HostId` }, label: { $ref: N } }, required: ['action_id', 'label'], additionalProperties: false };
      def(s, QUERIES, 'lane').properties.act = { $ref: '#/$defs/single_action' };
    }, 'L2', 'nullable-position', 'single_action/properties/label');
    // and the list may be behind a $ref, as long as it is a list
    expect(hits(lintWith((s) => {
      s.files[QUERIES]!.$defs.item_list = { type: 'array', maxItems: 4, items: { type: 'object', properties: { action_id: { $ref: `${COMMON}#/$defs/HostId` }, kind: { type: 'string', const: 'approve' }, label: { $ref: N } }, required: ['action_id', 'kind'], additionalProperties: false } };
      def(s, QUERIES, 'lane').properties.buttons = { $ref: '#/$defs/item_list' };
    }), 'L2', 'nullable-position')).toEqual([]);
  });

  it('P3: the Withheld placeholder is exactly {type: "string", const: "WITHHELD"}', () => {
    for (const placeholder of [
      { const: 'WITHHELD' }, { type: ['string', 'null'], const: 'WITHHELD' }, { type: 'string', const: 'WITHHELD', minLength: 1 }, { type: 'string', const: 'WITHHELD', $comment: 'x' },
      { type: 'string', enum: ['WITHHELD'] }, { type: 'object', const: 'WITHHELD' }, { type: 'string' }
    ]) {
      const mutate = (s: Mut): void => { def(s, COMMON, 'Withheld').properties.placeholder = placeholder; };
      fails(mutate, 'L2', 'withheld', `${COMMON}#/$defs/Withheld`);
      expect(hits(lintWith(mutate), 'L12', 'discriminator').map((f) => f.where), JSON.stringify(placeholder)).toEqual(expect.arrayContaining(WRAPPER_WHERE));
    }
  });
});

describe('review: size caps, Authored ceilings, classes, formats, the error frame, every def and the file list', () => {
  const PINS: [string, number][] = [
    ['request_bytes', 20480], ['response_bytes', 262144], ['event_bytes', 65536], ['cursor_bytes', 512], ['bound_view_bytes', 131072], ['max_depth', 16], ['safe_integer_max', 9007199254740991]
  ];
  /** One real class of each kind, for the ceilings of 1.1. */
  const KIND_CLASS: [string, string][] = [
    ['authored', 'Authored'], ['desc', 'authored_desc_bor'], ['detail', 'authored_detail_bo'], ['entry', 'authored_entry_o'], ['evidence', 'authored_evidence_r'],
    ['label', 'authored_label_r_n'], ['name', 'authored_name_o'], ['page', 'authored_page_s'], ['summary', 'authored_summary_r_md'], ['task_brief', 'authored_task_brief_or_md'],
    ['task_title', 'authored_task_title_or'], ['title', 'authored_title_r']
  ];
  const text = (s: Mut, name: string): Json => def(s, COMMON, name).properties.text;

  it('S-P2-1: each of the seven limits is pinned at the design figure: raising one is a finding, lowering one is a tightening', () => {
    expect([...LIMIT_PINS]).toEqual(PINS);
    for (const [key, pin] of PINS) {
      // the largest safe integer cannot be raised and stay a safe integer: raising it is no integer at all
      if (key === 'safe_integer_max') for (const raised of [pin * 2, pin + 1]) fails((s) => { s.index.limits[key] = raised; }, 'L9', 'limits', 'index.json#/limits');
      else for (const raised of [pin * 2, pin + 1]) fails((s) => { s.index.limits[key] = raised; }, 'L9', 'cap-raised', `index.json#/limits/${key}`);
      for (const kept of [pin, pin - 1, 1]) expect(hits(lintWith((s) => { s.index.limits[key] = kept; }), 'L9', 'cap-raised'), `${key} ${kept}`).toEqual([]);
    }
    // the review's scenario: three caps doubled and the text bounds of every Authored class doubled with them
    const loosened = lintWith((s) => {
      for (const key of ['response_bytes', 'event_bytes', 'bound_view_bytes']) s.index.limits[key] *= 2;
      for (const [name, d] of Object.entries(s.files[COMMON]!.$defs) as [string, Json][])
        if ((name === 'Authored' || name.startsWith('authored_')) && d.properties) { d.properties.text.maxLength *= 2; d.properties.text['x-oc-max-bytes'] *= 2; }
    });
    expect(hits(loosened, 'L9', 'cap-raised')).toHaveLength(3);
    expect(hits(loosened, 'L2', 'ceiling')).not.toHaveLength(0);
    expect(hits(BASELINE, 'L9', 'cap-raised')).toEqual([]);
  });

  it('round 5: the limits are a closed set of seven: an extra key and a missing key are findings, and so is one that is not an integer', () => {
    for (const key of ['cursor_bytes', 'max_depth', 'safe_integer_max']) {
      fails((s) => { delete s.index.limits[key]; }, 'L9', 'limits', 'index.json#/limits');
      fails((s) => { s.index.limits[key] = '512'; }, 'L9', 'limits', 'index.json#/limits');
      fails((s) => { s.index.limits[key] = 1.5; }, 'L9', 'limits', 'index.json#/limits');
    }
    for (const extra of ['page_bytes', 'max_items', 'REQUEST_BYTES', 'request_bytes ']) fails((s) => { s.index.limits[extra] = 1; }, 'L9', 'limits-key', `index.json#/limits/${extra}`);
    expect(hits(BASELINE, 'L9', 'limits-key')).toEqual([]);
    expect(hits(lintWith((s) => { delete s.index.limits; }), 'L9', 'limits')).not.toHaveLength(0);
  });

  it('S-P2-1: an Authored text above the design ceiling of its kind (1.1) is a finding, below it is a tightening', () => {
    expect(new Set(KIND_CLASS.map(([k]) => k))).toEqual(new Set(AUTHORED_CEILINGS.keys()));
    for (const [kind, name] of KIND_CLASS) {
      const [length, bytes] = AUTHORED_CEILINGS.get(kind)!;
      fails((s) => { text(s, name).maxLength = length + 1; text(s, name)['x-oc-max-bytes'] = bytes + 1; }, 'L2', 'ceiling', `#/$defs/${name}`);
      fails((s) => { text(s, name)['x-oc-max-bytes'] = bytes + 1; }, 'L2', 'ceiling', `#/$defs/${name}`);
      fails((s) => { text(s, name).maxLength = length + 1; text(s, name)['x-oc-max-bytes'] = Math.max(bytes, length + 1); }, 'L2', 'ceiling', `#/$defs/${name}`);
      expect(hits(lintWith((s) => { text(s, name).maxLength = 10; text(s, name)['x-oc-max-bytes'] = 40; }), 'L2', 'ceiling'), name).toEqual([]);
    }
    // a kind the design has no row for
    fails((s) => { s.files[COMMON]!.$defs.authored_zz_o = structuredClone(def(s, COMMON, 'authored_name_o')); }, 'L2', 'kind', 'authored_zz_o');
  });

  it('S-P3-1: an L4 exception names the def it expects, so a retyped position is a finding of its own', () => {
    const name = (ref: Json) => (s: Mut): void => { def(s, QUERIES, 'grant').properties.name = ref; };
    for (const ref of [`${COMMON}#/$defs/start_task_title`, `${COMMON}#/$defs/Addr`, `${COMMON}#/$defs/HostUrl`, `${COMMON}#/$defs/HostNum`, `${COMMON}#/$defs/inbox_resolve_note`])
      fails(name({ $ref: ref }), 'L4', 'free-text', 'grant/properties/name');
    fails(name({ type: 'string', maxLength: 5 }), 'L4', 'free-text', 'grant/properties/name');
    fails(name({ $ref: '#/$defs/nope' }), 'L4', 'free-text', 'grant/properties/name');
    fails((s) => { def(s, COMMANDS, 'inbox_resolve_params').properties.note = { $ref: `${COMMON}#/$defs/Addr` }; }, 'L4', 'free-text', 'inbox_resolve_params/properties/note');
    fails((s) => { def(s, COMMANDS, 'inbox_resolve_params').properties.note = { $ref: `${COMMON}#/$defs/start_task_brief` }; }, 'L4', 'free-text', 'inbox_resolve_params/properties/note');
    // the def the exception expects, however many aliases lead to it, is still excepted
    expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.alias_id = { $ref: `${COMMON}#/$defs/HostId` }; name({ $ref: '#/$defs/alias_id' })(s); }), 'L4', 'free-text')).toEqual([]);
    expect(hits(lintWith(name({ $ref: `${COMMON}#/$defs/HostId` })), 'L4', 'free-text')).toEqual([]);
    // the exception that expected another def no longer matches
    const stale = hits(lintWith(name({ $ref: `${COMMON}#/$defs/Addr` })), 'exception');
    expect(stale.map((f) => f.where)).toEqual([`${QUERIES}#/$defs/grant/properties/name`]);
  });

  it('S-P3-2: an Authored is named for its kind and its sources, with the sources of its name and no others', () => {
    const letters = (name: string, sources: unknown[]) => (s: Mut): void => { def(s, COMMON, name).properties.source.enum = sources; };
    // a widening is refused, a narrowing is a subset in the order of the name
    fails(letters('authored_title_r', ['builtin', 'operator', 'orchestrator', 'sandbox']), 'L2', 'source', 'authored_title_r');
    fails(letters('authored_title_r', ['orchestrator', 'sandbox']), 'L2', 'source', 'authored_title_r');
    fails(letters('authored_title_r', ['sandbox']), 'L2', 'source', 'authored_title_r');
    fails(letters('authored_title_ors', ['operator', 'orchestrator', 'sandbox', 'builtin']), 'L2', 'source', 'authored_title_ors');
    fails(letters('authored_title_bors', ['sandbox', 'orchestrator', 'operator', 'builtin']), 'L2', 'source', 'authored_title_bors');
    fails(letters('authored_title_bors', ['operator', 'builtin']), 'L2', 'source', 'authored_title_bors');
    fails(letters('authored_title_bors', []), 'L2', 'source', 'authored_title_bors');
    fails(letters('authored_title_bors', ['builtin', 'builtin']), 'L2', 'source', 'authored_title_bors');
    fails(letters('authored_title_r', ['orchestrator', 'orchestrator']), 'L2', 'source', 'authored_title_r');
    fails(letters('authored_title_bo', ['builtin', 'orchestrator']), 'L2', 'source', 'authored_title_bo');
    fails(letters('authored_title_bors', ['builtin', 'peer']), 'L2', 'source', 'authored_title_bors');
    fails(letters('authored_title_bors', ['builtin', 'operator', 7]), 'L2', 'source', 'authored_title_bors');
    for (const [name, narrowed] of [
      ['authored_title_bors', ['builtin', 'operator', 'orchestrator']], ['authored_title_bors', ['operator', 'sandbox']], ['authored_title_bors', ['builtin']],
      ['authored_title_bors', ['orchestrator']], ['authored_title_ors', ['operator', 'orchestrator']], ['Authored', ['builtin', 'operator', 'orchestrator']]
    ] as [string, string[]][])
      expect(hits(lintWith(letters(name, narrowed)), 'L2', 'source'), `${name} ${narrowed.join()}`).toEqual([]);
    // a widened class loses its wrapper, so the 28 positions that name it are findings too
    fails(letters('authored_title_r', ['builtin', 'operator', 'orchestrator', 'sandbox']), 'L2', 'wrapper', 'authored_title_r_w');
    // a narrowed class keeps its wrapper
    expect(hits(lintWith(letters('authored_title_bors', ['operator', 'orchestrator'])), 'L2', 'wrapper')).toEqual([]);
    for (const bad of ['authored_zz', 'authored_zz_x', 'authored__o', 'authored_title_', 'authored_', 'authored_n', 'authored_md', 'authored_title_bx', 'authored_title_o_n_md'])
      fails((s) => { s.files[COMMON]!.$defs[bad] = structuredClone(def(s, COMMON, 'authored_name_o')); }, 'L2', 'name', `#/$defs/${bad}`);
    // a nullable class and an _md class keep their sources by letter
    expect(hits(lintWith((s) => { s.files[COMMON]!.$defs.authored_label_o_n = { ...structuredClone(def(s, COMMON, 'authored_label_r_n')), }; def(s, COMMON, 'authored_label_o_n').properties.source.enum = ['operator']; }), 'L2', 'source')).toEqual([]);
  });

  it('S-P3-2: an Authored text is never nullable, the class is closed to text, source and truncated, and truncated is exactly a boolean', () => {
    fails((s) => { text(s, 'authored_desc_bor').type = ['string', 'null']; }, 'L2', 'text-type', 'authored_desc_bor');
    fails((s) => { text(s, 'authored_desc_bor').type = ['string']; }, 'L2', 'text-type', 'authored_desc_bor');
    fails((s) => { delete text(s, 'authored_desc_bor').type; }, 'L2', 'text-type', 'authored_desc_bor');
    fails((s) => { def(s, COMMON, 'authored_desc_bor').properties.extra = { type: 'boolean' }; }, 'L2', 'properties', 'authored_desc_bor');
    fails((s) => { def(s, COMMON, 'authored_desc_bor').properties.extra = { type: 'boolean' }; }, 'L2', 'wrapper', 'authored_desc_bor_w');
    fails((s) => { delete def(s, COMMON, 'authored_desc_bor').properties.truncated; }, 'L2', 'properties', 'authored_desc_bor');
    for (const truncated of [{ type: 'string' }, { type: ['boolean', 'null'] }, { type: 'boolean', const: true }, { type: 'boolean', default: false }, { type: 'integer', minimum: 0, maximum: 1 }, { $ref: '#/$defs/HostNum' }, true])
      fails((s) => { def(s, COMMON, 'authored_desc_bor').properties.truncated = truncated; }, 'L2', 'truncated', 'authored_desc_bor');
    expect(hits(BASELINE, 'L2')).toEqual([]);
  });

  it('S-P3-3: x-oc-format takes only md_inert, and only on the text of an _md Authored class', () => {
    const where = (name: string): string => `${COMMON}#/$defs/${name}/properties/text`;
    fails((s) => { text(s, 'authored_summary_r_md')['x-oc-format'] = 'html'; }, 'L2', 'format', where('authored_summary_r_md'));
    fails((s) => { text(s, 'authored_desc_bor')['x-oc-format'] = 'html'; }, 'L2', 'format', where('authored_desc_bor'));
    fails((s) => { text(s, 'authored_desc_bor')['x-oc-format'] = 'md_inert'; }, 'L2', 'format', where('authored_desc_bor'));
    fails((s) => { def(s, COMMON, 'HostId')['x-oc-format'] = 'md_inert'; }, 'L2', 'format', `${COMMON}#/$defs/HostId`);
    fails((s) => { def(s, COMMON, 'HostId')['x-oc-format'] = 'html'; }, 'L2', 'format', `${COMMON}#/$defs/HostId`);
    fails((s) => { def(s, QUERIES, 'lane').properties.lane_key['x-oc-format'] = 'md_inert'; }, 'L2', 'format', 'lane/properties/lane_key');
    for (const value of [['md_inert'], 1, null, true, {}, 'MD_INERT', ''])
      fails((s) => { text(s, 'authored_summary_r_md')['x-oc-format'] = value; }, 'L2', 'format', where('authored_summary_r_md'));
    // an _md-named def of another file is no Authored class of common
    fails((s) => { s.files[QUERIES]!.$defs.authored_zz_r_md = { type: 'object', properties: { text: { type: 'string', const: 'x', 'x-oc-format': 'md_inert' } }, required: ['text'], additionalProperties: false }; }, 'L2', 'format', `${QUERIES}#/$defs/authored_zz_r_md/properties/text`);
    // the _md class that follows the rule, and a nested object that is not the text, are what they are
    fails((s) => { def(s, COMMON, 'authored_summary_r_md').properties.truncated['x-oc-format'] = 'md_inert'; }, 'L2', 'format', 'authored_summary_r_md/properties/truncated');
    expect(hits(BASELINE, 'L2', 'format')).toEqual([]);
  });

  it('S-P3-4: dispatch.errors names the envelope error frame and nothing else', () => {
    for (const ref of [`${COMMON}#/$defs/HostId`, `${ENVELOPE}#/$defs/error`, `${ENVELOPE}#/$defs/minor`, `${QUERIES}#/$defs/lane`, '', 7, null, `${ENVELOPE}#/$defs/error_response `])
      fails((s) => { s.index.dispatch.errors = ref; }, 'L9', 'errors-frame', 'index.json#/dispatch/errors');
    fails((s) => { delete s.index.dispatch.errors; }, 'L9', 'errors-frame', 'index.json#/dispatch/errors');
    expect(hits(BASELINE, 'L9', 'errors-frame')).toEqual([]);
  });

  it('S-P3-5: a def no frame reaches has a worst case too: no type outside the six, no missing bound', () => {
    const unreached = (def_: Json) => (s: Mut): void => { s.files[QUERIES]!.$defs.zz_unreached = def_; };
    for (const bad of [
      { type: 'number' }, { type: 'foo' }, { type: ['integer', 'number'], minimum: 0, maximum: 1 }, {}, { type: 'string' },
      { type: 'integer', minimum: 0 }, { type: 'integer', maximum: 5 }, { type: 'array', items: { type: 'boolean' } }, { type: 'array', maxItems: 3 },
      { type: 'object', properties: { x: { type: 'string' } }, required: [], additionalProperties: false },
      { type: 'object', properties: { x: { type: 'array', items: { type: 'integer', minimum: 0 }, maxItems: 2 } }, required: [], additionalProperties: false },
      { oneOf: [{ type: 'boolean' }, { type: 'number' }] }, { $ref: '#/$defs/zz_missing' }
    ])
      fails(unreached(bad), 'L9', 'unbounded', `${QUERIES}#/$defs/zz_unreached`);
    // bounded defs are not findings, reached or not
    for (const ok of [{ type: 'boolean' }, { type: 'null' }, { type: 'string', maxLength: 5 }, { type: 'integer', minimum: 0, maximum: 9 }, { type: 'array', items: { type: 'boolean' }, maxItems: 2 }, { type: 'string', enum: ['a'], 'x-oc-authority': false }])
      expect(hits(lintWith(unreached(ok)), 'L9', 'unbounded'), JSON.stringify(ok)).toEqual([]);
    expect(hits(BASELINE, 'L9', 'unbounded')).toEqual([]);
  });

  it('notes: a def named like an Object.prototype member is no def, so the ref dangles', () => {
    for (const name of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'])
      fails((s) => { def(s, QUERIES, 'lane').properties.x = { $ref: `#/$defs/${name}` }; }, 'L8', 'dangling', 'lane/properties/x');
    fails((s) => { def(s, QUERIES, 'lane').properties.x = { $ref: `${COMMON}#/$defs/__proto__` }; }, 'L8', 'dangling', 'lane/properties/x');
  });

  it('notes: the schema files are a closed list, so a new clean file or a missing one is a finding', () => {
    expect(new Set(SCHEMA_FILES)).toEqual(new Set(Object.keys(REAL.files)));
    const clean = (name: string): Json => ({ $schema: 'https://json-schema.org/draft/2020-12/schema', $id: `${SCHEMA_BASE}${name}`, $defs: { a: { type: 'boolean' } } });
    fails((s) => { s.files['extra.schema.json'] = clean('extra.schema.json'); }, 'S1', 'file', 'extra.schema.json');
    fails((s) => { s.files['queries2.schema.json'] = clean('queries2.schema.json'); }, 'S1', 'file', 'queries2.schema.json');
    for (const name of SCHEMA_FILES) fails((s) => { delete s.files[name]; }, 'S1', 'missing-file', name);
    expect(hits(BASELINE, 'S1', 'file')).toEqual([]);
    expect(hits(BASELINE, 'S1', 'missing-file')).toEqual([]);
  });

  it('S1940: a request that has no number leaves no room, and neither does one with no cap', () => {
    const start = (s: Mut): Json => def(s, COMMANDS, 'command_workflow_start_request').properties;
    // no cap and no bound is Infinity minus Infinity, which is not a number and is no margin
    fails((s) => { delete s.index.limits.request_bytes; start(s).minor = { type: 'integer', minimum: 0 }; }, 'L9', 'start-margin', 'request command.workflow.start');
    // a missing cap alone leaves room (it is its own finding), an unbounded request under a cap does not
    expect(hits(lintWith((s) => { delete s.index.limits.request_bytes; }), 'L9', 'start-margin')).toEqual([]);
    fails((s) => { start(s).minor = { type: 'integer', minimum: 0 }; }, 'L9', 'start-margin', 'request command.workflow.start');
  });

  it('notes: keys and pointers are ordered by UTF-16 code unit, never by the locale', () => {
    expect(['b', 'a', 'b', 'B', 'é', 'e', 'Z'].sort(byCodeUnit)).toEqual(['B', 'Z', 'a', 'b', 'b', 'e', 'é']);
    expect([byCodeUnit('a', 'b'), byCodeUnit('b', 'a'), byCodeUnit('a', 'a'), byCodeUnit('Z', 'a'), byCodeUnit('a', 'ab')]).toEqual([-1, 1, 0, -1, -1]);
    expect(byCodeUnit('a', 'B')).toBe(1); // a code unit order puts B (66) before a (97); a locale order would not
  });

  it('notes: a scheme counts when its run of scheme characters holds a letter, wherever the :// is', () => {
    const url = (text: string): Finding[] => hits(lintWith((s) => { def(s, QUERIES, 'grant').$comment = text; }), 'S1', 'url');
    for (const bad of ['x://y', '1a://y', 'see s3://bucket', '+a://y', '.x://y', 'a.b+c-d://y', '1.2://a ftp://b', ':// :// ab://', 'HTTP://x'])
      expect(url(bad), bad).not.toHaveLength(0);
    for (const ok of ['1://y', '1.2://y', '+.-://y', '://y', ' :// ', 'a:/b', 'a:', 'plain text', '/ // :/']) expect(url(ok), ok).toEqual([]);
  });
});

describe('review: exact types, the portable subset, the digest and the display rule', () => {
  const lane = (s: Mut): Json => def(s, QUERIES, 'lane').properties;
  const authoredItems = { $ref: `${COMMON}#/$defs/Authored` };
  const SURFACE = 'surface.schema.json';

  it('P2-1: a union type does not stand for the single type a position means: a free-text list is exactly an array', () => {
    for (const type of [['array', 'string'], ['array', 'null'], ['array', 'boolean'], ['array', 'object'], ['array', 'integer'], ['null', 'array']])
      for (const prop of ['title', 'label', 'body', 'summary'])
        fails((s) => { lane(s)[prop] = { type, items: authoredItems, maxItems: 2 }; }, 'L4', 'free-text', `lane/properties/${prop}`);
    expect(hits(lintWith((s) => { lane(s).title = { type: 'array', items: authoredItems, maxItems: 2 }; }), 'L4')).toEqual([]);
  });

  it('P2-1: the Authored text is exactly a string, the class exactly text, source and truncated, and truncated exactly a boolean', () => {
    for (const type of [['string', 'null'], ['string', 'boolean'], ['string', 'object'], ['string', 'array'], ['null', 'string']])
      fails((s) => { def(s, COMMON, 'Authored').properties.text.type = type; }, 'L2', 'text-type', `${COMMON}#/$defs/Authored`);
    fails((s) => { def(s, COMMON, 'Authored').properties.truncated = { type: 'integer', minimum: 0, maximum: 1 }; }, 'L2', 'truncated', `${COMMON}#/$defs/Authored`);
    fails((s) => { def(s, COMMON, 'Authored').properties.extra = { type: 'boolean' }; }, 'L2', 'properties', `${COMMON}#/$defs/Authored`);
    fails((s) => { def(s, COMMON, 'authored_desc_bor').properties.extra = { type: 'boolean' }; }, 'L2', 'wrapper', 'authored_desc_bor_w');
  });

  it('P2-1: the Withheld is exactly placeholder and reason_code, and reason_code is a HostCode string enum', () => {
    const withheld = (s: Mut): Json => def(s, COMMON, 'Withheld');
    const broken: [string, (s: Mut) => void][] = [
      ['an integer', (s) => { withheld(s).properties.reason_code = { type: 'integer', minimum: 0, maximum: 9 }; }],
      ['a bare string', (s) => { withheld(s).properties.reason_code = { type: 'string', maxLength: 5 }; }],
      ['an empty enum', (s) => { withheld(s).properties.reason_code = { type: 'string', enum: [], 'x-oc-authority': true }; }],
      ['a nullable enum', (s) => { def(s, COMMON, 'withheld_reason').type = ['string', 'null']; }],
      ['an enum of integers', (s) => { def(s, COMMON, 'withheld_reason').type = 'integer'; }],
      ['a dangling ref', (s) => { withheld(s).properties.reason_code = { $ref: '#/$defs/nope' }; }],
      ['an extra property', (s) => { withheld(s).properties.extra = { type: 'boolean' }; }],
      ['no reason_code', (s) => { delete withheld(s).properties.reason_code; }],
      ['no properties', (s) => { delete withheld(s).properties; }]
    ];
    for (const [label, mutate] of broken) {
      fails(mutate, 'L2', 'withheld', `${COMMON}#/$defs/Withheld`);
      expect(hits(lintWith(mutate), 'L12', 'discriminator').map((f) => f.where), label).toEqual(expect.arrayContaining(WRAPPER_WHERE));
    }
  });

  it('P2-1: an object schema is exactly an object, and only a _n class of common is also null', () => {
    for (const type of [['object', 'string'], ['object', 'null'], ['object', 'array'], ['null', 'object', 'string'], 'array', ['object']])
      fails((s) => { def(s, QUERIES, 'lane').type = type; }, 'L5', 'type', `${QUERIES}#/$defs/lane`);
    fails((s) => { def(s, COMMON, 'authored_desc_bor').type = ['object', 'null']; }, 'L5', 'type', 'authored_desc_bor');
    fails((s) => { def(s, COMMON, 'authored_label_r_n').type = ['object', 'string']; }, 'L5', 'type', 'authored_label_r_n');
    expect(hits(BASELINE, 'L5', 'type')).toEqual([]);
  });

  it('P2-1: an action list is exactly an array', () => {
    for (const type of [['array', 'null'], ['array', 'boolean'], ['array', 'string'], 'object'])
      fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.type = type; }, 'L11', 'max-items', 'inbox_get_decision/properties/actions');
    fails((s) => { def(s, QUERIES, 'inbox_get_decision').properties.actions.maxItems = -1; }, 'L11', 'max-items', 'inbox_get_decision/properties/actions');
  });

  it('P2-2: every type is a type, or a non-empty list of distinct ones; number stays the float type of L8', () => {
    const typed = (type: unknown) => (s: Mut): void => { s.files[QUERIES]!.$defs.zz_type = { type, maxLength: 4 }; };
    for (const bad of ['bogus', '', 'String', 'strin', 5, null, true, [], ['string', 'string'], ['string', 7], ['string', 'bogus'], [['string']], {}])
      fails(typed(bad), 'S1', 'type', `${QUERIES}#/$defs/zz_type`);
    for (const ok of ['string', ['string'], ['string', 'null'], ['null', 'string']]) expect(hits(lintWith(typed(ok)), 'S1', 'type'), JSON.stringify(ok)).toEqual([]);
    fails((s) => { s.files[QUERIES]!.$defs.zz_type = { type: 'number' }; }, 'L8', 'float-type', 'zz_type');
    expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.zz_type = { type: 'number' }; }), 'S1', 'type')).toEqual([]);
    fails((s) => { lane(s).x = { type: 'bogus' }; }, 'S1', 'type', 'lane/properties/x');
  });

  it('P2-2: nothing but a comment, a title, a description or an annotation stands beside oneOf', () => {
    const union = (extra: Json) => (s: Mut): void => { s.files[QUERIES]!.$defs.zz_union = { oneOf: [{ $ref: `${COMMON}#/$defs/Authored` }, { $ref: `${COMMON}#/$defs/Withheld` }], ...extra }; };
    for (const extra of [
      { maxLength: 5 }, { type: 'object' }, { type: 'object', properties: { x: { type: 'boolean' } }, required: [], additionalProperties: false }, { required: ['x'] },
      { enum: ['a'] }, { const: 'a' }, { pattern: '^[a-z]{1,4}$' }, { items: { type: 'boolean' } }, { additionalProperties: true }, { minimum: 0 }
    ])
      fails(union(extra), 'S1', 'oneOf-sibling', `${QUERIES}#/$defs/zz_union`);
    for (const extra of [{ $comment: 'c' }, { title: 't' }, { description: 'd' }, { 'x-oc-deprecated': { since_minor: 1, removal: 2 } }])
      expect(hits(lintWith(union(extra)), 'S1', 'oneOf-sibling'), JSON.stringify(extra)).toEqual([]);
    // an inline Authored | Withheld union with a bound beside it is no longer the exempt shape's neighbour
    fails((s) => { def(s, COMMON, 'authored_desc_bor_w').maxLength = 5; }, 'S1', 'oneOf-sibling', 'authored_desc_bor_w');
  });

  it('P2-2: pattern, minLength and maxLength need type "string" exactly', () => {
    const node = (extra: Json) => (s: Mut): void => { s.files[QUERIES]!.$defs.zz_str = extra; };
    for (const bad of [
      { pattern: '^[a-z]{1,4}$', maxLength: 4, minLength: 1 }, { type: ['object', 'string'], pattern: '^[a-z]{1,4}$', maxLength: 4, minLength: 1 },
      { type: ['string', 'null'], maxLength: 4 }, { type: 'integer', maxLength: 3, minimum: 0, maximum: 1 }, { type: ['string'], minLength: 1, maxLength: 4 },
      { type: 'array', items: { type: 'boolean' }, maxItems: 1, maxLength: 3 }, { $ref: '#/$defs/lane_state', maxLength: 3 },
      { type: 'integer', minimum: 0, maximum: 1, maxLength: 3 }, { type: 'integer', minimum: 0, maximum: 1, minLength: 1 }, { type: 'integer', minimum: 0, maximum: 1, pattern: '^[a-z]{1,4}$' }
    ])
      fails(node(bad), 'S1', 'string-type', `${QUERIES}#/$defs/zz_str`);
    expect(hits(lintWith(node({ type: 'string', pattern: '^[a-z]{1,4}$', minLength: 1, maxLength: 4 })), 'S1', 'string-type')).toEqual([]);
    expect(hits(lintWith(node({ type: 'string', minLength: 1, maxLength: 4 })), 'S1', 'string-type')).toEqual([]);
  });

  it('P2-2: the scheme scan is linear: 100,000 characters take well under 50 ms, whatever they are', () => {
    const adversarial = [
      'a'.repeat(100000), `${'a'.repeat(99990)}:/`, `${'1'.repeat(99990)}://`, '1://'.repeat(25000), 'a:/'.repeat(33333), `${'a1.+-'.repeat(20000)}`,
      ':// '.repeat(25000), `${'a'.repeat(50000)}:${'b'.repeat(50000)}`, `${'+.-'.repeat(33333)}://`
    ];
    for (const text of adversarial) {
      const start = performance.now();
      hasUrlScheme(text);
      expect(performance.now() - start, text.slice(0, 12)).toBeLessThan(50);
    }
    expect(hasUrlScheme(`${'1'.repeat(99990)}a://`)).toBe(true);
    expect(hasUrlScheme(`${'1'.repeat(99990)}://`)).toBe(false);
  });

  it('P2-3: a composite def of another file is expanded into its fields, so it cannot hide them behind one path', () => {
    const chip = (s: Mut): void => {
      def(s, QUERIES, 'inbox_get_advisory').properties.chip = { $ref: `${SURFACE}#/$defs/chip_workflow_default` };
      def(s, QUERIES, 'inbox_get_advisory').required.push('chip');
    };
    const shown = (paths: string[]) => (s: Mut): void => { chip(s); def(s, QUERIES, 'inbox_get_advisory')['x-oc-must-display'].push(...paths); };
    // the whole composite named as one displayed path: that path is no field of the view, and its own fields are not shown
    const found = hits(lintWith(shown(['/chip'])), 'L10');
    expect(found.map((f) => f.check).sort(byCodeUnit)).toEqual(['not-displayed', 'not-displayed', 'unknown-path']);
    expect(found.map((f) => f.message).join(' ')).toContain('/chip/chip_kind');
    expect(found.map((f) => f.message).join(' ')).toContain('/chip/target_id');
    fails(chip, 'L10', 'not-displayed', 'inbox_get_advisory');
    // a list of composites is expanded per element: the list as one displayed path is no field, and each element field is to be shown
    const chips = (s: Mut): void => {
      def(s, QUERIES, 'inbox_get_advisory').properties.chips = { type: 'array', items: { $ref: `${SURFACE}#/$defs/chip_workflow_default` }, maxItems: 2 };
      def(s, QUERIES, 'inbox_get_advisory').required.push('chips');
    };
    const listed = hits(lintWith((s) => { chips(s); def(s, QUERIES, 'inbox_get_advisory')['x-oc-must-display'].push('/chips'); }), 'L10');
    expect(listed.map((f) => f.check).sort(byCodeUnit)).toEqual(['not-displayed', 'not-displayed', 'unknown-path']);
    expect(listed.map((f) => f.message).join(' ')).toContain('/chips/*/chip_kind');
    expect(listed.map((f) => f.message).join(' ')).toContain('/chips/*/target_id');
    expect(hits(lintWith((s) => { chips(s); def(s, QUERIES, 'inbox_get_advisory')['x-oc-must-display'].push('/chips/*/chip_kind', '/chips/*/target_id'); }), 'L10')).toEqual([]);
    // and listing the fields themselves is what passes
    expect(hits(lintWith(shown(['/chip/chip_kind', '/chip/target_id'])), 'L10')).toEqual([]);
    // a class of common is still shown whole
    expect(hits(lintWith((s) => { def(s, QUERIES, 'inbox_get_advisory').properties.who = { $ref: `${COMMON}#/$defs/Authored` }; def(s, QUERIES, 'inbox_get_advisory')['x-oc-must-display'].push('/who'); }), 'L10')).toEqual([]);
  });

  it('P2-3: a digest does not cover itself, alone or with others', () => {
    const covers = (view: string, key: string, list: string[]) => (s: Mut): void => { def(s, QUERIES, view)['x-oc-digest-covers'][key] = list; };
    fails(covers('approval_workflow_run_lease', '/digest', ['/digest']), 'L10', 'digest-covers', 'approval_workflow_run_lease');
    fails(covers('approval_workflow_run_lease', '/digest', ['/revision', '/digest']), 'L10', 'digest-covers', 'approval_workflow_run_lease');
    fails(covers('inbox_get_decision', '/content_digest', ['/content_digest']), 'L10', 'digest-covers', 'inbox_get_decision');
    fails(covers('inbox_get_code_review_normal', '/review_pin_v2_sha256', ['/review_pin_v2_sha256', '/item_id']), 'L10', 'digest-covers', 'inbox_get_code_review_normal');
    // the digest key is still projected and so is its pointer, so the real lists are untouched
    expect(hits(BASELINE, 'L10', 'digest-covers')).toEqual([]);
  });

  it('P3-1: an empty schema is refused anywhere, in a def, a property, an item and a branch', () => {
    fails((s) => { s.files[QUERIES]!.$defs.zz_empty = {}; }, 'S1', 'untyped', `${QUERIES}#/$defs/zz_empty`);
    fails((s) => { lane(s).x = {}; }, 'S1', 'untyped', 'lane/properties/x');
    fails((s) => { lane(s).x = { type: 'array', items: {}, maxItems: 1 }; }, 'S1', 'untyped', 'lane/properties/x/items');
    fails((s) => { def(s, QUERIES, 'approval_view').oneOf.push({}); }, 'S1', 'untyped', 'approval_view/oneOf/2');
    fails((s) => { s.files[QUERIES]!.$defs.zz_empty = { description: 'anything goes' }; }, 'S1', 'untyped', 'zz_empty');
    for (const typed of [{ type: 'boolean' }, { $ref: '#/$defs/lane' }, { oneOf: [{ type: 'boolean' }, { type: 'null' }] }, { enum: ['a'] }, { const: 1 }])
      expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.zz_typed = typed; }), 'S1', 'untyped'), JSON.stringify(typed)).toEqual([]);
    expect(hits(BASELINE, 'S1', 'untyped')).toEqual([]);
  });

  it('P3-1: an enum with no member is refused, whatever its type', () => {
    for (const empty of [{ type: 'string', enum: [], 'x-oc-authority': true }, { type: 'integer', enum: [] }, { enum: [] }, { type: ['string', 'null'], enum: [] }])
      fails((s) => { s.files[QUERIES]!.$defs.zz_enum = empty; }, 'L3', 'empty-enum', `${QUERIES}#/$defs/zz_enum`);
    expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.zz_enum = { type: 'integer', enum: [1] }; }), 'L3', 'empty-enum')).toEqual([]);
  });

  it('P3-1: a negative bound is no bound: maxItems, maxLength and x-oc-max-bytes below zero price as unbounded', () => {
    const unreached = (node: Json) => (s: Mut): void => { s.files[QUERIES]!.$defs.zz_neg = node; };
    for (const bad of [
      { type: 'array', items: { type: 'boolean' }, maxItems: -1 }, { type: 'string', maxLength: -5 }, { type: 'string', maxLength: -1, 'x-oc-max-bytes': 5 },
      { type: 'array', items: { type: 'boolean' }, maxItems: -9007199254740991 }
    ])
      fails(unreached(bad), 'L9', 'unbounded', `${QUERIES}#/$defs/zz_neg`);
    expect(priceDef(copyWith(unreached({ type: 'array', items: { type: 'boolean' }, maxItems: -1 })), QUERIES, 'zz_neg')).toBe(Infinity);
    // a negative integer limit is still a number: its width is what it is
    expect(priceDef(copyWith(unreached({ type: 'integer', minimum: -50, maximum: 7 })), QUERIES, 'zz_neg')).toBe(3);
    // and a frame that holds one is over its cap
    fails((s) => { def(s, QUERIES, 'data_approvals_list').properties.approvals.maxItems = -1; }, 'L9', 'over-cap', 'response query.approvals.list');
  });
});

describe('round 5: positions hold their kind, common composites are expanded, annotations sit where they belong', () => {
  const lane = (s: Mut): Json => def(s, QUERIES, 'lane').properties;
  it('1: every position of a name holds that name\'s Authored kind: swapping the class widens its bound and its sources, and is refused', () => {
    // the property names of the table are the ones the schema uses today, and each is used
    const used = new Set<string>();
    for (const name of POSITION_KINDS.keys()) if (positionsOf(name).length > 0) used.add(name);
    expect(used).toEqual(new Set(POSITION_KINDS.keys()));
    // every real position of the title name retargeted to a description class (200 to 500 code points), then to a name class: one mutation each
    const everywhere = (positions: ReturnType<typeof positionsOf>, ref: string, check: string): void => {
      const found = hits(lintWith((s) => { for (const pos of positions) retarget(pos, ref)(s); }), 'L2', check).map((f) => f.where);
      for (const pos of positions) expect(found, whereOf(pos)).toContain(whereOf(pos));
    };
    const titles = positionsOf('title');
    expect(titles).not.toHaveLength(0);
    everywhere(titles, `${COMMON}#/$defs/authored_desc_bor_w`, 'position-kind');
    everywhere(titles, `${COMMON}#/$defs/authored_name_o_w`, 'position-kind');
    expect(hits(BASELINE, 'L2', 'position-kind')).toEqual([]);
    // and each other name, to a class of another kind
    for (const [name, kind] of POSITION_KINDS) {
      const other = kind === 'desc' ? 'authored_name_o_w' : 'authored_desc_bor_w';
      const positions = positionsOf(name).filter((pos) => !POSITION_EXCEPTIONS.some(([w]) => w === whereOf(pos)));
      if (positions.length > 0) everywhere(positions, `${COMMON}#/$defs/${other}`, 'position-kind');
    }
  });

  it('1: a class of the right kind (any of its source sets) is no finding, and a list of Authored is held to its kind too', () => {
    const pos = positionsOf('title')[0]!;
    for (const ok of ['authored_title_bors_w', 'authored_title_r_w', 'authored_title_bo_w', 'authored_title_bors', 'authored_title_ors'])
      expect(hits(lintWith(retarget(pos, `${COMMON}#/$defs/${ok}`)), 'L2', 'position-kind'), ok).toEqual([]);
    const choices = positionsOf('choices')[0]!;
    fails(retarget(choices, `${COMMON}#/$defs/authored_desc_bor_w`), 'L2', 'position-kind', whereOf(choices));
    expect(hits(lintWith(retarget(choices, `${COMMON}#/$defs/authored_title_bors_w`)), 'L2', 'position-kind')).toEqual([]);
  });

  it('1: a property that is not in the table may not hold an Authored at all, nor may a name the design reserves for codes', () => {
    for (const prop of ['note', 'reason', 'message', 'comment', 'caption', 'text_md', 'zz'])
      fails((s) => { lane(s)[prop] = { $ref: `${COMMON}#/$defs/authored_title_bors_w` }; }, 'L2', 'position-unlisted', `lane/properties/${prop}`);
    fails((s) => { lane(s).zz = { type: 'array', items: { $ref: `${COMMON}#/$defs/authored_title_bors_w` }, maxItems: 2 }; }, 'L2', 'position-unlisted', 'lane/properties/zz');
    expect(hits(BASELINE, 'L2', 'position-unlisted')).toEqual([]);
    expect(hits(BASELINE, 'L2', 'position-kind')).toEqual([]);
  });

  it('1: the recorded positions are the eight, each bound to the class it uses: another class there is a finding again', () => {
    for (const [where, cls] of POSITION_EXCEPTIONS) {
      const [file, rest] = where.split('#/') as [string, string];
      const path = rest.split('/');
      const pos = { file, path };
      expect(positionsOf(path.at(-1)!).some((p) => whereOf(p) === where), where).toBe(true);
      fails(retarget(pos, `${COMMON}#/$defs/authored_desc_bor_w`), 'L2', 'position-kind', where);
      // the same kind as the exception names, but another class: the exception does not cover it
      const sibling = cls.startsWith('authored_name') ? 'authored_name_bo_w' : 'authored_detail_r_w';
      if (sibling !== cls) fails(retarget(pos, `${COMMON}#/$defs/${sibling}`), 'L2', 'position-kind', where);
    }
  });

  it('2: a composite of common is expanded into its fields, in a view and in a list, and a class of common is shown whole', () => {
    const bag = (s: Mut): void => {
      s.files[COMMON]!.$defs.zz_bag = { type: 'object', properties: { a: { $ref: '#/$defs/HostId' }, b: { $ref: '#/$defs/HostId' } }, required: ['a', 'b'], additionalProperties: false };
    };
    const advisory = (s: Mut): Json => def(s, QUERIES, 'inbox_get_advisory');
    const withBag = (shown: string[]) => (s: Mut): void => {
      bag(s);
      advisory(s).properties.bag = { $ref: `${COMMON}#/$defs/zz_bag` };
      advisory(s).required.push('bag');
      advisory(s)['x-oc-must-display'].push(...shown);
    };
    // the bag as one displayed path: that is no field, and its two fields are not shown
    const found = hits(lintWith(withBag(['/bag'])), 'L10');
    expect(found.map((f) => f.check).sort(byCodeUnit)).toEqual(['not-displayed', 'not-displayed', 'unknown-path']);
    expect(found.map((f) => f.message).join(' ')).toContain('/bag/a');
    expect(found.map((f) => f.message).join(' ')).toContain('/bag/b');
    fails(withBag([]), 'L10', 'not-displayed', 'inbox_get_advisory');
    expect(hits(lintWith(withBag(['/bag/a', '/bag/b'])), 'L10')).toEqual([]);
    // a list of bags is expanded per element
    const bags = (shown: string[]) => (s: Mut): void => {
      bag(s);
      advisory(s).properties.bags = { type: 'array', items: { $ref: `${COMMON}#/$defs/zz_bag` }, maxItems: 2 };
      advisory(s).required.push('bags');
      advisory(s)['x-oc-must-display'].push(...shown);
    };
    const listed = hits(lintWith(bags(['/bags'])), 'L10');
    expect(listed.map((f) => f.message).join(' ')).toContain('/bags/*/a');
    expect(listed.map((f) => f.check).sort(byCodeUnit)).toEqual(['not-displayed', 'not-displayed', 'unknown-path']);
    expect(hits(lintWith(bags(['/bags/*/a', '/bags/*/b'])), 'L10')).toEqual([]);
    // a union of common is expanded too, and the real classes stay whole: Authored, its wrapper, Withheld and a scalar
    for (const whole of ['Authored', 'authored_desc_bor_w', 'Withheld', 'HostId', 'Addr', 'HostNum', 'authored_label_r_n'])
      expect(hits(lintWith((s) => { advisory(s).properties.zz = { $ref: `${COMMON}#/$defs/${whole}` }; advisory(s)['x-oc-must-display'].push('/zz'); }), 'L10', 'unknown-path'), whole).toEqual([]);
    expect(hits(lintWith((s) => { advisory(s).properties.zz = { type: 'array', items: { $ref: `${COMMON}#/$defs/Authored` }, maxItems: 2 }; advisory(s)['x-oc-must-display'].push('/zz'); }), 'L10', 'unknown-path')).toEqual([]);
  });

  it('7: each of the eight annotations sits only where it belongs', () => {
    const where = (v: Json): string => JSON.stringify(v).slice(0, 40);
    // x-oc-authority: on an enum
    for (const node of [{ type: 'integer', minimum: 0, maximum: 1, 'x-oc-authority': true }, { type: 'string', pattern: '^[a-z]{1,4}$', minLength: 1, maxLength: 4, 'x-oc-authority': true }, { type: 'boolean', 'x-oc-authority': false }])
      fails((s) => { s.files[QUERIES]!.$defs.zz_a = node; }, 'S1', 'annotation-placement', `${QUERIES}#/$defs/zz_a`);
    // x-oc-max-bytes: on a string
    for (const node of [{ type: 'integer', minimum: 0, maximum: 1, 'x-oc-max-bytes': 8 }, { type: 'array', items: { type: 'boolean' }, maxItems: 1, 'x-oc-max-bytes': 8 }, { type: 'object', properties: {}, required: [], additionalProperties: false, 'x-oc-max-bytes': 8 }])
      fails((s) => { s.files[QUERIES]!.$defs.zz_b = node; }, 'S1', 'annotation-placement', `${QUERIES}#/$defs/zz_b`);
    // x-oc-deprecated: on a def
    fails((s) => { lane(s).x = { type: 'boolean', 'x-oc-deprecated': { since_minor: 1, removal: 2 } }; }, 'S1', 'annotation-placement', 'lane/properties/x');
    fails((s) => { def(s, QUERIES, 'approval_view').oneOf.push({ type: 'null', 'x-oc-deprecated': { since_minor: 1, removal: 2 } }); }, 'S1', 'annotation-placement', 'approval_view/oneOf/2');
    // x-oc-topics: on a request frame: not on a response, a data def, a property, or a def that is not dispatched
    fails((s) => { def(s, QUERIES, 'res_inbox_get')['x-oc-topics'] = ['human_inbox']; }, 'S1', 'annotation-placement', 'res_inbox_get');
    fails((s) => { def(s, QUERIES, 'lane')['x-oc-topics'] = ['workflow_run']; }, 'S1', 'annotation-placement', '#/$defs/lane');
    fails((s) => { def(s, QUERIES, 'req_inbox_get').properties.params['x-oc-topics'] = ['human_inbox']; }, 'S1', 'annotation-placement', 'req_inbox_get/properties/params');
    fails((s) => { s.files[QUERIES]!.$defs.req_zz = { ...structuredClone(def(s, QUERIES, 'req_inbox_get')), }; }, 'S1', 'annotation-placement', 'req_zz');
    // x-oc-format: the text of an _md Authored (L2); the three view annotations: a bound view (L10)
    fails((s) => { def(s, COMMON, 'HostId')['x-oc-format'] = 'md_inert'; }, 'L2', 'format', `${COMMON}#/$defs/HostId`);
    for (const key of ['x-oc-must-display', 'x-oc-covered-not-shown', 'x-oc-digest-covers']) fails((s) => { def(s, QUERIES, 'lane')[key] = key === 'x-oc-digest-covers' ? {} : []; }, 'L10', 'placement', '#/$defs/lane');
    // and the placements that are right are untouched
    expect(hits(BASELINE, 'S1', 'annotation-placement')).toEqual([]);
    expect(where({ a: 1 })).toBe('{"a":1}');
    for (const ok of [
      { type: 'string', enum: ['a'], 'x-oc-authority': true }, { type: 'string', maxLength: 5, 'x-oc-max-bytes': 20 }, { type: 'string', const: 'a', 'x-oc-max-bytes': 4 },
      { type: 'string', maxLength: 5, 'x-oc-max-bytes': 20, 'x-oc-deprecated': { since_minor: 1, removal: 2 } }
    ])
      expect(hits(lintWith((s) => { s.files[QUERIES]!.$defs.zz_ok = ok; }), 'S1', 'annotation-placement'), JSON.stringify(ok)).toEqual([]);
  });
});

describe('round 6: Authored in any shape, frozen sources per position, registry-bound placement', () => {
  const lane = (s: Mut): Json => def(s, QUERIES, 'lane').properties;
  /** A new def holding one property, reached by a new query op: the shape of a position the schema might add. */
  const inNewOp = (props: Json, extra: Json = {}) => (s: Mut): void => {
    s.files[QUERIES]!.$defs.zz_data = { type: 'object', properties: props, required: Object.keys(props), additionalProperties: false };
    Object.assign(s.files[QUERIES]!.$defs, extra);
    s.files[QUERIES]!.$defs.res_zz = { ...structuredClone(def(s, QUERIES, 'res_inbox_get')) };
    s.files[QUERIES]!.$defs.res_zz.properties.data = { $ref: '#/$defs/zz_data' };
    s.index.dispatch.responses['query.zz'] = `${QUERIES}#/$defs/res_zz`;
    s.index.dispatch.requests['query.zz'] = `${QUERIES}#/$defs/req_inbox_get`;
  };
  const authored = (name: string): Json => ({ $ref: `${COMMON}#/$defs/${name}` });
  const withheld = authored('Withheld');
  const holdPath = (prop: string): string => `${QUERIES}#/$defs/zz_data/properties/${prop}`;

  it('1: an Authored behind a oneOf, a $ref to a union or nested arrays is found, and held to its name and its kind', () => {
    const cases: [string, Json, string, string][] = [
      ['status', { oneOf: [authored('authored_page_s'), withheld] }, 'L2', 'position-kind'],
      ['caption', { oneOf: [authored('authored_detail_r'), withheld] }, 'L2', 'position-unlisted'],
      ['caption', { $ref: '#/$defs/zz_u' }, 'L2', 'position-unlisted'],
      ['title', { type: 'array', items: { type: 'array', items: authored('authored_desc_bor_w'), maxItems: 2 }, maxItems: 2 }, 'L2', 'position-kind'],
      ['caption', { type: 'array', items: { type: 'array', items: authored('authored_title_r_w'), maxItems: 2 }, maxItems: 2 }, 'L2', 'position-unlisted'],
      ['caption', { type: 'array', items: { oneOf: [authored('authored_detail_r'), withheld] }, maxItems: 2 }, 'L2', 'position-unlisted'],
      ['title', { type: 'array', items: { type: 'array', items: { type: 'array', items: { type: 'array', items: authored('authored_desc_bor_w'), maxItems: 1 }, maxItems: 1 }, maxItems: 1 }, maxItems: 1 }, 'L2', 'position-kind'],
      ['title', { oneOf: [{ oneOf: [authored('authored_title_r_w'), withheld] }, authored('authored_desc_bor')] }, 'L2', 'position-kind']
    ];
    for (const [prop, node, rule, check] of cases) {
      const union = { zz_u: { oneOf: [authored('authored_detail_r'), withheld] } };
      fails(inNewOp({ [prop]: node }, union), rule as RuleId, check, holdPath(prop));
      // its sources are held too: the position is not in the frozen table
      fails(inNewOp({ [prop]: node }, union), 'L2', 'position-source-unlisted', holdPath(prop));
    }
    // however deep the lists nest (a parsed file allows 16 levels of JSON), the Authored at the bottom is still found
    const deep = (n: number): Json => (n === 0 ? authored('authored_desc_bor_w') : { type: 'array', items: deep(n - 1), maxItems: 1 });
    for (const levels of [4, 5, 6, 7]) fails(inNewOp({ title: deep(levels) }), 'L2', 'position-kind', holdPath('title'));
    // a position of the right name, kind and shape is found and is only a new position
    const ok = lintWith(inNewOp({ title: { oneOf: [authored('authored_title_r_w'), withheld] } }));
    expect(hits(ok, 'L2', 'position-kind')).toEqual([]);
    expect(hits(ok, 'L2', 'position-source-unlisted').map((f) => f.where)).toEqual([holdPath('title')]);
    // a shape with no Authored in it holds none
    expect(hits(lintWith(inNewOp({ caption: { oneOf: [{ type: 'boolean' }, withheld] } })), 'L2', 'position-unlisted')).toEqual([]);
  });

  it('1: the walk through nested lists never stops silently: at the depth limit it is a finding, and the deepest legal level is still read', () => {
    /** `levels` array defs chained by $ref, the last holding a page class: the Authored sits `levels` lists below the property. */
    const chain = (levels: number): Json => {
      const defs: Json = {};
      for (let k = 0; k < levels; k++) defs[`zz_a${k}`] = { type: 'array', items: k === levels - 1 ? authored('authored_page_s') : { $ref: `#/$defs/zz_a${k + 1}` }, maxItems: 1 };
      return defs;
    };
    const caption = { $ref: '#/$defs/zz_a0' };
    for (const levels of [17, 18, 20, 40]) {
      fails(inNewOp({ caption }, chain(levels)), 'L2', 'position-depth', holdPath('caption'));
      // one finding, at the property: not at the defs of the chain, which are no position
      expect(hits(lintWith(inNewOp({ caption }, chain(levels))), 'L2', 'position-depth').map((f) => f.where), String(levels)).toEqual([holdPath('caption')]);
      // what is below the limit is not read, so the position is not found as an Authored one either
      expect(hits(lintWith(inNewOp({ caption }, chain(levels))), 'L2', 'position-unlisted'), String(levels)).toEqual([]);
    }
    // the deepest legal level: found as an Authored position (here an unlisted name), and no depth finding
    for (const levels of [1, 8, 15, 16]) {
      fails(inNewOp({ caption }, chain(levels)), 'L2', 'position-unlisted', holdPath('caption'));
      expect(hits(lintWith(inNewOp({ caption }, chain(levels))), 'L2', 'position-depth'), String(levels)).toEqual([]);
    }
    expect(hits(BASELINE, 'L2', 'position-depth')).toEqual([]);
  });

  it('2: a position allows the sources frozen for it: moving it to a wider class, renaming a class or swapping within a kind is a finding', () => {
    expect(POSITION_SOURCES.size).toBeGreaterThan(0);
    for (const [where, letters] of POSITION_SOURCES) {
      expect(where, where).toMatch(/^[a-z]+\.schema\.json#\/\$defs\/\w+(\/(properties|oneOf|items)(\/\w+)?)*$/);
      expect(letters, where).toMatch(/^(?=.)b?o?r?s?$/);
    }
    const positions = positionsOf;
    // the review's three probes
    const advisoryTitle = positions('title').find((p) => p.holder.endsWith('inbox_get_advisory'))!;
    fails(retarget(advisoryTitle, `${COMMON}#/$defs/authored_title_bors_w`), 'L2', 'position-source', whereOf(advisoryTitle));
    const rename = (s: Mut): void => {
      const text = JSON.stringify(s.files).replace(/authored_title_r(?=_w|")/g, 'authored_title_rs');
      s.files = JSON.parse(text) as Mut['files'];
      def(s, COMMON, 'authored_title_rs').properties.source.enum = ['orchestrator', 'sandbox'];
    };
    fails(rename, 'L2', 'position-source', whereOf(advisoryTitle));
    // the name and kind are right (authored_title_rs), and the class itself is within its name: only the position says no
    expect(hits(lintWith(rename), 'L2', 'source')).toEqual([]);
    expect(hits(lintWith(rename), 'L2', 'position-kind')).toEqual([]);
    const advisoryLabels = positions('label').filter((p) => p.ref.endsWith('authored_label_r_n'));
    expect(advisoryLabels.length).toBeGreaterThan(0);
    for (const pos of advisoryLabels) fails(retarget(pos, `${COMMON}#/$defs/authored_label_bors_n`), 'L2', 'position-source', whereOf(pos));
    // a position that holds two classes holds the sources of both: the frozen sources are for the wider of them
    const advisoryOneOf = (...names: string[]) => (s: Mut): void => { def(s, QUERIES, 'inbox_get_advisory').properties.title = { oneOf: names.map((n) => authored(n)) }; };
    fails(advisoryOneOf('authored_title_r_w', 'authored_title_bors_w'), 'L2', 'position-source', whereOf(advisoryTitle));
    fails(advisoryOneOf('authored_title_bors_w', 'authored_title_r_w'), 'L2', 'position-source', whereOf(advisoryTitle));
    expect(hits(lintWith(advisoryOneOf('authored_title_r_w', 'authored_title_r')), 'L2', 'position-source')).toEqual([]);
    // a class widened under its position (its name allows it): the position stays as frozen
    fails((s) => { def(s, COMMON, 'authored_title_bo').properties.source.enum = ['builtin', 'operator']; def(s, COMMON, 'authored_title_bo').properties.source.enum.push('operator'); }, 'L2', 'source', 'authored_title_bo');
  });

  it('2: narrowing is a tightening: a narrower class or a narrower position class is no finding', () => {
    const letters = (name: string, sources: string[]) => (s: Mut): void => { def(s, COMMON, name).properties.source.enum = sources; };
    expect(hits(lintWith(letters('authored_title_bors', ['operator', 'orchestrator'])), 'L2')).toEqual([]);
    expect(hits(lintWith(letters('authored_label_bors_n', ['operator'])), 'L2')).toEqual([]);
    expect(hits(lintWith(letters('authored_title_r', ['orchestrator'])), 'L2')).toEqual([]);
    const titles = positionsOf('title');
    // a position frozen at ors may hold a class of fewer sources, and the one frozen at bors one of ors
    const ors = titles.find((p) => POSITION_SOURCES.get(whereOf(p)) === 'ors')!;
    const bors = titles.find((p) => POSITION_SOURCES.get(whereOf(p)) === 'bors')!;
    expect(hits(lintWith(retarget(ors, `${COMMON}#/$defs/authored_title_r_w`)), 'L2', 'position-source')).toEqual([]);
    expect(hits(lintWith(retarget(bors, `${COMMON}#/$defs/authored_title_ors_w`)), 'L2', 'position-source')).toEqual([]);
    fails(retarget(ors, `${COMMON}#/$defs/authored_title_bors_w`), 'L2', 'position-source', whereOf(ors));
    fails(retarget(ors, `${COMMON}#/$defs/authored_title_bo_w`), 'L2', 'position-source', whereOf(ors));
    // a class with no source enum is no valid class, and is its own finding
    fails((s) => { delete def(s, COMMON, 'authored_title_r').properties.source.enum; }, 'L2', 'source', 'authored_title_r');
    expect(hits(BASELINE, 'L2', 'position-source')).toEqual([]);
    expect(hits(BASELINE, 'L2', 'position-source-unlisted')).toEqual([]);
  });

  it('4: each annotation sits where its registry entry says, and the registry says what the design says', () => {
    expect([...ANNOTATION_WHERE.keys()]).toEqual([...ANNOTATION_NAMES]);
    for (const [key, where] of ANNOTATION_WHERE) expect(REAL.index['annotations'] && (REAL.index['annotations'] as Json)[key].where, key).toEqual([where]);
    // a registry that says something looser or different is a finding, for each of the eight
    for (const [key, where] of ANNOTATION_WHERE)
      for (const said of [['any_def'], ['string_def', 'string_enum'], [], 'any_def', ['string_enum', 'bound_view']].filter((v) => JSON.stringify(v) !== JSON.stringify([where])))
        fails((s) => { s.index.annotations[key].where = said; }, 'S1', 'registry-where', `index.json#/annotations/${key}`);
    expect(hits(BASELINE, 'S1', 'registry-where')).toEqual([]);
    // string_enum: an enum of strings (an integer enum, an enum with another type, a nullable one, and no enum at all fail)
    const enumNode = (extra: Json) => (s: Mut): void => { s.files[QUERIES]!.$defs.zz_e = extra; };
    for (const bad of [
      { type: 'integer', enum: [1, 2], 'x-oc-authority': true }, { type: ['string', 'null'], enum: ['a'], 'x-oc-authority': true }, { enum: ['a'], 'x-oc-authority': true },
      { type: 'boolean', 'x-oc-authority': true }, { type: 'string', maxLength: 3, 'x-oc-authority': true }
    ])
      fails(enumNode(bad), 'S1', 'annotation-placement', `${QUERIES}#/$defs/zz_e`);
    expect(hits(lintWith(enumNode({ type: 'string', enum: ['a_b'], 'x-oc-authority': true })), 'S1', 'annotation-placement')).toEqual([]);
    // string_def: a string and nothing else (an integer, a nullable string, an array and an object fail; HostId and Addr are string defs)
    const bytes = (extra: Json) => (s: Mut): void => { s.files[QUERIES]!.$defs.zz_b = { 'x-oc-max-bytes': 8, ...extra }; };
    for (const bad of [{ type: 'integer', minimum: 0, maximum: 1 }, { type: ['string', 'null'], maxLength: 4 }, { type: 'array', items: { type: 'boolean' }, maxItems: 1 }, { type: 'object', properties: {}, required: [], additionalProperties: false }, { $ref: '#/$defs/lane' }])
      fails(bytes(bad), 'S1', 'annotation-placement', `${QUERIES}#/$defs/zz_b`);
    expect(hits(lintWith(bytes({ type: 'string', maxLength: 4 })), 'S1', 'annotation-placement')).toEqual([]);
    for (const name of ['HostId', 'Addr', 'HostUrl']) expect(def(copy(), COMMON, name)['x-oc-max-bytes'], name).toBeDefined();
    expect(hits(BASELINE, 'S1', 'annotation-placement')).toEqual([]);
    // x-oc-format is a string def too, and L2 holds it to the text of an _md Authored
    fails((s) => { s.files[QUERIES]!.$defs.zz_f = { type: 'integer', minimum: 0, maximum: 1, 'x-oc-format': 'md_inert' }; }, 'S1', 'annotation-placement', `${QUERIES}#/$defs/zz_f`);
    fails((s) => { s.files[QUERIES]!.$defs.zz_f = { type: 'string', maxLength: 4, 'x-oc-format': 'md_inert' }; }, 'L2', 'format', `${QUERIES}#/$defs/zz_f`);
    // any_def and request_frame
    fails((s) => { lane(s).x = { type: 'boolean', 'x-oc-deprecated': { since_minor: 1, removal: 2 } }; }, 'S1', 'annotation-placement', 'lane/properties/x');
    fails((s) => { def(s, QUERIES, 'lane')['x-oc-topics'] = ['workflow_run']; }, 'S1', 'annotation-placement', '#/$defs/lane');
    // bound_view is L10's
    for (const key of ['x-oc-must-display', 'x-oc-covered-not-shown', 'x-oc-digest-covers']) fails((s) => { def(s, QUERIES, 'lane')[key] = key === 'x-oc-digest-covers' ? {} : []; }, 'L10', 'placement', '#/$defs/lane');
  });
});

describe('review P3s', () => {
  it('L6: a command reaches no Authored or Withheld class, so there is no client-chosen source and no skip for one', () => {
    const into = (prop: string, ref: string) => (s: Mut): void => { def(s, COMMANDS, 'approval_decide_params').properties[prop] = { $ref: ref }; };
    // the example of the review: a nullable Authored label on a command parameter
    fails(into('label', `${COMMON}#/$defs/authored_label_bors_n`), 'L6', 'authored', 'approval_decide_params/properties/label');
    fails(into('why', `${COMMON}#/$defs/Withheld`), 'L6', 'authored', 'approval_decide_params/properties/why');
    fails(into('who', `${COMMON}#/$defs/Authored`), 'L6', 'authored', 'approval_decide_params/properties/who');
    fails(into('what', `${COMMON}#/$defs/authored_desc_bor_w`), 'L6', 'authored', 'approval_decide_params/properties/what');
    fails((s) => { def(s, COMMANDS, 'approval_decide_params').properties.list = { type: 'array', items: { $ref: `${COMMON}#/$defs/Authored` }, maxItems: 2 }; }, 'L6', 'authored', 'approval_decide_params/properties/list/items');
    fails((s) => { def(s, COMMANDS, 'workflow_start_data').properties.shown = { $ref: `${COMMON}#/$defs/authored_title_r_w` }; }, 'L6', 'authored', 'workflow_start_data/properties/shown');
    // a def reached through another file, and an alias in between
    fails((s) => { def(s, ENVELOPE, 'session').properties.note = { $ref: `${COMMON}#/$defs/Authored` }; }, 'L6', 'authored', `${ENVELOPE}#/$defs/session/properties/note`);
    fails((s) => { s.files[COMMANDS]!.$defs.alias_a = { $ref: `${COMMON}#/$defs/Authored` }; into('who', '#/$defs/alias_a')(s); }, 'L6', 'authored', 'approval_decide_params/properties/who');
    // and the source of the Authored it reached is a command property named source, with nothing to skip it
    fails(into('who', `${COMMON}#/$defs/Authored`), 'L6', 'name', `${COMMON}#/$defs/Authored/properties/source`);
    // the other reserved names under a reached Authored fail as before
    for (const name of ['owner', 'actor', 'role', 'principal', 'channel'])
      fails((s) => { into('who', `${COMMON}#/$defs/Authored`)(s); def(s, COMMON, 'Authored').properties[name] = { type: 'boolean' }; }, 'L6', 'name', `Authored/properties/${name}`);
    // a `source` anywhere else under a command fails as before
    fails((s) => { def(s, COMMANDS, 'workflow_start_data').properties.source = { $ref: `${COMMON}#/$defs/HostId` }; }, 'L6', 'name', 'workflow_start_data/properties/source');
    // the read side may use Authored freely, and so may a def no command reaches
    expect(hits(lintWith((s) => { def(s, QUERIES, 'lane').properties.title = { $ref: `${COMMON}#/$defs/Authored` }; }), 'L6')).toEqual([]);
    expect(hits(BASELINE, 'L6')).toEqual([]);
  });

  it('L11 applies to any array whose items carry an action_id, whatever it is called', () => {
    const items = (extra: Json): Json => ({ type: 'array', items: { type: 'object', properties: { action_id: { $ref: `${COMMON}#/$defs/HostId` }, ...extra }, required: ['action_id', ...Object.keys(extra)], additionalProperties: false }, maxItems: 4 });
    const kind = { kind: { type: 'string', const: 'approve' } };
    expect(hits(lintWith((s) => { def(s, QUERIES, 'lane').properties.choices = items(kind); }), 'L11')).toEqual([]);
    fails((s) => { def(s, QUERIES, 'lane').properties.choices = { ...items(kind), maxItems: 9 }; }, 'L11', 'max-items', 'lane/properties/choices');
    fails((s) => { delete items(kind).maxItems; def(s, QUERIES, 'lane').properties.choices = { ...items(kind), maxItems: undefined }; }, 'L11', 'max-items', 'lane/properties/choices');
    fails((s) => { def(s, QUERIES, 'lane').properties.choices = items({}); }, 'L11', 'kind', 'lane/properties/choices');
    fails((s) => { def(s, QUERIES, 'lane').properties.choices = items({ kind: { type: 'string', maxLength: 5 } }); }, 'L11', 'kind', 'lane/properties/choices');
    fails((s) => { def(s, QUERIES, 'lane').properties.choices = items({ kind: { type: 'string', enum: ['Approve Now'], 'x-oc-authority': true } }); }, 'L11', 'kind', 'lane/properties/choices');
    fails((s) => { def(s, QUERIES, 'lane').properties.choices = items({ kind: { type: 'string', const: 'Not A Token' } }); }, 'L11', 'kind', 'lane/properties/choices');
    fails((s) => { def(s, QUERIES, 'lane').properties.choices = items({ kind: { type: 'string', enum: [] } }); }, 'L11', 'kind', 'lane/properties/choices');
    // an array of objects with no action_id is not an action list, and an action_id outside an array is not a list at all
    expect(hits(lintWith((s) => { def(s, QUERIES, 'lane').properties.rows = { type: 'array', items: { $ref: '#/$defs/lane' }, maxItems: 99 }; }), 'L11')).toEqual([]);
  });

  it('L9 prices a closed empty object at 2 bytes, with or without a properties list', () => {
    const s = copy();
    s.files[QUERIES]!.$defs.sz_empty = { type: 'object', additionalProperties: false, required: [] };
    s.files[QUERIES]!.$defs.sz_empty_props = { type: 'object', properties: {}, additionalProperties: false, required: [] };
    s.files[QUERIES]!.$defs.sz_wrap = { type: 'object', properties: { a: { $ref: '#/$defs/sz_empty' } }, additionalProperties: false, required: ['a'] };
    expect(priceDef(s as unknown as SchemaSet, QUERIES, 'sz_empty')).toBe(2);
    expect(priceDef(s as unknown as SchemaSet, QUERIES, 'sz_empty_props')).toBe(2);
    expect(priceDef(s as unknown as SchemaSet, QUERIES, 'sz_wrap')).toBe(2 + 1 + 3 + 2);
  });

  it('L7 finds a marker written with escapes: \\u, \\u{} and \\x in source, \\u in JSON strings and keys', () => {
    const u = (t: string): string => [...t].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('');
    const x = (t: string): string => [...t].map((c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join('');
    const braces = (t: string): string => [...t].map((c) => `\\u{${c.charCodeAt(0).toString(16)}}`).join('');
    const found = (path: string, text: string): string[] => scanForFixtureMarker([{ path, bytes: bytes(text) }]).map((f) => f.where);
    for (const n of [MARKER, MARKER_KEY, CANARY]) {
      expect(found('a.ts', `const m = "${n}";`), `plain ${n}`).toEqual(['a.ts']);
      expect(found('a.ts', `const m = "${u(n)}";`), `u ${n}`).toEqual(['a.ts']);
      expect(found('a.ts', `const m = "${x(n)}";`), `x ${n}`).toEqual(['a.ts']);
      expect(found('a.ts', `const m = "${braces(n)}";`), `braces ${n}`).toEqual(['a.ts']);
      expect(found('a.json', `{"k": "${u(n)}"}`), `json value ${n}`).toEqual(['a.json']);
      expect(found('a.json', `{"${u(n)}": 1}`), `json key ${n}`).toEqual(['a.json']);
    }
    // half escaped, and a marker split across the two forms
    expect(found('a.ts', `"${MARKER.slice(0, 5)}${u(MARKER.slice(5, 9))}${x(MARKER.slice(9))}"`)).toEqual(['a.ts']);
    // an escape beyond the last code point reads as nothing: a marker it was hiding inside is found, and an escape alone is not a finding
    expect(found('a.ts', 'const m = "\\u{110000}";')).toEqual([]);
    expect(found('a.ts', `const m = "${MARKER.slice(0, 5)}\\u{110000}${MARKER.slice(5)}";`)).toEqual(['a.ts']);
    expect(found('a.json', '{"k": "v"}')).toEqual([]);
    // a .json file that is not JSON is still scanned as text
    expect(found('broken.json', `{"k": ${MARKER}`)).toEqual(['broken.json']);
    expect(found('broken.json', '{"k": ')).toEqual([]);
  });

  it('L2 refuses an _md class on a position that is not named _md, as it refuses the converse', () => {
    const fieldsOf = (s: Mut): Json => def(s, QUERIES, 'lane').properties;
    fails((s) => { fieldsOf(s).title = { $ref: `${COMMON}#/$defs/authored_summary_bors_md_w` }; }, 'L2', 'md-position', 'lane/properties/title');
    fails((s) => { fieldsOf(s).title = { $ref: `${COMMON}#/$defs/authored_summary_bors_md` }; }, 'L2', 'md-position', 'lane/properties/title');
    fails((s) => { fieldsOf(s).body_md = { $ref: `${COMMON}#/$defs/authored_desc_bor_w` }; }, 'L2', 'md-position', 'lane/properties/body_md');
    expect(hits(lintWith((s) => { fieldsOf(s).body_md = { $ref: `${COMMON}#/$defs/authored_summary_bors_md_w` }; }), 'L2', 'md-position')).toEqual([]);
    expect(hits(lintWith((s) => { fieldsOf(s).other = { $ref: `${COMMON}#/$defs/HostId` }; fieldsOf(s).other_md = { $ref: `${COMMON}#/$defs/HostId` }; }), 'L2', 'md-position')).toEqual([]);
  });

  it('L4 takes as a closed code only an enum that passes L3 and a const that is a token or null', () => {
    const reason = (node: Json) => (s: Mut): void => { def(s, QUERIES, 'lane').properties.reason = node; };
    fails(reason({ type: 'string', enum: ['Not A Token'], 'x-oc-authority': false }), 'L4', 'free-text', 'lane/properties/reason');
    fails(reason({ type: 'string', enum: ['a_token'] }), 'L4', 'free-text', 'lane/properties/reason');
    fails(reason({ type: 'string', enum: ['a_token'], 'x-oc-authority': 'yes' }), 'L4', 'free-text', 'lane/properties/reason');
    fails(reason({ type: 'string', enum: [] , 'x-oc-authority': true }), 'L4', 'free-text', 'lane/properties/reason');
    fails(reason({ type: 'string', const: 'Not A Token' }), 'L4', 'free-text', 'lane/properties/reason');
    fails(reason({ type: 'integer', const: 5, minimum: 0, maximum: 9 }), 'L4', 'free-text', 'lane/properties/reason');
    for (const ok of [{ type: 'string', enum: ['a_token', 'b_token'], 'x-oc-authority': true }, { type: 'string', const: 'a_token' }, { type: 'null', const: null }])
      expect(hits(lintWith(reason(ok)), 'L4'), JSON.stringify(ok)).toEqual([]);
  });
});

// ---- the rules agree with the shapes the schema relies on ---------------------------------------------------------

describe('round 7: the class of every position, the optional members, the command-only classes, depth, the cursor and the limits', () => {
  /** The slot a position path names (`file#/$defs/name/properties/x/items/oneOf/0`), or undefined when the schema has no such slot. */
  const slotAt = (s: Mut, where: string): { holder: Json; key: string } | undefined => {
    const [file, rest] = where.split('#/') as [string, string];
    const segs = rest.split('/');
    let cur: Json = s.files[file];
    for (const seg of segs.slice(0, -1)) cur = cur?.[seg];
    return cur ? { holder: cur, key: segs.at(-1)! } : undefined;
  };
  const put = (where: string, node: Json) => (s: Mut): void => {
    const slot = slotAt(s, where)!;
    slot.holder[slot.key] = node;
  };
  const putAll = (wheres: readonly string[], node: (where: string) => Json) => (s: Mut): void => {
    for (const w of wheres) put(w, node(w))(s);
  };
  const ref = (name: string): Json => ({ $ref: `${COMMON}#/$defs/${name}` });
  const hold = (file: string, name: string, prop: string): string => `${file}#/$defs/${name}/properties/${prop}`;
  const at = (findings: readonly Finding[], rule: RuleId, check: string): string[] => hits(findings, rule, check).map((f) => f.where);
  const sorted = (xs: readonly string[]): string[] => [...xs].sort(byCodeUnit);
  /** The first position the frozen table holds for a class. */
  const pick = (cls: string): string => [...POSITION_CLASSES].find(([, c]) => c === cls)![0];
  const COMMAND_ONLY = ['start_instance_name', 'start_repo_id', 'start_commit_sha', 'start_task_title', 'start_task_brief', 'inbox_resolve_note'];
  const LEASE = `${QUERIES}#/$defs/approval_workflow_run_lease/properties`;
  const NEW = hold(QUERIES, 'inbox_get_advisory', 'unprovenanced_blob');

  it('1: a bare-string class of a command is held by a command alone: every repro of the review is found, outside commands and inside it', () => {
    expect([...COMMAND_ONLY_CLASSES.keys()]).toEqual(COMMAND_ONLY);
    expect(hits(BASELINE, 'L1', 'command-only')).toEqual([]);
    const probes: [string, string][] = [
      [`${LEASE}/intent`, 'start_task_brief'], [hold(QUERIES, 'inbox_get_decision', 'summary_md'), 'start_task_brief'],
      [hold(QUERIES, 'inbox_get_decision', 'evidence'), 'inbox_resolve_note'], [`${LEASE}/kind_body/properties/inputs/properties/task_title`, 'start_task_title'],
      [`${LEASE}/kind_body/properties/inputs/properties/task_brief_md`, 'inbox_resolve_note'],
      ['surface.schema.json#/$defs/kv_row_orchestrator_overlay/properties/value', 'start_task_title']
    ];
    for (const [where, cls] of probes) {
      const found = lintWith(put(where, ref(cls)));
      expect(at(found, 'L1', 'command-only'), where).toContain(where);
      // and the retyped Authored position is a finding of the other two tables
      expect(at(found, 'L2', 'position-lost'), where).toContain(where);
      expect(at(found, 'L1', 'class-unlisted'), where).toContain(where);
    }
    // a new position of a bound view, whatever the class
    for (const cls of COMMAND_ONLY) fails(put(NEW, ref(cls)), 'L1', 'command-only', NEW);
    // a read-side def, an event and the error frame hold none either
    const event = (REAL.index['dispatch'] as Json).events['stream.open'].split('#/$defs/') as [string, string];
    for (const where of [hold(QUERIES, 'grant', 'zz'), hold(event[0], event[1], 'zz'), hold(ENVELOPE, 'error', 'zz')])
      for (const cls of ['start_task_brief', 'start_instance_name']) fails(put(where, ref(cls)), 'L1', 'command-only', where);
    // inside commands it is held to its own position
    const inputs = hold(COMMANDS, 'workflow_start_inputs', 'task_title');
    const found = lintWith(put(inputs, ref('start_task_brief')));
    expect(at(found, 'L1', 'command-only-position')).toEqual([inputs]);
    expect(at(found, 'L1', 'class-retarget')).toEqual([inputs]);
    fails(put(hold(COMMANDS, 'workflow_start_inputs', 'extra'), ref('start_task_title')), 'L1', 'command-only-position', 'workflow_start_inputs/properties/extra');
    fails(put(hold(COMMANDS, 'inbox_resolve_params', 'note'), ref('start_task_brief')), 'L1', 'command-only-position', 'inbox_resolve_params/properties/note');
    fails(put(hold(COMMANDS, 'workflow_start_inputs', 'repo_id'), ref('start_task_brief')), 'L1', 'command-only-position', 'workflow_start_inputs/properties/repo_id');
    // a def of another file that merely shares the name of a class is not that class
    expect(at(lintWith((s) => { s.files[QUERIES]!.$defs.start_task_brief = { type: 'integer', minimum: 0, maximum: 9 }; put(hold(QUERIES, 'grant', 'zz'), { $ref: '#/$defs/start_task_brief' })(s); }), 'L1', 'command-only')).toEqual([]);
    // each class names where it may sit, and the table of classes agrees with that
    for (const [cls, wheres] of COMMAND_ONLY_CLASSES) for (const w of wheres) expect(POSITION_CLASSES.get(w), w).toBe(cls);
  }, 30_000);

  it('2: the class of a position is frozen: a retargeted one, a new one, one retyped to something else and a former Authored one are findings', () => {
    expect(positionClasses(REAL).get(pick('HostId'))).toBe('HostId');
    for (const [from, to] of [['HostId', 'Addr'], ['HostId', 'HostUrl'], ['HostNum', 'HostTime'], ['HostDigest', 'HostId'], ['frame_id', 'HostId'], ['cursor', 'HostId'], ['Addr', 'HostId'], ['HostUrl', 'Addr']] as const) {
      const where = pick(from);
      fails(put(where, ref(to)), 'L1', 'class-retarget', where);
    }
    // a position retyped to a class that is no longer a ref to common
    const id = pick('HostId');
    fails(put(id, { type: 'string', enum: ['a_b'], 'x-oc-authority': true }), 'L1', 'class-lost', id);
    fails(put(id, { type: 'integer', minimum: 0, maximum: 9 }), 'L1', 'class-lost', id);
    // a new position, of any class
    for (const cls of ['HostId', 'Addr', 'HostUrl', 'HostNum']) fails(put(NEW, ref(cls)), 'L1', 'class-unlisted', NEW);
    // a position through a local alias is held by the class at its end
    const alias = hold(QUERIES, 'grant', 'zz');
    fails((s) => { s.files[QUERIES]!.$defs.zz_alias = ref('Addr'); put(alias, { $ref: '#/$defs/zz_alias' })(s); }, 'L1', 'class-unlisted', alias);
    // a position that is gone leaves its row behind, which says nothing
    expect(hits(lintWith((s) => { delete def(s, QUERIES, 'grant').properties.name; def(s, QUERIES, 'grant').required = def(s, QUERIES, 'grant').required.filter((r: string) => r !== 'name'); }), 'L1', 'class-lost')).toEqual([]);
    // the two tables never hold the same position: an Authored one is POSITION_SOURCES's, every other is POSITION_CLASSES's
    for (const where of POSITION_CLASSES.keys()) expect(POSITION_SOURCES.has(where), where).toBe(false);
    for (const [where, cls] of positionClasses(REAL)) expect(POSITION_CLASSES.get(where), where).toBe(cls);
    expect(hits(BASELINE, 'L1', 'class-retarget')).toEqual([]);
    expect(hits(BASELINE, 'L1', 'class-unlisted')).toEqual([]);
    expect(hits(BASELINE, 'L1', 'class-lost')).toEqual([]);
  }, 30_000);

  it('3: every position of both tables is held at once: each one retargeted is a finding, each Authored one retyped is a finding', () => {
    const classes = [...positionClasses(REAL).keys()];
    expect(classes.length).toBeGreaterThan(0);
    const swapped = lintWith(putAll(classes, (w) => ref(POSITION_CLASSES.get(w) === 'Addr' ? 'HostId' : 'Addr')));
    expect(sorted(at(swapped, 'L1', 'class-retarget'))).toEqual(sorted(classes));
    // every Authored position, retyped to an address, a URL, an operator text: the stale row is a finding at that position
    const authoredRows = [...POSITION_SOURCES.keys()].filter((w) => slotAt(copy(), w)?.holder[slotAt(copy(), w)!.key] !== undefined);
    expect(authoredRows.length).toBeGreaterThan(0);
    for (const cls of ['Addr', 'HostUrl', 'start_task_brief', 'HostId']) {
      const lost = lintWith(putAll(authoredRows, () => ref(cls)));
      expect(sorted(at(lost, 'L2', 'position-lost')), cls).toEqual(sorted(authoredRows));
    }
    // and to a bare string, a pattern string, an enum
    for (const node of [{ type: 'string', maxLength: 9 }, { type: 'string', minLength: 1, maxLength: 9, pattern: '^[a-z]{1,9}$' }, { type: 'string', enum: ['a_b'], 'x-oc-authority': true }])
      expect(sorted(at(lintWith(putAll(authoredRows, () => node)), 'L2', 'position-lost'))).toEqual(sorted(authoredRows));
    expect(hits(BASELINE, 'L2', 'position-lost')).toEqual([]);
  }, 60_000);

  /** Every property slot of the schema, by position. */
  const propertyPaths = (): string[] => {
    const out: string[] = [];
    const walk = (node: Json, path: string): void => {
      if (node === null || typeof node !== 'object') return;
      for (const [k, v] of Object.entries((node.properties ?? {}) as Record<string, Json>)) {
        out.push(`${path}/properties/${k}`);
        walk(v, `${path}/properties/${k}`);
      }
      if (node.items) walk(node.items, `${path}/items`);
      (node.oneOf ?? []).forEach((b: Json, i: number) => walk(b, `${path}/oneOf/${i}`));
    };
    for (const [file, doc] of Object.entries(REAL.files) as [string, Json][]) for (const [d, v] of Object.entries(doc.$defs as Record<string, Json>)) walk(v, `${file}#/$defs/${d}`);
    return out;
  };
  /** Applies `fn` to every object schema of every file (a node with `properties`), at any depth of members, items and branches. */
  const everyObject = (s: Mut, fn: (node: Json) => void): void => {
    const walk = (node: Json): void => {
      if (node === null || typeof node !== 'object') return;
      if (node.properties) fn(node);
      for (const v of [...Object.values((node.properties ?? {}) as Record<string, Json>), node.items, ...(node.oneOf ?? [])]) walk(v);
    };
    for (const doc of Object.values(s.files)) for (const v of Object.values(doc.$defs as Record<string, Json>)) walk(v);
  };
  const dropRequired = (s: Mut): void => everyObject(s, (node) => { node.required = []; });
  const requireAll = (s: Mut): void => everyObject(s, (node) => { node.required = Object.keys(node.properties); });

  it('4: a member that leaves required is a finding unless it is frozen as optional: every property of every def, a bound view, a command and an event', () => {
    for (const [where, member] of [
      [`${QUERIES}#/$defs/approval_head_v1`, 'digest'], [`${QUERIES}#/$defs/inbox_get_advisory`, 'title'], [`${COMMANDS}#/$defs/command_workflow_start_request`, 'idempotency_key'],
      [`${COMMANDS}#/$defs/approval_decide_data`, 'status'], ['events.schema.json#/$defs/ev_stream_open', (REAL.files['events.schema.json'] as Json).$defs.ev_stream_open.required.at(-1)]
    ] as const) {
      const [file, name] = where.split('#/$defs/') as [string, string];
      const probe = (s: Mut): void => { def(s, file, name).required = def(s, file, name).required.filter((r: string) => r !== member); };
      fails(probe, 'L5', 'optional-member', `${where}/properties/${member}`);
    }
    // all of them at once: exactly the properties that the table does not hold as optional
    const all = propertyPaths();
    const open = lintWith(dropRequired);
    expect(sorted(at(open, 'L5', 'optional-member'))).toEqual(sorted(all.filter((p) => !(OPTIONAL_MEMBERS.get(p) ?? '').includes('o'))));
    // the frozen ones are the four optional members of the commands and the optional ones of the views today, listed and nothing else
    const commandOptional = [...OPTIONAL_MEMBERS].filter(([w, l]) => w.startsWith(COMMANDS) && l.includes('o')).map(([w]) => w);
    expect(commandOptional).toHaveLength(4);
    // making every member required is only a tightening
    const required = lintWith(requireAll);
    expect(hits(required, 'L5', 'optional-member')).toEqual([]);
    expect(hits(BASELINE, 'L5', 'optional-member')).toEqual([]);
  }, 60_000);

  it('5: a member that takes null is a finding unless it is frozen as nullable: a null type, const, enum member, branch, or a nullable class', () => {
    const name = hold(QUERIES, 'grant', 'name');
    const nullable: [string, Json][] = [
      ['a null type', { type: ['string', 'null'], minLength: 1, maxLength: 9 }], ['a null const', { const: null }], ['a null enum member', { enum: ['a_b', null] }],
      ['a null branch', { oneOf: [ref('HostId'), { type: 'null' }] }], ['a nullable class', ref('authored_label_bors_n')]
    ];
    for (const [, node] of nullable) fails(put(name, node), 'L5', 'nullable-member', name);
    expect(at(lintWith(put(name, nullable[0]![1])), 'L5', 'optional-member'), 'it is still required').toEqual([]);
    // a null that sits behind a ref, a union of unions, or deeper than the depth limit (which is taken as null)
    const chain = (levels: number, tail: Json): ((s: Mut) => void) => (s) => {
      for (let k = 0; k < levels; k++) s.files[QUERIES]!.$defs[`zz_n${k}`] = { oneOf: [k === levels - 1 ? tail : { $ref: `#/$defs/zz_n${k + 1}` }, { type: 'boolean' }] };
      put(name, { $ref: '#/$defs/zz_n0' })(s);
    };
    fails(chain(3, { type: 'null' }), 'L5', 'nullable-member', name);
    fails(chain(17, { type: 'boolean' }), 'L5', 'nullable-member', name);
    fails(chain(20, { type: 'boolean' }), 'L5', 'nullable-member', name);
    expect(at(lintWith(chain(3, { type: 'boolean' })), 'L5', 'nullable-member')).toEqual([]);
    expect(at(lintWith(chain(16, { type: 'boolean' })), 'L5', 'nullable-member')).toEqual([]);
    // a ref that does not resolve is L8's, and is not also taken for a null
    const lost = lintWith(put(name, { $ref: '#/$defs/zz_missing' }));
    expect(at(lost, 'L8', 'dangling')).toContain(name);
    expect(at(lost, 'L5', 'nullable-member')).toEqual([]);
    // an optional member that also takes null needs both letters
    const open = hold(COMMANDS, 'approval_decide_data', 'replayed');
    fails(put(open, { oneOf: [{ $ref: '#/$defs/replayed_flag' }, { type: 'null' }] }), 'L5', 'nullable-member', open);
    expect(hits(BASELINE, 'L5', 'nullable-member')).toEqual([]);
    expect(openPositions(REAL).size).toBeGreaterThan(0);
  }, 30_000);

  it('6: a def of common that no def of another file reaches is a finding, however many defs reach it from within common', () => {
    const unused = (s: Mut): void => { s.files[COMMON]!.$defs.zz_class = { type: 'string', enum: ['a_b'], 'x-oc-authority': true }; };
    fails(unused, 'L1', 'unreferenced', 'zz_class');
    // a def reached only by another def of common that nothing reaches
    fails((s) => { unused(s); s.files[COMMON]!.$defs.zz_user = { type: 'object', properties: { c: { $ref: '#/$defs/zz_class' } }, required: ['c'], additionalProperties: false }; }, 'L1', 'unreferenced', 'zz_class');
    // reached from another file, directly or behind a chain: not a finding
    const used = lintWith((s) => { unused(s); put(hold(QUERIES, 'grant', 'zz'), ref('zz_class'))(s); });
    expect(at(used, 'L1', 'unreferenced')).toEqual([]);
    const behind = lintWith((s) => { unused(s); s.files[COMMON]!.$defs.zz_user = { type: 'object', properties: { c: { $ref: '#/$defs/zz_class' } }, required: ['c'], additionalProperties: false }; put(hold(QUERIES, 'grant', 'zz'), ref('zz_user'))(s); });
    expect(at(behind, 'L1', 'unreferenced')).toEqual([]);
    // the three defs of today are exceptions that go stale the day the def does
    for (const name of UNREFERENCED) {
      const gone = lintWith((s) => { delete s.files[COMMON]!.$defs[name]; });
      expect(hits(gone, 'exception', 'stale').map((f) => f.where), name).toEqual([`${COMMON}#/$defs/${name}`]);
    }
    const used3 = lintWith((s) => { put(hold(QUERIES, 'grant', 'zz'), ref('source'))(s); });
    expect(hits(used3, 'exception', 'stale').map((f) => f.where)).toEqual([`${COMMON}#/$defs/source`]);
  }, 30_000);

  it('7: an _md position holds only _md classes, whatever shape holds them: a list, a union, a wrapper', () => {
    const choices = positionsOf('choices')[0]!;
    fails(retarget(choices, `${COMMON}#/$defs/authored_summary_r_md_w`), 'L2', 'md-position', whereOf(choices));
    const summary = hold(QUERIES, 'inbox_get_advisory', 'summary_md');
    fails(put(summary, ref('authored_title_bors_w')), 'L2', 'md-position', summary);
    fails(put(summary, { oneOf: [ref('authored_summary_r_md_w'), ref('authored_title_bors_w')] }), 'L2', 'md-position', summary);
    fails(put(summary, { type: 'array', items: ref('authored_title_bors_w'), maxItems: 2 }), 'L2', 'md-position', summary);
    const title = hold(QUERIES, 'inbox_get_advisory', 'title');
    fails(put(title, { oneOf: [ref('authored_title_r_w'), ref('authored_summary_r_md_w')] }), 'L2', 'md-position', title);
    fails(put(title, { type: 'array', items: { type: 'array', items: ref('authored_summary_r_md_w'), maxItems: 1 }, maxItems: 1 }), 'L2', 'md-position', title);
    // the name must end in _md: one that merely holds the letters is not an _md position
    const lookalike = hold(QUERIES, 'inbox_get_advisory', 'zz_mdx');
    fails(put(lookalike, ref('authored_summary_r_md_w')), 'L2', 'md-position', lookalike);
    // a union of _md classes under an _md name is fine
    expect(at(lintWith(put(summary, { oneOf: [ref('authored_summary_r_md_w'), ref('authored_summary_bors_md_w')] })), 'L2', 'md-position')).toEqual([]);
    expect(hits(BASELINE, 'L2', 'md-position')).toEqual([]);
  }, 30_000);

  /** `levels` defs chained so that each is a `oneOf` of one `$ref` to the next, the last being `tail`. */
  const unions = (levels: number, tail: Json) => (s: Mut): void => {
    for (let k = 0; k < levels; k++) s.files[QUERIES]!.$defs[`zz_u${k}`] = k === levels - 1 ? tail : { oneOf: [{ $ref: `#/$defs/zz_u${k + 1}` }] };
  };
  /** `levels` defs chained by `$ref` alone, the last being `tail`. */
  const refs = (levels: number, tail: Json) => (s: Mut): void => {
    for (let k = 0; k < levels; k++) s.files[QUERIES]!.$defs[`zz_c${k}`] = k === levels - 1 ? tail : { $ref: `#/$defs/zz_c${k + 1}` };
  };

  it('8: no walk stops silently at its depth limit: a bound view, an action list and a union nested deeper than 16 levels are a finding, the deepest legal one is read', () => {
    const viewDeep = (levels: number) => (s: Mut): void => {
      refs(levels, { type: 'boolean' })(s);
      def(s, QUERIES, 'inbox_get_advisory').properties.deep = { $ref: '#/$defs/zz_c0' };
    };
    for (const levels of [18, 19, 26]) fails(viewDeep(levels), 'L10', 'depth', `${QUERIES}#/$defs/inbox_get_advisory`);
    for (const levels of [1, 8, 17]) expect(at(lintWith(viewDeep(levels)), 'L10', 'depth'), String(levels)).toEqual([]);
    // a chain of `$ref`s that is longer than the limit allows does not resolve (L8), so no walk follows it silently either; 16 links still do
    fails(viewDeep(26), 'L8', 'dangling', hold(QUERIES, 'inbox_get_advisory', 'deep'));
    expect(at(lintWith(viewDeep(16)), 'L8', 'dangling')).toEqual([]);
    // the path that stopped is named, and so is the unread view
    expect(hits(lintWith(viewDeep(26)), 'L10', 'depth')[0]!.message).toContain('/deep');
    const actions = (levels: number) => (s: Mut): void => {
      unions(levels, { $ref: '#/$defs/advisory_action' })(s);
      def(s, QUERIES, 'inbox_get_advisory').properties.actions.items = { $ref: '#/$defs/zz_u0' };
    };
    for (const levels of [17, 25, 40]) fails(actions(levels), 'L11', 'depth');
    for (const levels of [1, 8, 16]) expect(at(lintWith(actions(levels)), 'L11', 'depth'), String(levels)).toEqual([]);
    const union = (levels: number) => (s: Mut): void => {
      unions(levels, { oneOf: [{ type: 'object', properties: { t: { const: 'a' } }, required: ['t'], additionalProperties: false }] })(s);
      def(s, QUERIES, 'grant').properties.zz = { $ref: '#/$defs/zz_u0' };
    };
    for (const levels of [18, 25, 40]) fails(union(levels), 'L12', 'depth');
    for (const levels of [1, 8, 17]) expect(at(lintWith(union(levels)), 'L12', 'depth'), String(levels)).toEqual([]);
    // the bound views of a response whose data nests unions deeper than the limit: the views below are not read
    const data = (levels: number) => (s: Mut): void => {
      unions(levels, def(s, QUERIES, 'data_inbox_get'))(s);
      s.files[QUERIES]!.$defs.data_inbox_get = { $ref: '#/$defs/zz_u0' };
    };
    for (const levels of [15, 25, 40]) fails(data(levels), 'L10', 'depth');
    for (const levels of [1, 8, 14]) expect(at(lintWith(data(levels)), 'L10', 'depth'), String(levels)).toEqual([]);
    expect(hits(BASELINE, 'L10', 'depth')).toEqual([]);
    expect(hits(BASELINE, 'L11', 'depth')).toEqual([]);
    expect(hits(BASELINE, 'L12', 'depth')).toEqual([]);
  }, 60_000);

  it('9: the page cursor is held to limits.cursor_bytes: an ASCII class whose every bound is at most it', () => {
    const cursor = (bounds: { max?: number; bytes?: number; rep?: number; pattern?: string }) => (s: Mut): void => {
      const c = def(s, COMMON, 'cursor');
      const max = bounds.max ?? 512;
      c.maxLength = max;
      c['x-oc-max-bytes'] = bounds.bytes ?? max;
      c.pattern = bounds.pattern ?? `^[A-Za-z0-9_.-]{3,${bounds.rep ?? max}}$`;
    };
    fails(cursor({ max: 513 }), 'L9', 'cursor', 'cursor');
    fails(cursor({ bytes: 513 }), 'L9', 'cursor', 'cursor');
    fails(cursor({ rep: 513 }), 'L9', 'cursor', 'cursor');
    fails(cursor({ pattern: '^[A-Za-z0-9é]{3,512}$' }), 'L9', 'cursor', 'cursor');
    // a class repeated an exact number of times is read as that number
    fails(cursor({ pattern: '^[A-Za-z0-9_.-]{513}$' }), 'L9', 'cursor', 'cursor');
    expect(at(lintWith(cursor({ pattern: '^[A-Za-z0-9_.-]{512}$' })), 'L9', 'cursor')).toEqual([]);
    fails((s) => { delete def(s, COMMON, 'cursor').pattern; }, 'L9', 'cursor', 'cursor');
    fails((s) => { delete def(s, COMMON, 'cursor').maxLength; }, 'L9', 'cursor', 'cursor');
    fails((s) => { delete def(s, COMMON, 'cursor')['x-oc-max-bytes']; }, 'L9', 'cursor', 'cursor');
    fails((s) => { delete s.files[COMMON]!.$defs.cursor; }, 'L9', 'cursor', 'cursor');
    // the limit of index.json that is lower holds it lower; one that is raised or invalid never raises it
    fails((s) => { s.index.limits.cursor_bytes = 256; }, 'L9', 'cursor', 'cursor');
    fails((s) => { s.index.limits.cursor_bytes = 600; cursor({ max: 600 })(s); }, 'L9', 'cursor', 'cursor');
    fails((s) => { s.index.limits.cursor_bytes = -1; cursor({ max: 600 })(s); }, 'L9', 'cursor', 'cursor');
    expect(at(lintWith((s) => { s.index.limits.cursor_bytes = -1; }), 'L9', 'cursor')).toEqual([]);
    // tightening both is no finding
    expect(at(lintWith((s) => { s.index.limits.cursor_bytes = 256; cursor({ max: 256 })(s); }), 'L9', 'cursor')).toEqual([]);
    expect(at(lintWith(cursor({ max: 100 })), 'L9', 'cursor')).toEqual([]);
    expect(hits(BASELINE, 'L9', 'cursor')).toEqual([]);
  }, 30_000);

  it('10: every limit is an integer of at least 1', () => {
    for (const [key, bad] of [['cursor_bytes', -1], ['max_depth', 0], ['safe_integer_max', -5], ['cursor_bytes', 0], ['request_bytes', 0], ['response_bytes', -3], ['event_bytes', 0], ['bound_view_bytes', -1]] as const)
      fails((s) => { s.index.limits[key] = bad; }, 'L9', 'limits', 'index.json#/limits');
    // 1 is a limit (too small for any frame, which is its own finding), and a lowered one stays a tightening
    for (const key of ['cursor_bytes', 'max_depth', 'safe_integer_max']) expect(at(lintWith((s) => { s.index.limits[key] = 1; }), 'L9', 'limits'), key).toEqual([]);
    expect(hits(BASELINE, 'L9', 'limits')).toEqual([]);
  }, 30_000);
});

describe('round 8: a member that is deleted is a finding, the digest keys are frozen, and a frozen row or an exception is retired in three changes', () => {
  /** Deletes a member from the object at `where` (`file#/$defs/def[/properties/x...]`), with every display and digest path that names it. */
  const dropMember = (where: string, member: string, prune = true) => (s: Mut): void => {
    const [file, rest] = where.split('#/') as [string, string];
    let node: Json = s.files[file];
    for (const seg of rest.split('/')) node = node[seg];
    delete node.properties[member];
    node.required = node.required.filter((r: string) => r !== member);
    if (!prune) return;
    const under = (p: string): boolean => p === `/${member}` || p.startsWith(`/${member}/`);
    node['x-oc-must-display'] &&= node['x-oc-must-display'].filter((p: string) => !under(p));
    node['x-oc-covered-not-shown'] &&= node['x-oc-covered-not-shown'].filter((e: Json) => !under(e.path));
    for (const [key, list] of Object.entries((node['x-oc-digest-covers'] ?? {}) as Record<string, string[]>)) node['x-oc-digest-covers'][key] = list.filter((p) => !under(p));
  };
  const at = (findings: readonly Finding[], rule: RuleId, check: string): string[] => hits(findings, rule, check).map((f) => f.where);
  const sorted = (xs: readonly string[]): string[] => [...xs].sort(byCodeUnit);
  const memberPath = (where: string, member: string): string => `${where}/properties/${member}`;
  const def$ = (file: string, name: string): string => `${file}#/$defs/${name}`;
  const LEASE = def$(QUERIES, 'approval_workflow_run_lease');
  const BINDING = def$(COMMANDS, 'approval_decide_binding');
  const EVENT = (REAL.index['dispatch'] as Json).events['stream.open'] as string;

  it('1: every repro of a member deleted outright is found, in a command def and in a bound view', () => {
    const cases: [string, string][] = [
      [BINDING, 'digest'], [BINDING, 'revision'], [def$(COMMANDS, 'command_approval_decide_request'), 'idempotency_key'],
      [def$(COMMANDS, 'inbox_resolve_binding_code_review_normal'), 'expected_commit_sha'],
      [LEASE, 'request_id'], [LEASE, 'pin'], [LEASE, 'digest'], [def$(QUERIES, 'approval_head_v1'), 'digest'], [EVENT, (REAL.files['events.schema.json'] as Json).$defs.ev_stream_open.required.at(-1)]
    ];
    for (const [where, member] of cases) {
      const found = lintWith(dropMember(where, member));
      expect(at(found, 'L5', 'member-lost'), `${where} ${member}`).toContain(memberPath(where, member));
    }
    // a bound view that loses its digest, with its covering list emptied as well
    const emptied = lintWith((s) => { dropMember(LEASE, 'digest')(s); def(s, QUERIES, 'approval_workflow_run_lease')['x-oc-digest-covers'] = {}; });
    expect(at(emptied, 'L5', 'member-lost')).toContain(memberPath(LEASE, 'digest'));
    expect(at(emptied, 'L10', 'digest-lost')).toContain(LEASE);
    // a required member renamed onto an optional sibling that is made required in its place
    const entry = def$(QUERIES, 'thread_entry_agent/oneOf/0');
    const renamed = lintWith((s) => { dropMember(entry, 'msg_id')(s); const e = def(s, QUERIES, 'thread_entry_agent').oneOf[0]; e.required.push('sender'); });
    expect(at(renamed, 'L5', 'member-lost')).toEqual([memberPath(entry, 'msg_id')]);
    expect(hits(BASELINE, 'L5', 'member-lost')).toEqual([]);
  }, 30_000);

  it('2: all the required members at once: each of the table is a finding when its object loses them, and only a deleted member is', () => {
    const rows = [...REQUIRED_MEMBERS].flatMap(([path, list]) => list.split(',').map((m) => memberPath(path, m)));
    expect(rows.length).toBeGreaterThan(0);
    // every required member of every object deleted: the rows of the table, every one
    const gone = lintWith((s) => {
      const walk = (node: Json): void => {
        if (node === null || typeof node !== 'object') return;
        const children = [...Object.values((node.properties ?? {}) as Record<string, Json>), node.items, ...(node.oneOf ?? [])];
        if (node.properties) {
          for (const r of node.required ?? []) delete node.properties[r];
          node.required = [];
        }
        for (const c of children) walk(c);
      };
      for (const doc of Object.values(s.files)) for (const v of Object.values(doc.$defs as Record<string, Json>)) walk(v);
    });
    expect(sorted(at(gone, 'L5', 'member-lost'))).toEqual(sorted(rows));
    // an optional member deleted, and every member made required, are tightenings of this check
    expect(at(lintWith(dropMember(def$(COMMANDS, 'approval_decide_data'), 'replayed')), 'L5', 'member-lost')).toEqual([]);
    expect(at(lintWith((s) => { for (const d of Object.values(s.files[QUERIES]!.$defs as Record<string, Json>)) if (d.properties && d.required) d.required = Object.keys(d.properties); }), 'L5', 'member-lost')).toEqual([]);
    expect(requiredMembers(REAL).get(BINDING)).toContain('digest');
  }, 60_000);

  it('3: the digest keys of every bound view are frozen: a key that is gone, emptied or shrunk, a view that is new or gone', () => {
    const keysOf = (view: string): [string, string[]][] => Object.entries((REAL.files[QUERIES] as Json).$defs[view]['x-oc-digest-covers'] as Record<string, string[]>);
    const withDigests = ['approval_head_v1', 'approval_workflow_run_lease', 'approval_input_lease', 'inbox_get_decision', 'inbox_get_code_review_normal', 'inbox_get_code_review_anomaly'];
    for (const view of withDigests) {
      const where = def$(QUERIES, view);
      const [key, list] = keysOf(view)[0]!;
      const covers = (s: Mut): Json => def(s, QUERIES, view)['x-oc-digest-covers'];
      fails((s) => { def(s, QUERIES, view)['x-oc-digest-covers'] = {}; }, 'L10', 'digest-lost', where);
      fails((s) => { delete covers(s)[key]; }, 'L10', 'digest-lost', where);
      fails((s) => { covers(s)[key] = []; }, 'L10', 'digest-lost', where);
      fails((s) => { covers(s)[key] = list.slice(1); }, 'L10', 'digest-lost', where);
      fails((s) => { covers(s)[key] = list.slice(0, -1); }, 'L10', 'digest-lost', where);
      fails((s) => { delete def(s, QUERIES, view)['x-oc-digest-covers']; }, 'L10', 'digest-lost', where);
      // a covering digest may grow, and the paths may be reordered
      const grown = lintWith((s) => { covers(s)[key] = [...[...list].reverse(), '/extra']; });
      expect(at(grown, 'L10', 'digest-lost'), view).toEqual([]);
    }
    // a view that has no digest key may gain one
    expect(at(lintWith((s) => { def(s, QUERIES, 'inbox_get_advisory')['x-oc-digest-covers'] = { '/item_id': ['/title'] }; }), 'L10', 'digest-lost')).toEqual([]);
    // a view that is not in the table is new, and one that the table holds and the schema does not is gone
    const without = new Map([...DIGEST_COVERS].filter(([p]) => p !== def$(QUERIES, 'approval_head_v1')));
    expect(at(lintSet(REAL, { digestCovers: without }).findings, 'L10', 'digest-unlisted')).toEqual([def$(QUERIES, 'approval_head_v1')]);
    const ghost = def$(QUERIES, 'zz_gone');
    const extra = new Map([...DIGEST_COVERS, [ghost, { '/digest': ['/a'] }] as const]);
    expect(at(lintSet(REAL, { digestCovers: extra }).findings, 'L10', 'digest-lost')).toEqual([ghost]);
    expect(hits(BASELINE, 'L10', 'digest-lost')).toEqual([]);
    expect(hits(BASELINE, 'L10', 'digest-unlisted')).toEqual([]);
    // the generator reads a view with no digest object, or a list that is not one, as empty
    expect(digestCovers(copyWith((s) => { delete def(s, QUERIES, 'approval_head_v1')['x-oc-digest-covers']; })).get(def$(QUERIES, 'approval_head_v1'))).toEqual({});
    expect(digestCovers(copyWith((s) => { def(s, QUERIES, 'approval_head_v1')['x-oc-digest-covers']['/digest'] = 5; })).get(def$(QUERIES, 'approval_head_v1'))).toEqual({ '/digest': [] });
  }, 60_000);

  it('4: removing a member is three changes: a guard change marks it, a schema change removes it, a guard change deletes the row; none deadlocks', () => {
    const where = def$(COMMANDS, 'command_approval_decide_request');
    const member = memberPath(where, 'idempotency_key');
    const mark = new Set([member]);
    const removed = (s: Mut): void => dropMember(where, 'idempotency_key')(s);
    // the row as the table holds it, and with the member struck from it (the third change)
    const [list] = [REQUIRED_MEMBERS.get(where)!];
    const struck = new Map([...REQUIRED_MEMBERS, [where, list.split(',').filter((m) => m !== 'idempotency_key').join(',')] as const]);
    // 0: today the removal alone is a finding, and so is a mark with nothing to remove it from: the deadlock this avoids
    expect(at(lintWith(removed), 'L5', 'member-lost')).toEqual([member]);
    // 1: the guard marks the row; the schema still holds the member
    expect(lintSet(REAL, { retiring: mark }).findings).toEqual([]);
    // 2: the schema removes the member: nothing is a finding
    expect(lintSet(copyWith(removed), { retiring: mark }).findings).toEqual([]);
    // 3: the guard deletes the row and the mark: nothing is a finding
    expect(lintSet(copyWith(removed), { requiredMembers: struck }).findings).toEqual([]);
    // and a mark that is left behind once the row is gone is a finding of its own
    expect(at(lintSet(copyWith(removed), { requiredMembers: struck, retiring: mark }).findings, 'exception', 'retiring-unknown')).toEqual([member]);
  }, 60_000);

  it('5: a retiring row silences only the member being gone: never a member that stays, widens or becomes optional', () => {
    const where = BINDING;
    const digest = memberPath(where, 'digest');
    const mark = new Set([digest]);
    // another member lost is still found
    expect(at(lintSet(copyWith(dropMember(where, 'revision')), { retiring: mark }).findings, 'L5', 'member-lost')).toEqual([memberPath(where, 'revision')]);
    // the marked member that stays but is no longer required is an optional member, found
    const optional = lintSet(copyWith((s) => { def(s, COMMANDS, 'approval_decide_binding').required = def(s, COMMANDS, 'approval_decide_binding').required.filter((r: string) => r !== 'digest'); }), { retiring: mark });
    expect(at(optional.findings, 'L5', 'optional-member')).toEqual([digest]);
    // retyped to another class, or to a nullable one: found
    expect(at(lintSet(copyWith((s) => { def(s, COMMANDS, 'approval_decide_binding').properties.digest = { $ref: `${COMMON}#/$defs/Addr` }; }), { retiring: mark }).findings, 'L1', 'class-retarget')).toEqual([digest]);
    expect(at(lintSet(copyWith((s) => { def(s, COMMANDS, 'approval_decide_binding').properties.digest = { oneOf: [{ $ref: `${COMMON}#/$defs/HostDigest` }, { type: 'null' }] }; }), { retiring: mark }).findings, 'L5', 'nullable-member')).toContain(digest);
    // a mark on an object excuses its members only when the whole object is gone: while the object stays, every member lost is a finding
    const object = new Set([where]);
    const both = (s: Mut): void => { dropMember(where, 'digest')(s); dropMember(where, 'revision')(s); };
    expect(sorted(at(lintSet(copyWith(both), { retiring: object }).findings, 'L5', 'member-lost'))).toEqual(sorted([digest, memberPath(where, 'revision')]));
    expect(at(lintSet(copyWith(dropMember(where, 'digest')), { retiring: object }).findings, 'L5', 'member-lost')).toEqual([digest]);
    expect(at(lintSet(copyWith(dropMember(def$(COMMANDS, 'command_approval_decide_request'), 'idempotency_key')), { retiring: object }).findings, 'L5', 'member-lost')).toHaveLength(1);
    // a view mark covers the REQUIRED_MEMBERS row of the view too, and a view that stays and loses `operation` is still a finding
    expect(at(lintSet(copyWith(dropMember(LEASE, 'operation')), { retiring: new Set([LEASE]) }).findings, 'L5', 'member-lost')).toEqual([memberPath(LEASE, 'operation')]);
    // an object that is gone altogether is excused by its mark (the position of `pin` is that of the member and of the object it holds)
    const pin = memberPath(LEASE, 'pin');
    const noPin = copyWith(dropMember(LEASE, 'pin'));
    const underPin = (list: readonly string[]): string[] => list.filter((w) => w.startsWith(`${pin}/`));
    expect(underPin(at(lintSet(noPin).findings, 'L5', 'member-lost'))).not.toHaveLength(0);
    expect(at(lintSet(noPin, { retiring: new Set([pin]) }).findings, 'L5', 'member-lost')).toEqual([]);
    // and a mark on one member of that object excuses that member only
    const target = memberPath(pin, 'target');
    const found = at(lintSet(noPin, { retiring: new Set([target]) }).findings, 'L5', 'member-lost');
    expect(found).toContain(pin);
    expect(found).not.toContain(target);
    expect(underPin(found)).not.toHaveLength(0);
    // a mark that names no frozen row: a member that was never required, an object that is not frozen, a view, a key that is not frozen
    const unknown = [memberPath(where, 'zz_never'), def$(COMMANDS, 'zz_none'), memberPath(def$(COMMANDS, 'approval_decide_data'), 'replayed'), `${def$(QUERIES, 'approval_head_v1')}/zz_key`];
    expect(sorted(at(lintSet(REAL, { retiring: new Set(unknown) }).findings, 'exception', 'retiring-unknown'))).toEqual(sorted(unknown));
    // a digest row is retired by its view or by its key, and a view that is gone is retired by the view alone
    const head = def$(QUERIES, 'approval_head_v1');
    const shrunk = (s: Mut): void => { def(s, QUERIES, 'approval_head_v1')['x-oc-digest-covers'] = {}; };
    expect(at(lintSet(copyWith(shrunk)).findings, 'L10', 'digest-lost')).toEqual([head]);
    expect(at(lintSet(copyWith(shrunk), { retiring: new Set([`${head}/digest`]) }).findings, 'L10', 'digest-lost')).toEqual([]);
    // a mark on the view excuses the view being gone, and nothing else: the view stays here, and its digest is gone
    expect(at(lintSet(copyWith(shrunk), { retiring: new Set([head]) }).findings, 'L10', 'digest-lost')).toEqual([head]);
    // and the mark does not excuse the display rule, which the emptied digest breaks as well
    expect(at(lintSet(copyWith(shrunk), { retiring: new Set([head]) }).findings, 'L10', 'not-displayed')).toEqual([head]);
    // a key mark excuses the key being gone, and never a key that stays with its list shrunk or emptied
    const keyKept = (s: Mut): void => { def(s, QUERIES, 'approval_workflow_run_lease')['x-oc-digest-covers']['/digest'].pop(); };
    expect(at(lintSet(copyWith(keyKept), { retiring: new Set([`${LEASE}/digest`]) }).findings, 'L10', 'digest-lost')).toEqual([LEASE]);
    expect(at(lintSet(copyWith(keyKept), { retiring: new Set([LEASE]) }).findings, 'L10', 'digest-lost')).toEqual([LEASE]);
    expect(at(lintSet(copyWith((s) => { def(s, QUERIES, 'approval_workflow_run_lease')['x-oc-digest-covers']['/digest'] = []; }), { retiring: new Set([`${LEASE}/digest`]) }).findings, 'L10', 'digest-lost')).toEqual([LEASE]);
    // a view with no digest object at all has its key gone, and its key mark excuses that
    const noDigest = (s: Mut): void => { delete def(s, QUERIES, 'approval_head_v1')['x-oc-digest-covers']; };
    expect(at(lintSet(copyWith(noDigest), { retiring: new Set([`${head}/digest`]) }).findings, 'L10', 'digest-lost')).toEqual([]);
    expect(at(lintSet(copyWith(shrunk), { retiring: new Set([def$(QUERIES, 'approval_input_lease')]) }).findings, 'L10', 'digest-lost')).toEqual([head]);
    const ghost = def$(QUERIES, 'zz_gone');
    const extra = new Map([...DIGEST_COVERS, [ghost, { '/digest': ['/a'] }] as const]);
    expect(at(lintSet(REAL, { digestCovers: extra, retiring: new Set([`${ghost}/digest`]) }).findings, 'L10', 'digest-lost')).toEqual([ghost]);
    expect(at(lintSet(REAL, { digestCovers: extra, retiring: new Set([ghost]) }).findings, 'L10', 'digest-lost')).toEqual([]);
    expect(at(lintSet(REAL, { digestCovers: extra, retiring: new Set([ghost]) }).findings, 'exception', 'retiring-unknown')).toEqual([]);
    // every kind of mark names a row: a member, an object, a view, a digest key
    const valid = new Set([digest, where, head, `${head}/digest`]);
    expect(lintSet(REAL, { retiring: valid }).findings).toEqual([]);
    // the committed list marks nothing, and what it marks is checked
    expect(hits(BASELINE, 'exception', 'retiring-unknown')).toEqual([]);
    expect(RETIRING_ROWS.size).toBeGreaterThanOrEqual(0);
  }, 60_000);

  it('7: a required member that was never frozen is a finding: a new enum, const or class, a new object, and an optional member made required is not', () => {
    const added = (node: Json) => (s: Mut): void => {
      const d = def(s, COMMANDS, 'approval_decide_binding');
      d.properties.zz_new = node;
      d.required.push('zz_new');
    };
    const flag = memberPath(BINDING, 'zz_new');
    for (const node of [
      { type: 'string', enum: ['a_b'], 'x-oc-authority': false }, { type: 'string', const: 'a_b' }, { type: 'boolean', const: true }, { $ref: `${COMMON}#/$defs/HostId` },
      { type: 'integer', minimum: 0, maximum: 9 }
    ])
      expect(at(lintWith(added(node)), 'L5', 'member-unlisted')).toEqual([flag]);
    // the member that was added is not lost when it is deleted again, and a row that holds it is the guard's decision first
    expect(at(lintWith(added({ type: 'string', const: 'a_b' })), 'L5', 'member-lost')).toEqual([]);
    // a member made required from optional is a tightening, accepted while OPTIONAL_MEMBERS lists it so
    const replayed = memberPath(def$(COMMANDS, 'approval_decide_data'), 'replayed');
    expect(OPTIONAL_MEMBERS.get(replayed)).toContain('o');
    expect(at(lintWith((s) => { def(s, COMMANDS, 'approval_decide_data').required.push('replayed'); }), 'L5', 'member-unlisted')).toEqual([]);
    expect(at(lintWith((s) => { for (const d of Object.values(s.files[QUERIES]!.$defs as Record<string, Json>)) if (d.properties && d.required) d.required = Object.keys(d.properties); }), 'L5', 'member-unlisted')).toEqual([]);
    // a required member that takes null is frozen by its row in REQUIRED_MEMBERS: OPTIONAL_MEMBERS listing it as nullable does not freeze it as required
    const [nullable] = [...OPTIONAL_MEMBERS].filter(([w, l]) => l === 'n' && /\/properties\/\w+$/.test(w) && w.split('/properties/').length > 1 && (REQUIRED_MEMBERS.get(w.slice(0, w.lastIndexOf('/properties/')))?.split(',') ?? []).includes(w.slice(w.lastIndexOf('/') + 1)));
    expect(nullable).toBeDefined();
    const [row, member] = [nullable![0].slice(0, nullable![0].lastIndexOf('/properties/')), nullable![0].slice(nullable![0].lastIndexOf('/') + 1)];
    const struck = new Map([...REQUIRED_MEMBERS, [row, REQUIRED_MEMBERS.get(row)!.split(',').filter((m) => m !== member).join(',')] as const]);
    expect(at(lintSet(REAL, { requiredMembers: struck }).findings, 'L5', 'member-unlisted')).toEqual([nullable![0]]);
    // a new object with required members needs its row first, like a new Authored position
    const object = (s: Mut): void => { s.files[QUERIES]!.$defs.zz_obj = { type: 'object', properties: { a: { type: 'boolean' }, b: { type: 'boolean' } }, required: ['a', 'b'], additionalProperties: false }; };
    expect(at(lintWith(object), 'L5', 'member-unlisted')).toEqual([memberPath(def$(QUERIES, 'zz_obj'), 'a'), memberPath(def$(QUERIES, 'zz_obj'), 'b')]);
    // an object whose properties are not there, or a required list with something other than a name in it, is another check's
    expect(at(lintWith((s) => { s.files[QUERIES]!.$defs.zz_obj = { type: 'object', required: ['a'], additionalProperties: false }; }), 'L5', 'member-unlisted')).toEqual([]);
    expect(at(lintWith((s) => { def(s, COMMANDS, 'approval_decide_binding').required.push(7); }), 'L5', 'member-unlisted')).toEqual([]);
    // adding the row first (the guard change), marked until the schema holds the member, then the schema, then the mark off: no deadlock
    const grown = new Map([...REQUIRED_MEMBERS, [BINDING, `${REQUIRED_MEMBERS.get(BINDING)},zz_new`] as const]);
    const mark = new Set([flag]);
    const schema = copyWith(added({ type: 'string', const: 'a_b' }));
    expect(at(lintSet(REAL, { requiredMembers: grown }).findings, 'L5', 'member-lost')).toEqual([flag]);
    expect(lintSet(REAL, { requiredMembers: grown, retiring: mark }).findings).toEqual([]);
    expect(lintSet(schema, { requiredMembers: grown, retiring: mark }).findings).toEqual([]);
    expect(lintSet(schema, { requiredMembers: grown }).findings).toEqual([]);
    // and from then on the member is frozen: deleting it is a finding again
    const dropped = copyWith((s) => { added({ type: 'string', const: 'a_b' })(s); dropMember(BINDING, 'zz_new')(s); });
    expect(at(lintSet(dropped, { requiredMembers: grown }).findings, 'L5', 'member-lost')).toEqual([flag]);
    expect(hits(BASELINE, 'L5', 'member-unlisted')).toEqual([]);
  }, 60_000);

  it('6: an exception is retired the same way: marked, then its def removed, then deleted; a mark never silences more than the exception did', () => {
    const SOURCE = `${COMMON}#/$defs/source`;
    const retiring = EXCEPTIONS.map((e): LintException => (e.where === SOURCE ? { ...e, retiring: true } : e));
    const without = EXCEPTIONS.filter((e) => e.where !== SOURCE);
    const removed = (s: Mut): void => { delete s.files[COMMON]!.$defs.source; };
    // today: the removal alone leaves a stale exception, and the exception alone removed leaves the unreferenced def
    expect(hits(lintSet(copyWith(removed)).findings, 'exception', 'stale').map((f) => f.where)).toEqual([SOURCE]);
    expect(at(lintSet(REAL, { exceptions: without }).findings, 'L1', 'unreferenced')).toEqual([SOURCE]);
    // 1: marked, the def still there (the exception still silences it)
    expect(lintSet(REAL, { exceptions: retiring }).findings).toEqual([]);
    // 2: the def gone: the mark says nothing
    expect(lintSet(copyWith(removed), { exceptions: retiring }).findings).toEqual([]);
    // 3: the exception deleted
    expect(lintSet(copyWith(removed), { exceptions: without }).findings).toEqual([]);
    // a mark silences what its exception silenced and nothing else: another unreferenced def, or the same def under another name
    const another = lintSet(copyWith((s) => { s.files[COMMON]!.$defs.zz_class = { type: 'string', enum: ['a_b'], 'x-oc-authority': true }; }), { exceptions: retiring });
    expect(at(another.findings, 'L1', 'unreferenced')).toEqual([`${COMMON}#/$defs/zz_class`]);
    // an exception that is not marked and matches nothing is still stale
    const stale = EXCEPTIONS.map((e): LintException => (e.where === SOURCE ? { ...e, where: `${COMMON}#/$defs/zz_nothing` } : e));
    expect(hits(lintSet(REAL, { exceptions: stale }).findings, 'exception', 'stale').map((f) => f.where)).toEqual([`${COMMON}#/$defs/zz_nothing`]);
    // the exceptions of the committed list are none of them marked
    expect(EXCEPTIONS.filter((e) => e.retiring !== undefined).every((e) => e.retiring)).toBe(true);
  }, 60_000);
});

describe('what the other specs rely on', () => {
  it('finds each class of common as the lint reads it', () => {
    expect(Object.keys(REAL.files).sort(byCodeUnit)).toEqual(['commands.schema.json', 'common.schema.json', 'envelope.schema.json', 'events.schema.json', 'queries.schema.json', 'surface.schema.json']);
    expect(Object.keys(ASCII_IDENT_CLASSES)).toEqual(['start_instance_name', 'start_repo_id', 'start_commit_sha']);
  });
});
