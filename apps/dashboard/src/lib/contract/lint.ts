// The schema lint of the oc.dashboard@1 contract: rules L1 to L12 of WALKTHROUGH 4.1, with the portable-subset
// allowlist of 2.2 (S1: keywords, pattern grammar, root-only `$id`, `$schema` and `$defs`, no absolute URL) so that no rule can be
// bypassed through a keyword or a nesting it does not walk.
//
// It runs in CI as `lint.spec.ts` over `contract/schema/` (there is no separate CLI: the spec is the entry point)
// and is a guard-set file (DP-48): a PR that touches it may not also touch the schema or the card registry.
//
// Pure apart from `lintDir`, which reads `contract/`. The checks work on the parsed files, so a test builds a mutated
// copy in memory and never edits the committed schema.
//
// Findings are `{rule, check, where, message}`. A finding is silenced only by an entry of the one closed list
// `EXCEPTIONS` (rule, check and exact location, with a reason); an entry that silences nothing is itself a finding
// (`exception`), so a fixed violation cannot leave a stale exception behind.
//
//   L1  a bare `type: "string"` outside `common.schema.json` `$defs` (inside it only a named class, or Authored text); the class
//       of every `$ref` position frozen (POSITION_CLASSES); the bare classes of a command held by a command alone; a def of
//       common that nothing reaches
//   L2  an `Authored` (a def of common that passes L2, and nothing else) without a source subset, a `maxLength` plus byte
//       cap, or (for `_md` positions, and only for them) `md_inert`; an `Authored | Withheld` wrapper that is not exactly that
//   L3  a `HostCode` (a string `enum`) that lacks `x-oc-authority` or holds a value that is not a token
//   L4  a property named label, title, name, description, text, summary, detail, note, reason, message or body that is
//       not `Authored`, `Withheld`, a typed list of them, or a closed code
//   L5  a non-closed object, or a property name that is not wholly `^[a-z][a-z0-9_]{0,47}$`; a member that is optional or nullable
//       and is not frozen as such (OPTIONAL_MEMBERS); a required member that is gone, or that was never frozen (REQUIRED_MEMBERS)
//   L6  a command property named actor, role, principal, owner, channel or source, or `secret` or `value` (banned on every command)
//   L7  the fixture marker anywhere under `contract/`
//   L8  a float type or value, a remote `$ref`, a `$ref` with no `$defs` fragment, or one that does not resolve
//   L9  size budget: worst-case wire size of every request, response, event and bound view under its cap; the limits of index.json
//       (each at least 1, at most its pin), and the cursor class held to `limits.cursor_bytes`
//   L10 every projected field of a bound view is displayed or omitted with a closed reason (shape, not truth); the digest keys of
//       every view frozen (DIGEST_COVERS)
//   L11 `actions[]` has `maxItems` at most 8 and a closed `kind`
//   L12 a `oneOf` is a tagged union: a `required` `const` discriminator, nested unions carrying every ancestor tag
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { MAX_DEPTH, parseFrame, type JsonObject, type JsonValue } from './parse';
import { MAX_FILE_BYTES, SCHEMA_BASE, readSchemaDir, type SchemaFile } from './schema-index';

export type RuleId =
  | 'L1' | 'L2' | 'L3' | 'L4' | 'L5' | 'L6' | 'L7' | 'L8' | 'L9' | 'L10' | 'L11' | 'L12' | 'S1' | 'load' | 'exception';

export interface Finding {
  readonly rule: RuleId;
  /** The sub-check, so that an exception names what it silences and nothing else. */
  readonly check: string;
  /** `file#/$defs/...` for a schema location, a file path for L7. */
  readonly where: string;
  readonly message: string;
  /** The offending values of an enum, for an exception that carries its own grammar. */
  readonly values?: readonly string[];
  /** The def a free-text property resolves to (`file#/$defs/name`), for an exception that names the def it expects. */
  readonly cls?: string;
}

export interface SchemaSet {
  readonly files: Readonly<Record<string, JsonObject>>;
  readonly index: JsonObject;
}

export interface LintException {
  readonly rule: RuleId;
  readonly check: string;
  /** An exact location, or `ANY` for a structural exception that matches by shape (it must still match something). */
  readonly where: string;
  readonly reason: string;
  /** An alternative grammar: the exception silences a finding only when every offending value matches it. */
  readonly grammar?: RegExp;
  /** The def the silenced position must resolve to: a retyped position is a new finding, not this exception. */
  readonly expects?: string;
  /**
   * The entry is being retired (DP-48, in three changes: this guard change marks it, a schema change removes or fixes what it covers, a
   * guard change deletes it). It then does not report itself stale when it matches nothing. It still silences exactly what it silenced.
   */
  readonly retiring?: true;
}

export interface LintStats {
  readonly defs: number;
  readonly boundViews: number;
  readonly unions: number;
  readonly authoredDefs: number;
  readonly hostCodes: number;
  readonly actionLists: number;
  readonly commandProperties: number;
  readonly pricedFrames: number;
  readonly exceptionsUsed: number;
}

export interface LintReport {
  readonly findings: Finding[];
  readonly stats: LintStats;
}

/** The digest keys of each bound view, by view position: each key with the paths it covers. */
export type DigestTable = ReadonlyMap<string, Readonly<Record<string, readonly string[]>>>;

export interface LintOptions {
  readonly exceptions?: readonly LintException[];
  /** The semantic classes of the three ASCII identifier defs of L9 (tests pass a hostile one). */
  readonly identClasses?: Readonly<Record<string, readonly CodePointRange[]>>;
  /** The frozen tables of required members and digest keys (tests replace them to stand where a guard change has deleted a row). */
  readonly requiredMembers?: ReadonlyMap<string, string>;
  readonly digestCovers?: DigestTable;
  /** The rows being retired (tests pass their own); by default RETIRING_ROWS. */
  readonly retiring?: ReadonlySet<string>;
}

export type CodePointRange = readonly [number, number];

export const COMMON = 'common.schema.json';
const QUERIES_FILE = 'queries.schema.json';
const COMMANDS = 'commands.schema.json';
export const ANY = '*';

// ---- the closed lists ---------------------------------------------------------------------------------------------

/** The one closed list of silenced findings. Wave 1 recorded all of these in IMPLEMENTATION_NOTES except the last. */
export const EXCEPTIONS: readonly LintException[] = [
  {
    rule: 'L1', check: 'common-bare', where: `${COMMON}#/$defs/inbox_resolve_note`,
    reason: 'The `note` of inbox.resolve is operator text, sanitised at intake, at most 2 KiB (1.3). It has no 4.1 class: it is neither Authored (no source or truncation is stored) nor OperatorInput (it is sanitised, not rejected).'
  },
  {
    rule: 'L3', check: 'token', where: 'envelope.schema.json#/$defs/error_code', grammar: /^[A-Z][A-Z0-9_]{1,39}$/,
    reason: 'Wire error codes are SCREAMING_SNAKE (1.1, 1.6): the one vocabulary that is not a lower snake token. Its values must match ^[A-Z][A-Z0-9_]{1,39}$.'
  },
  {
    rule: 'L3', check: 'token', where: 'queries.schema.json#/$defs/enabled_op', grammar: /^(?=.{1,64}$)(query|command)(\.[a-z][a-z0-9_]{0,39})+$/,
    reason: String.raw`An enabled op is the dotted wire name of an operation (query.inbox.get), not a token. Its values must match ^(query|command)(\.[a-z][a-z0-9_]{0,39})+$ and be at most 64 characters.`
  },
  {
    rule: 'L4', check: 'free-text', where: 'commands.schema.json#/$defs/inbox_resolve_params/properties/note', expects: `${COMMON}#/$defs/inbox_resolve_note`,
    reason: 'The inbox.resolve note is operator text. It is not a host frame field and is in no digest, key or card (1.3, line 210).'
  },
  {
    rule: 'L4', check: 'free-text', where: 'queries.schema.json#/$defs/grant/properties/name', expects: `${COMMON}#/$defs/HostId`,
    reason: 'A grant name is a host-minted HostId (the merge-map key is {kind, name}), not authored text.'
  },
  ...(
    [
      [`${QUERIES_FILE}#/$defs/project/properties/label`, 'authored_name_or_w'],
      [`${QUERIES_FILE}#/$defs/quota_row/properties/label`, 'authored_name_o_w'],
      ['surface.schema.json#/$defs/surface_orchestrator_overlay_metric_kpi/properties/label', 'authored_name_r_w'],
      ['surface.schema.json#/$defs/surface_orchestrator_overlay_sparkline_series/properties/label', 'authored_name_r_w'],
      ['surface.schema.json#/$defs/surface_workflow_default_metric_kpi/properties/label', 'authored_name_bo_w'],
      ['surface.schema.json#/$defs/surface_workflow_default_sparkline_series/properties/label', 'authored_name_bo_w']
    ] as const
  ).map(
    ([where, cls]): LintException => ({
      rule: 'L2', check: 'position-kind', where, expects: `${COMMON}#/$defs/${cls}`,
      reason: 'A project, quota, metric or sparkline label names a thing: 1.1 sizes it as a name (120 / 480), while the label kind (80 / 320) is the label of an action.'
    })
  ),
  ...(
    [
      ['surface.schema.json#/$defs/timeline_orchestrator_overlay/properties/text', 'authored_detail_r_w'],
      ['surface.schema.json#/$defs/timeline_workflow_default/properties/text', 'authored_detail_bo_w']
    ] as const
  ).map(
    ([where, cls]): LintException => ({
      rule: 'L2', check: 'position-kind', where, expects: `${COMMON}#/$defs/${cls}`,
      reason: 'A timeline entry text is a step description, sized as a detail (300 / 1.2 KiB, 1.1 step-log); the other text positions (check items) are names.'
    })
  ),
  ...(['Authored', 'OperatorIdent', 'source'] as const).map(
    (name): LintException => ({
      rule: 'L1', check: 'unreferenced', where: `${COMMON}#/$defs/${name}`,
      reason: `common.schema.json#/$defs/${name} is reached by no def of another schema file today. Remove the def from the schema in its own change: this exception then matches nothing, and is removed with it.`
    })
  ),
  {
    rule: 'L12', check: 'authored-withheld', where: ANY,
    reason: 'Authored | Withheld has no const tag (open question 2): its two closed branches split on the presence of `placeholder`, so exactly one of them accepts any instance. Matches only a oneOf of one Authored class and Withheld.'
  }
];

/**
 * The bare strings `common.schema.json` may hold besides the `text` of an Authored class. Each is a 4.1 class whose
 * grammar is a semantic rule, not a schema pattern. Anything else bare in common is an L1 finding.
 */
export const COMMON_STRING_CLASSES: ReadonlyMap<string, string> = new Map([
  ['Addr', 'canonical address (oc_address.py grammar, holds spaces)'],
  ['HostUrl', 'canonical endpoint URL (ASCII, a semantic rule)'],
  ['start_instance_name', 'OperatorInput identifier (workflow.start)'],
  ['start_repo_id', 'OperatorInput identifier (workflow.start)'],
  ['start_commit_sha', 'OperatorInput identifier (workflow.start)'],
  ['start_task_title', 'OperatorInput text (workflow.start)'],
  ['start_task_brief', 'OperatorInput text (workflow.start)']
]);

/** L9: an OperatorInput text position costs 2 bytes per byte of its `x-oc-max-bytes` (only `"`, `\`, LF and TAB are escaped). */
export const OPERATOR_TEXT_DEFS: ReadonlySet<string> = new Set(['start_task_title', 'start_task_brief']);

/**
 * L9: the three ASCII identifier defs, named, at 1 byte per character. Their grammar is a semantic rule, so the lint
 * holds the class it admits (1.1, 4.1: `[a-z0-9-]`, `[a-z0-9._-]`, `[0-9a-f]`) and fails if a member is a character
 * the serialisers escape.
 */
export const ASCII_IDENT_CLASSES: Readonly<Record<string, readonly CodePointRange[]>> = {
  start_instance_name: [[0x61, 0x7a], [0x30, 0x39], [0x2d, 0x2d]],
  start_repo_id: [[0x61, 0x7a], [0x30, 0x39], [0x2e, 0x2e], [0x5f, 0x5f], [0x2d, 0x2d]],
  start_commit_sha: [[0x30, 0x39], [0x61, 0x66]]
};

const COMMAND_FORBIDDEN = new Set(['actor', 'role', 'principal', 'owner', 'channel', 'source']);
const SECRET_NAMES = new Set(['secret', 'value']);
const FREE_TEXT_NAMES = new Set(['label', 'title', 'name', 'description', 'text', 'summary', 'detail', 'note', 'reason', 'message', 'body']);
const PRICED_TYPES: ReadonlySet<string> = new Set(['string', 'integer', 'boolean', 'null', 'array', 'object']);
/** An Authored class names its sources by letter, in this order: authored_title_ors is operator, orchestrator and sandbox. */
const SOURCE_BY_LETTER: ReadonlyMap<string, string> = new Map([['b', 'builtin'], ['o', 'operator'], ['r', 'orchestrator'], ['s', 'sandbox']]);
/**
 * The most an Authored text of each kind may hold, from the design rows of 1.1: code points and bytes. A schema may tighten a kind;
 * raising one is a decision for the design, and so for this guard file first (DP-48). `authored` is the generic class.
 */
export const AUTHORED_CEILINGS: ReadonlyMap<string, readonly [number, number]> = new Map([
  ['authored', [4000, 16384]], ['desc', [500, 2048]], ['detail', [300, 1200]], ['entry', [2000, 8192]], ['evidence', [2000, 8192]],
  ['label', [80, 320]], ['name', [120, 480]], ['page', [16384, 16384]], ['summary', [4000, 16384]], ['task_brief', [8192, 8192]],
  ['task_title', [200, 200]], ['title', [200, 800]]
]);
/**
 * The seven limits of index.json (1.1: request 20 KiB, response 256 KiB, event 64 KiB, cursor 512 bytes, bound view 128 KiB, depth 16 and the
 * safe integer). A closed set: index.json may lower one and never raise it, and an extra or a missing key is a finding. A cap that grows would
 * loosen every budget the lint holds a frame to.
 */
export const LIMIT_PINS: ReadonlyMap<string, number> = new Map([
  ['request_bytes', 20480], ['response_bytes', 262144], ['event_bytes', 65536], ['cursor_bytes', 512], ['bound_view_bytes', 131072], ['max_depth', 16], ['safe_integer_max', 9007199254740991]
]);
/** The four limits that cap a frame: the budget reads these, and the rest of LIMIT_PINS are pinned and read by nothing else. */
const FRAME_CAPS: ReadonlySet<string> = new Set(['request_bytes', 'response_bytes', 'event_bytes', 'bound_view_bytes']);
/** The one error frame every error answer is (1.6). */
const ERROR_FRAME = 'envelope.schema.json#/$defs/error_response';
/** The values `x-oc-format` may take (2.2: the registered annotation is the const md_inert), and only on the text of an `_md` Authored. */
/**
 * The Authored kind each property name carries (1.1: a title is 200/800, a name or label 120/480, a detail 300/1.2 KiB, and so on), derived
 * from where the schema uses Authored today. Retargeting a position to a class of another kind would raise its bound and widen its sources
 * (a title to a description is 200 to 500 code points), so a position names its kind here and anything else is a finding. A property that
 * is not listed may not hold an Authored. The few positions that use another kind on purpose are recorded in EXCEPTIONS, each with its reason.
 */
export const POSITION_KINDS: ReadonlyMap<string, string> = new Map([
  ['title', 'title'], ['label', 'label'], ['name', 'name'], ['description', 'desc'], ['text', 'name'], ['detail', 'detail'], ['summary', 'detail'],
  ['summary_md', 'summary'], ['body', 'entry'], ['status', 'name'], ['state', 'name'], ['key', 'name'], ['value', 'name'], ['branch', 'name'],
  ['authored_key', 'name'], ['tool', 'name'], ['guard', 'detail'], ['before', 'detail'], ['after', 'detail'], ['intent', 'desc'], ['rubric', 'desc'],
  ['choices', 'title'], ['evidence', 'evidence'], ['page', 'page'], ['task_title', 'task_title'], ['task_brief_md', 'task_brief']
]);
/** The sources each Authored position allows, as letters (b builtin, o operator, r orchestrator, s sandbox), frozen from the schema as it stands. */
export const POSITION_SOURCES: ReadonlyMap<string, string> = new Map(Object.entries({
  'queries.schema.json#/$defs/action/oneOf/0/properties/label': 'bors',
  'queries.schema.json#/$defs/action/oneOf/1/properties/label': 'bors',
  'queries.schema.json#/$defs/action/oneOf/2/properties/label': 'bors',
  'queries.schema.json#/$defs/action/oneOf/3/properties/label': 'bors',
  'queries.schema.json#/$defs/action/oneOf/4/properties/label': 'bors',
  'queries.schema.json#/$defs/action/oneOf/5/properties/label': 'bors',
  'queries.schema.json#/$defs/action/oneOf/6/properties/label': 'bors',
  'queries.schema.json#/$defs/action/oneOf/7/properties/label': 'bors',
  'queries.schema.json#/$defs/advisory_action/oneOf/0/properties/label': 'r',
  'queries.schema.json#/$defs/advisory_action/oneOf/1/properties/label': 'r',
  'queries.schema.json#/$defs/advisory_action/oneOf/2/properties/label': 'r',
  'queries.schema.json#/$defs/approval_calibration_replay_grant/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_calibration_replay_grant/properties/kind_body/properties/choices': 'ors',
  'queries.schema.json#/$defs/approval_calibration_replay_grant/properties/kind_body/properties/rubric': 'ors',
  'queries.schema.json#/$defs/approval_config_propose_revision/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_head/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_input_lease/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_paid_fallback_grant/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_sandbox_launch_plan/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_workflow_resume_batch/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_workflow_run_lease/properties/intent': 'ors',
  'queries.schema.json#/$defs/approval_workflow_run_lease/properties/kind_body/properties/inputs/properties/task_brief_md': 'or',
  'queries.schema.json#/$defs/approval_workflow_run_lease/properties/kind_body/properties/inputs/properties/task_title': 'or',
  'queries.schema.json#/$defs/change_path_elem/oneOf/1/properties/key': 'bor',
  'queries.schema.json#/$defs/change_row/properties/after': 'bor',
  'queries.schema.json#/$defs/change_row/properties/before': 'bor',
  'queries.schema.json#/$defs/data_inbox_artifact/properties/page': 's',
  'queries.schema.json#/$defs/data_workflow_definition/properties/description': 'bor',
  'queries.schema.json#/$defs/data_workflow_definition/properties/name': 'bor',
  'queries.schema.json#/$defs/inbox_get_advisory/properties/evidence': 'r',
  'queries.schema.json#/$defs/inbox_get_advisory/properties/summary_md': 'r',
  'queries.schema.json#/$defs/inbox_get_advisory/properties/title': 'r',
  'queries.schema.json#/$defs/inbox_get_code_review_anomaly/properties/summary_md': 'bors',
  'queries.schema.json#/$defs/inbox_get_code_review_anomaly/properties/title': 'bors',
  'queries.schema.json#/$defs/inbox_get_code_review_closed/properties/summary_md': 'bors',
  'queries.schema.json#/$defs/inbox_get_code_review_closed/properties/title': 'bors',
  'queries.schema.json#/$defs/inbox_get_code_review_normal/properties/evidence': 'bors',
  'queries.schema.json#/$defs/inbox_get_code_review_normal/properties/summary_md': 'bors',
  'queries.schema.json#/$defs/inbox_get_code_review_normal/properties/title': 'bors',
  'queries.schema.json#/$defs/inbox_get_decision/properties/evidence': 'bors',
  'queries.schema.json#/$defs/inbox_get_decision/properties/summary_md': 'bors',
  'queries.schema.json#/$defs/inbox_get_decision/properties/title': 'bors',
  'queries.schema.json#/$defs/inbox_row_advisory/properties/title': 'r',
  'queries.schema.json#/$defs/inbox_row_anomaly/properties/title': 'bors',
  'queries.schema.json#/$defs/inbox_row_closed/properties/title': 'bors',
  'queries.schema.json#/$defs/inbox_row_decision/properties/title': 'bors',
  'queries.schema.json#/$defs/inbox_row_normal/properties/title': 'bors',
  'queries.schema.json#/$defs/mailbox_row/properties/body': 'ors',
  'queries.schema.json#/$defs/project/properties/label': 'or',
  'queries.schema.json#/$defs/quota_row/properties/label': 'o',
  'queries.schema.json#/$defs/sandbox_summary/properties/branch': 's',
  'queries.schema.json#/$defs/stage/properties/authored_key': 'bor',
  'queries.schema.json#/$defs/stage/properties/guard': 'bor',
  'queries.schema.json#/$defs/stage/properties/name': 'bor',
  'queries.schema.json#/$defs/step_line/properties/detail': 'brs',
  'queries.schema.json#/$defs/thread_entry_agent/oneOf/0/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_agent/oneOf/1/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_operator/oneOf/0/properties/body': 'o',
  'queries.schema.json#/$defs/thread_entry_operator/oneOf/1/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_orchestrator/oneOf/0/properties/body': 'r',
  'queries.schema.json#/$defs/thread_entry_orchestrator/oneOf/1/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_peer/oneOf/0/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_peer/oneOf/1/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_sandbox_local_unverified/oneOf/0/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_sandbox_local_unverified/oneOf/1/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_tool_call/oneOf/0/properties/summary': 's',
  'queries.schema.json#/$defs/thread_entry_tool_call/oneOf/0/properties/tool': 's',
  'queries.schema.json#/$defs/thread_entry_tool_call/oneOf/1/properties/summary': 's',
  'queries.schema.json#/$defs/thread_entry_tool_call/oneOf/1/properties/tool': 's',
  'queries.schema.json#/$defs/thread_entry_tui_input/oneOf/0/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_tui_input/oneOf/1/properties/body': 's',
  'queries.schema.json#/$defs/thread_entry_workflow/oneOf/0/properties/body': 'or',
  'queries.schema.json#/$defs/thread_entry_workflow/oneOf/1/properties/body': 's',
  'queries.schema.json#/$defs/thread_node/properties/title': 'ors',
  'queries.schema.json#/$defs/workflow_summary/properties/name': 'bor',
  'surface.schema.json#/$defs/check_orchestrator_overlay/properties/text': 'r',
  'surface.schema.json#/$defs/check_workflow_default/properties/text': 'bo',
  'surface.schema.json#/$defs/kv_row_orchestrator_overlay/properties/key': 'r',
  'surface.schema.json#/$defs/kv_row_orchestrator_overlay/properties/value': 'r',
  'surface.schema.json#/$defs/kv_row_workflow_default/properties/key': 'bo',
  'surface.schema.json#/$defs/kv_row_workflow_default/properties/value': 'bo',
  'surface.schema.json#/$defs/lane_orchestrator_overlay/properties/state': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_action_chips/properties/title': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_checklist_progress/properties/title': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_kv_table/properties/title': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_lane_health_matrix/properties/title': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_metric_kpi/properties/label': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_metric_kpi/properties/title': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_sparkline_series/properties/label': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_sparkline_series/properties/title': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_status_card/properties/detail': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_status_card/properties/status': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_status_card/properties/title': 'r',
  'surface.schema.json#/$defs/surface_orchestrator_overlay_timeline_log/properties/title': 'r',
  'surface.schema.json#/$defs/surface_workflow_default_action_chips/properties/title': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_checklist_progress/properties/title': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_kv_table/properties/title': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_lane_health_matrix/properties/title': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_metric_kpi/properties/label': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_metric_kpi/properties/title': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_sparkline_series/properties/label': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_sparkline_series/properties/title': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_status_card/properties/detail': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_status_card/properties/title': 'bo',
  'surface.schema.json#/$defs/surface_workflow_default_timeline_log/properties/title': 'bo',
  'surface.schema.json#/$defs/timeline_orchestrator_overlay/properties/text': 'r',
  'surface.schema.json#/$defs/timeline_workflow_default/properties/text': 'bo'
}));
const FORMATS: ReadonlySet<string> = new Set(['md_inert']);
/** The schema files of the contract: a closed list, so that a new file is a decision for this guard file before it is a schema file. */
export const SCHEMA_FILES: readonly string[] = [
  'common.schema.json', 'envelope.schema.json', 'commands.schema.json', 'queries.schema.json', 'events.schema.json', 'surface.schema.json'
];
const BOUND_VIEW_OPS = ['query.approval.get', 'query.inbox.get'];
const START_OP = 'command.workflow.start';
const START_MARGIN_BYTES = 2048;
/** The design's own figure for the workflow.start request at its caps (1.1, V16(b)): five inputs, the maximal envelope, compact JSON. */
const START_WORST_BYTES = 17655;
const MAX_ACTIONS = 8;
const BYTES_PER_CODE_POINT = 6;
/** The keywords of a schema node. `$schema`, `$id` and `$defs` belong to the file root alone: anywhere else they open a second resource or a def the walk never reaches. */
const NODE_KEYWORDS = [
  '$ref', '$comment', 'title', 'description', 'type', 'enum', 'const', 'properties', 'required', 'additionalProperties', 'items',
  'minItems', 'maxItems', 'minLength', 'maxLength', 'pattern', 'minimum', 'maximum', 'oneOf'
];
/** The values `type` may take. `number` may be named, so that L8 reports it as the float type it is. */
const SCHEMA_TYPES: ReadonlySet<string> = new Set(['string', 'integer', 'boolean', 'null', 'array', 'object', 'number']);
/** The keywords that may stand beside `oneOf`, besides the registered annotations: a sibling assertion would be a second schema the walk never reads. */
const ONEOF_COMPANIONS: ReadonlySet<string> = new Set(['oneOf', '$comment', 'title', 'description']);
/** The keywords of a string, which need `type: "string"` exactly. */
const STRING_KEYWORDS = ['pattern', 'minLength', 'maxLength'];
/** A node with none of these accepts any instance. */
const TYPING_KEYWORDS = ['type', '$ref', 'oneOf', 'enum', 'const'];
const ROOT_KEYWORDS = ['$schema', '$id', '$defs', '$comment', 'title', 'description'];
/** The registered annotations (2.2): index.json may not whitelist any other keyword. */
export const ANNOTATION_NAMES: readonly string[] = [
  'x-oc-authority', 'x-oc-covered-not-shown', 'x-oc-deprecated', 'x-oc-digest-covers', 'x-oc-format', 'x-oc-max-bytes', 'x-oc-must-display', 'x-oc-topics'
];
const DIALECT = 'https://json-schema.org/draft/2020-12/schema';
/** The digest fields a bound view may name on `x-oc-digest-covers` (1.3): the covering digest of Tier A, and the two of Tier B. */
const DIGEST_FIELDS = ['/digest', '/content_digest', '/review_pin_v2_sha256'];
/**
 * The files each file may reference besides itself, as the schema is layered today. A command therefore reaches only common and
 * envelope, and the envelope only common, so no command can pull in a read-side def by a chain of refs either. A new file or a new
 * edge is a decision for the guard set first (DP-48).
 */
export const REF_FILES: Readonly<Record<string, readonly string[]>> = {
  'common.schema.json': [],
  'envelope.schema.json': ['common.schema.json'],
  'commands.schema.json': ['common.schema.json', 'envelope.schema.json'],
  'queries.schema.json': ['common.schema.json', 'envelope.schema.json', 'surface.schema.json'],
  'events.schema.json': ['common.schema.json', 'envelope.schema.json', 'queries.schema.json'],
  'surface.schema.json': ['common.schema.json', 'queries.schema.json']
};
const SCHEME_CHAR = /[a-z0-9+.-]/i;
const LETTER = /[a-z]/i;

const REF = /^([a-z]+\.schema\.json)?#\/\$defs\/(\w+)$/;
const PROPERTY_NAME = /^[a-z][a-z0-9_]{0,47}$/;
const TOKEN = /^[a-z][a-z0-9_]{1,39}$/;
const PATH = /^(\/([a-z][a-z0-9_]*|\*))+$/;
const SINGLE_CLASS = /^\^\[((?:A-Z|a-z|0-9|a-f|[_.:/@+])+-?)\]\{(\d+)(?:,(\d+))?\}\$$/;
const REASONS = ['format', 'fence', 'viewer', 'indirection'];

// ---- JSON helpers -------------------------------------------------------------------------------------------------

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

function typesOf(node: JsonObject): string[] {
  const t = node['type'];
  return (Array.isArray(t) ? t : [t]).filter((x): x is string => typeof x === 'string');
}
const hasType = (node: JsonObject, t: string): boolean => typesOf(node).includes(t);

/** A size bound as a number: Infinity when the keyword is absent, negative or not a safe integer, so that a bad bound never prices low. */
function bound(node: JsonObject, key: string): number {
  const v = node[key];
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : Infinity;
}

/** An integer limit (`minimum`, `maximum`) as a number, which may be negative: Infinity when absent or not a safe integer. */
function limit(node: JsonObject, key: string): number {
  const v = node[key];
  return typeof v === 'number' && Number.isSafeInteger(v) ? v : Infinity;
}

/** Sorts by UTF-16 code unit, which is what the pointers and key lists of the contract are ordered by (never the locale). */
export function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

const isAuthoredName = (name: string): boolean => name === 'Authored' || name.startsWith('authored_');
const isWrapperName = (name: string): boolean => name.endsWith('_w');
const isMdName = (name: string): boolean => /_md(_|$)/.test(name);
const bytesOf = (v: JsonValue): number => Buffer.byteLength(JSON.stringify(v), 'utf8');
const show = (n: number): string => (n === Infinity ? 'unbounded' : String(n));

// ---- the walk -----------------------------------------------------------------------------------------------------

interface Visit {
  readonly file: string;
  readonly path: string;
  readonly node: JsonObject;
  readonly root: string;
  /** The property name when this node is the schema of a property. */
  readonly prop: string | null;
  readonly parentPath: string | null;
  /** The schema this node is a property, item or branch of. */
  readonly parent: JsonObject | null;
}

interface Extra {
  readonly values?: readonly string[];
  readonly cls?: string;
}

type Add = (rule: RuleId, check: string, where: string, message: string, extra?: Extra) => void;

interface Resolved {
  readonly node: JsonObject;
  readonly file: string;
  /** The def names followed, in order. */
  readonly chain: string[];
  /** The same defs as `file#/$defs/name`, so that a def of another file with the same name is not mistaken for it. */
  readonly ids: string[];
}

interface Ctx {
  readonly set: SchemaSet;
  readonly add: Add;
  readonly visits: Visit[];
  readonly options: LintOptions;
  readonly classes: Classes;
}

function lookup(set: SchemaSet, file: string, ref: string): { file: string; name: string; node: JsonObject } | null {
  const m = REF.exec(ref);
  if (m === null) return null;
  const f = m[1] ?? file;
  const defs = set.files[f]?.['$defs'];
  const node = isObject(defs) && Object.hasOwn(defs, m[2]!) ? defs[m[2]!] : undefined;
  return isObject(node) ? { file: f, name: m[2]!, node } : null;
}

/** Follows a `$ref` chain to the schema it names; null when a link does not resolve or the chain loops. */
function deref(set: SchemaSet, file: string, node: JsonObject): Resolved | null {
  let cur = node;
  let f = file;
  const chain: string[] = [];
  const ids: string[] = [];
  while (typeof cur['$ref'] === 'string') {
    const t = lookup(set, f, cur['$ref']);
    if (t === null || chain.length >= 16) return null;
    chain.push(t.name);
    ids.push(`${t.file}#/$defs/${t.name}`);
    cur = t.node;
    f = t.file;
  }
  return { node: cur, file: f, chain, ids };
}

interface Walk {
  readonly out: Visit[];
  readonly allowed: ReadonlySet<string>;
  readonly add: Add;
}

/** `type` is a type, or a non-empty list of distinct types. */
function typeProblems(walk: Walk, node: JsonObject, path: string): void {
  if (!('type' in node)) return;
  const t = node['type'];
  const list = Array.isArray(t) ? t : [t];
  const ok = list.length > 0 && list.every((x) => SCHEMA_TYPES.has(x as string)) && new Set(list).size === list.length;
  if (!ok) walk.add('S1', 'type', path, `type ${JSON.stringify(t)} must be one of ${[...SCHEMA_TYPES].join(', ')}, or a non-empty list of distinct ones`);
}

/** What stands beside what: a `$ref` alone, a `oneOf` with annotations only, string keywords only with `type: "string"`, and a type, ref, union, enum or const at all. */
function companionProblems(walk: Walk, node: JsonObject, path: string): void {
  if ('$ref' in node && Object.keys(node).length > 1) walk.add('S1', 'ref-sibling', path, 'a $ref has no other keyword beside it');
  if ('oneOf' in node)
    for (const k of Object.keys(node)) if (!ONEOF_COMPANIONS.has(k) && !k.startsWith('x-oc-')) walk.add('S1', 'oneOf-sibling', path, `keyword ${k} beside oneOf is a second schema the lint does not read`);
  const stringKeyword = STRING_KEYWORDS.find((k) => k in node);
  if (stringKeyword !== undefined && node['type'] !== 'string') walk.add('S1', 'string-type', path, `${stringKeyword} needs type "string" exactly`);
  if (!TYPING_KEYWORDS.some((k) => k in node)) walk.add('S1', 'untyped', path, 'a schema with no type, $ref, oneOf, enum or const accepts any instance');
}

function nodeKeywordProblems(walk: Walk, node: JsonObject, path: string): void {
  for (const k of Object.keys(node)) if (!walk.allowed.has(k)) walk.add('S1', 'keyword', path, `keyword ${k} is outside the portable subset`);
  typeProblems(walk, node, path);
  companionProblems(walk, node, path);
}

function visitSchema(walk: Walk, node: JsonValue | undefined, path: string, at: Pick<Visit, 'file' | 'root' | 'prop' | 'parentPath' | 'parent'>): void {
  if (!isObject(node)) {
    walk.add('S1', 'schema', path, 'a subschema must be an object');
    return;
  }
  walk.out.push({ file: at.file, path, node, root: at.root, prop: at.prop, parentPath: at.parentPath, parent: at.parent });
  nodeKeywordProblems(walk, node, path);
  visitChildren(walk, node, path, at);
}

function visitChildren(walk: Walk, node: JsonObject, path: string, at: Pick<Visit, 'file' | 'root'>): void {
  const below = { file: at.file, root: at.root, parentPath: path, parent: node };
  const props = node['properties'];
  if (props !== undefined && !isObject(props)) walk.add('S1', 'schema', path, 'properties must be an object');
  else if (props !== undefined) for (const [k, v] of Object.entries(props)) visitSchema(walk, v, `${path}/properties/${k}`, { ...below, prop: k });
  const items = node['items'];
  if (items !== undefined) visitSchema(walk, items, `${path}/items`, { ...below, prop: null });
  const one = node['oneOf'];
  if (one !== undefined && !Array.isArray(one)) walk.add('S1', 'schema', path, 'oneOf must be an array');
  else if (one !== undefined) one.forEach((b, i) => visitSchema(walk, b, `${path}/oneOf/${i}`, { ...below, prop: null }));
}

function rootProblems(file: string, doc: JsonObject, rootAllowed: ReadonlySet<string>, add: Add): void {
  for (const k of Object.keys(doc)) if (!rootAllowed.has(k)) add('S1', 'keyword', `${file}#`, `keyword ${k} is outside the portable subset`);
  if (doc['$id'] !== SCHEMA_BASE + file) add('S1', 'id', `${file}#`, `$id must be ${SCHEMA_BASE}${file}`);
  if (doc['$schema'] !== DIALECT) add('S1', 'dialect', `${file}#`, `$schema must be ${DIALECT}`);
}

function collect(set: SchemaSet, allowed: ReadonlySet<string>, rootAllowed: ReadonlySet<string>, add: Add): Visit[] {
  const walk: Walk = { out: [], allowed, add };
  for (const [file, doc] of Object.entries(set.files)) {
    rootProblems(file, doc, rootAllowed, add);
    const defs = doc['$defs'];
    if (!isObject(defs)) add('S1', 'schema', `${file}#`, '$defs must be an object');
    else for (const [name, def] of Object.entries(defs)) visitSchema(walk, def, `${file}#/$defs/${name}`, { file, root: name, prop: null, parentPath: null, parent: null });
  }
  return walk.out;
}

const rootPath = (v: Visit): string => `${v.file}#/$defs/${v.root}`;

// ---- S1 + L8: keywords, numbers and references ---------------------------------------------------------------------

function scanNumbers(value: JsonValue, where: string, add: Add): void {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) add('L8', 'float-value', where, `${value} is not a safe integer`);
  else if (Array.isArray(value)) for (const v of value) scanNumbers(v, where, add);
  else if (isObject(value)) for (const v of Object.values(value)) scanNumbers(v, where, add);
}

/** True when a `scheme://` occurs: the characters just before `://` form a run of scheme characters that holds a letter. */
export function hasUrlScheme(text: string): boolean {
  let at = text.indexOf('://');
  while (at !== -1) {
    let letter = false;
    for (let i = at - 1; i >= 0 && SCHEME_CHAR.test(text.charAt(i)); i--) letter = letter || LETTER.test(text.charAt(i));
    if (letter) return true;
    at = text.indexOf('://', at + 1);
  }
  return false;
}

/** No absolute URL anywhere, in a value or a key, but this contract's own `$id` base and the 2020-12 dialect. */
function scanUrls(value: JsonValue, where: string, add: Add): void {
  if (typeof value === 'string') {
    if (hasUrlScheme(value.replaceAll(DIALECT, '').replaceAll(SCHEMA_BASE, ''))) add('S1', 'url', where, `an absolute URL in ${JSON.stringify(value.slice(0, 60))}`);
  } else if (Array.isArray(value)) for (const v of value) scanUrls(v, where, add);
  else if (isObject(value))
    for (const [k, v] of Object.entries(value)) {
      scanUrls(k, where, add);
      scanUrls(v, where, add);
    }
}

/** 2.2: a `pattern` is one bounded character class, read as a whole string, with m <= n, `maxLength` n and `minLength` at least m. */
function rulePatterns(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const p = v.node['pattern'];
    if (p === undefined) continue;
    const m = typeof p === 'string' ? SINGLE_CLASS.exec(p) : null;
    if (m === null) {
      ctx.add('S1', 'pattern', v.path, `pattern ${JSON.stringify(p)} is not one bounded character class ^[members]{m,n}$`);
      continue;
    }
    const lo = Number(m[2]);
    const hi = Number(m[3] ?? m[2]);
    const min = v.node['minLength'] ?? 0;
    if (lo > hi || hi < 1 || v.node['maxLength'] !== hi || typeof min !== 'number' || min < lo)
      ctx.add('S1', 'pattern-bounds', v.path, `pattern ${JSON.stringify(p)} needs m <= n, maxLength ${hi} and a minLength of at least ${lo}`);
  }
}

function refFileAllowed(file: string, target: string | undefined): boolean {
  return target === undefined || target === file || (Object.hasOwn(REF_FILES, file) && REF_FILES[file]!.includes(target));
}

function ruleL8(ctx: Ctx): void {
  const { set, add } = ctx;
  for (const [file, doc] of Object.entries(set.files)) {
    scanNumbers(doc, `${file}#`, add);
    scanUrls(doc, `${file}#`, add);
  }
  scanNumbers(set.index, 'index.json#', add);
  scanUrls(set.index, 'index.json#', add);
  if (set.index['dialect'] !== DIALECT) add('S1', 'dialect', 'index.json#', `index.json dialect must be ${DIALECT}`);
  for (const v of ctx.visits) {
    if (hasType(v.node, 'number')) add('L8', 'float-type', v.path, 'a float type: fractions travel as integer parts');
    const ref = v.node['$ref'];
    if (ref === undefined) continue;
    if (typeof ref !== 'string' || !REF.test(ref)) add('L8', 'ref', v.path, `$ref ${JSON.stringify(ref)} is remote or has no $defs fragment`);
    else if (!refFileAllowed(v.file, REF.exec(ref)![1]))
      add('L8', 'cross-file', v.path, `${v.file} may reference only ${[v.file, ...(Object.hasOwn(REF_FILES, v.file) ? REF_FILES[v.file]! : [])].join(', ')}: ${ref}`);
    else if (lookup(set, v.file, ref) === null) add('L8', 'dangling', v.path, `$ref ${ref} does not resolve in the schema files`);
    else if (deref(set, v.file, v.node) === null) add('L8', 'dangling', v.path, `$ref ${ref} loops`);
  }
}

// ---- L1 -----------------------------------------------------------------------------------------------------------

/** The def ids of the dispatched request frames, where `x-oc-topics` belongs. */
function requestFrameIds(set: SchemaSet): Set<string> {
  const dispatch = isObject(set.index['dispatch']) ? set.index['dispatch'] : {};
  const requests = isObject(dispatch['requests']) ? Object.values(dispatch['requests']) : [];
  return new Set(requests.filter((r): r is string => typeof r === 'string'));
}

/**
 * Where each registered annotation may appear: the `where` its entry in index.json names (2.2). The lint holds the registry to these values
 * (a registry that says something looser is a finding), and holds each annotation to its `where`. `bound_view` is L10's (a view annotation
 * on anything but a bound view is its `placement`), and `x-oc-format` is held further to the text of an `_md` Authored by L2.
 */
export const ANNOTATION_WHERE: ReadonlyMap<string, string> = new Map([
  ['x-oc-authority', 'string_enum'], ['x-oc-covered-not-shown', 'bound_view'], ['x-oc-deprecated', 'any_def'], ['x-oc-digest-covers', 'bound_view'],
  ['x-oc-format', 'string_def'], ['x-oc-max-bytes', 'string_def'], ['x-oc-must-display', 'bound_view'], ['x-oc-topics', 'request_frame']
]);

/** What each `where` means for a schema node `v` (a bound view is L10's). */
const WHERE_OK: ReadonlyMap<string, (v: Visit, requests: ReadonlySet<string>) => boolean> = new Map([
  ['string_enum', (v) => v.node['type'] === 'string' && 'enum' in v.node],
  ['string_def', (v) => v.node['type'] === 'string'],
  ['any_def', (v) => v.path === rootPath(v)],
  ['request_frame', (v, requests) => requests.has(v.path)]
]);

function ruleAnnotationPlacement(ctx: Ctx): void {
  const registry = isObject(ctx.set.index['annotations']) ? ctx.set.index['annotations'] : {};
  for (const [key, where] of ANNOTATION_WHERE) {
    const entry = registry[key];
    const said = isObject(entry) ? entry['where'] : undefined;
    if (entry !== undefined && !(Array.isArray(said) && said.length === 1 && said[0] === where))
      ctx.add('S1', 'registry-where', `index.json#/annotations/${key}`, `the registry says ${JSON.stringify(said)} for ${key}, the design says [${JSON.stringify(where)}]`);
  }
  const requests = requestFrameIds(ctx.set);
  for (const v of ctx.visits)
    for (const [key, where] of ANNOTATION_WHERE) {
      const ok = WHERE_OK.get(where);
      if (key in v.node && ok !== undefined && !ok(v, requests)) ctx.add('S1', 'annotation-placement', v.path, `${key} belongs on ${where}`);
    }
}

function ruleL1(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const n = v.node;
    if (!hasType(n, 'string') || 'enum' in n || 'const' in n || 'pattern' in n) continue;
    if (v.file !== COMMON) {
      ctx.add('L1', 'bare', v.path, 'a bare string outside common.schema.json $defs: use a class of common, an enum, a const or a pattern');
      continue;
    }
    const isClass = v.path === rootPath(v) && COMMON_STRING_CLASSES.has(v.root);
    const isText = v.prop === 'text' && v.parentPath === rootPath(v) && isAuthoredName(v.root) && !isWrapperName(v.root);
    if (!isClass && !isText) ctx.add('L1', 'common-bare', v.path, 'a bare string in common.schema.json that is neither a named string class nor the text of an Authored');
  }
}

/** A def of common that is an Authored class (by name, so that a broken one is still refused) or the Withheld. */
const isAuthoredOrWithheld = (id: string): boolean => id.startsWith(`${COMMON}#/$defs/`) && (isAuthoredName(id.split('/').pop()!) || id === WITHHELD_ID);

/** The def of common a position names, by name: the end of its `$ref` chain, unless that is an Authored class, a wrapper or the Withheld (L2 holds those). */
function commonClassOf(set: SchemaSet, v: Visit): string | null {
  const last = deref(set, v.file, v.node)?.ids.at(-1);
  if (last?.startsWith(`${COMMON}#/$defs/`) !== true || isAuthoredOrWithheld(last)) return null;
  return last.split('/').pop()!;
}

/** The common class of every `$ref` position that is not Authored, as the table freezes it: `file#/$defs/def` plus the path below it, by position. */
export function positionClasses(set: SchemaSet): Map<string, string> {
  const out = new Map<string, string>();
  for (const v of collect(set, new Set(NODE_KEYWORDS), new Set(ROOT_KEYWORDS), () => undefined)) {
    const held = commonClassOf(set, v);
    if (held !== null) out.set(v.path, held);
  }
  return out;
}

/**
 * Every position that names a def of common by `$ref` (a host id, a number, a digest, an address, a URL, an operator text) names, in
 * POSITION_CLASSES, the class it held when the table was frozen. A position that names another class is a retargeted position (an `intent`
 * moved to an operator text would carry free text that no Authored cap or source holds), a position that is not in the table is a new one, and
 * a frozen position that now names no class of common was retyped. All three are a decision for this guard file first (DP-48): the table says
 * what each position is, and the schema may not move one. A position that is gone from the schema leaves its row behind, which says nothing.
 */
function rulePositionClasses(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const held = commonClassOf(ctx.set, v);
    const frozen = POSITION_CLASSES.get(v.path) ?? null;
    if (held === frozen) continue;
    if (held === null) ctx.add('L1', 'class-lost', v.path, `this position was frozen as a ${frozen} and names no class of common now: a retyped position is a decision for this guard file first`, { cls: frozen! });
    else if (frozen === null) ctx.add('L1', 'class-unlisted', v.path, `this position names ${held} and is not in POSITION_CLASSES: a new position is a decision for this guard file first`, { cls: held });
    else ctx.add('L1', 'class-retarget', v.path, `this position was frozen as a ${frozen} and names ${held} now: a retargeted position is a decision for this guard file first`, { cls: held });
  }
}

/** The positions a command-only class may be held at, by the id of the def; undefined for any other def. */
const commandOnlyWhere = (id: string): readonly string[] | undefined => (id.startsWith(`${COMMON}#/$defs/`) ? COMMAND_ONLY_CLASSES.get(id.split('/').pop()!) : undefined);

/** A command-only class, named by a `$ref` chain, is held outside commands.schema.json never, and inside it only at its own positions. */
function ruleCommandOnly(ctx: Ctx): void {
  for (const v of ctx.visits) {
    // a class is a string def with no ref of its own, so it is the end of any chain that names it
    const id = deref(ctx.set, v.file, v.node)?.ids.at(-1);
    const where = id === undefined ? undefined : commandOnlyWhere(id);
    if (id === undefined || where === undefined) continue;
    if (v.file !== COMMANDS) ctx.add('L1', 'command-only', v.path, `${id} is OperatorInput of a command: a frame outside commands.schema.json may not name it`, { cls: id });
    else if (!where.includes(v.path)) ctx.add('L1', 'command-only-position', v.path, `${id} may be held only at ${where.join(', ')}`, { cls: id });
  }
}

/** A def of common that nothing in the other schema files reaches, through refs, is a class no frame uses and no review has read: it is refused. */
function ruleUnreferenced(ctx: Ctx): void {
  const seeds = Object.entries(ctx.set.files).filter(([file]) => file !== COMMON).flatMap(([file, doc]) => Object.keys(isObject(doc['$defs']) ? doc['$defs'] : {}).map((n) => `${file}#/$defs/${n}`));
  const used = reachable(ctx.set, seeds);
  for (const [name] of commonDefs(ctx.set)) if (!used.has(idOf(name))) ctx.add('L1', 'unreferenced', idOf(name), 'a def of common.schema.json that no def of another schema file reaches: a class nothing uses is not a class to keep');
}

// ---- L2: what an Authored is --------------------------------------------------------------------------------------

/** The Authored classes of this schema: defs of `common.schema.json` that pass L2, and the one Withheld, by `file#/$defs/name`. */
interface Classes {
  readonly authored: ReadonlySet<string>;
  /** The Authored classes whose `type` is exactly "object": the only ones a wrapper may name (a nullable one would accept null at every position). */
  readonly plain: ReadonlySet<string>;
  readonly wrappers: ReadonlySet<string>;
  readonly withheld: boolean;
}

const WITHHELD_ID = `${COMMON}#/$defs/Withheld`;
const commonDefs = (set: SchemaSet): [string, JsonValue][] => {
  const defs = set.files[COMMON]?.['$defs'];
  return isObject(defs) ? Object.entries(defs) : [];
};
const idOf = (name: string): string => `${COMMON}#/$defs/${name}`;
const commonDef = (set: SchemaSet, name: string): JsonValue | undefined => commonDefs(set).find(([n]) => n === name)?.[1];

interface AuthoredName {
  readonly kind: string;
  readonly letters: string;
}

/** `Authored`, or `authored_<kind>_<letters>[_md][_n]` with the letters among b, o, r, s: the kind and the sources the name states. */
function authoredName(name: string): AuthoredName | null {
  if (name === 'Authored') return { kind: 'authored', letters: 'bors' };
  const rest = name.split('_').slice(1); // the name starts with `authored_`: only Authored names are asked
  if (rest.at(-1) === 'n') rest.pop();
  if (rest.at(-1) === 'md') rest.pop();
  const letters = rest.pop() ?? '';
  const kind = rest.join('_');
  return kind !== '' && letters !== '' && [...letters].every((l) => SOURCE_BY_LETTER.has(l)) ? { kind, letters } : null;
}

/** The sources of an Authored are some of the letters of its name, in the order of the name: a schema may narrow a class, never widen or reorder it. */
function sourceProblems(props: JsonObject, spec: AuthoredName | null): string[] {
  if (spec === null) return ['name'];
  const source = props['source'];
  const sources = isObject(source) ? source['enum'] : undefined;
  const expected = [...spec.letters].map((l) => SOURCE_BY_LETTER.get(l));
  const at = Array.isArray(sources) ? sources.map((v) => expected.indexOf(v as string)) : [];
  const ok = at.length > 0 && at.every((i, k) => i >= 0 && (k === 0 || i > at[k - 1]!));
  return ok ? [] : ['source'];
}

/** A text of a string type, bounded in code points and in bytes, and within the design's ceiling for its kind. */
function textProblems(text: JsonValue | undefined, spec: AuthoredName | null): string[] {
  if (!isObject(text)) return ['bounds'];
  const out: string[] = [];
  const length = bound(text, 'maxLength');
  const bytes = bound(text, 'x-oc-max-bytes');
  if (!hasType(text, 'string') || length < 1 || bytes < length || bytes === Infinity) out.push('bounds');
  if (text['type'] !== 'string') out.push('text-type');
  const ceiling = spec === null ? undefined : AUTHORED_CEILINGS.get(spec.kind);
  if (spec !== null && ceiling === undefined) out.push('kind');
  else if (ceiling !== undefined && (length > ceiling[0] || bytes > ceiling[1])) out.push('ceiling');
  return out;
}

/** A closed object of exactly text, source and truncated (a boolean), with those three required, that is an object and no Withheld. */
function shapeProblems(name: string, def: JsonObject, props: JsonObject): string[] {
  const out: string[] = [];
  const required = def['required'];
  if (!Array.isArray(required) || !['text', 'source', 'truncated'].every((r) => required.includes(r))) out.push('required');
  // closed, and without `placeholder`: a Withheld never validates as an Authored, so the two split on that property (L12)
  if (def['additionalProperties'] !== false || Object.hasOwn(props, 'placeholder')) out.push('closed');
  if (Object.keys(props).sort(byCodeUnit).join(',') !== 'source,text,truncated') out.push('properties');
  const truncated = props['truncated'];
  if (!isObject(truncated) || truncated['type'] !== 'boolean' || Object.keys(truncated).length !== 1) out.push('truncated');
  // an object; only a `_n` class (a nullable label, never inside a wrapper) may also be null
  if (def['type'] !== 'object' && !(name.endsWith('_n') && typesOf(def).length === 2 && hasType(def, 'object') && hasType(def, 'null'))) out.push('type');
  return out;
}

/** The L2 problems of one Authored class def, by check name. */
function authoredProblems(name: string, def: JsonObject): string[] {
  const props = isObject(def['properties']) ? def['properties'] : {};
  const text = props['text'];
  const spec = authoredName(name);
  const md = isObject(text) && text['x-oc-format'] === 'md_inert';
  return [...sourceProblems(props, spec), ...textProblems(text, spec), ...(isMdName(name) === md ? [] : ['md-inert']), ...shapeProblems(name, def, props)];
}

/** The Withheld: a closed object of exactly placeholder (the const WITHHELD string) and reason_code (a HostCode string enum), both required. */
function isWithheld(set: SchemaSet, def: JsonValue | undefined): boolean {
  if (!isObject(def)) return false;
  const props = isObject(def['properties']) ? def['properties'] : {};
  const tag = props['placeholder'];
  const code = isObject(props['reason_code']) ? deref(set, COMMON, props['reason_code'])?.node : undefined;
  const required = def['required'];
  const typed = def['type'] === 'object' && def['additionalProperties'] === false;
  const placeholder = isObject(tag) && tag['type'] === 'string' && tag['const'] === 'WITHHELD' && Object.keys(tag).length === 2;
  const exact = Object.keys(props).sort(byCodeUnit).join(',') === 'placeholder,reason_code' && Array.isArray(required) && required.includes('placeholder') && required.includes('reason_code');
  return typed && placeholder && exact && code?.['type'] === 'string' && Array.isArray(code['enum']) && code['enum'].length > 0;
}

/** The def ids a wrapper branch names: a branch that is exactly one `$ref`, resolved from common, else nothing. */
function branchIds(set: SchemaSet, branch: JsonValue): string[] {
  if (!isObject(branch) || Object.keys(branch).length !== 1) return [];
  return deref(set, COMMON, branch)?.ids ?? [];
}

/** `{oneOf: [{$ref: Authored class}, {$ref: Withheld}]}` and nothing more, in either order, each branch resolved from common to its full id. */
function isWrapperDef(set: SchemaSet, def: JsonObject, plain: ReadonlySet<string>): boolean {
  const one = def['oneOf'];
  const ids = Array.isArray(one) ? one.map((b) => branchIds(set, b)) : [];
  const keys = Object.keys(def).filter((k) => k !== '$comment');
  return keys.length === 1 && ids.length === 2 && ids.filter((c) => c.length === 1 && plain.has(c[0]!)).length === 1 && ids.filter((c) => c.length === 1 && c[0] === WITHHELD_ID).length === 1;
}

function computeClasses(set: SchemaSet): Classes {
  const all = commonDefs(set);
  const authored = new Set(
    all.filter(([n, d]) => isObject(d) && isAuthoredName(n) && !isWrapperName(n) && authoredProblems(n, d).length === 0).map(([n]) => idOf(n))
  );
  const plain = new Set([...authored].filter((id) => all.some(([n, d]) => idOf(n) === id && isObject(d) && d['type'] === 'object')));
  const withheld = isWithheld(set, all.find(([n]) => n === 'Withheld')?.[1]);
  const wrappers = new Set(
    withheld ? all.filter(([n, d]) => isObject(d) && isAuthoredName(n) && isWrapperName(n) && isWrapperDef(set, d, plain)).map(([n]) => idOf(n)) : []
  );
  return { authored, plain, wrappers, withheld };
}

const AUTHORED_MESSAGES: Readonly<Record<string, string>> = {
  name: 'an Authored class is named Authored or authored_<kind>_<letters>[_md][_n], the letters among b, o, r, s',
  source: 'the source enum of an Authored is a non-empty subset of the sources its name states by letter, in the order of the name',
  bounds: 'an Authored text needs a maxLength (code points) and an x-oc-max-bytes of at least that many bytes',
  'text-type': 'an Authored text has type "string" exactly, never nullable',
  kind: 'an Authored kind has no design ceiling in AUTHORED_CEILINGS',
  ceiling: 'an Authored text is above the design ceiling of its kind (1.1), in code points or bytes',
  properties: 'an Authored has exactly the properties text, source and truncated',
  truncated: 'the truncated of an Authored is exactly {type: boolean}',
  'md-inert': 'x-oc-format "md_inert" belongs to the _md classes and to no other',
  required: 'an Authored requires text, source and truncated',
  closed: 'an Authored is a closed object with no `placeholder` property',
  type: 'an Authored has type "object" (a `_n` class may also be null)'
};

function ruleL2Classes(ctx: Ctx): void {
  for (const [name, def] of commonDefs(ctx.set)) {
    if (!isAuthoredName(name)) continue;
    const where = idOf(name);
    if (!isWrapperName(name)) {
      for (const check of isObject(def) ? authoredProblems(name, def) : ['source']) ctx.add('L2', check, where, AUTHORED_MESSAGES[check]!);
    } else if (!ctx.classes.wrappers.has(where)) {
      ctx.add('L2', 'wrapper', where, 'a _w def is exactly a oneOf of one Authored class of common and the Withheld of common, and nothing else');
    }
  }
  if (!ctx.classes.withheld) ctx.add('L2', 'withheld', WITHHELD_ID, 'Withheld must be a closed object requiring placeholder (const WITHHELD) and reason_code');
}

/** A nullable `_n` class is for the label of an action (open question 3) and nowhere else: a must-display field that could be null would show nothing at all. */
function ruleL2Nullable(ctx: Ctx): void {
  const actionItems = new Set<JsonObject>(actionLists(ctx).flatMap((l) => l.leaves.map((x) => x.node)));
  for (const v of ctx.visits) {
    // by name, so that a nullable class that fails L2 is refused in the wrong position as well
    if (!deref(ctx.set, v.file, v.node)?.ids.some((id) => id.startsWith(`${COMMON}#/$defs/authored_`) && id.endsWith('_n'))) continue;
    const label = v.prop === 'label'; // a property always has its parent
    const required = label ? v.parent!['required'] : undefined;
    if (!label || !actionItems.has(v.parent!) || !Array.isArray(required) || !required.includes('action_id'))
      ctx.add('L2', 'nullable-position', v.path, 'a nullable (_n) Authored may be used only as the `label` of an action: an item of an action list that requires its action_id');
  }
}

/**
 * An _md position names only _md classes, and only an _md position does (an OperatorInput request field is not Authored: L1 holds it). Every
 * Authored class the position holds counts, through `$ref`, each `oneOf` branch and an array's items: one class of the other kind in a union is
 * a finding, and so is a list of titles under an `_md` name.
 */
function ruleL2MdPositions(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const md = v.prop !== null && v.prop.endsWith('_md');
    const wrong = v.prop === null ? [] : authoredIdsAt(ctx, v).filter((id) => isMdName(id.split('/').pop()!) !== md);
    if (wrong.length > 0) ctx.add('L2', 'md-position', v.path, `the position ${v.prop} is ${md ? '' : 'not '}named _md but holds ${wrong.join(', ')}`);
  }
}

/** `x-oc-format` takes only the registered value, and sits only on the text of an `_md` Authored class of common. */
function ruleL2Formats(ctx: Ctx): void {
  for (const v of ctx.visits) {
    if (!('x-oc-format' in v.node)) continue;
    const value = v.node['x-oc-format'];
    const onMdText = v.file === COMMON && v.prop === 'text' && v.parentPath === rootPath(v) && isAuthoredName(v.root) && !isWrapperName(v.root) && isMdName(v.root);
    if (typeof value !== 'string' || !FORMATS.has(value) || !onMdText)
      ctx.add('L2', 'format', v.path, `x-oc-format ${JSON.stringify(value)} is allowed only as ${[...FORMATS].join(', ')} on the text of an _md Authored class of common`);
  }
}

/** Not a def id: what a walk holds where it stopped at the depth limit (a position's defs, a bound view's paths), so that the stop is seen and never silent. */
const DEPTH_STOP = '#depth-limit';

/**
 * Every def a position names, through `$ref`, each `oneOf` branch and an array's items, down to 16 levels of nesting (the depth of JSON the
 * contract allows, so a file of nested arrays inline never reaches it, and only a chain of defs can). Below that it holds DEPTH_STOP.
 */
function defIdsIn(ctx: Ctx, file: string, node: JsonObject, depth: number): string[] {
  const r = deref(ctx.set, file, node);
  if (depth > MAX_DEPTH) return [DEPTH_STOP];
  if (r === null) return [];
  const one = r.node['oneOf'];
  const items = r.node['items'];
  const below = [...(Array.isArray(one) ? one : []), ...(isObject(items) ? [items] : [])].filter(isObject);
  return [...r.ids, ...below.flatMap((b) => defIdsIn(ctx, r.file, b, depth + 1))];
}

/** The Authored classes a position holds, in any of those shapes. */
function authoredIdsAt(ctx: Ctx, v: Visit): string[] {
  return defIdsIn(ctx, v.file, v.node, 0).filter((id) => ctx.classes.authored.has(id) || ctx.classes.wrappers.has(id));
}

/** The kind of an Authored class (or its wrapper) by id. */
function kindOfId(id: string): string | undefined {
  const name = id.split('/').pop()!;
  return authoredName(isWrapperName(name) ? name.slice(0, -2) : name)?.kind;
}

/** A property holds the Authored kind its name is listed with, and only a listed property holds an Authored at all. */
function ruleL2Positions(ctx: Ctx): void {
  for (const v of ctx.visits) {
    if (v.prop !== null && defIdsIn(ctx, v.file, v.node, 0).includes(DEPTH_STOP))
      ctx.add('L2', 'position-depth', v.path, `this property nests lists or unions deeper than ${MAX_DEPTH} levels: what is below is not read, so no Authored may sit there`);
    const ids = v.prop === null ? [] : authoredIdsAt(ctx, v);
    if (ids.length === 0) continue;
    const expected = POSITION_KINDS.get(v.prop!);
    const wrong = ids.find((id) => kindOfId(id) !== expected);
    if (expected === undefined) ctx.add('L2', 'position-unlisted', v.path, `property ${v.prop} holds an Authored but is not in POSITION_KINDS: a new Authored position is a decision for this guard file first`);
    else if (wrong !== undefined) ctx.add('L2', 'position-kind', v.path, `property ${v.prop} is the ${expected} kind, and holds ${wrong} (the ${kindOfId(wrong)} kind)`, { cls: wrong });
  }
}

/** The letters of the sources a class (or its wrapper) allows, in the order b, o, r, s. Only valid classes are asked, and a valid class has its source enum. */
function sourceLettersOf(set: SchemaSet, id: string): string {
  const name = id.split('/').pop()!;
  const def = commonDefs(set).find(([n]) => n === (isWrapperName(name) ? name.slice(0, -2) : name))![1] as JsonObject;
  const sources = ((def['properties'] as JsonObject)['source'] as JsonObject)['enum'] as JsonValue[];
  return [...SOURCE_BY_LETTER].filter(([, word]) => sources.includes(word)).map(([letter]) => letter).join('');
}

/**
 * Each Authored position allows the sources frozen for it in POSITION_SOURCES, and a subset of them: a schema may narrow a position and may
 * not widen it, by moving it to another class, by renaming a class, or by widening the class's own sources. A position that is not in the
 * table is a new Authored position, and is a decision for this guard file first (DP-48). A frozen position that holds no Authored
 * class now was retyped (to a bare string, a pattern string, an address, a URL, an operator text): that is a finding too, so that every
 * row here still holds what it froze, and POSITION_CLASSES holds the rest of the positions.
 */
function ruleL2PositionSources(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const ids = v.prop === null ? [] : authoredIdsAt(ctx, v);
    if (ids.length === 0) {
      // a frozen Authored position that holds something else now (a bare string, a pattern string, an Addr, a HostUrl) is a retyped position
      if (POSITION_SOURCES.has(v.path)) ctx.add('L2', 'position-lost', v.path, 'this position was frozen as an Authored position and holds no Authored class now: a retyped position is a decision for this guard file first');
      continue;
    }
    const held = [...'bors'].filter((l) => ids.some((id) => sourceLettersOf(ctx.set, id).includes(l))).join('');
    const allowed = POSITION_SOURCES.get(v.path);
    if (allowed === undefined) ctx.add('L2', 'position-source-unlisted', v.path, `this Authored position (sources ${held}) is not in POSITION_SOURCES: a new position is a decision for this guard file first`, { values: [held] });
    else if ([...held].some((l) => !allowed.includes(l))) ctx.add('L2', 'position-source', v.path, `this position allows the sources ${allowed} and holds ${ids.join(', ')} (sources ${held}): a schema may narrow a position, never widen it`);
  }
}

function ruleL2(ctx: Ctx): void {
  ruleL2Classes(ctx);
  ruleL2Positions(ctx);
  ruleL2PositionSources(ctx);
  ruleL2Nullable(ctx);
  ruleL2MdPositions(ctx);
  ruleL2Formats(ctx);
}

// ---- L3 -----------------------------------------------------------------------------------------------------------

/** The token finding of one enum: the finding carries every value, so that an exception with its own grammar can replace the token rule only if all of them match it. */
function tokenProblem(ctx: Ctx, v: Visit): void {
  const values = v.node['enum'];
  const all = Array.isArray(values) ? values.map(String) : ['<not a list>'];
  const bad = Array.isArray(values) ? values.filter((x) => typeof x !== 'string' || !TOKEN.test(x)).map(String) : all;
  if (bad.length > 0) ctx.add('L3', 'token', v.path, `HostCode values must match ^[a-z][a-z0-9_]{1,39}$: ${JSON.stringify(bad).slice(0, 120)}`, { values: all });
}

function ruleL3(ctx: Ctx): number {
  let codes = 0;
  for (const v of ctx.visits) {
    const n = v.node;
    if (Array.isArray(n['enum']) && n['enum'].length === 0) ctx.add('L3', 'empty-enum', v.path, 'an enum with no member accepts no instance at all');
    // a string, or an enum that names no type (it would otherwise escape the rule)
    if (!hasType(n, 'string') && !('enum' in n && typesOf(n).length === 0)) continue;
    const authority = n['x-oc-authority'];
    if ('enum' in n) {
      codes++;
      if (typeof authority !== 'boolean') ctx.add('L3', 'authority', v.path, 'a HostCode enum declares x-oc-authority as true or false');
      tokenProblem(ctx, v);
    } else if (authority !== undefined) ctx.add('L3', 'not-enum', v.path, 'a HostCode is a closed enum: x-oc-authority on a string that is not one');
  }
  return codes;
}

// ---- L4 -----------------------------------------------------------------------------------------------------------

/** A closed code: an enum that passes L3 (a boolean `x-oc-authority`, token values), or a const that is a token or null. */
function isClosedCode(n: JsonObject): boolean {
  const values = n['enum'];
  if (Array.isArray(values)) return typeof n['x-oc-authority'] === 'boolean' && values.length > 0 && values.every((x) => typeof x === 'string' && TOKEN.test(x));
  return 'const' in n && (n['const'] === null || (typeof n['const'] === 'string' && TOKEN.test(n['const'])));
}

/** What a property named like free text may be: Authored, Withheld, a list of them, or a closed code. */
function isTextSafe(classes: Classes, set: SchemaSet, file: string, node: JsonObject, depth = 0): boolean {
  const r = deref(set, file, node);
  if (r === null) return false;
  if (r.ids.some((id) => classes.authored.has(id) || classes.wrappers.has(id) || (id === WITHHELD_ID && classes.withheld))) return true;
  if (isClosedCode(r.node)) return true;
  const items = r.node['items'];
  // a list and nothing else: a `["array","string"]` would also admit a bare string
  return r.node['type'] === 'array' && isObject(items) && depth < 4 && isTextSafe(classes, set, r.file, items, depth + 1);
}

function ruleL4(ctx: Ctx): void {
  for (const v of ctx.visits) {
    if (v.prop === null || !FREE_TEXT_NAMES.has(v.prop)) continue;
    if (v.file === COMMON && v.prop === 'text' && v.parentPath === rootPath(v) && isAuthoredName(v.root) && !isWrapperName(v.root)) continue; // Authored.text is the class itself
    if (!isTextSafe(ctx.classes, ctx.set, v.file, v.node)) {
      const cls = deref(ctx.set, v.file, v.node)?.ids.at(-1);
      ctx.add('L4', 'free-text', v.path, `property ${v.prop} must be Authored, Withheld, a typed list of them or a closed code`, cls === undefined ? {} : { cls });
    }
  }
}

// ---- L5 -----------------------------------------------------------------------------------------------------------

/** `type: "object"` exactly; a nullable `_n` Authored class of common may also be null. */
function isObjectType(v: Visit): boolean {
  const nullableClass = v.file === COMMON && v.path === rootPath(v) && v.root.endsWith('_n') && isAuthoredName(v.root);
  return v.node['type'] === 'object' || (nullableClass && typesOf(v.node).length === 2 && hasType(v.node, 'object') && hasType(v.node, 'null'));
}

/** The L5 problems of one object-like schema: a type, closed, a required list of its own properties, and property names that are wholly the grammar. */
function objectProblems(ctx: Ctx, v: Visit, props: JsonObject | null): void {
  const n = v.node;
  const required = n['required'];
  if (!isObjectType(v)) ctx.add('L5', 'type', v.path, 'an object schema has type "object" exactly (only a _n class of common is also null)');
  if (n['additionalProperties'] !== false) ctx.add('L5', 'closed', v.path, 'an object must set additionalProperties to false');
  if (!Array.isArray(required) || !required.every((r) => typeof r === 'string' && props !== null && Object.hasOwn(props, r)))
    ctx.add('L5', 'required', v.path, 'an object needs a required list naming only its own properties');
  for (const k of Object.keys(props ?? {})) if (!PROPERTY_NAME.test(k)) ctx.add('L5', 'name', `${v.path}/properties/${k}`, `property name ${JSON.stringify(k)} is not wholly ^[a-z][a-z0-9_]{0,47}$`);
}

function ruleL5(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const n = v.node;
    const props = isObject(n['properties']) ? n['properties'] : null;
    // anything that looks like an object schema, typed or not: an open map has no `properties` at all
    if (hasType(n, 'object') || props !== null || 'additionalProperties' in n || 'required' in n) objectProblems(ctx, v, props);
  }
}

/** True when a schema accepts null: a null type, const or enum member, here or through its refs and `oneOf` branches (past the depth limit it is taken to). */
function allowsNull(set: SchemaSet, file: string, node: JsonObject, depth: number): boolean {
  const r = deref(set, file, node);
  if (r === null) return false;
  const n = r.node;
  if (depth > MAX_DEPTH || hasType(n, 'null') || n['const'] === null || (Array.isArray(n['enum']) && n['enum'].includes(null))) return true;
  const one = n['oneOf'];
  return Array.isArray(one) && one.some((b) => isObject(b) && allowsNull(set, r.file, b, depth + 1));
}

/** What a position leaves open: `o` when it is a property that is not required, `n` when it accepts null. */
function looseness(set: SchemaSet, v: Visit): string {
  const optional = v.prop !== null && !(Array.isArray(v.parent!['required']) && v.parent!['required'].includes(v.prop));
  return (optional ? 'o' : '') + (allowsNull(set, v.file, v.node, 0) ? 'n' : '');
}

/** The optional and the nullable positions of the schema, as the table freezes them: position to the letters it holds. */
export function openPositions(set: SchemaSet): Map<string, string> {
  const out = new Map<string, string>();
  for (const v of collect(set, new Set(NODE_KEYWORDS), new Set(ROOT_KEYWORDS), () => undefined)) {
    const held = looseness(set, v);
    if (held !== '') out.set(v.path, held);
  }
  return out;
}

/**
 * A member that may be left out (`o`) or may be null (`n`) is an absent field a consumer has to handle, and a field that quietly leaves
 * `required` drops a guarantee the rest of the contract leans on (a bound view that omits what it must show, a command that omits what it
 * must name). OPTIONAL_MEMBERS freezes every one of them as the schema stands: a position that is open and not listed with that letter is a
 * finding, and so is a new one. Making a member required, or non-null, only tightens, and leaves its row behind, which says nothing.
 */
function ruleOptionalMembers(ctx: Ctx): void {
  for (const v of ctx.visits) {
    const held = looseness(ctx.set, v);
    const allowed = OPTIONAL_MEMBERS.get(v.path) ?? '';
    for (const letter of held) {
      if (allowed.includes(letter)) continue;
      const optional = letter === 'o';
      ctx.add('L5', optional ? 'optional-member' : 'nullable-member', v.path, `this position ${optional ? 'may be left out (it is not in required)' : 'accepts null'} and OPTIONAL_MEMBERS does not list it so: a member that leaves required, or takes null, is a decision for this guard file first`);
    }
  }
}

const retiringOf = (ctx: Ctx): ReadonlySet<string> => ctx.options.retiring ?? RETIRING_ROWS;

/** The required members of every object schema, by position, as `a,b,c` in the order of its `required` list: an object with none has no row. */
export function requiredMembers(set: SchemaSet): Map<string, string> {
  const out = new Map<string, string>();
  for (const v of collect(set, new Set(NODE_KEYWORDS), new Set(ROOT_KEYWORDS), () => undefined)) {
    const required = v.node['required'];
    if (isObject(v.node['properties']) && Array.isArray(required) && required.length > 0) out.set(v.path, required.join(','));
  }
  return out;
}

/**
 * A required member that has gone from its object is a finding. REQUIRED_MEMBERS freezes the required members of every object schema of
 * every file (the commands, the bound views, every other frame, common): a member deleted outright leaves `required` and `properties`
 * together, and nothing else would notice it was ever there. Removing one is a decision for this guard file, and goes in three changes
 * (RETIRING_ROWS): the guard marks the row retiring, the schema removes the member, the guard deletes the row. A mark on a member
 * excuses that member being gone and nothing else; a mark on an object excuses its members only when the whole object is gone (while
 * the object exists, each member that is missing is a finding). A member that stays and stops being required is no business of this
 * check: it is an optional member (L5 optional-member), which retiring never silences.
 */
function ruleRequiredMembers(ctx: Ctx): void {
  const retiring = retiringOf(ctx);
  const here = new Map(ctx.visits.map((v) => [v.path, v.node]));
  for (const [path, list] of ctx.options.requiredMembers ?? REQUIRED_MEMBERS) {
    const object = here.get(path);
    const props = object?.['properties'];
    const objectRetired = object === undefined && retiring.has(path);
    for (const member of list.split(',')) {
      const where = `${path}/properties/${member}`;
      if (!(isObject(props) && Object.hasOwn(props, member)) && !retiring.has(where) && !objectRetired)
        ctx.add('L5', 'member-lost', where, `the required member ${member} is gone from the object that REQUIRED_MEMBERS froze with it: removing a member is a decision for this guard file first`);
    }
  }
}

/**
 * A required member that the guard has never frozen is a finding: it is in neither the row of its object in REQUIRED_MEMBERS nor
 * OPTIONAL_MEMBERS as an optional member (a member made required from optional is a tightening, and is accepted while its row still lists
 * it so). So a required enum, const or class added to an object cannot be deleted later without the guard noticing, and a new object with
 * required members needs its row first, as a new Authored position needs its row in POSITION_SOURCES. A row that is added before the
 * schema holds the member is marked in RETIRING_ROWS until it does, and unmarked in the change after.
 */
function ruleUnlistedMembers(ctx: Ctx): void {
  const frozen = ctx.options.requiredMembers ?? REQUIRED_MEMBERS;
  for (const v of ctx.visits) {
    const required = v.node['required'];
    if (!isObject(v.node['properties']) || !Array.isArray(required)) continue;
    const listed = new Set((frozen.get(v.path) ?? '').split(','));
    for (const member of required) {
      const where = `${v.path}/properties/${member}`;
      if (typeof member === 'string' && !listed.has(member) && !(OPTIONAL_MEMBERS.get(where) ?? '').includes('o'))
        ctx.add('L5', 'member-unlisted', where, `the required member ${member} is not in REQUIRED_MEMBERS: a new required member, or an object with required members, is a decision for this guard file first`);
    }
  }
}

/** Every row the guard has frozen as a two-way row, by the name a retiring entry gives it: a member, an object, a digest key, a view. */
function frozenRows(required: ReadonlyMap<string, string>, digests: DigestTable): Set<string> {
  const rows = new Set<string>();
  for (const [path, list] of required) {
    rows.add(path);
    for (const member of list.split(',')) rows.add(`${path}/properties/${member}`);
  }
  for (const [path, keys] of digests) {
    rows.add(path);
    for (const key of Object.keys(keys)) rows.add(`${path}${key}`);
  }
  return rows;
}

/** A retiring entry names a row of the two tables, so that it cannot be a free pass for something that was never frozen. */
function ruleRetiring(ctx: Ctx): void {
  const rows = frozenRows(ctx.options.requiredMembers ?? REQUIRED_MEMBERS, ctx.options.digestCovers ?? DIGEST_COVERS);
  for (const row of retiringOf(ctx)) if (!rows.has(row)) ctx.add('exception', 'retiring-unknown', row, 'a retiring entry names no frozen row: it silences nothing and is removed');
}

// ---- L6 -----------------------------------------------------------------------------------------------------------

/** The roots (`file#/$defs/name`) reachable from a start ref through `$ref`, across files. */
function reachable(set: SchemaSet, refs: readonly string[]): Set<string> {
  const seen = new Set<string>();
  const todo: [string, string][] = refs.map((r) => ['', r]);
  while (todo.length > 0) {
    const [file, ref] = todo.pop()!;
    const t = lookup(set, file, ref);
    const key = t === null ? null : `${t.file}#/$defs/${t.name}`;
    if (t === null || seen.has(key!)) continue;
    seen.add(key!);
    const stack: JsonValue[] = [t.node];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (Array.isArray(cur)) stack.push(...cur);
      else if (isObject(cur)) {
        if (typeof cur['$ref'] === 'string') todo.push([t.file, cur['$ref']]);
        stack.push(...Object.values(cur));
      }
    }
  }
  return seen;
}

/** The file each dispatch prefix belongs to: `command.*` is in commands, `query.*` in queries, and the one `events.subscribe` request in events. */
const DISPATCH_FILES: ReadonlyMap<string, string> = new Map([
  ['command', COMMANDS],
  ['query', 'queries.schema.json'],
  ['events', 'events.schema.json']
]);

/**
 * Every def of commands.schema.json, whether or not it is dispatched or how its key is spelled, and everything a `command.*` dispatch
 * key names wherever it lives, with whatever they reach through refs.
 */
function commandRoots(set: SchemaSet): Set<string> {
  const dispatch = isObject(set.index['dispatch']) ? set.index['dispatch'] : {};
  const defs = set.files[COMMANDS]?.['$defs'];
  const refs: string[] = (isObject(defs) ? Object.keys(defs) : []).map((n) => `${COMMANDS}#/$defs/${n}`);
  for (const kind of ['requests', 'responses']) {
    const m = dispatch[kind];
    for (const [op, ref] of isObject(m) ? Object.entries(m) : []) if (op.startsWith('command.') && typeof ref === 'string') refs.push(ref);
  }
  return reachable(set, refs);
}

/** A dispatch key belongs to the file its prefix names, so that a def cannot slip out of the command roots by how it is dispatched. */
function dispatchProblems(set: SchemaSet, add: Add): void {
  const dispatch = isObject(set.index['dispatch']) ? set.index['dispatch'] : {};
  const check = (section: string, key: string, ref: JsonValue, file: string): void => {
    if (typeof ref !== 'string' || !ref.startsWith(`${file}#`))
      add('L6', 'dispatch-prefix', `index.json#/dispatch/${section}/${key}`, `${key} must name a def of ${file}: ${JSON.stringify(ref)}`);
  };
  for (const section of ['requests', 'responses']) {
    const m = dispatch[section];
    for (const [key, ref] of isObject(m) ? Object.entries(m) : []) {
      const file = DISPATCH_FILES.get(key.split('.')[0]!);
      if (file === undefined) add('L6', 'dispatch-prefix', `index.json#/dispatch/${section}/${key}`, `${key} has no registered prefix (${[...DISPATCH_FILES.keys()].join(', ')})`);
      else check(section, key, ref, file);
    }
  }
  const events = dispatch['events'];
  for (const [key, ref] of isObject(events) ? Object.entries(events) : []) check('events', key, ref, 'events.schema.json');
}

function ruleL6(ctx: Ctx): number {
  const roots = commandRoots(ctx.set);
  dispatchProblems(ctx.set, ctx.add);
  let seen = 0;
  for (const v of ctx.visits) {
    if (v.file !== COMMANDS && !roots.has(rootPath(v))) continue;
    // Command positions are OperatorInput, rejected and never sanitised (2.2): an Authored carries a `source` the client could choose,
    // so no command, request or response, reaches an Authored or a Withheld at all.
    if (deref(ctx.set, v.file, v.node)?.ids.some(isAuthoredOrWithheld))
      ctx.add('L6', 'authored', v.path, 'a command may not reach an Authored or Withheld class: command text is OperatorInput, and its source is the transport\'s, never the client\'s');
    if (v.prop === null) continue;
    seen++;
    if (COMMAND_FORBIDDEN.has(v.prop)) ctx.add('L6', 'name', v.path, `a command may not carry a property named ${v.prop}: the host derives the actor from the transport`);
    // `secret` and `value` belong only to secret entry, which is reserved: no command has them
    if (SECRET_NAMES.has(v.prop)) ctx.add('L6', 'secret', v.path, `a command may not carry a ${v.prop} property outside secret entry`);
  }
  return seen;
}

// ---- L7 -----------------------------------------------------------------------------------------------------------

/** The fixture marker, its key and the canary prefix. Assembled here so that this file never holds them (L7 reads this file too). */
function fixtureNeedles(): string[] {
  return [['OC-FIXTURE', 'DO-NOT-SHIP'].join('-'), ['_fixture', 'marker'].join('_'), 'fx' + '6c1d'];
}

export interface TreeFile {
  readonly path: string;
  readonly bytes: Uint8Array;
}

const ESCAPE = /\\u\{([0-9a-fA-F]{1,8})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})/g;

/** The text with `\uXXXX`, `\u{X}` and `\xXX` escapes decoded, so that an escaped needle reads as the needle. */
function unescaped(text: string): string {
  return text.replace(ESCAPE, (_m, a?: string, b?: string, c?: string) => {
    const cp = Number.parseInt((a ?? b ?? c)!, 16);
    return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
  });
}

/** Every key and string of a JSON document, decoded, one per line. */
function jsonStrings(value: JsonValue): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(jsonStrings);
  return isObject(value) ? Object.entries(value).flatMap(([k, v]) => [k, ...jsonStrings(v)]) : [];
}

function decodedJson(text: string): string {
  try {
    return jsonStrings(JSON.parse(text) as JsonValue).join('\n');
  } catch {
    return ''; // not JSON, or not valid: the raw text and its decoded escapes are still scanned
  }
}

export function scanForFixtureMarker(files: readonly TreeFile[]): Finding[] {
  const out: Finding[] = [];
  for (const f of files) {
    const raw = Buffer.from(f.bytes).toString('utf8');
    const texts = [raw, unescaped(raw), ...(f.path.endsWith('.json') ? [decodedJson(raw)] : [])];
    if (fixtureNeedles().some((needle) => texts.some((t) => t.includes(needle))))
      out.push({ rule: 'L7', check: 'marker', where: f.path, message: 'the fixture marker or canary prefix must never sit under contract/ (also when written with escapes)' });
  }
  return out;
}

/** Every file under `dir` (paths relative to it, `/`-separated, sorted); an entry that is not a plain file or directory is an error. */
export function readTree(dir: string, base: string = dir): TreeFile[] {
  const out: TreeFile[] = [];
  for (const name of readdirSync(dir).sort(byCodeUnit)) {
    const full = join(dir, name);
    const st = lstatSync(full);
    if (st.isDirectory()) out.push(...readTree(full, base));
    else if (st.isFile()) out.push({ path: relative(base, full).split(sep).join('/'), bytes: new Uint8Array(readFileSync(full)) });
    else throw new Error(`${full}: not a plain file or directory`);
  }
  return out;
}

// ---- L12 and the union walk ---------------------------------------------------------------------------------------

/** Reports each place a walk stopped at the depth limit, so that what lies below it is a finding and never silently unread. */
function depthFindings(add: Add, rule: RuleId, stops: readonly string[], message: string): void {
  for (const where of stops) add(rule, 'depth', where, message);
}

interface Leaf {
  readonly file: string;
  readonly where: string;
  readonly node: JsonObject;
}

/**
 * The leaf schemas under a node: refs followed, nested unions flattened, down to MAX_DEPTH levels of union. Where it stops at the limit it
 * says so in `stops` (a location each), so that a union nested deeper than the limit is a finding for the caller and never a union that
 * silently has fewer leaves.
 */
function leavesOf(set: SchemaSet, file: string, node: JsonObject, where: string, stops: string[], depth = 0): Leaf[] {
  if (depth > MAX_DEPTH) {
    stops.push(where);
    return [];
  }
  const r = deref(set, file, node);
  if (r === null) return [];
  const last = r.chain.at(-1);
  const here = last === undefined ? where : `${r.file}#/$defs/${last}`;
  const one = r.node['oneOf'];
  if (!Array.isArray(one)) return [{ file: r.file, where: here, node: r.node }];
  return one.flatMap((b, i) => (isObject(b) ? leavesOf(set, r.file, b, `${here}/oneOf/${i}`, stops, depth + 1) : []));
}

/** A required property whose schema is a const: its value, else undefined. */
function tagOf(set: SchemaSet, leaf: Leaf, prop: string): JsonValue | undefined {
  const required = leaf.node['required'];
  const props = leaf.node['properties'];
  const p = isObject(props) ? props[prop] : undefined;
  const r = Array.isArray(required) && required.includes(prop) && isObject(p) ? deref(set, leaf.file, p) : null;
  return r !== null && 'const' in r.node ? r.node['const'] : undefined;
}

/** Exactly two branches: one Authored class of common (it passes L2: closed, no `placeholder`) and the Withheld of common (it requires the `placeholder` const). */
function isAuthoredWithheld(set: SchemaSet, file: string, one: JsonValue[], classes: Classes): boolean {
  const ids = one.map((b) => (isObject(b) ? deref(set, file, b)?.ids ?? [] : []));
  const authored = ids.filter((c) => c.length === 1 && classes.plain.has(c[0]!));
  const withheld = ids.filter((c) => c.length === 1 && c[0] === WITHHELD_ID);
  return one.length === 2 && authored.length === 1 && withheld.length === 1 && classes.withheld;
}

function ruleL12(ctx: Ctx): number {
  let unions = 0;
  for (const v of ctx.visits) {
    const one = v.node['oneOf'];
    if (!Array.isArray(one)) continue;
    unions++;
    if (isAuthoredWithheld(ctx.set, v.file, one, ctx.classes)) {
      ctx.add('L12', 'authored-withheld', v.path, 'Authored | Withheld has no const discriminator');
      continue;
    }
    const stops: string[] = [];
    const branches = one.map((b, i) => (isObject(b) ? leavesOf(ctx.set, v.file, b, `${v.path}/oneOf/${i}`, stops) : []));
    depthFindings(ctx.add, 'L12', stops, `this union nests unions deeper than ${MAX_DEPTH} levels: what is below is not read, so it may not be a tagged union`);
    // a leaf is an object and nothing else: `["object","null"]` would let an instance that is null match it
    if (!branches.flat().every((l) => l.node['type'] === 'object'))
      ctx.add('L12', 'leaf-type', v.path, 'every leaf of a tagged union must have type "object" exactly');
    const candidates = new Set(branches.flat().flatMap((l) => (isObject(l.node['properties']) ? Object.keys(l.node['properties']) : [])));
    const splits = (prop: string): boolean => {
      const values = branches.map((leaves) => leaves.map((l) => tagOf(ctx.set, l, prop)));
      if (values.some((vals) => vals.length === 0 || vals.includes(undefined))) return false;
      const per = values.map((vals) => new Set(vals.map((x) => JSON.stringify(x))));
      return per.every((s) => s.size === 1) && new Set(per.map((s) => [...s][0])).size === per.length;
    };
    if (![...candidates].some(splits))
      ctx.add('L12', 'discriminator', v.path, 'no property is a required const in every leaf of every branch, one value per branch and distinct between branches (an inner tag must be required, and every leaf must carry every ancestor tag)');
  }
  return unions;
}

// ---- L11 ----------------------------------------------------------------------------------------------------------

/** A closed kind: a const or an enum of tokens. */
function isKindCode(n: JsonObject): boolean {
  const values = n['enum'];
  if (Array.isArray(values)) return values.length > 0 && values.every((x) => typeof x === 'string' && TOKEN.test(x));
  return typeof n['const'] === 'string' && TOKEN.test(n['const']);
}

interface ActionList {
  readonly v: Visit;
  readonly target: { readonly node: JsonObject; readonly file: string };
  readonly leaves: Leaf[];
  /** Where the union under the items nests deeper than MAX_DEPTH. */
  readonly stops: string[];
}

/**
 * The action lists: a list is an action list when its property is named `actions` or its items carry an `action_id`, whether the list
 * is written in place or behind a `$ref`. Accepted limit: a list whose items drop `action_id` and is not called `actions` is not
 * recognised. The resolve binding needs an `action_id` to act on an item, so such a list could not be acted on; the owner question is open.
 */
function actionLists(ctx: Ctx): ActionList[] {
  const out: ActionList[] = [];
  for (const v of ctx.visits) {
    if (v.prop === null) continue;
    const target = deref(ctx.set, v.file, v.node) ?? { node: v.node, file: v.file };
    const items = target.node['items'];
    const stops: string[] = [];
    const leaves = hasType(target.node, 'array') && isObject(items) ? leavesOf(ctx.set, target.file, items, `${v.path}/items`, stops) : [];
    const withId = leaves.some((l) => isObject(l.node['properties']) && Object.hasOwn(l.node['properties'], 'action_id'));
    if (v.prop === 'actions' || withId) out.push({ v, target, leaves, stops });
  }
  return out;
}

function ruleL11(ctx: Ctx): number {
  const lists = actionLists(ctx);
  for (const { v, target, leaves, stops } of lists) {
    depthFindings(ctx.add, 'L11', stops, `the items of this action list nest unions deeper than ${MAX_DEPTH} levels: what is below is not read`);
    if (target.node['type'] !== 'array' || bound(target.node, 'maxItems') > MAX_ACTIONS)
      ctx.add('L11', 'max-items', v.path, `an action list must be an array with maxItems at most ${MAX_ACTIONS}`);
    const closed = (l: Leaf): boolean => {
      const props = isObject(l.node['properties']) ? l.node['properties'] : {};
      const kind = props['kind'];
      const r = isObject(kind) ? deref(ctx.set, l.file, kind) : null;
      const required = l.node['required'];
      return r !== null && isKindCode(r.node) && Array.isArray(required) && required.includes('kind');
    };
    if (leaves.length === 0 || !leaves.every(closed)) ctx.add('L11', 'kind', v.path, 'every action must carry a required kind that is a closed enum or const of tokens');
  }
  return lists.length;
}

// ---- L10: bound views ---------------------------------------------------------------------------------------------

interface BoundView {
  readonly file: string;
  readonly name: string;
  readonly path: string;
  readonly node: JsonObject;
}

/** The `data` schema of the response a bound-view op dispatches, with the response it belongs to; null when the op names no such response. */
function responseData(set: SchemaSet, op: string): { response: NonNullable<ReturnType<typeof lookup>>; data: JsonObject } | null {
  const dispatch = set.index['dispatch'];
  const responses = isObject(dispatch) && isObject(dispatch['responses']) ? dispatch['responses'] : {};
  const ref = responses[op];
  const response = typeof ref === 'string' ? lookup(set, '', ref) : null;
  const props = response?.node['properties'];
  const data = isObject(props) ? props['data'] : undefined;
  return response !== null && isObject(data) ? { response, data } : null;
}

/** The bound views are the leaves of the data of the two `.get` responses that carry a binding (Tier A and Tier B), whatever annotations they hold. */
export function boundViews(set: SchemaSet, add: Add = () => undefined): BoundView[] {
  const out: BoundView[] = [];
  for (const op of BOUND_VIEW_OPS) {
    const found = responseData(set, op);
    if (found === null) {
      add('L10', 'bound-view-op', op, `the ${op} response has no data schema to find its bound views in`);
      continue;
    }
    const { response, data } = found;
    const stops: string[] = [];
    const leaves = leavesOf(set, response.file, data, `${response.file}#/$defs/${response.name}/properties/data`, stops);
    depthFindings(add, 'L10', stops, `the data of ${op} nests unions deeper than ${MAX_DEPTH} levels: the bound views below are not read`);
    for (const leaf of leaves) if (!out.some((o) => o.path === leaf.where)) out.push({ file: leaf.file, name: leaf.where.split('/').pop()!, path: leaf.where, node: leaf.node });
  }
  return out;
}

interface Expansion {
  readonly set: SchemaSet;
  readonly out: Map<string, string>;
}

const objectish = (n: JsonObject): boolean => 'properties' in n || 'oneOf' in n || hasType(n, 'object');

/** The label of a leaf field: its class, or what kind of value it is. */
function leafLabel(n: JsonObject): string {
  if ('enum' in n) return 'enum';
  return 'const' in n ? 'const' : typesOf(n).join('|');
}

/** A class is shown whole: an Authored (and its wrappers), the Withheld, and a scalar of common. Any other composite is expanded into the fields it holds. */
function isWholeClass(file: string, name: string, node: JsonObject): boolean {
  return file === COMMON && (isAuthoredName(name) || name === 'Withheld' || !objectish(node));
}

function expandRef(x: Expansion, ref: string, f: string, prefix: string, depth: number): void {
  const t = lookup(x.set, f, ref);
  if (depth > MAX_DEPTH) x.out.set(prefix, DEPTH_STOP);
  else if (t === null || isWholeClass(t.file, t.name, t.node)) x.out.set(prefix, t?.name ?? 'unresolved');
  else expand(x, t.node, t.file, prefix, depth + 1);
}

/** An element that is an object is expanded; an array of scalars, of Authored values or of a common class is named by the array path. */
function expandList(x: Expansion, items: JsonObject, f: string, prefix: string, depth: number): void {
  const r = deref(x.set, f, items);
  const last = r?.chain.at(-1);
  const whole = r !== null && last !== undefined && isWholeClass(r.file, last, r.node);
  if (r !== null && objectish(r.node) && !whole) expand(x, items, f, `${prefix}/*`, depth + 1);
  else x.out.set(prefix, 'list');
}

function expandBranches(x: Expansion, one: JsonValue[], f: string, prefix: string, depth: number): void {
  for (const b of one) if (isObject(b)) expand(x, b, f, prefix, depth + 1);
}

function expandMembers(x: Expansion, props: JsonObject, f: string, prefix: string, depth: number): void {
  for (const [k, v] of Object.entries(props)) if (isObject(v)) expand(x, v, f, `${prefix}/${k}`, depth + 1);
}

function expand(x: Expansion, n: JsonObject, f: string, prefix: string, depth: number): void {
  const ref = n['$ref'];
  if (typeof ref === 'string') {
    expandRef(x, ref, f, prefix, depth);
    return;
  }
  const one = n['oneOf'];
  const props = n['properties'];
  const items = n['items'];
  const isList = hasType(n, 'array');
  if (Array.isArray(one)) expandBranches(x, one, f, prefix, depth);
  if (isObject(props)) expandMembers(x, props, f, prefix, depth);
  if (isList && isObject(items)) expandList(x, items, f, prefix, depth);
  if (!Array.isArray(one) && !isObject(props) && !isList) x.out.set(prefix, leafLabel(n));
}

/** Every projected path of a view with its class label (array of objects: one path per element property; `*` is any index). */
export function projectedPaths(set: SchemaSet, file: string, node: JsonObject): Map<string, string> {
  const x: Expansion = { set, out: new Map<string, string>() };
  const props = node['properties'];
  if (isObject(props)) for (const [k, v] of Object.entries(props)) if (isObject(v)) expand(x, v, file, `/${k}`, 0);
  return x.out;
}

function pathList(value: JsonValue | undefined): string[] | null {
  return Array.isArray(value) && value.every((p) => typeof p === 'string' && PATH.test(p)) ? (value as string[]) : null;
}

/** The next schema down a pointer segment: `*` is the items, a name is a property. */
function stepInto(node: JsonObject, seg: string): JsonValue | undefined {
  if (seg === '*') return node['items'];
  const props = node['properties'];
  return isObject(props) ? props[seg] : undefined;
}

function nodeAt(set: SchemaSet, file: string, view: JsonObject, path: string): JsonObject | null {
  let cur: JsonValue | undefined = view;
  let f = file;
  for (const seg of path.split('/').slice(1)) {
    const r: Resolved | null = isObject(cur) ? deref(set, f, cur) : null;
    if (r === null) return null;
    f = r.file;
    cur = stepInto(r.node, seg);
  }
  return isObject(cur) ? deref(set, f, cur)?.node ?? null : null;
}

interface ViewCheck {
  readonly ctx: Ctx;
  readonly view: BoundView;
  readonly projected: Map<string, string>;
  readonly shown: Set<string>;
  readonly omitted: Map<string, string>;
}

function unknownPath(c: ViewCheck, path: string, what: string): void {
  if (!c.projected.has(path)) c.ctx.add('L10', 'unknown-path', c.view.path, `${what} names ${path}, which is not a projected field of this view`);
}

/** A covered-not-shown entry is {path, reason} (plus resolves_to if and only if the reason is indirection) with a closed reason. */
function entryShape(e: JsonValue): { path: string; reason: string; entry: JsonObject } | null {
  const ok = isObject(e) && typeof e['path'] === 'string' && PATH.test(e['path']);
  const reason = ok ? e['reason'] : undefined;
  const keys = isObject(e) ? Object.keys(e).sort(byCodeUnit).join(',') : '';
  const wanted = reason === 'indirection' ? 'path,reason,resolves_to' : 'path,reason';
  return ok && typeof reason === 'string' && REASONS.includes(reason) && keys === wanted ? { path: e['path'] as string, reason, entry: e } : null;
}

function checkEntry(c: ViewCheck, e: JsonValue): void {
  const { ctx, view } = c;
  const shape = entryShape(e);
  if (shape === null) {
    ctx.add('L10', 'entry-shape', view.path, `a covered-not-shown entry is {path, reason} with reason one of ${REASONS.join(', ')}, plus resolves_to if and only if the reason is indirection: ${JSON.stringify(e).slice(0, 100)}`);
    return;
  }
  const { path, reason, entry } = shape;
  if (c.omitted.has(path)) ctx.add('L10', 'duplicate', view.path, `${path} is listed twice on x-oc-covered-not-shown`);
  c.omitted.set(path, reason);
  unknownPath(c, path, 'x-oc-covered-not-shown');
  if (c.shown.has(path)) ctx.add('L10', 'both', view.path, `${path} is both displayed and omitted`);
  const target = entry['resolves_to'];
  if (reason === 'indirection' && !(typeof target === 'string' && c.shown.has(target)))
    ctx.add('L10', 'indirection', view.path, `the indirection at ${path} must resolve to a field of x-oc-must-display`);
  if (reason === 'format' && !('const' in (nodeAt(ctx.set, view.file, view.node, path) ?? {})))
    ctx.add('L10', 'format', view.path, `the format omission at ${path} must be a schema const`);
}

/** The digest keys: one of the named digest fields (a HostDigest of the view), covering something. Any other field named here would escape the display rule. */
function checkDigests(c: ViewCheck, digest: JsonObject | null): Set<string> {
  const { ctx, view } = c;
  const covers = new Set<string>();
  for (const [digestPath, list] of Object.entries(digest ?? {})) {
    covers.add(digestPath);
    unknownPath(c, digestPath, 'x-oc-digest-covers');
    if (!DIGEST_FIELDS.includes(digestPath) || (c.projected.has(digestPath) && c.projected.get(digestPath) !== 'HostDigest'))
      ctx.add('L10', 'digest-field', view.path, `${digestPath} is not a digest field: x-oc-digest-covers may name only ${DIGEST_FIELDS.join(', ')}, each a HostDigest`);
    const inner = pathList(list);
    if (inner === null) ctx.add('L10', 'digest-covers', view.path, `the digest ${digestPath} must list path pointers`);
    else if (inner.includes(digestPath)) ctx.add('L10', 'digest-covers', view.path, `the digest ${digestPath} covers itself, and covers nothing else by that`);
    else if (inner.length === 0) ctx.add('L10', 'digest-covers', view.path, `the digest ${digestPath} covers nothing`);
    for (const p of inner ?? []) unknownPath(c, p, `x-oc-digest-covers ${digestPath}`);
  }
  return covers;
}

/** The three annotations of a view, each reported when it is of the wrong shape; a wrong one reads as empty. */
function readAnnotations(ctx: Ctx, view: BoundView): { must: string[]; covered: JsonValue[]; digest: JsonObject | null } {
  const must = pathList(view.node['x-oc-must-display']);
  if (must === null) ctx.add('L10', 'must-display', view.path, 'x-oc-must-display must be a list of path pointers');
  const coveredRaw = view.node['x-oc-covered-not-shown'];
  const covered = Array.isArray(coveredRaw) ? coveredRaw : null;
  if (covered === null) ctx.add('L10', 'covered-not-shown', view.path, 'x-oc-covered-not-shown must be a list of {path, reason}');
  const digestRaw = view.node['x-oc-digest-covers'];
  const digest = isObject(digestRaw) ? digestRaw : null;
  if (digest === null) ctx.add('L10', 'digest-covers', view.path, 'x-oc-digest-covers must be an object (empty when the view has no digest)');
  return { must: must ?? [], covered: covered ?? [], digest };
}

/** A path that stopped at the depth limit: what is below it was never projected, so it cannot be shown to be displayed or omitted. */
function depthProblems(c: ViewCheck): void {
  for (const [path, cls] of c.projected)
    if (cls === DEPTH_STOP) c.ctx.add('L10', 'depth', c.view.path, `${path} nests deeper than ${MAX_DEPTH} levels: the fields below it are not read, so the view cannot be held to display them`);
}

function checkView(ctx: Ctx, view: BoundView): void {
  const { must, covered, digest } = readAnnotations(ctx, view);
  const c: ViewCheck = { ctx, view, projected: projectedPaths(ctx.set, view.file, view.node), shown: new Set(must), omitted: new Map<string, string>() };
  for (const p of must) unknownPath(c, p, 'x-oc-must-display');
  for (const e of covered) checkEntry(c, e);
  if (c.shown.size !== must.length) ctx.add('L10', 'duplicate', view.path, 'x-oc-must-display lists a path twice');
  const covers = checkDigests(c, digest);
  depthProblems(c);
  for (const [path, cls] of c.projected)
    if (!covers.has(path) && !c.shown.has(path) && !c.omitted.has(path))
      ctx.add('L10', 'not-displayed', view.path, `${path} (${cls}) is projected but neither displayed nor omitted with a closed reason`);
}

/** The digest keys of every bound view, with what each covers, as the table freezes them: view position to key to paths. */
export function digestCovers(set: SchemaSet): Map<string, Record<string, string[]>> {
  const out = new Map<string, Record<string, string[]>>();
  for (const view of boundViews(set)) {
    const covers = view.node['x-oc-digest-covers'];
    out.set(view.path, Object.fromEntries(Object.entries(isObject(covers) ? covers : {}).map(([key, list]) => [key, pathList(list) ?? []])));
  }
  return out;
}

/** The frozen paths of one digest key that the view no longer lists under it (all of them when the key is gone). */
function digestShortfall(covers: JsonObject | null, key: string, frozen: readonly string[]): string[] {
  const list = covers === null ? null : pathList(covers[key]);
  return frozen.filter((p) => list === null || !list.includes(p));
}

/**
 * Every bound view freezes its digest keys and what each covers (DIGEST_COVERS). A view that is not in the table is a new one, a key that
 * is gone, emptied or shrunk is a digest that covers less, and a view that is gone leaves its row without a view: each is a finding, and
 * a covering digest may only grow. The table is two-way and is retired in three changes like REQUIRED_MEMBERS: a mark on a view excuses
 * the view being gone and nothing else, and a mark on a key excuses the key being gone from a view that stays (a key that is kept
 * and shrunk is a finding whatever is marked).
 */
function ruleDigestCovers(ctx: Ctx, views: readonly BoundView[]): void {
  const retiring = retiringOf(ctx);
  const frozen = ctx.options.digestCovers ?? DIGEST_COVERS;
  for (const view of views) if (!frozen.has(view.path)) ctx.add('L10', 'digest-unlisted', view.path, 'this bound view is not in DIGEST_COVERS: a new view is a decision for this guard file first');
  for (const [path, keys] of frozen) {
    const view = views.find((v) => v.path === path);
    if (view === undefined) {
      if (!retiring.has(path)) ctx.add('L10', 'digest-lost', path, 'this bound view is gone and DIGEST_COVERS still freezes it: removing a view is a decision for this guard file first');
      continue;
    }
    const covers = isObject(view.node['x-oc-digest-covers']) ? view.node['x-oc-digest-covers'] : null;
    for (const [key, frozenPaths] of Object.entries(keys)) {
      const short = digestShortfall(covers, key, frozenPaths);
      const keyGone = covers === null || !Object.hasOwn(covers, key);
      if (short.length > 0 && !(keyGone && retiring.has(`${path}${key}`)))
        ctx.add('L10', 'digest-lost', path, `the digest ${key} no longer covers ${short.join(', ')}: a covering digest may grow and never shrink`);
    }
  }
}

function ruleL10(ctx: Ctx): number {
  const views = boundViews(ctx.set, ctx.add);
  for (const view of views) checkView(ctx, view);
  ruleDigestCovers(ctx, views);
  const viewPaths = new Set(views.map((v) => v.path));
  for (const v of ctx.visits)
    for (const k of ['x-oc-must-display', 'x-oc-covered-not-shown', 'x-oc-digest-covers'])
      if (k in v.node && !viewPaths.has(v.path)) ctx.add('L10', 'placement', v.path, `${k} is allowed only on a bound-view schema`);
  return views.length;
}

// ---- L9: size budget ----------------------------------------------------------------------------------------------

/** True when a code point range holds a character the serialisers escape: `"`, `\` or C0. */
function escapes(ranges: readonly CodePointRange[]): boolean {
  return ranges.some(([lo, hi]) => lo <= 0x1f || (lo <= 0x22 && hi >= 0x22) || (lo <= 0x5c && hi >= 0x5c));
}

class Sizer {
  private readonly memo = new Map<string, number>();
  private readonly open = new Set<string>();

  constructor(private readonly set: SchemaSet, private readonly add: Add) {}

  /** Worst-case compact JSON bytes of the def `file#/$defs/name`. */
  def(file: string, name: string): number {
    const key = `${file}#/$defs/${name}`;
    const known = this.memo.get(key);
    if (known !== undefined) return known;
    const t = lookup(this.set, file, `#/$defs/${name}`);
    if (t === null || this.open.has(key)) {
      this.add('L9', 'unpriced', key, this.open.has(key) ? 'a recursive def has no worst-case size' : 'a def that does not resolve has no size');
      return Infinity;
    }
    this.open.add(key);
    const n = this.node(t.node, file, name);
    this.open.delete(key);
    this.memo.set(key, n);
    return n;
  }

  private string(node: JsonObject, name: string | null, file: string): number {
    const length = bound(node, 'maxLength');
    if (file === COMMON && name !== null && OPERATOR_TEXT_DEFS.has(name)) return 2 + 2 * bound(node, 'x-oc-max-bytes');
    if (file === COMMON && name !== null && Object.hasOwn(ASCII_IDENT_CLASSES, name)) return 2 + length;
    const single = typeof node['pattern'] === 'string' ? SINGLE_CLASS.exec(node['pattern']) : null;
    // one bounded class of members that no serialiser escapes: 1 byte per character, never more characters than the pattern admits
    if (single !== null) return 2 + Math.min(length, Number(single[3] ?? single[2]));
    return 2 + BYTES_PER_CODE_POINT * length;
  }

  node(node: JsonObject, file: string, name: string | null = null): number {
    const ref = node['$ref'];
    if (typeof ref === 'string') return this.reference(file, ref);
    const one = node['oneOf'];
    if (Array.isArray(one)) return Math.max(...one.map((b) => (isObject(b) ? this.node(b, file) : Infinity)));
    if ('const' in node) return bytesOf(node['const'] as JsonValue);
    const values = node['enum'];
    if (Array.isArray(values)) return Math.max(...values.map(bytesOf));
    // a node that names no type accepts any JSON, and `number` is a float: neither has a worst case
    const types = typesOf(node);
    return types.length === 0 || !types.every((t) => PRICED_TYPES.has(t)) ? Infinity : this.typed(node, file, name);
  }

  private reference(file: string, ref: string): number {
    const t = lookup(this.set, file, ref);
    return t === null ? this.unresolved(ref) : this.def(t.file, t.name);
  }

  /** The worst of the types a node allows. */
  private typed(node: JsonObject, file: string, name: string | null): number {
    const costs = [hasType(node, 'null') ? 4 : 0, hasType(node, 'boolean') ? 5 : 0];
    if (hasType(node, 'string')) costs.push(this.string(node, name, file));
    if (hasType(node, 'integer')) costs.push(this.integer(node));
    if (hasType(node, 'array')) costs.push(this.list(node, file));
    if (hasType(node, 'object')) costs.push(this.members(node, file));
    return Math.max(...costs);
  }

  /** The widest of the maximum and the minimum, as written; no bound is no size. */
  private integer(node: JsonObject): number {
    const width = (key: string): number => {
      const b = limit(node, key);
      return Number.isFinite(b) ? String(b).length : Infinity;
    };
    return Math.max(width('maximum'), width('minimum'));
  }

  /** Brackets, commas and `maxItems` worst-case items. */
  private list(node: JsonObject, file: string): number {
    const count = bound(node, 'maxItems');
    if (count === 0) return 2;
    const items = node['items'];
    return 2 + count * (isObject(items) ? this.node(items, file) : Infinity) + (count - 1);
  }

  /** Braces, commas, and per member its quoted key, colon and worst case, every optional member present. */
  private members(node: JsonObject, file: string): number {
    const props = node['properties'];
    const entries = isObject(props) ? Object.entries(props) : [];
    return entries.reduce((sum, [k, v]) => sum + k.length + 3 + (isObject(v) ? this.node(v, file) : Infinity), 2 + Math.max(entries.length - 1, 0));
  }

  private unresolved(ref: string): number {
    this.add('L9', 'unpriced', ref, 'a $ref that does not resolve has no size');
    return Infinity;
  }
}

/** Worst-case wire bytes of the def `file#/$defs/name` (compact separators, optional properties all present). */
export function priceDef(set: SchemaSet, file: string, name: string): number {
  return new Sizer(set, () => undefined).def(file, name);
}

/** Why a set of identifier classes cannot be priced at 1 byte per character. */
export function identClassProblems(classes: Readonly<Record<string, readonly CodePointRange[]>>): string[] {
  return Object.entries(classes).filter(([, ranges]) => escapes(ranges)).map(([name]) => `${name}: its class admits a character that the serialisers escape (a quote, a backslash or a C0 control)`);
}

/**
 * True when at least `margin` bytes remain under `cap`. An unbounded cap with an unbounded request is Infinity minus Infinity, which is
 * NaN, and NaN is no room: the comparison is false there, so the caller's finding stands (it is not flipped to `room < margin`, which is
 * false for NaN too and would pass it).
 */
function leavesRoom(cap: number, bytes: number, margin: number): boolean {
  return cap - bytes >= margin;
}

interface Budget {
  readonly ctx: Ctx;
  readonly sizer: Sizer;
  readonly caps: { readonly request: number; readonly response: number; readonly event: number; readonly view: number };
  priced: number;
}

const isLimit = (v: JsonValue | undefined): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;

/** A cap of index.json: an integer of at least 1, and no higher than the design's (a lower one is a tightening). */
function readCap(ctx: Ctx, key: string): number {
  const limits = isObject(ctx.set.index['limits']) ? ctx.set.index['limits'] : {};
  const v = limits[key];
  if (!isLimit(v)) {
    ctx.add('L9', 'limits', 'index.json#/limits', `limits.${key} is missing, not an integer or below 1`);
    return Infinity;
  }
  const pin = LIMIT_PINS.get(key)!;
  if (v > pin) ctx.add('L9', 'cap-raised', `index.json#/limits/${key}`, `limits.${key} is ${v}, above the design's ${pin}: a larger cap loosens every frame it holds`);
  return v;
}

/** The limits the budget does not read (cursor, depth, safe integer): each present, an integer of at least 1 and no higher than its pin; and no key besides the seven. */
function checkOtherLimits(ctx: Ctx): void {
  const limits = isObject(ctx.set.index['limits']) ? ctx.set.index['limits'] : {};
  for (const [key, pin] of LIMIT_PINS) {
    if (FRAME_CAPS.has(key)) continue;
    const v = limits[key];
    if (!isLimit(v)) ctx.add('L9', 'limits', 'index.json#/limits', `limits.${key} is missing, not an integer or below 1`);
    else if (v > pin) ctx.add('L9', 'cap-raised', `index.json#/limits/${key}`, `limits.${key} is ${v}, above the design's ${pin}`);
  }
  for (const key of Object.keys(limits)) if (!LIMIT_PINS.has(key)) ctx.add('L9', 'limits-key', `index.json#/limits/${key}`, `limits.${key} is not one of the seven limits of 1.1: ${[...LIMIT_PINS.keys()].join(', ')}`);
}

function priceFrame(b: Budget, label: string, ref: unknown, limit: number): number {
  const t = typeof ref === 'string' ? lookup(b.ctx.set, '', ref) : null;
  if (t === null) {
    b.ctx.add('L9', 'unpriced', label, `${label} does not name a def`);
    return Infinity;
  }
  b.priced++;
  const bytes = b.sizer.def(t.file, t.name);
  if (bytes > limit) b.ctx.add('L9', 'over-cap', label, `${label}: worst case ${show(bytes)} bytes, over the ${limit} byte cap`);
  return bytes;
}

function dispatchSection(ctx: Ctx, kind: string): [string, unknown][] {
  const dispatch = isObject(ctx.set.index['dispatch']) ? ctx.set.index['dispatch'] : {};
  const m = dispatch[kind];
  if (isObject(m)) return Object.entries(m);
  ctx.add('L9', 'dispatch', 'index.json#/dispatch', `dispatch.${kind} is missing`);
  return [];
}

/** The workflow.start request: 2 KiB under its cap, and no larger than the design's figure. */
function checkStart(b: Budget, bytes: number): void {
  const label = `request ${START_OP}`;
  if (!leavesRoom(b.caps.request, bytes, START_MARGIN_BYTES))
    b.ctx.add('L9', 'start-margin', label, `${START_OP} must leave at least ${START_MARGIN_BYTES} bytes under its cap: worst case ${show(bytes)} of ${b.caps.request}`);
  // a sixth inputs field, a larger maxLength, a dropped x-oc-max-bytes or a dropped bound each raise the figure above the design's
  if (bytes > START_WORST_BYTES)
    b.ctx.add('L9', 'start-worst', label, `${START_OP} worst case is ${show(bytes)} bytes, above the design's ${START_WORST_BYTES}: a larger request is a decision for the design (tightening needs no change here)`);
}

/**
 * The page cursor is the one def whose size is a pinned limit (1.1: 512 bytes), and a frame is priced with it at that size. So the def holds
 * the limit itself: an ASCII class (one byte per character, so its characters are its bytes) whose maxLength, x-oc-max-bytes and
 * repetition bound are each at most `limits.cursor_bytes` (the pin when index.json holds a lower figure that is not valid).
 */
function checkCursor(ctx: Ctx): void {
  const def = commonDef(ctx.set, 'cursor');
  const limits = isObject(ctx.set.index['limits']) ? ctx.set.index['limits'] : {};
  const pin = LIMIT_PINS.get('cursor_bytes')!;
  const cap = isLimit(limits['cursor_bytes']) ? Math.min(limits['cursor_bytes'], pin) : pin;
  const single = isObject(def) && typeof def['pattern'] === 'string' ? SINGLE_CLASS.exec(def['pattern']) : null;
  const bounds = isObject(def) && single !== null ? [bound(def, 'maxLength'), bound(def, 'x-oc-max-bytes'), Number(single[3] ?? single[2])] : [Infinity];
  if (!bounds.every((n) => n <= cap))
    ctx.add('L9', 'cursor', idOf('cursor'), `the cursor class must be one ASCII character class whose maxLength, x-oc-max-bytes and repetition bound are each at most limits.cursor_bytes (${cap}): ${bounds.map(show).join(', ')}`);
}

/** The named identifier and operator text defs of workflow.start, which are priced by their own rates, must be the shape those rates assume. */
function checkNamedDefs(ctx: Ctx): void {
  for (const name of Object.keys(ASCII_IDENT_CLASSES)) {
    const def = commonDef(ctx.set, name);
    if (!isObject(def) || 'pattern' in def || bound(def, 'maxLength') === Infinity)
      ctx.add('L9', 'start-def', idOf(name), 'a named identifier def must exist with a maxLength and no schema pattern (its grammar is a semantic rule)');
  }
  for (const name of OPERATOR_TEXT_DEFS) {
    const def = commonDef(ctx.set, name);
    if (!isObject(def) || bound(def, 'x-oc-max-bytes') === Infinity || bound(def, 'maxLength') > bound(def, 'x-oc-max-bytes'))
      ctx.add('L9', 'operator-text', idOf(name), 'an OperatorInput text def needs x-oc-max-bytes and a maxLength no larger than it (it is priced by the byte cap)');
  }
}

/** Every def has a worst case, whether or not a frame reaches it: no type outside the six, and every bound present. */
function checkEveryDef(ctx: Ctx, sizer: Sizer): void {
  for (const [file, doc] of Object.entries(ctx.set.files)) {
    const defs = doc['$defs'];
    for (const name of isObject(defs) ? Object.keys(defs) : [])
      if (sizer.def(file, name) === Infinity) ctx.add('L9', 'unbounded', `${file}#/$defs/${name}`, 'this def has no worst-case size: a type outside string, integer, boolean, null, array and object, or a bound that is missing');
  }
}

function ruleL9(ctx: Ctx): number {
  const b: Budget = {
    ctx, sizer: new Sizer(ctx.set, ctx.add), priced: 0,
    caps: { request: readCap(ctx, 'request_bytes'), response: readCap(ctx, 'response_bytes'), event: readCap(ctx, 'event_bytes'), view: readCap(ctx, 'bound_view_bytes') }
  };
  for (const [op, ref] of dispatchSection(ctx, 'requests')) {
    const bytes = priceFrame(b, `request ${op}`, ref, b.caps.request);
    if (op === START_OP) checkStart(b, bytes);
  }
  for (const [op, ref] of dispatchSection(ctx, 'responses')) priceFrame(b, `response ${op}`, ref, b.caps.response);
  for (const [ev, ref] of dispatchSection(ctx, 'events')) priceFrame(b, `event ${ev}`, ref, b.caps.event);
  const errors = isObject(ctx.set.index['dispatch']) ? ctx.set.index['dispatch']['errors'] : undefined;
  priceFrame(b, 'error response', errors, b.caps.response);
  if (errors !== ERROR_FRAME) ctx.add('L9', 'errors-frame', 'index.json#/dispatch/errors', `dispatch.errors must name ${ERROR_FRAME}, the one error frame: ${JSON.stringify(errors)}`);
  for (const view of boundViews(ctx.set)) priceFrame(b, `bound view ${view.name}`, `${view.file}#/$defs/${view.name}`, b.caps.view);
  for (const problem of identClassProblems(ctx.options.identClasses ?? ASCII_IDENT_CLASSES)) ctx.add('L9', 'ident-class', COMMON, problem);
  checkOtherLimits(ctx);
  checkCursor(ctx);
  checkNamedDefs(ctx);
  checkEveryDef(ctx, b.sizer);
  return b.priced;
}

// ---- running the rules --------------------------------------------------------------------------------------------

function applyExceptions(raw: Finding[], exceptions: readonly LintException[]): { findings: Finding[]; used: number } {
  const hits = new Map<LintException, number>(exceptions.map((e) => [e, 0]));
  const kept = raw.filter((f) => {
    const e = exceptions.find(
      (x) =>
        x.rule === f.rule && x.check === f.check && (x.where === ANY || x.where === f.where) &&
        (x.grammar === undefined || (f.values !== undefined && f.values.length > 0 && f.values.every((val) => x.grammar!.test(val)))) &&
        (x.expects === undefined || f.cls === x.expects)
    );
    if (e !== undefined) hits.set(e, hits.get(e)! + 1);
    return e === undefined;
  });
  const stale = exceptions
    .filter((e) => hits.get(e) === 0 && e.retiring !== true)
    .map((e): Finding => ({ rule: 'exception', check: 'stale', where: e.where, message: `the ${e.rule} ${e.check} exception no longer matches anything: remove it (${e.reason})` }));
  return { findings: [...kept, ...stale], used: [...hits.values()].filter((n) => n > 0).length };
}

/** The schema files are a closed list: a file that is not on it is a finding, and so is one that is missing. */
function fileListProblems(set: SchemaSet, add: Add): void {
  for (const f of Object.keys(set.files)) if (!SCHEMA_FILES.includes(f)) add('S1', 'file', f, `${f} is not a schema file of the contract: a new file is added to SCHEMA_FILES (and REF_FILES) first`);
  for (const f of SCHEMA_FILES) if (!Object.hasOwn(set.files, f)) add('S1', 'missing-file', f, `${f} is a schema file of the contract and is missing`);
}

/** Runs L1 to L6 and L8 to L12 (and S1) over an in-memory schema set. L7 reads files: `lintDir`. */
export function lintSet(set: SchemaSet, options: LintOptions = {}): LintReport {
  const raw: Finding[] = [];
  const add: Add = (rule, check, where, message, extra) => {
    raw.push({ rule, check, where, message, ...extra });
  };
  const annotations = isObject(set.index['annotations']) ? Object.keys(set.index['annotations']) : [];
  for (const name of annotations) if (!ANNOTATION_NAMES.includes(name)) add('S1', 'annotation', `index.json#/annotations/${name}`, `${name} is not a registered annotation: index.json may whitelist only ${ANNOTATION_NAMES.join(', ')}`);
  fileListProblems(set, add);
  const allowed = new Set([...NODE_KEYWORDS, ...annotations.filter((a) => ANNOTATION_NAMES.includes(a))]);
  const rootAllowed = new Set(ROOT_KEYWORDS);
  const classes = computeClasses(set);
  const ctx: Ctx = { set, add, visits: collect(set, allowed, rootAllowed, add), options, classes };
  rulePatterns(ctx);
  ruleAnnotationPlacement(ctx);
  ruleL1(ctx);
  rulePositionClasses(ctx);
  ruleCommandOnly(ctx);
  ruleUnreferenced(ctx);
  ruleL2(ctx);
  const hostCodes = ruleL3(ctx);
  ruleL4(ctx);
  ruleL5(ctx);
  ruleOptionalMembers(ctx);
  ruleRequiredMembers(ctx);
  ruleUnlistedMembers(ctx);
  const commandProperties = ruleL6(ctx);
  ruleL8(ctx);
  const pricedFrames = ruleL9(ctx);
  const boundViewCount = ruleL10(ctx);
  const actionLists = ruleL11(ctx);
  const unions = ruleL12(ctx);
  ruleRetiring(ctx);
  const applied = applyExceptions(raw, options.exceptions ?? EXCEPTIONS);
  return {
    findings: applied.findings,
    stats: {
      defs: Object.values(set.files).reduce((n, f) => n + (isObject(f['$defs']) ? Object.keys(f['$defs']).length : 0), 0),
      boundViews: boundViewCount,
      unions,
      authoredDefs: classes.authored.size,
      hostCodes,
      actionLists,
      commandProperties,
      pricedFrames,
      exceptionsUsed: applied.used
    }
  };
}

/** Parses the schema files under the strict profile (2.5): a float or any other refusal is a finding, not a crash. */
export function parseSchemaFiles(files: readonly SchemaFile[]): { set: SchemaSet | null; findings: Finding[] } {
  const findings: Finding[] = [];
  const parsed: Record<string, JsonObject> = {};
  let index: JsonObject | null = null;
  for (const f of files) {
    if (f.path !== 'index.json' && !f.path.endsWith('.schema.json')) continue;
    const r = parseFrame(f.bytes, MAX_FILE_BYTES);
    if (!r.ok) findings.push({ rule: r.reason === 'parse.number' ? 'L8' : 'load', check: r.reason, where: f.path, message: `${f.path} is refused by the strict parsing profile (${r.reason})` });
    else if (f.path === 'index.json') index = r.value;
    else parsed[f.path] = r.value;
  }
  if (index === null) findings.push({ rule: 'load', check: 'index', where: 'index.json', message: 'index.json is missing or unreadable' });
  return { set: findings.length > 0 || index === null ? null : { files: parsed, index }, findings };
}

const EMPTY_STATS: LintStats = { defs: 0, boundViews: 0, unions: 0, authoredDefs: 0, hostCodes: 0, actionLists: 0, commandProperties: 0, pricedFrames: 0, exceptionsUsed: 0 };

/** L1 to L6 and L8 to L12 over the bytes of a schema directory. */
export function lintFiles(files: readonly SchemaFile[], options: LintOptions = {}): LintReport {
  const { set, findings } = parseSchemaFiles(files);
  return set === null ? { findings, stats: EMPTY_STATS } : lintSet(set, options);
}

/** The whole lint over a `contract/` directory: its `schema/` through L1 to L12, and every file under it through L7. */
export function lintDir(contractDir: string, options: LintOptions = {}): LintReport {
  const report = lintFiles(readSchemaDir(join(contractDir, 'schema')), options);
  return { findings: [...report.findings, ...scanForFixtureMarker(readTree(contractDir))], stats: report.stats };
}

// ---- the frozen tables ---------------------------------------------------------------------------------------------
// Generated from the schema as it stands (see the comment of each). Long, and never edited by hand except to add a decision.

type PositionTable = Readonly<Record<string, Readonly<Record<string, Readonly<Record<string, string>>>>>>;
/** Loads a frozen table written per file, per def and per path below the def, so that a position is `file#/$defs/def` plus the path. */
function freezeTable(table: PositionTable): ReadonlyMap<string, string> {
  const rows: [string, string][] = [];
  for (const [file, defs] of Object.entries(table))
    for (const [def, paths] of Object.entries(defs)) for (const [rel, value] of Object.entries(paths)) rows.push([`${file}#/$defs/${def}${rel}`, value]);
  return new Map(rows);
}

/**
 * The common class every `$ref` position names that is not Authored, frozen from the schema as it stands (a host id, a number, a time,
 * a digest, an address, a URL, a cursor, an operator text). Keyed by position; an Authored position is POSITION_SOURCES's, and its row is
 * not here. A position that names another class, is not in the table, or names no class of common now is a finding (rulePositionClasses).
 */
export const POSITION_CLASSES: ReadonlyMap<string, string> = freezeTable({
  'commands.schema.json': {
    'approval_decide_binding': { '/properties/digest': 'HostDigest', '/properties/request_id': 'HostId', '/properties/revision': 'HostNum' },
    'approval_decide_data': { '/properties/receipt_id': 'HostId' },
    'command_approval_decide_request': { '/properties/id': 'frame_id', '/properties/idempotency_key': 'idempotency_key' },
    'command_approval_decide_response': { '/properties/id': 'frame_id' },
    'command_inbox_resolve_request': { '/properties/id': 'frame_id', '/properties/idempotency_key': 'idempotency_key' },
    'command_inbox_resolve_response': { '/properties/id': 'frame_id' },
    'command_workflow_start_request': { '/properties/id': 'frame_id', '/properties/idempotency_key': 'idempotency_key' },
    'command_workflow_start_response': { '/properties/id': 'frame_id' },
    'inbox_resolve_binding_code_review_anomaly': {
      '/properties/displayed_content_digest': 'HostDigest', '/properties/displayed_item_revision': 'HostNum', '/properties/item_id': 'HostId'
    },
    'inbox_resolve_binding_code_review_normal': {
      '/properties/displayed_content_digest': 'HostDigest', '/properties/displayed_item_revision': 'HostNum',
      '/properties/expected_artifact_digest': 'HostDigest', '/properties/expected_base_commit_sha': 'GitOid',
      '/properties/expected_commit_sha': 'GitOid', '/properties/expected_lane_seq': 'HostNum', '/properties/expected_repo_id': 'ident_repo_id',
      '/properties/expected_tree_oid': 'GitOid', '/properties/item_id': 'HostId', '/properties/review_pin_v2_sha256': 'HostDigest'
    },
    'inbox_resolve_binding_decision': {
      '/properties/displayed_content_digest': 'HostDigest', '/properties/displayed_item_revision': 'HostNum',
      '/properties/expected_lane_seq': 'HostNum', '/properties/item_id': 'HostId'
    },
    'inbox_resolve_data': { '/properties/receipt_id': 'HostId' },
    'inbox_resolve_note': { '': 'inbox_resolve_note' },
    'inbox_resolve_params': { '/properties/action_id': 'HostId', '/properties/note': 'inbox_resolve_note' },
    'workflow_start_binding': { '/properties/workflow_plan_digest': 'HostDigest' },
    'workflow_start_data': { '/properties/request_id': 'HostId', '/properties/workflow_plan_digest': 'HostDigest' },
    'workflow_start_inputs': {
      '/properties/base_commit_sha': 'start_commit_sha', '/properties/instance_name': 'start_instance_name', '/properties/repo_id': 'start_repo_id',
      '/properties/task_brief_md': 'start_task_brief', '/properties/task_title': 'start_task_title'
    },
    'workflow_start_invalidate_item': { '/properties/key': 'HostId' },
    'workflow_start_params': { '/properties/workflow_id': 'HostId' }
  },
  'common.schema.json': {
    'Withheld': { '/properties/reason_code': 'withheld_reason' }
  },
  'envelope.schema.json': {
    'cursor': { '': 'cursor' },
    'error_response': { '/properties/id': 'frame_id' },
    'frame_id': { '': 'frame_id' },
    'idempotency_key': { '': 'idempotency_key' },
    'invalidate_entry': { '/properties/key': 'HostId', '/properties/topic': 'topic' },
    'invalidate_topic': { '': 'topic' },
    'read_session_id': { '': 'read_session_id' },
    'session': { '/properties/read_session_id': 'read_session_id' }
  },
  'events.schema.json': {
    'data_session_expiring': { '/properties/in_ms': 'HostNum' },
    'data_stream_open': { '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'data_thread_entries': {
      '/properties/first_entry_seq': 'HostNum', '/properties/incarnation_id': 'HostId', '/properties/sandbox_addr': 'Addr',
      '/properties/thread_id': 'thread_id'
    },
    'ev_invalidate': { '/properties/cursor': 'cursor', '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'ev_session_expiring': { '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'ev_session_retired': { '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'ev_stream_heartbeat': { '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'ev_stream_open': { '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'ev_stream_reset': { '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'ev_thread_entries': { '/properties/cursor': 'cursor', '/properties/epoch': 'DaemonEpoch', '/properties/seq': 'HostNum' },
    'params_events_subscribe': { '/properties/cursor': 'cursor' },
    'req_events_subscribe': { '/properties/id': 'frame_id' }
  },
  'queries.schema.json': {
    'action': {
      '/oneOf/0/properties/action_id': 'HostId', '/oneOf/1/properties/action_id': 'HostId', '/oneOf/2/properties/action_id': 'HostId',
      '/oneOf/3/properties/action_id': 'HostId', '/oneOf/4/properties/action_id': 'HostId', '/oneOf/5/properties/action_id': 'HostId',
      '/oneOf/6/properties/action_id': 'HostId', '/oneOf/7/properties/action_id': 'HostId'
    },
    'advisory_action': {
      '/oneOf/0/properties/action_id': 'HostId', '/oneOf/1/properties/action_id': 'HostId', '/oneOf/2/properties/action_id': 'HostId'
    },
    'approval_calibration_replay_grant': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance',
      '/properties/kind_body/properties/candidate_rubric_digest': 'HostDigest',
      '/properties/kind_body/properties/candidate_spec_digest': 'HostDigest', '/properties/kind_body/properties/grant_expires_at_ms': 'HostTime',
      '/properties/kind_body/properties/max_calls': 'HostNum', '/properties/kind_body/properties/max_spend_microusd': 'HostNum',
      '/properties/kind_body/properties/model': 'HostId', '/properties/kind_body/properties/run_id': 'HostId',
      '/properties/operator_session': 'HostId', '/properties/pin/properties/alias_generation': 'HostNum',
      '/properties/pin/properties/revision': 'HostNum', '/properties/pin/properties/target': 'Addr', '/properties/reference': 'HostId',
      '/properties/request_id': 'HostId', '/properties/revision': 'HostNum', '/properties/scope/properties/allowed_models/items': 'HostId',
      '/properties/scope/properties/capabilities/items': 'HostId', '/properties/scope/properties/max_concurrent': 'HostNum',
      '/properties/scope/properties/max_spend_microusd': 'HostNum', '/properties/scope/properties/model/properties/alias': 'HostId',
      '/properties/scope/properties/model/properties/variant': 'HostId', '/properties/subject/properties/job_incarnation': 'HostId',
      '/properties/subject/properties/worker_enrollment': 'HostId'
    },
    'approval_config_propose_revision': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance',
      '/properties/kind_body/properties/after_revision': 'HostNum', '/properties/kind_body/properties/after_sha256': 'HostDigest',
      '/properties/kind_body/properties/before_revision': 'HostNum', '/properties/kind_body/properties/before_sha256': 'HostDigest',
      '/properties/kind_body/properties/workflow_id': 'HostId', '/properties/operator_session': 'HostId',
      '/properties/pin/properties/alias_generation': 'HostNum', '/properties/pin/properties/revision': 'HostNum',
      '/properties/pin/properties/target': 'Addr', '/properties/reference': 'HostId', '/properties/request_id': 'HostId',
      '/properties/revision': 'HostNum', '/properties/scope/properties/allowed_models/items': 'HostId',
      '/properties/scope/properties/capabilities/items': 'HostId', '/properties/scope/properties/max_concurrent': 'HostNum',
      '/properties/scope/properties/max_spend_microusd': 'HostNum', '/properties/scope/properties/model/properties/alias': 'HostId',
      '/properties/scope/properties/model/properties/variant': 'HostId', '/properties/subject/properties/job_incarnation': 'HostId',
      '/properties/subject/properties/worker_enrollment': 'HostId'
    },
    'approval_head': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance', '/properties/operator_session': 'HostId',
      '/properties/reference': 'HostId', '/properties/request_id': 'HostId', '/properties/revision': 'HostNum'
    },
    'approval_head_v1': { '/properties/digest': 'HostDigest', '/properties/request_id': 'HostId', '/properties/revision': 'HostNum' },
    'approval_input_lease': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance',
      '/properties/kind_body/properties/connection_id': 'HostId', '/properties/kind_body/properties/generation': 'HostNum',
      '/properties/kind_body/properties/sandbox_incarnation': 'HostId', '/properties/kind_body/properties/target_addr': 'Addr',
      '/properties/operator_session': 'HostId', '/properties/pin/properties/alias_generation': 'HostNum',
      '/properties/pin/properties/revision': 'HostNum', '/properties/pin/properties/target': 'Addr', '/properties/reference': 'HostId',
      '/properties/request_id': 'HostId', '/properties/revision': 'HostNum', '/properties/scope/properties/allowed_models/items': 'HostId',
      '/properties/scope/properties/capabilities/items': 'HostId', '/properties/scope/properties/max_concurrent': 'HostNum',
      '/properties/scope/properties/max_spend_microusd': 'HostNum', '/properties/scope/properties/model/properties/alias': 'HostId',
      '/properties/scope/properties/model/properties/variant': 'HostId', '/properties/subject/properties/job_incarnation': 'HostId',
      '/properties/subject/properties/worker_enrollment': 'HostId'
    },
    'approval_paid_fallback_grant': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance',
      '/properties/kind_body/properties/allowed_models/items': 'HostId', '/properties/kind_body/properties/api_key_id': 'HostId',
      '/properties/kind_body/properties/grant_expires_at_ms': 'HostTime', '/properties/kind_body/properties/grant_id': 'HostId',
      '/properties/kind_body/properties/max_concurrent': 'HostNum', '/properties/kind_body/properties/max_spend_microusd': 'HostNum',
      '/properties/kind_body/properties/source_bucket_id': 'HostId', '/properties/kind_body/properties/target_api_route_id': 'HostId',
      '/properties/operator_session': 'HostId', '/properties/pin/properties/alias_generation': 'HostNum',
      '/properties/pin/properties/revision': 'HostNum', '/properties/pin/properties/target': 'Addr', '/properties/reference': 'HostId',
      '/properties/request_id': 'HostId', '/properties/revision': 'HostNum', '/properties/scope/properties/allowed_models/items': 'HostId',
      '/properties/scope/properties/capabilities/items': 'HostId', '/properties/scope/properties/max_concurrent': 'HostNum',
      '/properties/scope/properties/max_spend_microusd': 'HostNum', '/properties/scope/properties/model/properties/alias': 'HostId',
      '/properties/scope/properties/model/properties/variant': 'HostId', '/properties/subject/properties/job_incarnation': 'HostId',
      '/properties/subject/properties/worker_enrollment': 'HostId'
    },
    'approval_sandbox_launch_plan': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance', '/properties/kind_body/properties/addr': 'Addr',
      '/properties/kind_body/properties/plan_digest': 'HostDigest', '/properties/operator_session': 'HostId',
      '/properties/pin/properties/alias_generation': 'HostNum', '/properties/pin/properties/revision': 'HostNum',
      '/properties/pin/properties/target': 'Addr', '/properties/reference': 'HostId', '/properties/request_id': 'HostId',
      '/properties/revision': 'HostNum', '/properties/scope/properties/allowed_models/items': 'HostId',
      '/properties/scope/properties/capabilities/items': 'HostId', '/properties/scope/properties/max_concurrent': 'HostNum',
      '/properties/scope/properties/max_spend_microusd': 'HostNum', '/properties/scope/properties/model/properties/alias': 'HostId',
      '/properties/scope/properties/model/properties/variant': 'HostId', '/properties/subject/properties/job_incarnation': 'HostId',
      '/properties/subject/properties/worker_enrollment': 'HostId'
    },
    'approval_workflow_resume_batch': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance',
      '/properties/kind_body/properties/daemon_incarnation': 'DaemonEpoch', '/properties/operator_session': 'HostId',
      '/properties/pin/properties/alias_generation': 'HostNum', '/properties/pin/properties/revision': 'HostNum',
      '/properties/pin/properties/target': 'Addr', '/properties/reference': 'HostId', '/properties/request_id': 'HostId',
      '/properties/revision': 'HostNum', '/properties/scope/properties/allowed_models/items': 'HostId',
      '/properties/scope/properties/capabilities/items': 'HostId', '/properties/scope/properties/max_concurrent': 'HostNum',
      '/properties/scope/properties/max_spend_microusd': 'HostNum', '/properties/scope/properties/model/properties/alias': 'HostId',
      '/properties/scope/properties/model/properties/variant': 'HostId', '/properties/subject/properties/job_incarnation': 'HostId',
      '/properties/subject/properties/worker_enrollment': 'HostId'
    },
    'approval_workflow_run_lease': {
      '/properties/alias': 'HostId', '/properties/digest': 'HostDigest', '/properties/expires_at': 'HostNum',
      '/properties/expires_at_ms': 'HostTime', '/properties/incarnation': 'ControllerInstance',
      '/properties/kind_body/properties/inputs/properties/base_commit_sha': 'git_sha1',
      '/properties/kind_body/properties/inputs/properties/instance_name': 'ident_instance_name',
      '/properties/kind_body/properties/inputs/properties/repo_id': 'ident_repo_id',
      '/properties/kind_body/properties/lane_caps/properties/max_review_rounds': 'HostNum',
      '/properties/kind_body/properties/lane_caps/properties/max_spawns': 'HostNum',
      '/properties/kind_body/properties/lane_caps/properties/max_turns': 'HostNum',
      '/properties/kind_body/properties/lease_expires_at_ms': 'HostTime', '/properties/kind_body/properties/max_blind_checks': 'HostNum',
      '/properties/kind_body/properties/max_decisions': 'HostNum', '/properties/kind_body/properties/max_nudges': 'HostNum',
      '/properties/kind_body/properties/run_id': 'HostId', '/properties/kind_body/properties/spec_digest': 'HostDigest',
      '/properties/kind_body/properties/target_scope/items': 'Addr', '/properties/kind_body/properties/workflow_id': 'HostId',
      '/properties/kind_body/properties/workflow_plan_digest': 'HostDigest', '/properties/operator_session': 'HostId',
      '/properties/pin/properties/alias_generation': 'HostNum', '/properties/pin/properties/revision': 'HostNum',
      '/properties/pin/properties/target': 'Addr', '/properties/reference': 'HostId', '/properties/request_id': 'HostId',
      '/properties/revision': 'HostNum', '/properties/scope/properties/allowed_models/items': 'HostId',
      '/properties/scope/properties/capabilities/items': 'HostId', '/properties/scope/properties/max_concurrent': 'HostNum',
      '/properties/scope/properties/max_spend_microusd': 'HostNum', '/properties/scope/properties/model/properties/alias': 'HostId',
      '/properties/scope/properties/model/properties/variant': 'HostId', '/properties/subject/properties/job_incarnation': 'HostId',
      '/properties/subject/properties/worker_enrollment': 'HostId'
    },
    'data_approvals_list': { '/properties/next_cursor': 'cursor' },
    'data_contract_describe': {
      '/properties/epoch': 'DaemonEpoch', '/properties/limits/properties/cursor_bytes': 'HostNum',
      '/properties/limits/properties/event_bytes': 'HostNum', '/properties/limits/properties/request_bytes': 'HostNum',
      '/properties/limits/properties/response_bytes': 'HostNum', '/properties/schema_sha256': 'HostDigest'
    },
    'data_inbox_artifact': {
      '/properties/blob_sha256': 'HostDigest', '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum',
      '/properties/next_cursor': 'cursor'
    },
    'data_inbox_list': { '/properties/next_cursor': 'cursor' },
    'data_run_surfaces': { '/properties/next_cursor': 'cursor', '/properties/run_id': 'HostId', '/properties/surface_count': 'HostNum' },
    'data_sandbox_mailbox': { '/properties/next_cursor': 'cursor', '/properties/sandbox_addr': 'Addr' },
    'data_sandbox_status': {
      '/properties/incarnation_id': 'HostId', '/properties/max_concurrent': 'HostNum', '/properties/max_spend_microusd': 'HostNum',
      '/properties/plan_digest': 'HostDigest', '/properties/sandbox_addr': 'Addr', '/properties/spent_microusd': 'HostNum'
    },
    'data_thread_events': {
      '/properties/incarnation_id': 'HostId', '/properties/next_cursor': 'cursor', '/properties/sandbox_addr': 'Addr',
      '/properties/thread_id': 'thread_id'
    },
    'data_workflow_definition': {
      '/properties/skill_sha256': 'HostDigest', '/properties/spec_digest': 'HostDigest', '/properties/workflow_id': 'HostId',
      '/properties/workflow_plan_digest': 'HostDigest', '/properties/workflow_rev': 'HostNum'
    },
    'data_workflow_run': {
      '/properties/current_node_ref': 'HostNum', '/properties/grant_generation': 'HostNum', '/properties/instance_name': 'ident_instance_name',
      '/properties/next_log_cursor': 'cursor', '/properties/run_id': 'HostId', '/properties/spec_digest': 'HostDigest',
      '/properties/surface_count': 'HostNum', '/properties/workflow_id': 'HostId', '/properties/workflow_plan_digest': 'HostDigest'
    },
    'data_workspace_header': { '/properties/approval_inbox_pending': 'HostNum', '/properties/human_inbox_open': 'HostNum' },
    'data_workspace_tree': { '/properties/next_cursor': 'cursor' },
    'edge': { '/properties/peer': 'Addr' },
    'effect': { '/properties/scope': 'HostId' },
    'grant': { '/properties/name': 'HostId' },
    'health': { '/oneOf/1/properties/minutes': 'HostNum', '/oneOf/4/properties/exit_code': 'HostNum' },
    'held_run': { '/properties/run_id': 'HostId', '/properties/workflow_id': 'HostId' },
    'inbox_get_advisory': { '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum', '/properties/snooze_until': 'HostTime' },
    'inbox_get_code_review_anomaly': {
      '/properties/content_digest': 'HostDigest', '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum'
    },
    'inbox_get_code_review_closed': { '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum' },
    'inbox_get_code_review_normal': {
      '/properties/content_digest': 'HostDigest', '/properties/evidence_artifact/properties/blob_sha256': 'HostDigest',
      '/properties/expected_artifact_digest': 'HostDigest', '/properties/expected_base_commit_sha': 'GitOid',
      '/properties/expected_commit_sha': 'GitOid', '/properties/expected_lane_seq': 'HostNum', '/properties/expected_repo_id': 'ident_repo_id',
      '/properties/expected_tree_oid': 'GitOid', '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum',
      '/properties/lane_key': 'HostId', '/properties/review_pin_v2_sha256': 'HostDigest', '/properties/spec_digest': 'HostDigest',
      '/properties/step_id': 'HostId', '/properties/target_addr': 'Addr', '/properties/target_incarnation_id': 'HostId',
      '/properties/workflow_plan_digest': 'HostDigest', '/properties/workflow_run_id': 'HostId'
    },
    'inbox_get_decision': {
      '/properties/content_digest': 'HostDigest', '/properties/expected_lane_seq': 'HostNum', '/properties/item_id': 'HostId',
      '/properties/item_revision': 'HostNum', '/properties/snooze_until': 'HostTime', '/properties/target_addr': 'Addr',
      '/properties/target_incarnation_id': 'HostId', '/properties/workflow_run_id': 'HostId'
    },
    'inbox_row_advisory': { '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum' },
    'inbox_row_anomaly': { '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum' },
    'inbox_row_closed': { '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum' },
    'inbox_row_decision': { '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum', '/properties/workflow_run_id': 'HostId' },
    'inbox_row_normal': { '/properties/item_id': 'HostId', '/properties/item_revision': 'HostNum', '/properties/workflow_run_id': 'HostId' },
    'lane': { '/properties/lane_key': 'HostId', '/properties/target_addr': 'Addr' },
    'limits': { '/properties/value': 'HostNum' },
    'link': { '/properties/id': 'HostId' },
    'mailbox_row': {
      '/properties/created_at': 'HostTime', '/properties/msg_id': 'HostId', '/properties/seq': 'HostNum', '/properties/target': 'Addr'
    },
    'model_ref': { '/properties/alias': 'HostId', '/properties/variant': 'HostId' },
    'orchestrator_summary': { '/properties/last_activity': 'HostTime', '/properties/summary_params/items': 'HostNum' },
    'params_approval_get': { '/properties/request_id': 'HostId' },
    'params_approvals_list': { '/properties/cursor': 'cursor' },
    'params_inbox_artifact': {
      '/properties/blob_sha256': 'HostDigest', '/properties/cursor': 'cursor', '/properties/item_id': 'HostId',
      '/properties/item_revision': 'HostNum'
    },
    'params_inbox_get': { '/properties/item_id': 'HostId' },
    'params_inbox_list': { '/properties/cursor': 'cursor' },
    'params_run_surfaces': { '/properties/cursor': 'cursor', '/properties/run_id': 'HostId' },
    'params_sandbox_mailbox': { '/properties/cursor': 'cursor', '/properties/sandbox_addr': 'Addr' },
    'params_sandbox_status': { '/properties/sandbox_addr': 'Addr' },
    'params_thread_events': {
      '/properties/cursor': 'cursor', '/properties/incarnation_id': 'HostId', '/properties/sandbox_addr': 'Addr',
      '/properties/thread_id': 'thread_id'
    },
    'params_workflow_definition': { '/properties/workflow_id': 'HostId', '/properties/workflow_plan_digest': 'HostDigest' },
    'params_workflow_run': { '/properties/log_cursor': 'cursor', '/properties/run_id': 'HostId' },
    'params_workspace_tree': { '/properties/cursor': 'cursor' },
    'pin': { '/properties/alias_generation': 'HostNum', '/properties/revision': 'HostNum', '/properties/target': 'Addr' },
    'project': { '/properties/id': 'HostId' },
    'quota_row': {
      '/properties/provider_id': 'HostId', '/properties/resets_5h': 'HostTime', '/properties/resets_7d': 'HostTime',
      '/properties/window_5h_pct': 'HostNum', '/properties/window_7d_pct': 'HostNum'
    },
    'req_approval_get': { '/properties/id': 'frame_id' },
    'req_approvals_list': { '/properties/id': 'frame_id' },
    'req_contract_describe': { '/properties/id': 'frame_id' },
    'req_inbox_artifact': { '/properties/id': 'frame_id' },
    'req_inbox_get': { '/properties/id': 'frame_id' },
    'req_inbox_list': { '/properties/id': 'frame_id' },
    'req_run_surfaces': { '/properties/id': 'frame_id' },
    'req_sandbox_mailbox': { '/properties/id': 'frame_id' },
    'req_sandbox_status': { '/properties/id': 'frame_id' },
    'req_targets_list': { '/properties/id': 'frame_id' },
    'req_thread_events': { '/properties/id': 'frame_id' },
    'req_workflow_definition': { '/properties/id': 'frame_id' },
    'req_workflow_run': { '/properties/id': 'frame_id' },
    'req_workflows_list': { '/properties/id': 'frame_id' },
    'req_workspace_header': { '/properties/id': 'frame_id' },
    'req_workspace_tree': { '/properties/id': 'frame_id' },
    'res_approval_get': { '/properties/id': 'frame_id' },
    'res_approvals_list': { '/properties/id': 'frame_id' },
    'res_contract_describe': { '/properties/id': 'frame_id' },
    'res_inbox_artifact': { '/properties/id': 'frame_id' },
    'res_inbox_get': { '/properties/id': 'frame_id' },
    'res_inbox_list': { '/properties/id': 'frame_id' },
    'res_run_surfaces': { '/properties/id': 'frame_id' },
    'res_sandbox_mailbox': { '/properties/id': 'frame_id' },
    'res_sandbox_status': { '/properties/id': 'frame_id' },
    'res_targets_list': { '/properties/id': 'frame_id' },
    'res_thread_events': { '/properties/id': 'frame_id' },
    'res_workflow_definition': { '/properties/id': 'frame_id' },
    'res_workflow_run': { '/properties/id': 'frame_id' },
    'res_workflows_list': { '/properties/id': 'frame_id' },
    'res_workspace_header': { '/properties/id': 'frame_id' },
    'res_workspace_tree': { '/properties/id': 'frame_id' },
    'resume_run': {
      '/properties/grant_generation': 'HostNum', '/properties/head_hash': 'HostDigest', '/properties/instance_name': 'ident_instance_name',
      '/properties/last_event_seq': 'HostNum', '/properties/lease_expires_at_ms': 'HostTime', '/properties/run_id': 'HostId',
      '/properties/spec_digest': 'HostDigest', '/properties/state_version': 'HostNum', '/properties/target_scope/items': 'Addr',
      '/properties/workflow_id': 'HostId', '/properties/workflow_plan_digest': 'HostDigest'
    },
    'ribbon_pill': {
      '/oneOf/0/properties/percent': 'HostNum', '/oneOf/0/properties/provider_id': 'HostId', '/oneOf/1/properties/cap': 'HostNum',
      '/oneOf/1/properties/count': 'HostNum', '/oneOf/1/properties/subject': 'Addr', '/oneOf/2/properties/subject': 'Addr',
      '/oneOf/3/properties/count': 'HostNum', '/oneOf/4/properties/parked': 'HostNum', '/oneOf/4/properties/retired_sessions': 'HostNum'
    },
    'run_summary': { '/properties/instance_name': 'ident_instance_name', '/properties/run_id': 'HostId', '/properties/workflow_id': 'HostId' },
    'sandbox_summary': {
      '/properties/addr': 'Addr', '/properties/attention': 'HostNum', '/properties/id': 'HostId', '/properties/incarnation_id': 'HostId',
      '/properties/last_meaningful_change': 'HostTime', '/properties/plan_digest': 'HostDigest', '/properties/worker_ref': 'HostId'
    },
    'scope': {
      '/properties/allowed_models/items': 'HostId', '/properties/capabilities/items': 'HostId', '/properties/max_concurrent': 'HostNum',
      '/properties/max_spend_microusd': 'HostNum'
    },
    'security_delta': {
      '/oneOf/0/properties/endpoint': 'HostUrl', '/oneOf/0/properties/server': 'HostId', '/oneOf/1/properties/endpoint': 'HostUrl',
      '/oneOf/1/properties/server': 'HostId', '/oneOf/2/properties/image_digest': 'HostDigest', '/oneOf/3/properties/route': 'HostId',
      '/oneOf/5/properties/max_spend_microusd': 'HostNum'
    },
    'stage': { '/properties/node_ref': 'HostNum' },
    'step_line': { '/properties/at': 'HostTime', '/properties/node_ref': 'HostNum', '/properties/seq': 'HostNum' },
    'step_param': { '/oneOf/0/properties/value': 'HostNum', '/oneOf/1/properties/value': 'Addr' },
    'subject': { '/properties/job_incarnation': 'HostId', '/properties/worker_enrollment': 'HostId' },
    'target_row': { '/properties/addr': 'Addr', '/properties/id': 'HostId' },
    'thread_entry_agent': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_entry_operator': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_entry_orchestrator': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_entry_peer': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_entry_sandbox_local_unverified': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_entry_tool_call': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_entry_tui_input': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_entry_workflow': {
      '/oneOf/0/properties/authority_rank': 'HostNum', '/oneOf/0/properties/msg_id': 'HostId', '/oneOf/0/properties/sender': 'Addr',
      '/oneOf/0/properties/seq': 'HostNum', '/oneOf/0/properties/time': 'HostTime', '/oneOf/0/properties/workflow_id': 'HostId',
      '/oneOf/1/properties/authority_rank': 'HostNum', '/oneOf/1/properties/msg_id': 'HostId', '/oneOf/1/properties/sender': 'Addr',
      '/oneOf/1/properties/seq': 'HostNum', '/oneOf/1/properties/time': 'HostTime', '/oneOf/1/properties/workflow_id': 'HostId'
    },
    'thread_node': { '/properties/parent_id': 'thread_id', '/properties/thread_id': 'thread_id', '/properties/unread': 'HostNum' },
    'transition': { '/properties/from_ref': 'HostNum', '/properties/to_ref': 'HostNum' },
    'workflow_summary': {
      '/properties/spec_digest': 'HostDigest', '/properties/workflow_id': 'HostId', '/properties/workflow_plan_digest': 'HostDigest',
      '/properties/workflow_rev': 'HostNum'
    }
  },
  'surface.schema.json': {
    'chip_orchestrator_overlay': { '/properties/target_id': 'HostId' },
    'chip_workflow_default': { '/properties/target_id': 'HostId' },
    'lane_orchestrator_overlay': { '/properties/lane_ref': 'HostId' },
    'lane_workflow_default': { '/properties/lane_ref': 'HostId' },
    'surface_orchestrator_overlay_action_chips': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_orchestrator_overlay_checklist_progress': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_orchestrator_overlay_kv_table': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_orchestrator_overlay_lane_health_matrix': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_orchestrator_overlay_metric_kpi': {
      '/properties/of': 'HostNum', '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId', '/properties/value': 'HostNum'
    },
    'surface_orchestrator_overlay_sparkline_series': {
      '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId', '/properties/values/items': 'HostNum'
    },
    'surface_orchestrator_overlay_status_card': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_orchestrator_overlay_timeline_log': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_workflow_default_action_chips': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_workflow_default_checklist_progress': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_workflow_default_kv_table': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_workflow_default_lane_health_matrix': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_workflow_default_metric_kpi': {
      '/properties/of': 'HostNum', '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId', '/properties/value': 'HostNum'
    },
    'surface_workflow_default_sparkline_series': {
      '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId', '/properties/values/items': 'HostNum'
    },
    'surface_workflow_default_status_card': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'surface_workflow_default_timeline_log': { '/properties/priority': 'HostNum', '/properties/surface_id': 'HostId' },
    'timeline_orchestrator_overlay': { '/properties/at': 'HostTime' },
    'timeline_workflow_default': { '/properties/at': 'HostTime' }
  }
});

/**
 * Every position that is optional (`o`: a property outside `required`) or nullable (`n`), frozen from the schema as it stands, for the
 * defs of every frame (requests, responses, events, bound views, the error frame) and every other def alike. A position that is open in a
 * way its row does not list, or is not in the table, is a finding (ruleOptionalMembers); a row whose position is now required stays
 * behind and says nothing.
 */
export const OPTIONAL_MEMBERS: ReadonlyMap<string, string> = freezeTable({
  'commands.schema.json': {
    'approval_decide_data': { '/properties/replayed': 'o' },
    'inbox_resolve_data': { '/properties/replayed': 'o' },
    'inbox_resolve_params': { '/properties/note': 'o' },
    'workflow_start_data': { '/properties/replayed': 'o' }
  },
  'common.schema.json': {
    'authored_label_bors_n': { '': 'n' },
    'authored_label_r_n': { '': 'n' }
  },
  'envelope.schema.json': {
    'error': { '/properties/field': 'o', '/properties/reason': 'o', '/properties/retry_after_ms': 'o' },
    'invalidate_entry': { '/properties/key': 'o' }
  },
  'events.schema.json': {
    'params_events_subscribe': { '/properties/cursor': 'o' }
  },
  'queries.schema.json': {
    'action': {
      '/oneOf/0/properties/label': 'n', '/oneOf/1/properties/label': 'n', '/oneOf/2/properties/label': 'n', '/oneOf/3/properties/label': 'n',
      '/oneOf/4/properties/label': 'n', '/oneOf/5/properties/label': 'n', '/oneOf/6/properties/label': 'n', '/oneOf/7/properties/label': 'n',
      '/oneOf/7/properties/minutes': 'o'
    },
    'advisory_action': {
      '/oneOf/0/properties/label': 'n', '/oneOf/1/properties/label': 'n', '/oneOf/2/properties/label': 'n', '/oneOf/2/properties/minutes': 'o'
    },
    'approval_calibration_replay_grant': {
      '/properties/scope/properties/allowed_models': 'o', '/properties/scope/properties/capabilities': 'o',
      '/properties/scope/properties/max_concurrent': 'o', '/properties/scope/properties/max_spend_microusd': 'o',
      '/properties/scope/properties/model': 'o'
    },
    'approval_config_propose_revision': {
      '/properties/scope/properties/allowed_models': 'o', '/properties/scope/properties/capabilities': 'o',
      '/properties/scope/properties/max_concurrent': 'o', '/properties/scope/properties/max_spend_microusd': 'o',
      '/properties/scope/properties/model': 'o'
    },
    'approval_input_lease': {
      '/properties/scope/properties/allowed_models': 'o', '/properties/scope/properties/capabilities': 'o',
      '/properties/scope/properties/max_concurrent': 'o', '/properties/scope/properties/max_spend_microusd': 'o',
      '/properties/scope/properties/model': 'o'
    },
    'approval_paid_fallback_grant': {
      '/properties/scope/properties/allowed_models': 'o', '/properties/scope/properties/capabilities': 'o',
      '/properties/scope/properties/max_concurrent': 'o', '/properties/scope/properties/max_spend_microusd': 'o',
      '/properties/scope/properties/model': 'o'
    },
    'approval_sandbox_launch_plan': {
      '/properties/scope/properties/allowed_models': 'o', '/properties/scope/properties/capabilities': 'o',
      '/properties/scope/properties/max_concurrent': 'o', '/properties/scope/properties/max_spend_microusd': 'o',
      '/properties/scope/properties/model': 'o'
    },
    'approval_workflow_resume_batch': {
      '/properties/scope/properties/allowed_models': 'o', '/properties/scope/properties/capabilities': 'o',
      '/properties/scope/properties/max_concurrent': 'o', '/properties/scope/properties/max_spend_microusd': 'o',
      '/properties/scope/properties/model': 'o'
    },
    'approval_workflow_run_lease': {
      '/properties/kind_body/properties/resume_from_run_id': 'n', '/properties/scope/properties/allowed_models': 'o',
      '/properties/scope/properties/capabilities': 'o', '/properties/scope/properties/max_concurrent': 'o',
      '/properties/scope/properties/max_spend_microusd': 'o', '/properties/scope/properties/model': 'o'
    },
    'change_row': { '/properties/after': 'o', '/properties/before': 'o' },
    'code_review_action': { '/oneOf/0/properties/label': 'n', '/oneOf/1/properties/label': 'n', '/oneOf/2/properties/label': 'n' },
    'data_approvals_list': { '/properties/next_cursor': 'o' },
    'data_inbox_artifact': { '/properties/next_cursor': 'o' },
    'data_inbox_list': { '/properties/next_cursor': 'o' },
    'data_run_surfaces': { '/properties/next_cursor': 'o', '/properties/surface': 'o' },
    'data_sandbox_mailbox': { '/properties/next_cursor': 'o' },
    'data_sandbox_status': {
      '/properties/max_concurrent': 'o', '/properties/max_spend_microusd': 'o', '/properties/plan_digest': 'o', '/properties/spent_microusd': 'o'
    },
    'data_thread_events': { '/properties/next_cursor': 'o' },
    'data_workflow_definition': { '/properties/description': 'o' },
    'data_workflow_run': { '/properties/current_node_ref': 'o', '/properties/next_log_cursor': 'o' },
    'data_workspace_tree': { '/properties/next_cursor': 'o' },
    'effect': { '/properties/scope': 'o' },
    'inbox_get_advisory': { '/properties/snooze_until': 'o' },
    'inbox_get_code_review_normal': { '/properties/anomaly_reason': 'n', '/properties/evidence_artifact': 'o' },
    'inbox_get_decision': { '/properties/snooze_until': 'o' },
    'lane': { '/properties/target_addr': 'o' },
    'orchestrator_summary': { '/properties/model': 'o' },
    'params_approvals_list': { '/properties/cursor': 'o', '/properties/status': 'o' },
    'params_inbox_artifact': { '/properties/cursor': 'o' },
    'params_inbox_list': { '/properties/cursor': 'o', '/properties/status': 'o' },
    'params_run_surfaces': { '/properties/cursor': 'o' },
    'params_sandbox_mailbox': { '/properties/cursor': 'o', '/properties/limit': 'o', '/properties/statuses': 'o' },
    'params_thread_events': { '/properties/cursor': 'o', '/properties/incarnation_id': 'o', '/properties/limit': 'o' },
    'params_workflow_definition': { '/properties/workflow_plan_digest': 'o' },
    'params_workflow_run': { '/properties/log_cursor': 'o' },
    'params_workspace_tree': { '/properties/cursor': 'o', '/properties/include_historical': 'o', '/properties/include_revoked': 'o' },
    'reject_action': { '/properties/label': 'n' },
    'sandbox_summary': { '/properties/branch': 'o', '/properties/model': 'o', '/properties/plan_digest': 'o' },
    'scope': {
      '/properties/allowed_models': 'o', '/properties/capabilities': 'o', '/properties/max_concurrent': 'o', '/properties/max_spend_microusd': 'o',
      '/properties/model': 'o'
    },
    'stage': { '/properties/guard': 'o' },
    'step_line': { '/properties/detail': 'o' },
    'target_row': { '/properties/addr': 'o' },
    'thread_entry_agent': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_entry_operator': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_entry_orchestrator': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_entry_peer': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_entry_sandbox_local_unverified': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_entry_tool_call': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_entry_tui_input': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_entry_workflow': {
      '/oneOf/0/properties/collapsed': 'o', '/oneOf/0/properties/sender': 'o', '/oneOf/0/properties/workflow_id': 'o',
      '/oneOf/1/properties/collapsed': 'o', '/oneOf/1/properties/sender': 'o', '/oneOf/1/properties/workflow_id': 'o'
    },
    'thread_node': { '/properties/parent_id': 'o', '/properties/title': 'o' }
  }
});

/**
 * The bare-string classes that are OperatorInput and belong to a command alone (the five inputs of workflow.start and the note of
 * inbox.resolve): a read-side frame, an event or a bound view that named one would carry free text no Authored cap or source holds. Each
 * names the exact positions that may hold it, over and above POSITION_CLASSES.
 */
export const COMMAND_ONLY_CLASSES: ReadonlyMap<string, readonly string[]> = new Map([
  ['start_instance_name', ['commands.schema.json#/$defs/workflow_start_inputs/properties/instance_name']],
  ['start_repo_id', ['commands.schema.json#/$defs/workflow_start_inputs/properties/repo_id']],
  ['start_commit_sha', ['commands.schema.json#/$defs/workflow_start_inputs/properties/base_commit_sha']],
  ['start_task_title', ['commands.schema.json#/$defs/workflow_start_inputs/properties/task_title']],
  ['start_task_brief', ['commands.schema.json#/$defs/workflow_start_inputs/properties/task_brief_md']],
  ['inbox_resolve_note', ['commands.schema.json#/$defs/inbox_resolve_note', 'commands.schema.json#/$defs/inbox_resolve_params/properties/note']]
]);

/**
 * The required members of every object schema of every file, frozen from the schema as it stands: position to `a,b,c`. A two-way table: a
 * required member that is gone from its object is a finding (ruleRequiredMembers), unless the row is retiring (RETIRING_ROWS).
 */
export const REQUIRED_MEMBERS: ReadonlyMap<string, string> = freezeTable({
  'commands.schema.json': {
    'approval_decide_binding': { '': 'request_id,revision,digest' },
    'approval_decide_data': { '': 'status,receipt_id,invalidates' },
    'approval_decide_params': { '': 'decision' },
    'command_approval_decide_request': { '': 'kind,contract,minor,id,op,session,idempotency_key,binding,params' },
    'command_approval_decide_response': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'command_inbox_resolve_request': { '': 'kind,contract,minor,id,op,session,idempotency_key,binding,params' },
    'command_inbox_resolve_response': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'command_workflow_start_request': { '': 'kind,contract,minor,id,op,session,idempotency_key,binding,params' },
    'command_workflow_start_response': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'inbox_resolve_binding_code_review_anomaly': { '': 'gate_kind,pin_state,item_id,displayed_item_revision,displayed_content_digest' },
    'inbox_resolve_binding_code_review_normal': {
      '': 'gate_kind,pin_state,item_id,displayed_item_revision,displayed_content_digest,expected_lane_seq,expected_repo_id,expected_base_commit_sha,expected_commit_sha,expected_tree_oid,expected_artifact_digest,review_pin_v2_sha256'
    },
    'inbox_resolve_binding_decision': { '': 'gate_kind,item_id,displayed_item_revision,displayed_content_digest,expected_lane_seq' },
    'inbox_resolve_data': { '': 'receipt_id,invalidates' },
    'inbox_resolve_params': { '': 'action_id' },
    'workflow_start_binding': { '': 'workflow_plan_digest' },
    'workflow_start_data': { '': 'request_id,workflow_plan_digest,invalidates' },
    'workflow_start_inputs': { '': 'instance_name,repo_id,base_commit_sha,task_title,task_brief_md' },
    'workflow_start_invalidate_item': { '': 'topic,key' },
    'workflow_start_params': { '': 'workflow_id,inputs' }
  },
  'common.schema.json': {
    'Authored': { '': 'text,source,truncated' },
    'Withheld': { '': 'placeholder,reason_code' },
    'authored_desc_bor': { '': 'text,source,truncated' },
    'authored_desc_ors': { '': 'text,source,truncated' },
    'authored_detail_bo': { '': 'text,source,truncated' },
    'authored_detail_bor': { '': 'text,source,truncated' },
    'authored_detail_brs': { '': 'text,source,truncated' },
    'authored_detail_r': { '': 'text,source,truncated' },
    'authored_detail_s': { '': 'text,source,truncated' },
    'authored_entry_o': { '': 'text,source,truncated' },
    'authored_entry_or': { '': 'text,source,truncated' },
    'authored_entry_ors': { '': 'text,source,truncated' },
    'authored_entry_r': { '': 'text,source,truncated' },
    'authored_entry_s': { '': 'text,source,truncated' },
    'authored_evidence_bors': { '': 'text,source,truncated' },
    'authored_evidence_r': { '': 'text,source,truncated' },
    'authored_label_bors_n': { '': 'text,source,truncated' },
    'authored_label_r_n': { '': 'text,source,truncated' },
    'authored_name_bo': { '': 'text,source,truncated' },
    'authored_name_bor': { '': 'text,source,truncated' },
    'authored_name_o': { '': 'text,source,truncated' },
    'authored_name_or': { '': 'text,source,truncated' },
    'authored_name_r': { '': 'text,source,truncated' },
    'authored_name_s': { '': 'text,source,truncated' },
    'authored_page_s': { '': 'text,source,truncated' },
    'authored_summary_bors_md': { '': 'text,source,truncated' },
    'authored_summary_r_md': { '': 'text,source,truncated' },
    'authored_task_brief_or_md': { '': 'text,source,truncated' },
    'authored_task_title_or': { '': 'text,source,truncated' },
    'authored_title_bo': { '': 'text,source,truncated' },
    'authored_title_bors': { '': 'text,source,truncated' },
    'authored_title_ors': { '': 'text,source,truncated' },
    'authored_title_r': { '': 'text,source,truncated' }
  },
  'envelope.schema.json': {
    'error': { '': 'code' },
    'error_response': { '': 'kind,contract,minor,id,ok,session,error' },
    'invalidate_entry': { '': 'topic' },
    'session': { '': 'read_session_id,session_generation' }
  },
  'events.schema.json': {
    'data_invalidate': { '': 'topics' },
    'data_session_expiring': { '': 'in_ms' },
    'data_session_retired': { '': 'reason' },
    'data_stream_open': { '': 'epoch,seq,resumed' },
    'data_stream_reset': { '': 'reason' },
    'data_thread_entries': { '': 'sandbox_addr,thread_id,incarnation_id,first_entry_seq,entries' },
    'ev_invalidate': { '': 'contract,minor,kind,event,delivery,epoch,seq,session,cursor,data' },
    'ev_session_expiring': { '': 'contract,minor,kind,event,delivery,epoch,seq,session,data' },
    'ev_session_retired': { '': 'contract,minor,kind,event,delivery,epoch,seq,session,data' },
    'ev_stream_heartbeat': { '': 'contract,minor,kind,event,delivery,epoch,seq,session,data' },
    'ev_stream_open': { '': 'contract,minor,kind,event,delivery,epoch,seq,session,data' },
    'ev_stream_reset': { '': 'contract,minor,kind,event,delivery,epoch,seq,session,data' },
    'ev_thread_entries': { '': 'contract,minor,kind,event,delivery,epoch,seq,session,cursor,data' },
    'req_events_subscribe': { '': 'kind,contract,minor,id,op,session,params' }
  },
  'queries.schema.json': {
    'action': {
      '/oneOf/0': 'kind,action_id,label',
      '/oneOf/1': 'kind,action_id,label',
      '/oneOf/2': 'kind,action_id,label',
      '/oneOf/3': 'kind,action_id,label',
      '/oneOf/4': 'kind,action_id,label',
      '/oneOf/5': 'kind,action_id,label',
      '/oneOf/6': 'kind,ordinal,action_id,label',
      '/oneOf/7': 'kind,action_id,label'
    },
    'advisory_action': { '/oneOf/0': 'kind,action_id,label', '/oneOf/1': 'kind,action_id,label', '/oneOf/2': 'kind,action_id,label' },
    'approval_calibration_replay_grant': {
      '': 'request_id,revision,digest,kind,status,format_version,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role,kind_body',
      '/properties/kind_body': 'requesting_principal,run_id,candidate_spec_digest,candidate_rubric_digest,sample_scope,route_kind,model,disclosure_policy,max_calls,max_spend_microusd,grant_expires_at_ms,rubric,choices',
      '/properties/pin': 'target,revision,alias_generation',
      '/properties/scope/properties/model': 'alias,variant',
      '/properties/subject': 'worker_enrollment,job_incarnation,channel'
    },
    'approval_config_propose_revision': {
      '': 'request_id,revision,digest,kind,status,format_version,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role,kind_body',
      '/properties/kind_body': 'config_kind,workflow_id,before_revision,after_revision,proposer_role,before_sha256,after_sha256,trigger_codes,effect_diff,changes',
      '/properties/pin': 'target,revision,alias_generation',
      '/properties/scope/properties/model': 'alias,variant',
      '/properties/subject': 'worker_enrollment,job_incarnation,channel'
    },
    'approval_head': {
      '': 'request_id,revision,digest,kind,status,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role'
    },
    'approval_head_v1': { '': 'format_version,request_id,revision,digest,status' },
    'approval_input_lease': {
      '': 'request_id,revision,digest,kind,status,format_version,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role,kind_body',
      '/properties/kind_body': 'target_addr,sandbox_incarnation,surface_kind,connection_id,generation',
      '/properties/pin': 'target,revision,alias_generation',
      '/properties/scope/properties/model': 'alias,variant',
      '/properties/subject': 'worker_enrollment,job_incarnation,channel'
    },
    'approval_paid_fallback_grant': {
      '': 'request_id,revision,digest,kind,status,format_version,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role,kind_body',
      '/properties/kind_body': 'grant_id,source_bucket_id,target_api_route_id,api_key_id,allowed_models,max_spend_microusd,max_concurrent,grant_expires_at_ms,security_delta',
      '/properties/pin': 'target,revision,alias_generation',
      '/properties/scope/properties/model': 'alias,variant',
      '/properties/subject': 'worker_enrollment,job_incarnation,channel'
    },
    'approval_sandbox_launch_plan': {
      '': 'request_id,revision,digest,kind,status,format_version,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role,kind_body',
      '/properties/kind_body': 'plan_digest,addr,security_delta',
      '/properties/pin': 'target,revision,alias_generation',
      '/properties/scope/properties/model': 'alias,variant',
      '/properties/subject': 'worker_enrollment,job_incarnation,channel'
    },
    'approval_workflow_resume_batch': {
      '': 'request_id,revision,digest,kind,status,format_version,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role,kind_body',
      '/properties/kind_body': 'daemon_incarnation,runs,held_apart',
      '/properties/pin': 'target,revision,alias_generation',
      '/properties/scope/properties/model': 'alias,variant',
      '/properties/subject': 'worker_enrollment,job_incarnation,channel'
    },
    'approval_workflow_run_lease': {
      '': 'request_id,revision,digest,kind,status,format_version,subject,intent,operation,alias,pin,scope,capability,reference,expires_at_ms,expires_at,incarnation,operator_session,requester_role,kind_body',
      '/properties/kind_body': 'requested_by,inputs,run_id,workflow_id,spec_digest,workflow_plan_digest,route_kind,owner_role,autonomy,target_scope,allowed_orchestrator_signals,reachable_effects,lane_caps,max_nudges,max_decisions,max_blind_checks,lease_expires_at_ms,semantics_version,is_resume_batch,resume_from_run_id',
      '/properties/kind_body/properties/inputs': 'instance_name,repo_id,base_commit_sha,task_title,task_brief_md',
      '/properties/kind_body/properties/lane_caps': 'max_turns,max_review_rounds,max_spawns',
      '/properties/pin': 'target,revision,alias_generation',
      '/properties/scope/properties/model': 'alias,variant',
      '/properties/subject': 'worker_enrollment,job_incarnation,channel'
    },
    'change_path_elem': { '/oneOf/0': 'kind,code', '/oneOf/1': 'kind,key' },
    'change_row': { '': 'path,op' },
    'code_review_action': { '/oneOf/0': 'kind,action_id,label', '/oneOf/1': 'kind,action_id,label', '/oneOf/2': 'kind,action_id,label' },
    'data_approvals_list': { '': 'approvals' },
    'data_contract_describe': {
      '': 'contract,minor,schema_sha256,epoch,host,enabled_ops,limits',
      '/properties/limits': 'request_bytes,response_bytes,event_bytes,cursor_bytes'
    },
    'data_inbox_artifact': { '': 'item_id,item_revision,blob_sha256,page_number,total_pages,page' },
    'data_inbox_list': { '': 'items' },
    'data_run_surfaces': { '': 'run_id,surface_count' },
    'data_sandbox_mailbox': { '': 'sandbox_addr,grant_state,rows' },
    'data_sandbox_status': { '': 'sandbox_addr,incarnation_id,grants,edges,edges_truncated' },
    'data_targets_list': { '': 'targets' },
    'data_thread_events': { '': 'sandbox_addr,thread_id,incarnation_id,entries' },
    'data_workflow_definition': {
      '': 'workflow_id,origin,workflow_rev,name,spec_digest,workflow_plan_digest,skill_sha256,mode,autonomy,stages,transitions,effects,limits,triggers'
    },
    'data_workflow_run': {
      '': 'run_id,workflow_id,instance_name,started_by_role,owner_role,status,lease_state,autonomy,mode,spec_digest,workflow_plan_digest,grant_generation,lanes,step_log,links,surface_count,surface_owners'
    },
    'data_workflows_list': { '': 'workflows,runs' },
    'data_workspace_header': { '': 'approval_inbox_pending,human_inbox_open,health_ribbon,quota,paid_fallback,orchestrator', '/properties/paid_fallback': 'locked' },
    'data_workspace_tree': { '': 'projects' },
    'edge': { '': 'peer,state' },
    'effect': { '': 'code' },
    'grant': { '': 'kind,name' },
    'health': { '/oneOf/0': 'code', '/oneOf/1': 'code,minutes', '/oneOf/2': 'code', '/oneOf/3': 'code', '/oneOf/4': 'code,exit_code', '/oneOf/5': 'code' },
    'held_run': { '': 'run_id,workflow_id,reason' },
    'inbox_get_advisory': { '': 'item_id,item_revision,kind,severity,status,source_kind,lane_paused,title,summary_md,evidence,actions' },
    'inbox_get_code_review_anomaly': {
      '': 'item_id,item_revision,content_digest,source_kind,gate_kind,pin_state,pin_anomaly,pin_verified,review_ready,anomaly_reason,severity,title,summary_md,actions'
    },
    'inbox_get_code_review_closed': { '': 'item_id,item_revision,source_kind,gate_kind,pin_state,status,pin_anomaly,pin_verified,review_ready,title,summary_md,actions' },
    'inbox_get_code_review_normal': {
      '': 'item_id,item_revision,kind,severity,status,source_kind,lane_paused,workflow_run_id,target_addr,target_incarnation_id,owner_role,expected_lane_seq,lane_key,step_id,spec_digest,workflow_plan_digest,expected_repo_id,expected_base_commit_sha,expected_commit_sha,expected_tree_oid,expected_artifact_digest,review_pin_v2_sha256,title,summary_md,evidence,actions,gate_kind,pin_state,pin_anomaly,pin_verified,review_ready,anomaly_reason,content_digest',
      '/properties/evidence_artifact': 'blob_sha256,size_bytes,media_type,page_bytes,total_pages,content_too_large'
    },
    'inbox_get_decision': {
      '': 'item_id,item_revision,kind,severity,status,source_kind,lane_paused,workflow_run_id,target_addr,target_incarnation_id,owner_role,expected_lane_seq,title,summary_md,evidence,actions,gate_kind,content_digest'
    },
    'inbox_row_advisory': { '': 'item_id,item_revision,title,kind,severity,status,source_kind,lane_paused' },
    'inbox_row_anomaly': { '': 'item_id,item_revision,title,source_kind,gate_kind,pin_state,severity,anomaly_reason,pin_anomaly,pin_verified,review_ready' },
    'inbox_row_closed': { '': 'item_id,item_revision,title,source_kind,gate_kind,pin_state,status,pin_anomaly,pin_verified,review_ready' },
    'inbox_row_decision': { '': 'item_id,item_revision,title,gate_kind,kind,severity,status,source_kind,lane_paused,workflow_run_id' },
    'inbox_row_normal': {
      '': 'item_id,item_revision,title,gate_kind,pin_state,kind,severity,status,source_kind,lane_paused,workflow_run_id,pin_anomaly,pin_verified,review_ready'
    },
    'lane': { '': 'lane_key,state' },
    'limits': { '': 'code,value' },
    'link': { '': 'kind,id' },
    'mailbox_row': { '': 'msg_id,seq,msg_kind,status,target,created_at,body' },
    'model_ref': { '': 'alias,variant' },
    'orchestrator_summary': { '': 'kind,status,summary_code,summary_params,last_activity' },
    'params_approval_get': { '': 'request_id' },
    'params_inbox_artifact': { '': 'item_id,item_revision,blob_sha256' },
    'params_inbox_get': { '': 'item_id' },
    'params_run_surfaces': { '': 'run_id' },
    'params_sandbox_mailbox': { '': 'sandbox_addr' },
    'params_sandbox_status': { '': 'sandbox_addr' },
    'params_thread_events': { '': 'sandbox_addr,thread_id' },
    'params_workflow_definition': { '': 'workflow_id' },
    'params_workflow_run': { '': 'run_id' },
    'pin': { '': 'target,revision,alias_generation' },
    'project': { '': 'id,label,sandboxes' },
    'quota_row': { '': 'provider_id,label,window_5h_pct,window_7d_pct,resets_5h,resets_7d' },
    'reject_action': { '': 'action_id,kind,label' },
    'req_approval_get': { '': 'kind,contract,minor,id,op,session,params' },
    'req_approvals_list': { '': 'kind,contract,minor,id,op,session,params' },
    'req_contract_describe': { '': 'kind,contract,minor,id,op,session,params' },
    'req_inbox_artifact': { '': 'kind,contract,minor,id,op,session,params' },
    'req_inbox_get': { '': 'kind,contract,minor,id,op,session,params' },
    'req_inbox_list': { '': 'kind,contract,minor,id,op,session,params' },
    'req_run_surfaces': { '': 'kind,contract,minor,id,op,session,params' },
    'req_sandbox_mailbox': { '': 'kind,contract,minor,id,op,session,params' },
    'req_sandbox_status': { '': 'kind,contract,minor,id,op,session,params' },
    'req_targets_list': { '': 'kind,contract,minor,id,op,session,params' },
    'req_thread_events': { '': 'kind,contract,minor,id,op,session,params' },
    'req_workflow_definition': { '': 'kind,contract,minor,id,op,session,params' },
    'req_workflow_run': { '': 'kind,contract,minor,id,op,session,params' },
    'req_workflows_list': { '': 'kind,contract,minor,id,op,session,params' },
    'req_workspace_header': { '': 'kind,contract,minor,id,op,session,params' },
    'req_workspace_tree': { '': 'kind,contract,minor,id,op,session,params' },
    'res_approval_get': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_approvals_list': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_contract_describe': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_inbox_artifact': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_inbox_get': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_inbox_list': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_run_surfaces': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_sandbox_mailbox': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_sandbox_status': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_targets_list': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_thread_events': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_workflow_definition': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_workflow_run': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_workflows_list': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_workspace_header': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'res_workspace_tree': { '': 'kind,contract,minor,id,ok,session,snapshot_seq,data' },
    'resume_run': {
      '': 'run_id,workflow_id,instance_name,spec_digest,workflow_plan_digest,route_kind,reachable_effects,owner_role,autonomy,remaining_limits,grant_generation,target_scope,allowed_orchestrator_signals,lease_expires_at_ms,state_version,last_event_seq,head_hash'
    },
    'ribbon_pill': {
      '/oneOf/0': 'code,level,provider_id,window,percent',
      '/oneOf/1': 'code,level,subject,count,cap',
      '/oneOf/2': 'code,level,subject',
      '/oneOf/3': 'code,level,count',
      '/oneOf/4': 'code,level,retired_sessions,parked'
    },
    'run_summary': { '': 'run_id,workflow_id,instance_name,started_by_role,owner_role,mode,autonomy,status,lease_state' },
    'sandbox_summary': { '': 'id,addr,worker_ref,incarnation_id,status,attention,grants,health,last_meaningful_change,threads' },
    'security_delta': {
      '/oneOf/0': 'code,server,endpoint',
      '/oneOf/1': 'code,server,endpoint',
      '/oneOf/2': 'code,image_digest',
      '/oneOf/3': 'code,route,mode',
      '/oneOf/4': 'code',
      '/oneOf/5': 'code,max_spend_microusd',
      '/oneOf/6': 'code',
      '/oneOf/7': 'code'
    },
    'stage': { '': 'node_ref,kind,name,authored_key' },
    'step_line': { '': 'seq,at,node_ref,event_code,outcome_code,params' },
    'step_param': { '/oneOf/0': 'kind,value', '/oneOf/1': 'kind,value' },
    'subject': { '': 'worker_enrollment,job_incarnation,channel' },
    'target_row': { '': 'id,kind' },
    'thread_entry_agent': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time'
    },
    'thread_entry_operator': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time'
    },
    'thread_entry_orchestrator': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time'
    },
    'thread_entry_peer': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time'
    },
    'thread_entry_sandbox_local_unverified': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time'
    },
    'thread_entry_tool_call': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,tool,summary,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,tool,summary,msg_id,seq,authority_rank,time'
    },
    'thread_entry_tui_input': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time'
    },
    'thread_entry_workflow': {
      '/oneOf/0': 'badge,provenance_anomaly,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time',
      '/oneOf/1': 'badge,provenance_anomaly,anomaly_reason,untrusted_content,msg_kind,body,msg_id,seq,authority_rank,time'
    },
    'thread_node': { '': 'thread_id,kind,unread' },
    'transition': { '': 'from_ref,to_ref,guard_present' },
    'workflow_summary': { '': 'workflow_id,origin,workflow_rev,spec_digest,workflow_plan_digest,mode,autonomy,name' }
  },
  'surface.schema.json': {
    'check_orchestrator_overlay': { '': 'text,done' },
    'check_workflow_default': { '': 'text,done' },
    'chip_orchestrator_overlay': { '': 'chip_kind,target_id' },
    'chip_workflow_default': { '': 'chip_kind,target_id' },
    'kv_row_orchestrator_overlay': { '': 'key,value' },
    'kv_row_workflow_default': { '': 'key,value' },
    'lane_orchestrator_overlay': { '': 'lane_ref,state' },
    'lane_workflow_default': { '': 'lane_ref,state' },
    'surface_orchestrator_overlay_action_chips': { '': 'surface_id,owner_kind,priority,title,kind,chips' },
    'surface_orchestrator_overlay_checklist_progress': { '': 'surface_id,owner_kind,priority,title,kind,items' },
    'surface_orchestrator_overlay_kv_table': { '': 'surface_id,owner_kind,priority,title,kind,rows' },
    'surface_orchestrator_overlay_lane_health_matrix': { '': 'surface_id,owner_kind,priority,title,kind,lanes' },
    'surface_orchestrator_overlay_metric_kpi': { '': 'surface_id,owner_kind,priority,title,kind,label,value,of' },
    'surface_orchestrator_overlay_sparkline_series': { '': 'surface_id,owner_kind,priority,title,kind,label,values' },
    'surface_orchestrator_overlay_status_card': { '': 'surface_id,owner_kind,priority,title,kind,status,detail' },
    'surface_orchestrator_overlay_timeline_log': { '': 'surface_id,owner_kind,priority,title,kind,events' },
    'surface_workflow_default_action_chips': { '': 'surface_id,owner_kind,priority,title,kind,chips' },
    'surface_workflow_default_checklist_progress': { '': 'surface_id,owner_kind,priority,title,kind,items' },
    'surface_workflow_default_kv_table': { '': 'surface_id,owner_kind,priority,title,kind,rows' },
    'surface_workflow_default_lane_health_matrix': { '': 'surface_id,owner_kind,priority,title,kind,lanes' },
    'surface_workflow_default_metric_kpi': { '': 'surface_id,owner_kind,priority,title,kind,label,value,of' },
    'surface_workflow_default_sparkline_series': { '': 'surface_id,owner_kind,priority,title,kind,label,values' },
    'surface_workflow_default_status_card': { '': 'surface_id,owner_kind,priority,title,kind,status,detail' },
    'surface_workflow_default_timeline_log': { '': 'surface_id,owner_kind,priority,title,kind,events' },
    'timeline_orchestrator_overlay': { '': 'at,text' },
    'timeline_workflow_default': { '': 'at,text' }
  }
});

/**
 * The digest keys of every bound view, frozen from the schema as it stands, each with the paths it covers. A two-way table: a view that
 * is new, or whose digest key is gone, emptied or shrunk, is a finding (ruleDigestCovers), unless the row is retiring.
 */
export const DIGEST_COVERS: DigestTable = new Map(
  Object.entries({
    'queries.schema.json#/$defs/approval_head_v1': {
      '/digest': ['/format_version', '/request_id', '/revision']
    },
    'queries.schema.json#/$defs/approval_workflow_run_lease': {
      '/digest': [
        '/request_id', '/revision', '/kind', '/format_version', '/subject/worker_enrollment', '/subject/job_incarnation', '/subject/channel',
        '/intent', '/operation', '/alias', '/pin/target', '/pin/revision', '/pin/alias_generation', '/scope/allowed_models',
        '/scope/max_spend_microusd', '/scope/max_concurrent', '/scope/capabilities', '/scope/model/alias', '/scope/model/variant', '/capability',
        '/reference', '/expires_at_ms', '/expires_at', '/incarnation', '/operator_session', '/kind_body/requested_by',
        '/kind_body/inputs/instance_name', '/kind_body/inputs/repo_id', '/kind_body/inputs/base_commit_sha', '/kind_body/inputs/task_title',
        '/kind_body/inputs/task_brief_md', '/kind_body/run_id', '/kind_body/workflow_id', '/kind_body/spec_digest', '/kind_body/workflow_plan_digest',
        '/kind_body/route_kind', '/kind_body/owner_role', '/kind_body/autonomy', '/kind_body/target_scope', '/kind_body/allowed_orchestrator_signals',
        '/kind_body/reachable_effects', '/kind_body/lane_caps/max_turns', '/kind_body/lane_caps/max_review_rounds', '/kind_body/lane_caps/max_spawns',
        '/kind_body/max_nudges', '/kind_body/max_decisions', '/kind_body/max_blind_checks', '/kind_body/lease_expires_at_ms',
        '/kind_body/semantics_version', '/kind_body/is_resume_batch', '/kind_body/resume_from_run_id'
      ]
    },
    'queries.schema.json#/$defs/approval_workflow_resume_batch': {
      '/digest': [
        '/request_id', '/revision', '/kind', '/format_version', '/subject/worker_enrollment', '/subject/job_incarnation', '/subject/channel',
        '/intent', '/operation', '/alias', '/pin/target', '/pin/revision', '/pin/alias_generation', '/scope/allowed_models',
        '/scope/max_spend_microusd', '/scope/max_concurrent', '/scope/capabilities', '/scope/model/alias', '/scope/model/variant', '/capability',
        '/reference', '/expires_at_ms', '/expires_at', '/incarnation', '/operator_session', '/kind_body/daemon_incarnation',
        '/kind_body/runs/*/run_id', '/kind_body/runs/*/workflow_id', '/kind_body/runs/*/instance_name', '/kind_body/runs/*/spec_digest',
        '/kind_body/runs/*/workflow_plan_digest', '/kind_body/runs/*/route_kind', '/kind_body/runs/*/reachable_effects',
        '/kind_body/runs/*/owner_role', '/kind_body/runs/*/autonomy', '/kind_body/runs/*/remaining_limits/*/code',
        '/kind_body/runs/*/remaining_limits/*/value', '/kind_body/runs/*/grant_generation', '/kind_body/runs/*/target_scope',
        '/kind_body/runs/*/allowed_orchestrator_signals', '/kind_body/runs/*/lease_expires_at_ms', '/kind_body/runs/*/state_version',
        '/kind_body/runs/*/last_event_seq', '/kind_body/runs/*/head_hash', '/kind_body/held_apart/*/run_id', '/kind_body/held_apart/*/workflow_id',
        '/kind_body/held_apart/*/reason'
      ]
    },
    'queries.schema.json#/$defs/approval_sandbox_launch_plan': {
      '/digest': [
        '/request_id', '/revision', '/kind', '/format_version', '/subject/worker_enrollment', '/subject/job_incarnation', '/subject/channel',
        '/intent', '/operation', '/alias', '/pin/target', '/pin/revision', '/pin/alias_generation', '/scope/allowed_models',
        '/scope/max_spend_microusd', '/scope/max_concurrent', '/scope/capabilities', '/scope/model/alias', '/scope/model/variant', '/capability',
        '/reference', '/expires_at_ms', '/expires_at', '/incarnation', '/operator_session', '/kind_body/plan_digest', '/kind_body/addr',
        '/kind_body/security_delta/*/code', '/kind_body/security_delta/*/server', '/kind_body/security_delta/*/endpoint',
        '/kind_body/security_delta/*/image_digest', '/kind_body/security_delta/*/route', '/kind_body/security_delta/*/mode',
        '/kind_body/security_delta/*/max_spend_microusd'
      ]
    },
    'queries.schema.json#/$defs/approval_paid_fallback_grant': {
      '/digest': [
        '/request_id', '/revision', '/kind', '/format_version', '/subject/worker_enrollment', '/subject/job_incarnation', '/subject/channel',
        '/intent', '/operation', '/alias', '/pin/target', '/pin/revision', '/pin/alias_generation', '/scope/allowed_models',
        '/scope/max_spend_microusd', '/scope/max_concurrent', '/scope/capabilities', '/scope/model/alias', '/scope/model/variant', '/capability',
        '/reference', '/expires_at_ms', '/expires_at', '/incarnation', '/operator_session', '/kind_body/grant_id', '/kind_body/source_bucket_id',
        '/kind_body/target_api_route_id', '/kind_body/api_key_id', '/kind_body/allowed_models', '/kind_body/max_spend_microusd',
        '/kind_body/max_concurrent', '/kind_body/grant_expires_at_ms', '/kind_body/security_delta/*/code', '/kind_body/security_delta/*/server',
        '/kind_body/security_delta/*/endpoint', '/kind_body/security_delta/*/image_digest', '/kind_body/security_delta/*/route',
        '/kind_body/security_delta/*/mode', '/kind_body/security_delta/*/max_spend_microusd'
      ]
    },
    'queries.schema.json#/$defs/approval_calibration_replay_grant': {
      '/digest': [
        '/request_id', '/revision', '/kind', '/format_version', '/subject/worker_enrollment', '/subject/job_incarnation', '/subject/channel',
        '/intent', '/operation', '/alias', '/pin/target', '/pin/revision', '/pin/alias_generation', '/scope/allowed_models',
        '/scope/max_spend_microusd', '/scope/max_concurrent', '/scope/capabilities', '/scope/model/alias', '/scope/model/variant', '/capability',
        '/reference', '/expires_at_ms', '/expires_at', '/incarnation', '/operator_session', '/kind_body/requesting_principal', '/kind_body/run_id',
        '/kind_body/candidate_spec_digest', '/kind_body/candidate_rubric_digest', '/kind_body/sample_scope', '/kind_body/route_kind',
        '/kind_body/model', '/kind_body/disclosure_policy', '/kind_body/max_calls', '/kind_body/max_spend_microusd', '/kind_body/grant_expires_at_ms',
        '/kind_body/rubric', '/kind_body/choices'
      ]
    },
    'queries.schema.json#/$defs/approval_config_propose_revision': {
      '/digest': [
        '/request_id', '/revision', '/kind', '/format_version', '/subject/worker_enrollment', '/subject/job_incarnation', '/subject/channel',
        '/intent', '/operation', '/alias', '/pin/target', '/pin/revision', '/pin/alias_generation', '/scope/allowed_models',
        '/scope/max_spend_microusd', '/scope/max_concurrent', '/scope/capabilities', '/scope/model/alias', '/scope/model/variant', '/capability',
        '/reference', '/expires_at_ms', '/expires_at', '/incarnation', '/operator_session', '/kind_body/config_kind', '/kind_body/workflow_id',
        '/kind_body/before_revision', '/kind_body/after_revision', '/kind_body/proposer_role', '/kind_body/before_sha256', '/kind_body/after_sha256',
        '/kind_body/trigger_codes', '/kind_body/effect_diff', '/kind_body/changes/*/path/*/kind', '/kind_body/changes/*/path/*/code',
        '/kind_body/changes/*/path/*/key', '/kind_body/changes/*/op', '/kind_body/changes/*/before', '/kind_body/changes/*/after'
      ]
    },
    'queries.schema.json#/$defs/approval_input_lease': {
      '/digest': [
        '/request_id', '/revision', '/kind', '/format_version', '/subject/worker_enrollment', '/subject/job_incarnation', '/subject/channel',
        '/intent', '/operation', '/alias', '/pin/target', '/pin/revision', '/pin/alias_generation', '/scope/allowed_models',
        '/scope/max_spend_microusd', '/scope/max_concurrent', '/scope/capabilities', '/scope/model/alias', '/scope/model/variant', '/capability',
        '/reference', '/expires_at_ms', '/expires_at', '/incarnation', '/operator_session', '/kind_body/target_addr', '/kind_body/sandbox_incarnation',
        '/kind_body/surface_kind', '/kind_body/connection_id', '/kind_body/generation'
      ]
    },
    'queries.schema.json#/$defs/inbox_get_decision': {
      '/content_digest': [
        '/item_id', '/item_revision', '/severity', '/title', '/summary_md', '/evidence', '/actions/*/action_id', '/actions/*/kind',
        '/actions/*/minutes', '/actions/*/ordinal', '/actions/*/label', '/workflow_run_id', '/target_addr', '/target_incarnation_id'
      ]
    },
    'queries.schema.json#/$defs/inbox_get_code_review_normal': {
      '/content_digest': [
        '/item_id', '/item_revision', '/severity', '/title', '/summary_md', '/evidence', '/actions/*/action_id', '/actions/*/kind', '/actions/*/label',
        '/evidence_artifact/blob_sha256', '/evidence_artifact/size_bytes', '/evidence_artifact/media_type', '/evidence_artifact/page_bytes',
        '/evidence_artifact/total_pages', '/evidence_artifact/content_too_large'
      ],
      '/review_pin_v2_sha256': [
        '/expected_lane_seq', '/expected_repo_id', '/expected_base_commit_sha', '/expected_commit_sha', '/expected_tree_oid',
        '/expected_artifact_digest', '/content_digest', '/item_id', '/item_revision', '/workflow_run_id', '/lane_key', '/step_id', '/spec_digest',
        '/workflow_plan_digest', '/evidence_artifact/blob_sha256', '/target_addr', '/target_incarnation_id', '/actions/*/action_id', '/actions/*/kind',
        '/actions/*/label'
      ]
    },
    'queries.schema.json#/$defs/inbox_get_code_review_anomaly': {
      '/content_digest': [
        '/item_id', '/item_revision', '/pin_state', '/anomaly_reason', '/title', '/summary_md', '/severity', '/actions/*/action_id', '/actions/*/kind',
        '/actions/*/label'
      ]
    },
    'queries.schema.json#/$defs/inbox_get_code_review_closed': {},
    'queries.schema.json#/$defs/inbox_get_advisory': {}
  })
);

/**
 * The rows of REQUIRED_MEMBERS (a member position `file#/$defs/def/properties/member`, or an object position) and of DIGEST_COVERS (a view
 * position, or the view position followed by a digest key) that are being retired: the guard marks one here, a schema change removes what
 * it freezes, and a guard change deletes the row and the mark. A mark excuses only what it names being gone: a member, an object or a view
 * that is gone altogether (an object or view that stays, with a member or a digest shrunk, is still a finding), a digest key that is gone
 * from a view that stays. It never excuses anything else, a widened or optional member included. The same mark carries a row added
 * before the schema holds it. A mark that names no row is a finding.
 */
export const RETIRING_ROWS: ReadonlySet<string> = new Set<string>();
