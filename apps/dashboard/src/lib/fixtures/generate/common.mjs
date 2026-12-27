// Pieces shared by the worlds: epochs, describe, cursors, host classes.
import { createHash } from 'node:crypto';
import { ok, placeholder, authored } from './lib.mjs';

/** The preview is the complete head, including every list in the scope. */
export function approvalPreview({ kind_body, format_version, ...preview }) {
  if (format_version !== 2 || !kind_body) throw new Error('expected a v2 approval detail');
  return preview;
}

// Fixture epochs are the lower-case sha256 of the labels dmn-pl-01..03 (fixtures.md, restart runs).
const h = (s) => createHash('sha256').update(s).digest('hex');
export const E1 = h('dmn-pl-01');
export const E2 = h('dmn-pl-02');
export const E3 = h('dmn-pl-03');

export const COMMAND_OPS = ['command.approval.decide', 'command.inbox.resolve', 'command.workflow.start'];
export const LIMITS = { request_bytes: 20480, response_bytes: 262144, event_bytes: 65536, cursor_bytes: 512 };

/** contract.describe: one frame per scenario file, so that its snapshot_seq is the scenario's point in the sequence. */
export function describeFrame({ seq, epoch = E1, generation = 1 }) {
  return ok({
    contract: 'oc.dashboard@1', minor: 0,
    schema_sha256: placeholder('contract.describe/schema_sha256', 'DIGEST of the merged schema directory (2.1), recomputed at integration'),
    epoch, host: 'fixture', enabled_ops: COMMAND_OPS, limits: LIMITS
  }, { seq, generation });
}

/** Opaque page cursor (the projection codec is not specified in this document); matches ^[A-Za-z0-9_.-]{3,512}$. */
export function pageCursor(kind, n) {
  return `v1.${Buffer.from(JSON.stringify({ k: kind, p: n })).toString('base64url')}`;
}
/** Stream cursor of 1.1: "v1." + base64url({epoch, seq}). */
export function streamCursor(epoch, seq) {
  return `v1.${Buffer.from(JSON.stringify({ epoch, seq })).toString('base64url')}`;
}

export const A = (text, source) => authored(text, source);
export const model = (alias, variant) => ({ alias, variant });
export const msOf = (iso) => Date.parse(iso);
export { T0_MS, t, ok, err } from './lib.mjs';
