// A typed face over the generated validators (WALKTHROUGH 2.3). generated/validators-*.ts carry `@ts-nocheck`, so its exports have no
// useful types; each table is given here as type guards keyed by the wire names of generated/types.ts, so that a caller who passes
// a frame through `requestGuards['query.inbox.get']` has the matching type afterwards.
//
// The mapped parameter makes the compiler check that every wire name of the type table has a validator. Whether the tables hold
// nothing else is checked in guards.spec.ts, against index.json dispatch. The tables are null-prototype and frozen (codegen-validators.ts),
// and guardFor is the lookup for a name that comes from a frame: it refuses an op that is not an own name instead of finding an inherited one. A guard is a schema verdict only: the semantic layer
// (2.4) still runs after it.
import type { ErrorFrame, EventFrames, RequestFrames, ResponseFrames } from './generated/types';
import * as events from './generated/validators-events';
import * as requests from './generated/validators-requests';
import * as responses from './generated/validators-responses';

/** The error object Ajv leaves on a validator after a refusal. */
export interface ValidationError {
  readonly instancePath: string;
  readonly schemaPath: string;
  readonly keyword: string;
  readonly params: { readonly [name: string]: unknown };
  readonly message?: string;
}

/** `(data) => data is T`, with the errors of the last call. */
export type Guard<T> = ((data: unknown) => data is T) & { errors?: ValidationError[] | null };

export type Guards<Frames> = { readonly [Op in keyof Frames]: Guard<Frames[Op]> };

function typed<Frames>(table: { readonly [Op in keyof Frames]: (data: unknown) => boolean }): Guards<Frames> {
  return table as unknown as Guards<Frames>;
}

/**
 * The guard for OP in TABLE, or a guard that refuses everything when OP is not an own name of the table. The tables have no prototype,
 * so `table['constructor']` is already undefined; this is the lookup that never returns anything but a guard, whatever string OP is.
 */
export function guardFor<Frames>(table: Guards<Frames>, op: string): Guard<Frames[keyof Frames]> {
  if (Object.hasOwn(table, op)) return table[op as keyof Frames];
  const refuse = ((_data: unknown): _data is never => false) as Guard<never>;
  refuse.errors = [{ instancePath: '', schemaPath: '#', keyword: 'op', params: { op }, message: 'not a dispatched wire name' }];
  return refuse;
}

export const requestGuards: Guards<RequestFrames> = typed<RequestFrames>(requests.requestValidators);
export const responseGuards: Guards<ResponseFrames> = typed<ResponseFrames>(responses.responseValidators);
export const eventGuards: Guards<EventFrames> = typed<EventFrames>(events.eventValidators);
export const errorGuard: Guard<ErrorFrame> = responses.errorValidator as unknown as Guard<ErrorFrame>;
