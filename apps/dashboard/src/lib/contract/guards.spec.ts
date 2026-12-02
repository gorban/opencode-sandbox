// guards.ts: the typed face over the generated validators. Compile-time parts are checked by `run.sh typecheck`.
import { describe, expect, it } from 'vitest';
import { errorGuard, eventGuards, guardFor, requestGuards, responseGuards, type Guard } from './guards';
import type { ErrorFrame, RequestFrames } from './generated/types';
import * as events from './generated/validators-events';
import * as requests from './generated/validators-requests';
import * as responses from './generated/validators-responses';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const index = JSON.parse(readFileSync(fileURLToPath(new URL('./schema/index.json', import.meta.url)), 'utf8')) as {
  dispatch: { requests: object; responses: object; events: object };
};

describe('the typed guards', () => {
  it('are the generated validators themselves, under exactly the wire names of index.json dispatch', () => {
    expect(Object.keys(requestGuards)).toEqual(Object.keys(index.dispatch.requests));
    expect(Object.keys(responseGuards)).toEqual(Object.keys(index.dispatch.responses));
    expect(Object.keys(eventGuards)).toEqual(Object.keys(index.dispatch.events));
    expect(requestGuards).toBe(requests.requestValidators);
    expect(responseGuards).toBe(responses.responseValidators);
    expect(eventGuards).toBe(events.eventValidators);
    expect(errorGuard).toBe(responses.errorValidator);
  });

  it('refuse what is not a frame, leave their errors for the caller, and narrow the type for one that is', () => {
    const guard: Guard<RequestFrames['query.inbox.list']> = requestGuards['query.inbox.list'];
    expect(guard(null)).toBe(false);
    expect(guard.errors).toEqual([expect.objectContaining({ keyword: expect.any(String), instancePath: expect.any(String), schemaPath: expect.any(String) })]);
    expect(errorGuard({})).toBe(false);
    const frame: unknown = { ok: false };
    if (errorGuard(frame)) {
      // compile time: after the guard, `frame` is an ErrorFrame, so its `ok` is the literal false
      const narrowed: ErrorFrame = frame;
      expect(narrowed.ok).toBe(false);
    }
    // @ts-expect-error a wire name that is not dispatched has no guard
    expect(requestGuards['query.nothing']).toBeUndefined();
  });
});

describe('the dispatch tables and guardFor refuse a name that is not dispatched', () => {
  const INHERITED = ['constructor', 'toString', 'valueOf', '__proto__', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable', 'toLocaleString', '__defineGetter__', 'prototype', ''];
  const tables = { requestGuards, responseGuards, eventGuards, requestValidators: requests.requestValidators, responseValidators: responses.responseValidators, eventValidators: events.eventValidators };

  it('hold no inherited name: no prototype, no own copy of an Object.prototype member, and not extensible', () => {
    for (const [label, table] of Object.entries(tables)) {
      expect(Object.getPrototypeOf(table), label).toBeNull();
      expect(Object.isFrozen(table), label).toBe(true);
      for (const name of INHERITED) {
        expect((table as Record<string, unknown>)[name], `${label}[${JSON.stringify(name)}]`).toBeUndefined();
        expect(Object.hasOwn(table, name), `${label} owns ${JSON.stringify(name)}`).toBe(false);
      }
      expect(() => {
        (table as Record<string, unknown>)['query.added'] = () => true;
      }, label).toThrow(TypeError);
      expect(() => {
        (table as Record<string, unknown>)['constructor'] = () => true;
      }, label).toThrow(TypeError);
    }
  });

  it('give guardFor a guard that refuses every frame, with an error naming the op, for every inherited name on every table', () => {
    const frames = [{}, null, 'x', 0, [], { kind: 'request' }, { ok: false }];
    for (const [label, table] of [['request', requestGuards], ['response', responseGuards], ['event', eventGuards]] as const) {
      for (const name of INHERITED) {
        const guard = guardFor(table as typeof requestGuards, name); // the three tables differ only in their keys
        for (const frame of frames) expect(guard(frame), `${label} ${JSON.stringify(name)}`).toBe(false);
        expect(guard.errors, `${label} ${JSON.stringify(name)}`).toEqual([expect.objectContaining({ keyword: 'op', params: { op: name } })]);
      }
    }
  });

  it('give guardFor a refusing guard for an inherited name even when the table it is handed has a prototype', () => {
    const ordinary = { ...requestGuards } as typeof requestGuards; // a spread copy is an ordinary object, with Object.prototype
    expect(Object.getPrototypeOf(ordinary)).toBe(Object.prototype);
    for (const name of INHERITED.filter((n) => n !== '')) {
      const guard = guardFor(ordinary, name);
      expect(guard({}), name).toBe(false);
      expect(guard.errors, name).toEqual([expect.objectContaining({ keyword: 'op' })]);
    }
    expect(guardFor(ordinary, 'query.inbox.list')).toBe(requestGuards['query.inbox.list']);
  });

  it('give guardFor the real guard for a dispatched name, the same function as the table holds', () => {
    for (const [table, dispatch] of [[requestGuards, index.dispatch.requests], [responseGuards, index.dispatch.responses], [eventGuards, index.dispatch.events]] as const) {
      for (const op of Object.keys(dispatch)) expect(guardFor(table as typeof requestGuards, op)).toBe((table as Record<string, unknown>)[op]);
    }
    expect(guardFor(requestGuards, 'query.nothing')({})).toBe(false);
  });
});
