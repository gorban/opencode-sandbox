// The small patch language of schema-gaps.json and of the `repair` of negative fixtures. A path is a JSON
// Pointer in which the token `*` stands for every index of an array (the contract's own `*` notation).
import type { Json } from './digests';

export type PatchOp =
  | { op: 'set'; path: string; value: Json } // adds a member that is absent; an existing member is an error
  | { op: 'relabel'; path: string; value: Json } // overwrites a present member: the gap entry declares that field as its subject
  | { op: 'default'; path: string; value: Json }
  | { op: 'delete'; path: string }
  | { op: 'map'; path: string; table: { [from: string]: string } }
  | { op: 'truncate'; path: string; max: number };

type Node = { [key: string]: Json } | Json[];

/**
 * What a gap declares it may touch: one entry per operation and path (`*` stands for any index, as in a patch). A patch that
 * `applyPatch` is given a declaration for may do nothing else, so a `relabel`, `delete` or `map` cannot hide a second defect.
 * The declaration also pins values: a `map` the rewrites it may make, a `set` or `default` the values it may write
 * (`values`, any one of them), a `relabel` the value it replaces (`from`) and the value it writes (`to`) as a pair, a
 * `delete` the values it may drop (`from`, any one of them) and a `truncate` its length and the elements it drops. The
 * pins on `from`, the `from`/`to` pair and `dropped` are checked against the frame at apply time; the rest before
 * anything is applied.
 */
export type Touch =
  | { op: 'set' | 'default'; path: string; values: Json[] }
  | { op: 'relabel'; path: string; from: Json; to: Json }
  | { op: 'delete'; path: string; from: Json[] }
  | { op: 'map'; path: string; table: { [from: string]: string } }
  | { op: 'truncate'; path: string; max: number; dropped: Json[] };

type Declared<Op extends Touch['op']> = Touch & { op: Op };

/** Code-unit order, as `Array#sort` uses without a comparator: never locale-dependent, so canonical JSON stays byte for byte. Exported for the spec. */
export function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/** Equal JSON values, whatever the order of the keys of an object. */
const sorted = (value: Json): Json => {
  if (Array.isArray(value)) return value.map(sorted);
  if (value !== null && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort(byCodeUnit).map((key) => [key, sorted((value as { [key: string]: Json })[key]!)]));
  return value;
};
const sameJson = (a: Json, b: Json): boolean => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));

/** An array index token: `0` or a decimal without a leading zero or any sign, space, exponent or radix prefix (as `pointer` reads it). */
const INDEX = /^(0|[1-9]\d*)$/;

type Slot = { [key: string]: Json };
const unescapeToken = (token: string): string => token.replaceAll('~1', '/').replaceAll('~0', '~');
const isObject = (node: Json): node is Slot => node !== null && typeof node === 'object' && !Array.isArray(node);

/** The children of every node in `level` that one path token reaches. */
function descend(level: Json[], token: string): Json[] {
  const next: Json[] = [];
  for (const node of level) {
    if (Array.isArray(node)) {
      if (token === '*') next.push(...node);
      else if (INDEX.test(token) && node[Number(token)] !== undefined) next.push(node[Number(token)]!);
    } else if (isObject(node) && Object.hasOwn(node, token)) {
      next.push(node[token]!);
    }
  }
  return next;
}

/** Every node that the path reaches, as `[parent, key]` pairs (the last token is the key inside the parent). */
function locate(root: Json, path: string): [Node, string][] {
  const tokens = path.split('/').slice(1).map(unescapeToken);
  let level: Json[] = [root];
  for (const token of tokens.slice(0, -1)) {
    level = descend(level, token);
  }
  const last = tokens.at(-1)!;
  const out: [Node, string][] = [];
  for (const node of level) {
    if (Array.isArray(node)) {
      if (last === '*') node.forEach((_, i) => out.push([node, String(i)]));
      else if (INDEX.test(last)) out.push([node, last]);
    } else if (isObject(node)) {
      out.push([node, last]);
    }
  }
  return out;
}

const define = (slot: Slot, key: string, value: Json): void => {
  Object.defineProperty(slot, key, { value, enumerable: true, writable: true, configurable: true });
};

/** An index past the end of an array would leave holes, which serialise as `null`. Appending at the end is fine. */
function refuseHole(step: PatchOp, slot: Slot, key: string): void {
  if (Array.isArray(slot) && Number(key) > slot.length) {
    throw new Error(`${step.op} at ${step.path} is past the end of an array (index ${key}, length ${slot.length}); that would leave a hole`);
  }
}

/** `set` adds an absent member and `relabel` overwrites a present one; either is an error on the other's ground. */
function write(step: PatchOp & { op: 'set' | 'relabel' }, slot: Slot, key: string): true {
  const has = Object.hasOwn(slot, key);
  if (step.op === 'set') refuseHole(step, slot, key);
  if (step.op === 'set' && has) {
    throw new Error(`set at ${step.path} would overwrite a present member; use relabel when the gap declares the field`);
  }
  if (step.op === 'relabel' && !has) {
    throw new Error(`relabel at ${step.path} targets an absent member; use set`);
  }
  define(slot, key, step.value);
  return true;
}

function mapMember(step: PatchOp & { op: 'map' }, slot: Slot, key: string): boolean {
  const current = Object.hasOwn(slot, key) ? slot[key] : undefined;
  const mapped = typeof current === 'string' && Object.hasOwn(step.table, current);
  if (mapped) define(slot, key, step.table[current]!);
  return mapped;
}

function truncateMember(step: PatchOp & { op: 'truncate' }, slot: Slot, key: string): boolean {
  const list = Object.hasOwn(slot, key) ? slot[key] : undefined;
  const long = Array.isArray(list) && list.length > step.max;
  if (long) list.length = step.max;
  return long;
}

/** One operation on one member; true when it altered the member. */
function applyStep(step: PatchOp, slot: Slot, key: string): boolean {
  const has = Object.hasOwn(slot, key);
  switch (step.op) {
    case 'set':
    case 'relabel':
      return write(step, slot, key);
    case 'default':
      if (!has) {
        refuseHole(step, slot, key);
        define(slot, key, step.value);
      }
      return !has;
    case 'delete':
      if (has && Array.isArray(slot)) throw new Error(`delete at ${step.path} is an array element; that would leave a hole`);
      if (has) delete slot[key];
      return has;
    case 'map':
      return mapMember(step, slot, key);
    default:
      return truncateMember(step, slot, key);
  }
}

/** Whether the path a step names is the declared path, or an instance of it: a declared `*` covers any index, never the reverse. */
function covers(declared: string, path: string): boolean {
  const want = declared.split('/');
  const have = path.split('/');
  return want.length === have.length && want.every((token, i) => token === have[i] || (token === '*' && INDEX.test(have[i]!)));
}

/** The declared touches that cover a step's operation and path. */
const matching = (step: PatchOp, declared: readonly Touch[]): Touch[] => declared.filter((d) => d.op === step.op && covers(d.path, step.path));

/** The reason a step is outside the declaration, or undefined when some declared touch covers it exactly. */
function undeclared(step: PatchOp, declared: readonly Touch[]): string | undefined {
  const same = matching(step, declared);
  if (same.length === 0) return `${step.op} at ${step.path} is not declared by its gap`;
  if (step.op === 'map') {
    const tables = same.map((d) => (d as Declared<'map'>).table);
    const bad = Object.entries(step.table).find(([from, to]) => !tables.some((t) => Object.hasOwn(t, from) && t[from] === to));
    if (bad) return `map at ${step.path} rewrites ${JSON.stringify(bad[0])} to ${JSON.stringify(bad[1])}, which its gap does not declare`;
  }
  if ((step.op === 'set' || step.op === 'default') && !same.some((d) => (d as Declared<'set'>).values.some((value) => sameJson(value, step.value)))) {
    return `${step.op} at ${step.path} writes ${JSON.stringify(step.value)}, which its gap does not declare`;
  }
  if (step.op === 'relabel' && !same.some((d) => sameJson((d as Declared<'relabel'>).to, step.value))) {
    return `relabel at ${step.path} writes ${JSON.stringify(step.value)}, which its gap does not declare`;
  }
  if (step.op === 'truncate' && !same.some((d) => (d as Declared<'truncate'>).max === step.max)) {
    return `truncate at ${step.path} to ${step.max} is not the length its gap declares`;
  }
  return undefined;
}

/**
 * Throw unless the value a `relabel` overwrites (paired with the one it writes), a `delete` drops or a `truncate` cuts off is one its gap declares, so that
 * the operation cannot hide a defect in what it removes. Called on each located member, before the step is applied to it.
 */
function checkRemoved(step: PatchOp, slot: Slot, key: string, touches: readonly Touch[]): void {
  if (!Object.hasOwn(slot, key)) return;
  const current = slot[key]!;
  if (step.op === 'relabel') {
    const fromHere = touches.filter((d) => sameJson((d as Declared<'relabel'>).from, current));
    if (fromHere.length === 0) throw new Error(`relabel at ${step.path} overwrites ${JSON.stringify(current)}, which its gap does not declare`);
    if (!fromHere.some((d) => sameJson((d as Declared<'relabel'>).to, step.value))) {
      throw new Error(`relabel at ${step.path} turns ${JSON.stringify(current)} into ${JSON.stringify(step.value)}, which its gap does not declare as a pair`);
    }
  }
  if (step.op === 'delete' && !touches.some((d) => (d as Declared<'delete'>).from.some((from) => sameJson(from, current)))) {
    throw new Error(`delete at ${step.path} drops ${JSON.stringify(current)}, which its gap does not declare`);
  }
  if (step.op === 'truncate' && Array.isArray(current) && current.length > step.max) {
    const dropped = current.slice(step.max);
    // the length and the dropped elements are one declaration: a touch for another length does not vouch for these elements
    const atLength = touches.filter((d) => (d as Declared<'truncate'>).max === step.max);
    if (!atLength.some((d) => sameJson((d as Declared<'truncate'>).dropped, dropped))) {
      throw new Error(`truncate at ${step.path} drops ${JSON.stringify(dropped)}, which its gap does not declare`);
    }
  }
}

/** Throw unless every step is covered by the declaration: an undeclared operation, path, `map` value or `truncate` length is refused. */
export function checkDeclared(patch: readonly PatchOp[], declared: readonly Touch[]): void {
  for (const step of patch) {
    const reason = undeclared(step, declared);
    if (reason) throw new Error(reason);
  }
}

/**
 * Apply a patch to a deep copy of `frame`; `changed` is true when at least one operation altered the copy. With `declared`, a
 * step outside the declaration throws before anything is applied (`checkDeclared`), and so does a `relabel`, `delete` or
 * `truncate` whose overwritten or dropped value the declaration does not name.
 */
export function applyPatch(frame: Json, patch: PatchOp[], declared?: readonly Touch[]): { value: Json; changed: boolean } {
  if (declared) checkDeclared(patch, declared);
  const value = structuredClone(frame);
  let changed = false;
  for (const step of patch) {
    const touches = declared && matching(step, declared);
    for (const [parent, key] of locate(value, step.path)) {
      if (touches) checkRemoved(step, parent as Slot, key, touches);
      changed = applyStep(step, parent as Slot, key) || changed;
    }
  }
  return { value, changed };
}
