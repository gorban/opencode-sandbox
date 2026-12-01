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

/** `set` adds an absent member and `relabel` overwrites a present one; either is an error on the other's ground. */
function write(step: PatchOp & { op: 'set' | 'relabel' }, slot: Slot, key: string): true {
  const has = Object.hasOwn(slot, key);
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
      if (!has) define(slot, key, step.value);
      return !has;
    case 'delete':
      if (has) delete slot[key];
      return has;
    case 'map':
      return mapMember(step, slot, key);
    default:
      return truncateMember(step, slot, key);
  }
}

/** Apply a patch to a deep copy of `frame`; `changed` is true when at least one operation altered the copy. */
export function applyPatch(frame: Json, patch: PatchOp[]): { value: Json; changed: boolean } {
  const value = structuredClone(frame);
  let changed = false;
  for (const step of patch) {
    for (const [parent, key] of locate(value, step.path)) {
      changed = applyStep(step, parent as Slot, key) || changed;
    }
  }
  return { value, changed };
}
