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
const INDEX = /^(0|[1-9][0-9]*)$/;

/** Every node that the path reaches, as `[parent, key]` pairs (the last token is the key inside the parent). */
function locate(root: Json, path: string): [Node, string][] {
  const tokens = path.split('/').slice(1).map((t) => t.replace(/~1/g, '/').replace(/~0/g, '~'));
  let level: Json[] = [root];
  for (const token of tokens.slice(0, -1)) {
    const next: Json[] = [];
    for (const node of level) {
      if (Array.isArray(node)) {
        if (token === '*') next.push(...node);
        else if (INDEX.test(token) && node[Number(token)] !== undefined) next.push(node[Number(token)]!);
      } else if (node !== null && typeof node === 'object' && Object.hasOwn(node, token)) {
        next.push(node[token]!);
      }
    }
    level = next;
  }
  const last = tokens.at(-1)!;
  const out: [Node, string][] = [];
  for (const node of level) {
    if (Array.isArray(node)) {
      if (last === '*') node.forEach((_, i) => out.push([node, String(i)]));
      else if (INDEX.test(last)) out.push([node, last]);
    } else if (node !== null && typeof node === 'object') {
      out.push([node, last]);
    }
  }
  return out;
}

/** Apply a patch to a deep copy of `frame`; `changed` is true when at least one operation altered the copy. */
export function applyPatch(frame: Json, patch: PatchOp[]): { value: Json; changed: boolean } {
  const value = JSON.parse(JSON.stringify(frame)) as Json;
  let changed = false;
  for (const step of patch) {
    for (const [parent, key] of locate(value, step.path)) {
      const slot = parent as { [key: string]: Json };
      const has = Object.hasOwn(slot, key);
      if (step.op === 'set' || step.op === 'relabel') {
        if (step.op === 'set' && has) {
          throw new Error(`set at ${step.path} would overwrite a present member; use relabel when the gap declares the field`);
        }
        if (step.op === 'relabel' && !has) {
          throw new Error(`relabel at ${step.path} targets an absent member; use set`);
        }
        Object.defineProperty(slot, key, { value: step.value, enumerable: true, writable: true, configurable: true });
        changed = true;
      } else if (step.op === 'default') {
        if (!has) {
          Object.defineProperty(slot, key, { value: step.value, enumerable: true, writable: true, configurable: true });
          changed = true;
        }
      } else if (step.op === 'delete') {
        if (has) {
          delete slot[key];
          changed = true;
        }
      } else if (step.op === 'map') {
        const current = has ? slot[key] : undefined;
        if (typeof current === 'string' && Object.hasOwn(step.table, current)) {
          Object.defineProperty(slot, key, { value: step.table[current]!, enumerable: true, writable: true, configurable: true });
          changed = true;
        }
      } else {
        const list = has ? slot[key] : undefined;
        if (Array.isArray(list) && list.length > step.max) {
          list.length = step.max;
          changed = true;
        }
      }
    }
  }
  return { value, changed };
}
