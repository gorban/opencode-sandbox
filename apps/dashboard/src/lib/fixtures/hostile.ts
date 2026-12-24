// Test-only: the hostile strings for stories and component tests, which run in a browser and cannot use `load.ts`.
// Both read the same file. It is read as text, because Vite refuses to import it as JSON: H17 is half a character.
/// <reference types="vite/client" />
import { expandText } from './expand';
import source from './hostile/strings.json?raw';

/** One row of `hostile/strings.json`, with its text written out. */
export interface HostileString {
  readonly id: string;
  readonly text: string;
  /** What the host sends instead, where the catalogue says it. */
  readonly emitted?: { readonly single_line: string; readonly multi_line: string };
}

type Long = Parameters<typeof expandText>[0];
type Row = Omit<HostileString, 'text'> & { readonly text: string | null; readonly expand?: Long | { readonly unit?: never } };

/** Every row that is a string. H23 is not: it is a number of sandboxes. */
export const hostileStrings: readonly HostileString[] = (JSON.parse(source) as { strings: Row[] }).strings.flatMap(({ expand, ...row }) => {
  if (row.text !== null) return { ...row, text: row.text };
  return expand?.unit === undefined ? [] : { ...row, text: expandText(expand) };
});
