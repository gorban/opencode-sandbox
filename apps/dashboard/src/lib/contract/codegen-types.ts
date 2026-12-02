// The types generator (WALKTHROUGH 2.3, "Types", option C): TypeScript types for the portable subset, no dependency.
//
// One exported type per `$defs` entry of every schema file, in file order (index.json order) and definition order, plus the
// dispatch tables as interfaces keyed by wire name. The output is a pure function of the schema directory: no clock, no environment.
//
// What a type says and does not say:
//   - `type` and `const` and `enum` become TypeScript types; an optional property (not in `required`) is `name?: T`, which under
//     `exactOptionalPropertyTypes` means absent, never `undefined`, as in JSON;
//   - `integer` is `number`; lengths, bounds, patterns and byte caps are the validator's, not the type's;
//   - a `oneOf` is the union of its branches (each branch is a tagged object, 2.2), a `$ref` is the referenced type's name.
import { byCodeUnit, defOf, parseRef, type Contract, type DefAddr } from './codegen-model';
import { isObject } from './subset';
import type { JsonObject, JsonValue } from './parse';

const LINE = 100;

/** Every type name that reaches the output: a capital, then letters and digits. Nothing else is ever interpolated as a name. */
export const TYPE_NAME = /^[A-Z][A-Za-z0-9]*$/;

/** The names the generator declares itself, which no definition may take. */
const FIXED_NAMES: readonly string[] = ['RequestFrames', 'ResponseFrames', 'EventFrames', 'ErrorFrame'];

/** The global names the output uses (`Array<...>`, `Record<...>`): a definition called `Array` would shadow them. */
const GLOBAL_NAMES: readonly string[] = ['Array', 'Record'];

/** A value as a JSON literal, with U+2028 and U+2029 escaped so that no line separator other than LF is ever in the output. */
export function literal(value: unknown): string {
  return JSON.stringify(value).replace(/[\u2028\u2029]/g, (c) => String.raw`\u${c.codePointAt(0)!.toString(16)}`);
}

/** `authored_label_r_n` is `AuthoredLabelRN`, `Authored` stays. */
export function pascal(key: string): string {
  return key
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
}

/** `commands.schema.json` is `Commands`. */
function stemOf(file: string): string {
  return pascal(file.replace(/\.schema\.json$/, ''));
}

/** The type name of every definition: its PascalCase key, or the file's name before it when two files define the same key. */
export function typeNames(contract: Contract): Map<string, string> {
  const count = new Map<string, number>();
  for (const { doc } of contract.docs) {
    for (const key of Object.keys(doc['$defs'] as JsonObject)) count.set(pascal(key), (count.get(pascal(key)) ?? 0) + 1);
  }
  const names = new Map<string, string>();
  const taken = new Set<string>([...FIXED_NAMES, ...GLOBAL_NAMES]);
  for (const { path, doc } of contract.docs) {
    for (const key of Object.keys(doc['$defs'] as JsonObject)) {
      const name = count.get(pascal(key)) === 1 ? pascal(key) : stemOf(path) + pascal(key);
      if (!TYPE_NAME.test(name)) throw new Error(`${path}#/$defs/${key}: the type name ${literal(name)} does not match ${TYPE_NAME.source}`);
      if (taken.has(name)) throw new Error(`${path}#/$defs/${key}: the type name ${name} is already taken`);
      taken.add(name);
      names.set(`${path}#${key}`, name);
    }
  }
  return names;
}

/** The members on one line when they fit and none spans lines, else one `| member` per line, each rendered one level deeper. */
function union(members: (indent: string) => string[], indent: string): string {
  const flat = members(indent);
  const joined = flat.join(' | ');
  if (flat.length === 1 || (joined.length <= LINE && !joined.includes('\n'))) return joined;
  return members(`${indent}  `).map((member) => `\n${indent}  | ${member}`).join('');
}

/** PREFIX then EXPR, on one line, or with EXPR's own line break (a long union) straight after PREFIX. */
function after(prefix: string, expr: string): string {
  return expr.startsWith('\n') ? `${prefix}${expr}` : `${prefix} ${expr}`;
}

function propertyName(name: string): string {
  return /^[A-Za-z_]\w*$/.test(name) ? name : literal(name);
}

interface Context {
  readonly contract: Contract;
  readonly names: ReadonlyMap<string, string>;
}

function nameOf(ctx: Context, addr: DefAddr): string {
  defOf(ctx.contract, addr); // an unresolved reference is an error here too
  return ctx.names.get(`${addr.file}#${addr.name}`)!;
}

function objectType(node: JsonObject, ctx: Context, file: string, indent: string): string {
  const properties = isObject(node['properties']) ? node['properties'] : {};
  const required = new Set(Array.isArray(node['required']) ? node['required'] : []);
  const inner = `${indent}  `;
  const lines = Object.entries(properties).map(([name, child]) => {
    const head = `${inner}${propertyName(name)}${required.has(name) ? '' : '?'}:`;
    return `${after(head, typeExpr(child, ctx, file, inner))};`;
  });
  return lines.length === 0 ? 'Record<string, never>' : `{\n${lines.join('\n')}\n${indent}}`;
}

function typeOfKind(kind: string, node: JsonObject, ctx: Context, file: string, indent: string): string {
  switch (kind) {
    case 'object':
      return objectType(node, ctx, file, indent);
    case 'array':
      return `Array<${typeExpr(node['items'], ctx, file, indent)}>`;
    case 'integer':
      return 'number';
    default:
      return kind; // string, boolean and null are spelt the same in TypeScript (subset.ts refused every other type)
  }
}

function typeExpr(value: JsonValue | undefined, ctx: Context, file: string, indent: string): string {
  const node = value as JsonObject; // subset.ts already refused a schema that is not an object
  const ref = node['$ref'];
  if (typeof ref === 'string') return nameOf(ctx, parseRef(ref, file));
  const branches = node['oneOf'];
  if (Array.isArray(branches)) return union((at) => branches.map((branch) => typeExpr(branch, ctx, file, at)), indent);
  if ('const' in node) return literal(node['const']);
  const members = node['enum'];
  if (Array.isArray(members)) return union(() => members.map((member) => literal(member)), indent);
  if (node['type'] === undefined) throw new Error(`${file}: a schema with no $ref, oneOf, const, enum or type`);
  // subset.ts refused any `type` that is not one of the six names, so each kind here is a string
  const kinds = (Array.isArray(node['type']) ? node['type'] : [node['type']]) as string[];
  return union((at) => kinds.map((kind) => typeOfKind(kind, node, ctx, file, at)), indent);
}

function dispatchInterface(name: string, table: Readonly<Record<string, string>>, ctx: Context): string {
  const rows = Object.entries(table).map(([op, ref]) => `  ${literal(op)}: ${nameOf(ctx, parseRef(ref, null))};`);
  return `export interface ${name} {\n${rows.join('\n')}\n}\n`;
}

const WORDS = new Set(['export', 'type', 'interface', 'Array', 'Record', 'string', 'number', 'boolean', 'null', 'never', 'true', 'false']);
const STRING_LITERAL = /"(?:[^"\\\n]|\\.)*"/g;

// The line grammar of the output, over a line whose string literals have been replaced by "". A line is one of these, and nothing else:
//   blank; a comment line (// ...);
//   a head:        export type NAME =[ TYPE;]     or     export interface NAME {
//   a property:    <indent>NAME[?]:[ TYPE;]       (NAME is an identifier or "")
//   a union row:   <indent>| TYPE
//   a closer:      <indent>}[>...][;]
// TYPE is names, the keywords of WORDS, | < > { } , digits and spaces, a `-` only directly before a digit (never `--`), and at most one
// `;`, at the end. No [ ] ( ) . = $ ` or / appears outside a string literal, so no line can index, call, assign, decrement, import or
// comment anything.
const TYPE = String.raw`(?:[A-Za-z0-9 {}<>|,"]|-(?=\d))*;?`;
const HEAD_TYPE = new RegExp(`^export type ([A-Z][A-Za-z0-9]*) =(?: (${TYPE}))?$`);
const HEAD_INTERFACE = /^export interface ([A-Z][A-Za-z0-9]*) \{$/;
const PROPERTY = new RegExp(String.raw`^ +(?:[A-Za-z_]\w*|"")\??:(?: ${TYPE})?$`);
const UNION_ROW = new RegExp(String.raw`^ +\| ${TYPE}$`);
const CLOSER = /^ *\}>*;?$/;

/** What the line grammar cannot see by itself: the braces that are open, the unions still waiting for rows, and the names already declared. */
interface Structure {
  depth: number;
  awaiting: boolean[]; // awaiting[d]: at brace depth d, a head or property ended in `=`, `:` or `Array<` and its union rows are still coming
  declared: Set<string>;
}

const count = (text: string, ch: string): number => text.split(ch).length - 1;

/** Where a line may stand: a head only at the top, a property only inside an open object, a union row only after a line that awaits one, a closer only when something is open, a name once. */
function placeProblems(kind: 'head' | 'property' | 'union' | 'closer', name: string | undefined, state: Structure, at: string): string[] {
  const out: string[] = [];
  if (kind === 'head' && state.depth > 0) out.push(`${at}: a declaration inside an open type`);
  if (kind === 'head' && name !== undefined && state.declared.has(name)) out.push(`${at}: ${name} is declared twice`);
  if (kind === 'property' && state.depth === 0) out.push(`${at}: a property outside an open interface or object type`);
  if (kind === 'union' && !state.awaiting[state.depth]) out.push(`${at}: a union row with no union open`);
  if (kind === 'closer' && state.depth === 0) out.push(`${at}: a closing brace with nothing open`);
  if (name !== undefined) state.declared.add(name);
  return out;
}

/** What the line does to the structure: the brace depth after it, and whether a union is awaited at the depth where it started or ended. */
function advance(bare: string, state: Structure): void {
  const start = state.depth;
  const opens = count(bare, '{');
  const closes = count(bare, '}');
  state.depth = Math.max(0, start + opens - closes);
  if (opens > closes) state.awaiting[state.depth] = false; // a new object type: nothing is waiting inside it yet
  if (opens === 0 && closes === 0 && /[=:<]$/.test(bare)) state.awaiting[start] = true; // `=`, `:` and `Array<` each wait for a type, and a union may follow
  else if (bare.endsWith(';') && opens <= closes) state.awaiting[state.depth] = false;
}

/** The rules of position (placeProblems), then the line's effect on the structure (advance). */
function positionProblems(kind: 'head' | 'property' | 'union' | 'closer', name: string | undefined, bare: string, state: Structure, at: string): string[] {
  const out = placeProblems(kind, name, state, at);
  advance(bare, state);
  return out;
}

/**
 * What is wrong with the rendered text as TypeScript that only declares types. The names are already grammar-checked, so this is the
 * second line: every line fits the grammar above and sits where the grammar allows it (positionProblems), each declared name is a
 * known one and is declared once, every comment is a plain `// ` comment (no `///` directive, no `@ts-` pragma), and every word is a
 * keyword of the output, a declared name, or a property name.
 */
export function typesProblems(text: string, names: ReadonlySet<string>): string[] {
  const out: string[] = [];
  const state: Structure = { depth: 0, awaiting: [], declared: new Set<string>() };
  if (text.includes('\r')) out.push('types.ts: a CR byte');
  text.split('\n').forEach((line, i) => {
    const at = `types.ts line ${i + 1}`;
    if (line === '') return;
    if (line.startsWith('//')) {
      if (!line.startsWith('// ') || line.includes('@ts-')) out.push(`${at}: a comment that is not a plain \`// \` comment (a triple-slash directive or a @ts- pragma)`);
      return;
    }
    const bare = line.replace(STRING_LITERAL, '""');
    const head = HEAD_TYPE.exec(bare) ?? HEAD_INTERFACE.exec(bare);
    if (head !== null) {
      if (!names.has(head[1]!)) out.push(`${at}: not a declaration of a known name`);
      out.push(...positionProblems('head', head[1], bare, state, at));
    } else if (PROPERTY.test(bare)) out.push(...positionProblems('property', undefined, bare, state, at));
    else if (UNION_ROW.test(bare)) out.push(...positionProblems('union', undefined, bare, state, at));
    else if (CLOSER.test(bare)) out.push(...positionProblems('closer', undefined, bare, state, at));
    else out.push(`${at}: not a declaration, a property, a union row or a closing brace`);
    for (const word of bare.matchAll(/[A-Za-z_]\w*/g)) {
      const w = word[0];
      if (!WORDS.has(w) && !names.has(w) && !/^\??:/.test(bare.slice(word.index + w.length))) out.push(`${at}: the word ${w} is not part of a type declaration`);
    }
  });
  if (state.depth > 0) out.push('types.ts: a type is still open at the end');
  return out;
}

/** Every name types.ts declares, sorted: one per definition, and the four the generator declares itself. The manifest pins this list. */
export function declaredNames(contract: Contract): string[] {
  return [...typeNames(contract).values(), ...FIXED_NAMES].sort(byCodeUnit);
}

/** The text of types.ts for CONTRACT. */
export function renderTypes(contract: Contract): string {
  const ctx: Context = { contract, names: typeNames(contract) };
  const out = [
    `// Generated by contract/codegen-types.ts from contract/schema/ (DIGEST ${contract.digest}). Do not edit.`,
    '// Regenerate with the contract generator: codegen.cli.ts types. The generator, not this file, is reviewed.',
    ''
  ];
  for (const { path, doc } of contract.docs) {
    out.push(`// ${path}`);
    for (const [key, def] of Object.entries(doc['$defs'] as JsonObject)) {
      const name = ctx.names.get(`${path}#${key}`)!;
      const head = `export type ${name} =`;
      out.push(`${after(head, typeExpr(def, ctx, path, ''))};`);
    }
    out.push('');
  }
  out.push(
    '// index.json dispatch: the frame each wire name carries.',
    dispatchInterface('RequestFrames', contract.dispatch.requests, ctx),
    dispatchInterface('ResponseFrames', contract.dispatch.responses, ctx),
    dispatchInterface('EventFrames', contract.dispatch.events, ctx),
    `export type ErrorFrame = ${nameOf(ctx, parseRef(contract.dispatch.errors, null))};`
  );
  return checkedTypes(`${out.join('\n')}\n`, new Set([...ctx.names.values(), ...FIXED_NAMES]));
}

/** TEXT if typesProblems finds nothing wrong with it, else an error naming the first problem. */
export function checkedTypes(text: string, names: ReadonlySet<string>): string {
  const bad = typesProblems(text, names);
  if (bad.length > 0) throw new Error(bad[0]);
  return text;
}
