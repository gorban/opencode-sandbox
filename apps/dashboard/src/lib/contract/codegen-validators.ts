// The validator generator (WALKTHROUGH 2.3, "TypeScript"): Ajv 8 standalone code for the entry schemas, committed.
//
// Ajv is a build-time dependency of this file only. The emitted module has no `eval`, no `Function(`, and no `require(`: Ajv's ESM
// output still holds `require("ajv/dist/runtime/ucs2length")`, which a Vite build does not rewrite and which would ship a
// dev package, so that one line becomes an import of the vendored `contract/ucs2length.ts`.
//
// The output is three modules, one per dispatch group (requests, responses with the error frame, events). They repeat the shared
// definitions, which costs bytes in total and keeps every file under the per-file cap of the Sonar consumer; the whole output in one
// file passed 1.8 MB.
//
// The entry schemas are the references of index.json `dispatch`. `ownProperties` is on: `required` and `properties` look at own
// properties only, so an optional property named `constructor` or `toString` is absent when the frame does not carry it, whatever
// Object.prototype holds. `strict` is on and the registered `x-oc-*` annotations are
// keywords, as in the conformance spec. `allErrors` is off: a frame is refused at its first error, and the work on a hostile frame
// is bounded by that. `inlineRefs` is off: one function per definition, which keeps the committed file smaller than inlining.
//
// Tripwires (emittedProblems) are a string denylist over the emitted text: a require, an import call, eval, Function, the
// constructor.constructor gadget, a timer, a `from "..."` clause or a re-export. They are the first line only. A denylist cannot
// catch everything (`globalThis["Fun"+"ction"]` is not in it); the CSP, `script-src 'self'` with no `unsafe-eval`, blocks the eval family.
// Ajv is what keeps schema text inside JSON literals, and the second, independent line is
// harness/test_generated.py, which reads the committed files with the Python standard library.
//
// The denylist also cannot see through string concatenation (`x["constr"+"uctor"]`), and a comment can sit where the patterns allow
// whitespace (`import/**/(...)`), so emittedProblems additionally strips the double-quoted string literals and refuses a `/`, a quote, a
// backtick or a backslash outside them, the text `import` and any export but `export const`. identifierProblems is stronger still: every free
// identifier must be on generated-identifiers.json, so no new global (`fetch`, `globalThis`, `window`, `Reflect`) can be reached and none can be
// shadowed. The CSP blocks only the eval family. None of this stops a validator body edited to `return true` with names already in the
// file: that is caught only by `--check` at the exact head.
//
// Patterns (2.2 "TypeScript (Ajv)"): Ajv searches, so `^...$` is kept; the check below fails the build unless every emitted
// `new RegExp(` has the flag string "u" exactly and the emitted patterns are the patterns of the definitions the entries reach.
import { createRequire } from 'node:module';
import Ajv2020 from 'ajv/dist/2020.js';
import standaloneCode from 'ajv/dist/standalone/index.js';
import { SCHEMA_BASE, byCodeUnit, defOf, parseRef, type Contract, type DefAddr } from './codegen-model';
import { childSchemas } from './subset';
import identifierList from './generated-identifiers.json';
import type { JsonObject } from './parse';

const AJV_VERSION = (createRequire(import.meta.url)('ajv/package.json') as { version: string }).version;

/** The vendored helper's import path, relative to generated/validators.ts. The helper is hand-written and lives in contract/. */
export const UCS2LENGTH_IMPORT = '../ucs2length';
const UCS2LENGTH_REQUIRE = /^const (func\d+) = require\("ajv\/dist\/runtime\/ucs2length"\)\.default;\n/gm;
const REGEXP_SITE = /new RegExp\(("(?:[^"\\]|\\.)*"), ("(?:[^"\\]|\\.)*")\)/g;

/** The export name of the validator for ADDR. */
export function exportName(addr: DefAddr): string {
  return `validate_${addr.file.replace(/\.schema\.json$/, '').replace(/[^A-Za-z0-9]/g, '_')}_${addr.name}`;
}

/** Every `pattern` of the definitions reachable from the entry references, following `$ref`. */
export function reachablePatterns(contract: Contract, entries: readonly DefAddr[]): Set<string> {
  const patterns = new Set<string>();
  const seen = new Set<string>();
  const visit = (addr: DefAddr): void => {
    const key = `${addr.file}#${addr.name}`;
    if (seen.has(key)) return;
    seen.add(key);
    walk(defOf(contract, addr), addr.file);
  };
  const walk = (node: JsonObject, file: string): void => {
    if (typeof node['pattern'] === 'string') patterns.add(node['pattern']);
    if (typeof node['$ref'] === 'string') visit(parseRef(node['$ref'], file));
    for (const child of childSchemas(node)) walk(child as JsonObject, file);
  };
  entries.forEach(visit);
  return patterns;
}

/**
 * A double-quoted literal on one line. A backslash before a line break is a line continuation in JavaScript but is not matched here,
 * which is why the stripped text is checked for a leftover `"` or `\`: a literal this cannot consume leaves its quote behind.
 */
const STRING_LITERAL = /"(?:[^"\\\n]|\\.)*"/g;

/**
 * What is wrong with the emitted module BODY (Ajv's code, without the header lines and without the one allowed import): a `require(`,
 * `eval(` or `Function(`, an import call, a constructor gadget, a timer, a `from` clause, a re-export, a `/` or quote or backtick
 * outside a double-quoted string, the word `import`, or a pattern site that is not the expected one.
 *
 * Limits: this is a denylist. It cannot see `x["constr"+"uctor"]` or `globalThis["Fun"+"ction"]`; the `/`, quote and backtick rule
 * removes comments, regex literals and templates as a way around it, but the CSP (`script-src 'self'`, no `unsafe-eval`) is the real gate.
 */
export function emittedProblems(code: string, patterns: ReadonlySet<string>): string[] {
  const out: string[] = [];
  if (/\brequire\s*\(/.test(code)) out.push('a require( remains in the generated validators');
  if (/\beval\s*\(|\bFunction\s*\(/.test(code)) out.push('eval( or Function( in the generated validators (the CSP forbids it)');
  if (/\bimport\s*\(/.test(code)) out.push('an import( call in the generated validators');
  if (/\b(?:setTimeout|setInterval)\s*\(/.test(code)) out.push('a timer call in the generated validators');
  // `data.constructor` is a property read Ajv may emit for a property of that name; the gadget is a constructor of a constructor, or a
  // call of one, in dot or bracket form: x.constructor("..."), x["constructor"]("..."), x["constructor"]["constructor"].
  if (/constructor["'`\]\s]*[.[]\s*["'`]?constructor|constructor["'`\]\s]*\(/.test(code)) out.push('a constructor gadget in the generated validators');
  // The module's own imports are added after this check, so a `from "..."` or an export list here is a re-export from elsewhere.
  if (/\bfrom\s*["'`]/.test(code)) out.push('a from "..." clause in the generated validators');
  if (/\bexport\s*[*{]/.test(code)) out.push('a re-export in the generated validators');
  // A comment may stand wherever `\s*` does (`export/**/* from/**/"x"`, `import/**/(...)`): after the string literals are gone, none of
  // these characters belongs in Ajv's output, so any is refused. If Ajv ever emits a regex literal or a division, this fails and must be reviewed.
  // Each literal becomes the quote-free placeholder ` 0 `, spaced so that no keyword fuses with it (`import"x"` would become `import0`), so what is left holds no quote of its own: a `"` or a `\` still there belongs to
  // a literal the pattern could not consume (an unterminated one, or one with a backslash-newline continuation, which hid a payload from
  // the first version of this check).
  const bare = code.replace(STRING_LITERAL, ' 0 ');
  if (/[/'`"\\]/.test(bare)) out.push('a "/", quote, backtick or backslash outside a double-quoted one-line string in the generated validators (a comment, regex literal, division, template, line continuation or unterminated string: Ajv emits none, so a change in its output needs this check reviewed)');
  // `import"spec";` is a side-effect import with no space: the text import is refused anywhere, fused into a word or not. Likewise the only export
  // Ajv writes is `export const`, so any other export (default, a list, a re-export, a string) is refused by its text, with no word boundary.
  if (/import/.test(bare)) out.push('the text import in the generated validators, even fused into a word (the one import is added after this check)');
  if (/export(?! const )/.test(bare)) out.push('an export that is not `export const` in the generated validators');
  const sites = [...code.matchAll(REGEXP_SITE)];
  const all = code.split('new RegExp(').length - 1;
  if (sites.length !== all) out.push(`${all - sites.length} new RegExp( site(s) are not new RegExp(<pattern>, "u")`);
  for (const site of sites) if (site[2] !== '"u"') out.push(`new RegExp( with flags ${site[2]}, want "u" exactly`);
  const emitted = new Set(sites.map((site) => JSON.parse(site[1]!) as string));
  if ([...patterns].some((p) => !emitted.has(p)) || [...emitted].some((p) => !patterns.has(p))) {
    out.push(`emitted patterns differ from the schema's: emitted ${JSON.stringify([...emitted].sort(byCodeUnit))}, schema ${JSON.stringify([...patterns].sort(byCodeUnit))}`);
  }
  return out;
}

const IDENTIFIER = /(?<![A-Za-z0-9_$])[A-Za-z_$][A-Za-z0-9_$]*/g;
/** What a `locals` entry of the list may look like: a literal lower-case prefix, optionally after an underscore, then digits: `validate\d+`. */
export const LOCAL_SHAPE = /^_?[a-z]+\\d\+$/;
/**
 * The exact contents of the four fixed groups of the list (names, globals, keywords, declared). A denylist of dangerous globals is never
 * complete (`top`, `open`, `Image` are reachable too), so these groups are pinned: adding or removing any entry fails until this constant
 * changes too, and harness/test_generated.py keeps its own copy, which a test compares with this one. Widening the check therefore takes
 * a change to the JSON and to both suites, in one reviewed diff. `locals` is not pinned, only shaped (LOCAL_SHAPE).
 */
export const PINNED_LISTS = {
  names: ['data', 'vErrors', 'errors', 'instancePath', 'parentData', 'parentDataProperty', 'rootData', 'dynamicAnchors', 'SCHEMA_DIGEST', 'requestValidators', 'responseValidators', 'eventValidators', 'errorValidator'],
  globals: ['Object', 'Array', 'RegExp', 'isFinite', 'isNaN', 'undefined'],
  keywords: ['if', 'else', 'const', 'let', 'var', 'function', 'for', 'of', 'break', 'return', 'typeof', 'new', 'export', 'true', 'false', 'null'],
  declared: ['vErrors', 'errors', 'SCHEMA_DIGEST', 'requestValidators', 'responseValidators', 'eventValidators', 'errorValidator']
} as const satisfies Record<'names' | 'globals' | 'keywords' | 'declared', readonly string[]>;

/**
 * The free identifiers of BARE, a module text whose string literals are already stripped. An identifier is not free when it is a member
 * name (right after a single `.`, never after `...`) or an object key (followed by `:` when the previous non-space character is `{` or `,`).
 * Everything else is free, so `x?globalThis:0`, `...globalThis` and `1?document:0` are not hidden.
 */
function freeIdentifiers(bare: string): Set<string> {
  const free = new Set<string>();
  for (const match of bare.matchAll(IDENTIFIER)) {
    const start = match.index;
    if (bare[start - 1] === '.' && bare[start - 2] !== '.') continue;
    const before = bare.slice(0, start).trimEnd();
    if (bare[start + match[0].length] === ':' && (before.endsWith('{') || before.endsWith(','))) continue;
    free.add(match[0]);
  }
  return free;
}

/** What is wrong with the list itself: a `locals` entry that is not a literal prefix and `\\d+`, or a fixed group that is not its pinned contents. */
export function listProblems(list: IdentifierList): string[] {
  const out = list.locals.filter((entry) => !LOCAL_SHAPE.test(entry)).map((entry) => String.raw`generated-identifiers.json: the locals entry ${JSON.stringify(entry)} is not a lower-case prefix followed by \d+`);
  for (const group of ['names', 'globals', 'keywords', 'declared'] as const) {
    const have: readonly string[] = list[group];
    const extra = have.filter((n) => !PINNED_LISTS[group].includes(n as never)).sort(byCodeUnit);
    const missing = PINNED_LISTS[group].filter((n) => !have.includes(n)).sort(byCodeUnit);
    if (extra.length > 0 || missing.length > 0) {
      out.push(`generated-identifiers.json: ${group} is not its pinned contents (extra ${JSON.stringify(extra)}, missing ${JSON.stringify(missing)})`);
    }
  }
  return out;
}

const DECLARED = /\b(?:const|let|var|function)\s+([A-Za-z_$][A-Za-z0-9_$]*)/g;
const BARE_DECLARATION = /\b(?:const|let|var)\s+(?![A-Za-z_$])/;
const SIGNATURE = /function validate\d+\(data, \{instancePath= 0 , parentData, parentDataProperty, rootData=data, dynamicAnchors=\{\}\}=\{\}\)\{/g;

/** The lists of generated-identifiers.json. */
export type IdentifierList = typeof identifierList;

/**
 * An identifier allowlist over the module text, stronger than the denylist: after the string literals are stripped, every free identifier
 * (one not right after a single `.` and not an object key, a `name:` after `{` or `,`; so `x?globalThis:0` and `...globalThis` are free) must be a generated local of Ajv (`validate12`, `data3`, ...), a fixed name or global
 * or keyword Ajv uses, or one of DERIVED (the `validate_<file>_<def>` export names). `globalThis`, `fetch`, `window`, `Reflect`, `Promise`,
 * `await` and the rest are not on it. A name declared with const, let, var or function must be a local or a declared export, never a global
 * (so `const Object = 1` cannot shadow one), no declaration may be a destructuring pattern, and every function has Ajv's one signature (so
 * no parameter can shadow one). The list is measured on Ajv's output and generation fails on anything else, so an Ajv upgrade that adds a
 * name makes someone review the list.
 *
 * Limits: this is names only. With `Object`, `Array` and `RegExp` reachable, a hand edit can still pollute a prototype or turn a validator
 * into `return true`; only `--check` at the exact head catches that. The CSP blocks the eval family, and this list blocks new globals.
 * The list itself is checked on every use (listProblems): a `locals` entry must be `prefix\d+`, and the four fixed groups must equal
 * PINNED_LISTS, so widening the file in the same change does not widen the check.
 */
export function identifierProblems(code: string, derived: ReadonlySet<string>, list: IdentifierList = identifierList): string[] {
  const locals = new RegExp(`^(?:${list.locals.join('|')})$`);
  const fixed = new Set([...list.names, ...list.globals, ...list.keywords]);
  const declarable = new Set([...list.declared, ...derived]);
  const bare = code.replace(STRING_LITERAL, ' 0 ');
  const out: string[] = [];
  const unknown = new Set<string>();
  for (const name of freeIdentifiers(bare)) {
    if (!locals.test(name) && !fixed.has(name) && !derived.has(name)) unknown.add(name);
  }
  if (bare.includes('...')) out.push('a spread or `...` in the generated validators (Ajv emits none)');
  if (unknown.size > 0) out.push(`an identifier that is not on the list (generated-identifiers.json): ${[...unknown].sort(byCodeUnit).join(', ')}`);
  for (const [, name] of bare.matchAll(DECLARED)) {
    if (!locals.test(name!) && !declarable.has(name!)) out.push(`a declaration of ${name}, which is neither a generated local nor a declared export`);
  }
  if (BARE_DECLARATION.test(bare)) out.push('a const, let or var that does not declare a plain name (a destructuring pattern)');
  if ([...bare.matchAll(/\bfunction\b/g)].length !== [...bare.matchAll(SIGNATURE)].length) out.push('a function that does not have the one signature Ajv writes');
  out.push(...listProblems(list)); // last: a problem of the code comes before a problem of the list
  return out;
}

/** Replace Ajv's one `require` of its ucs2length helper with an import of the vendored copy (2.3). */
export function vendorUcs2length(code: string): { body: string; imports: string[] } {
  const imports: string[] = [];
  const body = code.replace(UCS2LENGTH_REQUIRE, (_line, name: string) => {
    imports.push(`import ${name} from ${JSON.stringify(UCS2LENGTH_IMPORT)};`);
    return '';
  });
  if (imports.length > 1) throw new Error('the generated validators import ucs2length under more than one name');
  return { body, imports };
}

function table(name: string, entries: Readonly<Record<string, string>>): string {
  const rows = Object.entries(entries).map(([wire, ref]) => `  ${JSON.stringify(wire)}: ${exportName(parseRef(ref, null))},`);
  // No prototype and frozen: `table["constructor"]` and `table["toString"]` are undefined, not Object.prototype members, and no one can add an op.
  return `export const ${name} = Object.freeze(Object.assign(Object.create(null), {\n${rows.join('\n')}\n}));\n`;
}

/** The three groups of the dispatch table, each its own module so that no generated file nears the per-file cap of a consumer. */
export const GROUPS = ['requests', 'responses', 'events'] as const;
export type Group = (typeof GROUPS)[number];

/** The file each group is written to, inside generated/. */
export const VALIDATOR_FILES: Readonly<Record<Group, string>> = {
  requests: 'validators-requests.ts', responses: 'validators-responses.ts', events: 'validators-events.ts'
};

/** The exports a group's module ends with: its dispatch table, and for responses the validator of the error frame. */
function tables(contract: Contract, group: Group): string[] {
  const { requests, responses, events, errors } = contract.dispatch;
  switch (group) {
    case 'requests':
      return [table('requestValidators', requests)];
    case 'responses':
      return [table('responseValidators', responses), `export const errorValidator = ${exportName(parseRef(errors, null))};`];
    default:
      return [table('eventValidators', events)];
  }
}

/** The entry references a group's module holds a validator for. */
function entriesOf(contract: Contract, group: Group): string[] {
  const { requests, responses, events, errors } = contract.dispatch;
  const refs: Record<Group, string[]> = { requests: Object.values(requests), responses: [...Object.values(responses), errors], events: Object.values(events) };
  return [...new Set(refs[group])];
}

/** The text of one group's validators module for CONTRACT; LIST is the identifier allowlist the emitted code is held to. */
export function renderValidatorGroup(contract: Contract, group: Group, list: IdentifierList = identifierList): string {
  const refs = entriesOf(contract, group);
  const ajv = new Ajv2020({ strict: true, allErrors: false, ownProperties: true, inlineRefs: false, code: { source: true, esm: true, lines: true } });
  for (const [keyword, metaSchema] of Object.entries(contract.annotations)) ajv.addKeyword({ keyword, metaSchema });
  for (const { doc } of contract.docs) ajv.addSchema(doc);
  const exports: Record<string, string> = {};
  for (const ref of refs) exports[exportName(parseRef(ref, null))] = SCHEMA_BASE + ref;
  const { body, imports } = vendorUcs2length(standaloneCode(ajv, exports).replace(/^"use strict";\n/, ''));
  const { requests, responses, events, errors } = contract.dispatch;
  const derived = new Set([...Object.values(requests), ...Object.values(responses), ...Object.values(events), errors].map((ref) => exportName(parseRef(ref, null))));
  const bad = [...emittedProblems(body, reachablePatterns(contract, refs.map((ref) => parseRef(ref, null)))), ...identifierProblems(body, derived, list)];
  if (bad.length > 0) throw new Error(`${VALIDATOR_FILES[group]}: ${bad[0]}`);
  return [
    `// Generated by contract/codegen-validators.ts from contract/schema/ (DIGEST ${contract.digest}) with Ajv ${AJV_VERSION}. Do not edit.`,
    '// Regenerate with the contract generator: codegen.cli.ts validators. The generator, not this file, is reviewed.',
    '// @ts-nocheck',
    `export const SCHEMA_DIGEST = ${JSON.stringify(contract.digest)};`,
    ...imports,
    body.trimEnd(),
    ...tables(contract, group)
  ].join('\n').trimEnd() + '\n';
}

/** Every validators module for CONTRACT: file name and text. */
export function renderValidators(contract: Contract): { name: string; text: string }[] {
  return GROUPS.map((group) => ({ name: VALIDATOR_FILES[group], text: renderValidatorGroup(contract, group) }));
}
