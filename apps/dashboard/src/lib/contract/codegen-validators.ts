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
// properties only, so an optional property is absent when the frame does not carry it, whatever Object.prototype holds (the loader
// refuses a property named `constructor` or `prototype`, so none can reach the code). `strict` is on and the registered `x-oc-*` annotations are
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
// shadowed. The CSP blocks only the eval family, and only in a browser. None of this stops a validator body edited to `return true` with names
// already in the file: that is caught only by `--check` at the exact head, which is a written merge condition.
//
// Patterns (2.2 "TypeScript (Ajv)"): Ajv searches, so `^...$` is kept; the check below fails the build unless every emitted
// `new RegExp(` has the flag string "u" exactly and the emitted patterns are the patterns of the definitions the entries reach.
import { createRequire } from 'node:module';
import Ajv2020 from 'ajv/dist/2020.js';
import standaloneCode from 'ajv/dist/standalone/index.js';
import { SCHEMA_BASE, byCodeUnit, defOf, parseRef, type Contract, type DefAddr } from './codegen-model';
import { PROPERTY_NAME, childSchemas } from './subset';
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
 * Append every item of each list to TARGET. Not `target.push(...list)`: a call spreads its arguments onto the stack, and a hostile file can make a list of
 * hundreds of thousands of problems (200,000 `a[`), which throws "Maximum call stack size exceeded" from the check that was to report them.
 */
function pushAll<T>(target: T[], ...lists: readonly (readonly T[])[]): void {
  for (const list of lists) for (const item of list) target.push(item);
}

/**
 * A double-quoted literal on one line. A backslash before a line break is a line continuation in JavaScript but is not matched here,
 * which is why the stripped text is checked for a leftover `"` or `\`: a literal this cannot consume leaves its quote behind.
 */
const STRING_LITERAL = /"(?:[^"\\\n]|\\.)*"/g;

/**
 * Words that give a way to the function constructor or to a prototype, refused as text outside a string literal, member positions
 * included: Ajv emits none of them. The one exception is the read `Object.prototype.hasOwnProperty`, which `ownProperties` makes Ajv write.
 */
export const BANNED_WORDS: readonly string[] = [
  'constructor', '__proto__', 'prototype', '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__'
];
const ALLOWED_READ = /\bObject\.prototype\.hasOwnProperty\b(?!\s*=(?!=))/g;

/** The members Ajv assigns, whole: `validate12.errors`, `validate12.evaluated`, `evaluated3.props`, `evaluated3.items`, `vErrors.length`. Nothing else is ever written to. */
const ASSIGNABLE_TARGET = /^(?:validate\d+\.(?:errors|evaluated)|evaluated\d+\.(?:props|items)|vErrors\.length)$/;
const ASSIGNMENT = String.raw`(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^])?=(?![=>])`;

/** `] =` and `} =` end a destructuring target (`[Array.isArray] = [isNaN]`, `({a: Array.isArray} = {a: isNaN})`); Ajv writes none outside its one signature. */
const DESTRUCTURING_TARGET = /[\]}]\s*=(?![=>])/;

/**
 * Every `for` head Ajv writes, whole up to its `{`: the key loop over the input's own keys, or the counted loop over an array. The iterated expression is pinned too
 * (`for (const key0 of ["constructor"])` would make a computed key a built string), and so is the counter, which starts at 0 and is `len` long.
 */
const FOR_HEAD = /^for\((?:const key\d+ of Object\.keys\(data\d*\)|let i\d+=0; i\d+<len\d+; i\d+\+\+)\)\{/;

/** Assignment targets that are not followed by a plain `=`: a destructuring target, and a `for` head that assigns to anything. */
function targetProblems(bare: string): string[] {
  const out: string[] = [];
  if (DESTRUCTURING_TARGET.test(bare.replace(SIGNATURE, ''))) out.push('a ] or } followed by = (a destructuring assignment target): Ajv writes none outside its one function signature');
  for (const match of bare.matchAll(/\bfor\b/g)) {
    const head = bare.slice(match.index);
    if (!FOR_HEAD.test(head)) out.push(`a for loop whose head is not one Ajv writes (${head.slice(0, 40).trim()})`);
  }
  return out;
}

/** The pinned arguments of the built-in calls Ajv writes. `Object.assign(Array, ...)` and `Object.freeze(Array)` mutate a global. */
const ARGUMENT_PINS: Readonly<Record<string, RegExp>> = {
  'Object.keys': /^\(data\d*\)/,
  'Array.isArray': /^\(data\d*\)/,
  'Object.assign': /^\((?:props\d+, props\d+\)|Object\.create\(null\), \{)/,
  'Object.freeze': /^\(Object\.assign\(Object\.create\(null\), \{/,
  'Object.create': /^\(null\)/,
  // the one read: `const func9 = Object.prototype.hasOwnProperty;`, the only place a built-in is held in a variable
  'Object.prototype.hasOwnProperty': /^;/
};

/**
 * Every use of `Object`, `Array` or `RegExp` is one Ajv writes: a member of the list (generated-identifiers.json `members`, pinned in both
 * suites), `RegExp` only as `new RegExp(`, and the arguments of assign, freeze and create pinned. `Object.defineProperty`, `Object.setPrototypeOf`,
 * `Object.getOwnPropertyDescriptor`, `Object.assign(Array, ...)`, and an alias such as `const f = Object;` are refused.
 */
function builtinProblems(bare: string, members: readonly string[]): string[] {
  const out: string[] = [];
  for (const match of bare.matchAll(/(?<![\w$.])(Object|Array|RegExp)\b/g)) {
    const root = match[1]!;
    const after = bare.slice(match.index + root.length);
    if (root === 'RegExp') {
      if (!/(?<![\w$.])new $/.test(bare.slice(Math.max(0, match.index - 40), match.index)) || !after.startsWith('(')) out.push('RegExp used other than as new RegExp(...)'); // `new RegExp(` with one space, as Ajv writes it
      continue;
    }
    const chain = /^(?:\.[\w$]+)*/.exec(after)![0];
    const member = `${root}${chain}`;
    const rest = after.slice(chain.length);
    if (!members.includes(member)) out.push(`${member} is not a built-in member Ajv writes`);
    else if (!ARGUMENT_PINS[member]?.test(rest)) out.push(`${member}( with an argument Ajv does not write`); // a member with no pinned form is refused too
    else if (member === 'Object.prototype.hasOwnProperty' && !/\bconst func\d+ = $/.test(bare.slice(Math.max(0, match.index - 40), match.index))) out.push(`${member} read other than in \`const funcN = ...;\``);
  }
  return out;
}

/**
 * The built-ins Ajv holds in a variable and the objects it builds on them are only ever assigned the forms it writes, so a variable cannot be pointed at
 * `func0` (the hasOwnProperty function that `.call` runs through) or at another built-in: `props9 = func0; Object.assign(props9, {call: f})`, or
 * `validate9.evaluated = {props: func0}`. Measured on Ajv 8.20.0: `propsN =` is `true`, `validateN.evaluated.props` or `propsN || {}`; `evaluatedN =` is
 * `validateN.evaluated`; `evaluatedN.props =` is `undefined` or `propsN`; `evaluatedN.items =` is `undefined`; `validateN.evaluated =` is an object of
 * two or three boolean members; and `funcN` appears only in its one declaration, as `funcN.call(` (hasOwnProperty) and as `funcN(` (the imported length function).
 */
const PINNED_ASSIGNMENTS: readonly { target: string; value: RegExp }[] = [
  { target: 'data', value: /(?!)/ },
  { target: String.raw`data\d+`, value: /^\s*data\d*(?:\.\w+|\[i\d+\])\s*;/ },
  { target: String.raw`len\d+`, value: /^\s*data\d*\.length\s*;/ },
  { target: 'vErrors', value: /^\s*(?:null|\[err\d+\]|vErrors === null \? validate\d+\.errors : vErrors\.concat\(validate\d+\.errors\))\s*;/ },
  { target: 'errors', value: /^\s*(?:vErrors\.length|\d+|_errs\d+)\s*;/ },
  { target: String.raw`validate\d+\.errors`, value: /^\s*(?:vErrors\s*;|\[\{)/ },
  { target: String.raw`validate\d+`, value: /(?!)/ },
  { target: String.raw`props\d+`, value: /^\s*(?:true|validate\d+\.evaluated\.props|props\d+ \|\| \{\})\s*;/ },
  { target: String.raw`evaluated\d+`, value: /^\s*validate\d+\.evaluated\s*;/ },
  { target: String.raw`evaluated\d+\.props`, value: /^\s*(?:undefined|props\d+)\s*;/ },
  { target: String.raw`evaluated\d+\.items`, value: /^\s*undefined\s*;/ },
  { target: String.raw`validate\d+\.evaluated`, value: /^\s*\{ 0 :(?:true|false)(?:, 0 :(?:true|false)){1,2}\}\s*;/ }
];

/**
 * The whole calls of `funcN`: `.call(` on the input or a schema's properties with a literal or a loop key, and the imported length function on the input.
 * Three small patterns, not one: the call with its subject taken as the run of name characters up to the comma, then the subject checked on its own.
 */
const LENGTH_CALL = /^\(data\d*\)/;
const PROPERTY_CALL = /^\.call\(([\w$.[\]]+), ( 0 |key\d+)\)/;
const CALL_SUBJECT = /^(?:data\d*|schema\d+(?:\.\w+|\[\d+\])*)$/;

function isFuncCall(rest: string): boolean {
  if (LENGTH_CALL.test(rest)) return true;
  const call = PROPERTY_CALL.exec(rest);
  return call !== null && CALL_SUBJECT.test(call[1]!);
}

function aliasProblems(bare: string): string[] {
  const out: string[] = [];
  for (const { target, value } of PINNED_ASSIGNMENTS) {
    for (const match of bare.matchAll(new RegExp(String.raw`(?<![\w$.])(${target})\s*${ASSIGNMENT}`, 'g'))) {
      const rest = bare.slice(match.index + match[0].length);
      if (!value.test(rest)) out.push(`an assignment to ${match[1]} of a form Ajv does not write (${match[0].trim()}${rest.slice(0, 30).split('\n')[0]})`);
    }
  }
  for (const match of bare.matchAll(/(?<![\w$.])func\d+\b/g)) {
    const rest = bare.slice(match.index + match[0].length);
    const declaration = rest.startsWith(' = Object.prototype.hasOwnProperty;') && /\bconst $/.test(bare.slice(Math.max(0, match.index - 8), match.index));
    if (!declaration && !isFuncCall(rest)) out.push(`${match[0]} used other than as its declaration or as a call, ${match[0]}.call( or ${match[0]}( (an alias of a built-in or of the imported length function)`);
  }
  return out;
}

/**
 * The schema a `oneOf[N]` is read from: `schemaN`, then any chain of property-name segments (`.properties.rows.items.items`) and of the branches of an outer oneOf
 * (`.oneOf[1]`, a number in brackets only directly after `.oneOf`), then `.oneOf`. The chain is checked in two parts so that a long one is checked in linear time:
 * a name with no brackets in it is a ROOT (it starts at `schemaN`), and the name after a branch bracket is a TAIL (the rest of the chain), which counts only when the
 * bracket before it was itself an accepted `oneOf[N]` access.
 */
const SEGMENTS = String.raw`(?:\.${PROPERTY_NAME.source.slice(1, -1)})*\.oneOf$`;
const ONE_OF_ROOT = new RegExp(String.raw`^schema\d+${SEGMENTS}`);
const ONE_OF_TAIL = new RegExp(`^${SEGMENTS}`);

/**
 * Computed keys. A bracket access reads a built key: `data[k]` with `k = "constr" + "uctor"`, then `data[k][k]("...")`. Ajv writes exactly two,
 * `data[iN]` / `dataN[iN]` (an array element at a counter) and `schemaN.<property names>.oneOf[N]` (a branch of a oneOf below the root); every other `[` that follows a name, `]`, `)` or `?.` is refused. The counter is only
 * ever the one of the pinned counted `for` head, and the keys of the key loop are never used to index (the access is not one of the two forms), so a computed key
 * cannot be a string the module built.
 */
function bracketProblems(bare: string): { problems: string[]; closes: Set<number> } {
  const problems: string[] = [];
  const closes = new Set<number>(); // the index of the `]` of every accepted access: the only `]` that a `.` may follow
  const branches = new Set<number>(); // the index of the `[` of every accepted `oneOf[N]` access that follows its name directly
  for (const match of bare.matchAll(/\[/g)) {
    const end = endOfName(bare, match.index);
    if (!/[\w$\])}]$|\?\.$/.test(bare.slice(Math.max(0, end - 2), end))) continue; // an array literal, not an access (`?.[` is one, and so is `}[`: an object or function expression ends there)
    const content = /^[^\]\n]*/.exec(bare.slice(match.index + 1, match.index + 201))![0];
    const problem = accessProblem(bare, match.index, end, content, branches);
    if (problem !== null) problems.push(problem);
    else closes.add(match.index + 1 + content.length);
  }
  return { problems, closes };
}

/** The problem with the bracket access at INDEX, whose name ends at END, or null when it is one of the two Ajv writes. An accepted `oneOf[N]` is added to BRANCHES. */
function accessProblem(bare: string, index: number, end: number, content: string, branches: Set<number>): string | null {
  const start = startOfName(bare, end);
  const word = bare.slice(start, end);
  const branch = /\[\d{1,28}\]$/.exec(bare.slice(Math.max(0, start - 30), start));
  const chained = branch !== null && branches.has(start - branch[0].length);
  const oneOf = (chained ? ONE_OF_TAIL : ONE_OF_ROOT).test(word) && /^\d+$/.test(content);
  const direct = end === index; // no space between the name and the bracket: Ajv writes none
  if (oneOf && direct) branches.add(index);
  const element = branch === null && /^data\d*$/.test(word) && /^i\d+$/.test(content);
  return direct && (oneOf || element) ? null : `a bracket access that is not one Ajv writes (${bare.slice(Math.max(0, end - 24), end).trim()}[${content}])`;
}

/** The index just after the last non-whitespace character before INDEX, stepping back over however much whitespace there is. */
function endOfName(bare: string, index: number): number {
  let end = index;
  while (end > 0 && /\s/.test(bare[end - 1]!)) end--;
  return end;
}

/** Where the run of name characters and dots that ends at END starts (it stops at a bracket, a paren or anything else). */
function startOfName(bare: string, end: number): number {
  let start = end;
  while (start > 0 && /[\w$.]/.test(bare[start - 1]!)) start--;
  return start;
}

const LOOP_HEAD = /for\((?:const key\d+ of Object\.keys\(data\d*\)|let i\d+=0; i\d+<len\d+; i\d+\+\+)\)\{/g;
const LOOP_VARIABLE_WRITE = new RegExp(String.raw`(?<![\w$.])(?:key|i)\d+\s*(?:\+\+|--|${ASSIGNMENT})|(?:\+\+|--)\s*(?:key|i)\d+\b`);

/** What Ajv never writes: an arrow function, a method shorthand (both bind parameters), an optional call `?.(`, `new` before anything but `RegExp`, and a write to a loop variable outside its `for` head. */
function shapeProblems(bare: string): string[] {
  const out: string[] = [];
  if (bare.includes('=>')) out.push('an arrow function (=>) in the generated validators (Ajv emits none)');
  if (/\?\.\s*\(/.test(bare)) out.push('an optional call (?.( ) in the generated validators (Ajv emits none: it would call something that may be absent)');
  if (/(?<![\w$.])new(?![\w$])(?! RegExp\()/.test(bare)) out.push('new before anything other than RegExp in the generated validators (Ajv emits none: it would construct a function the module declares)');
  if (/[{,]\s*(?!(?:if|for)\b)[A-Za-z_$][\w$]*\s*\(/.test(bare)) out.push('a method shorthand or a call right after { or , (it can bind parameters; Ajv emits none)');
  if (LOOP_VARIABLE_WRITE.test(bare.replace(LOOP_HEAD, 'for(){'))) out.push('a loop variable (keyN, iN) written outside its for head: it must stay the loop key or counter');
  const access = bracketProblems(bare);
  if (/[)\]}]\s*\(/.test(bare) || /^\s*\(/.test(bare) || /[;{]\s*\(/.test(bare)) out.push('a ( that starts a statement or follows ), ] or } (a call of an expression\'s result, or a parenthesised statement: Ajv emits none)');
  const structure = structureScan(bare).problem;
  if (structure !== null) out.push(structure);
  pushAll(out, memberProblems(bare, access.closes), access.problems);
  return out;
}

/**
 * Member access, as an allow-list. Ajv writes a `.` only between a name and a name (`validate12.errors`, `data.kind`, `schema3.properties`), after the `]` of a
 * pinned bracket access (`schema3.oneOf[0].properties`), or inside a decimal number (`0.5`); never after whitespace, a `)` or a `}`, never before whitespace, and
 * never on a literal (`0.5.x`, `1..x`). So a receiver that is a parenthesised expression, an object literal, a function expression or a call (`(data).pwn`,
 * `{}["k"].x`, `f().x`, `data .pwn`) is refused at its dot, whatever follows. The first dot that is not one of these is reported.
 */
function memberProblems(bare: string, closes: ReadonlySet<number>): string[] {
  for (let i = bare.indexOf('.'); i !== -1; i = bare.indexOf('.', i + 1)) {
    if (!isMemberDot(bare, i, closes)) return [`a "." that is not a member access in a form Ajv writes (${bare.slice(Math.max(0, i - 12), i + 12).trim()}): no receiver but a name or a pinned bracket access, and no space before or after`];
  }
  return [];
}

function isMemberDot(bare: string, dot: number, closes: ReadonlySet<number>): boolean {
  const prev = bare[dot - 1] ?? '';
  const next = bare[dot + 1] ?? '';
  if (/\d/.test(prev) && /\d/.test(next)) return true; // a decimal number
  if (!/[A-Za-z_$]/.test(next)) return false;
  if (prev === ']') return closes.has(dot - 1); // only the `]` of an access that bracketProblems accepted: `[data].length` is no member access
  let start = dot;
  while (start > 0 && /[\w$]/.test(bare[start - 1]!)) start--;
  return start < dot && /[A-Za-z_$]/.test(bare[start]!); // a name, not a number: `0.5.x` is no member access
}

/**
 * Where each member chain of the text starts and ends, in one pass left to right. A chain is a root name, then `.name` and `[...]` segments one after the other with
 * nothing between them. The roots are the names that no name or `]` and dot precede, so `(data).x.y` has the root `x` (the dot after `)` does not make `x` a member
 * of anything), and a chain is parsed once, from its root: a segment is jumped over, never scanned again from a later name, so the work is linear however long the
 * chain is and however many brackets are nested in it.
 */
const ROOT = /(?<![\w$])(?<![\w$\]]\.)[A-Za-z_$][\w$]*/g;
const NAME_CHAR = String.raw`[\w$]`; // the one definition of a name character: ASCII letters, digits, `_` and `$`
const WORD = new RegExp(`${NAME_CHAR}+`, 'y');
const ASSIGN_AFTER = new RegExp(String.raw`\s*${ASSIGNMENT}`, 'y');
const STEP_AFTER = /\s*(?:\+\+|--)/y;

/** For each index, the index of the first `]` or newline at or after it (the text length when there is none), so that a bracket segment is jumped over. */
function stopsOf(bare: string): Int32Array {
  const stops = new Int32Array(bare.length + 1);
  stops[bare.length] = bare.length;
  for (let i = bare.length - 1; i >= 0; i--) stops[i] = bare[i] === ']' || bare[i] === '\n' ? i : stops[i + 1]!;
  return stops;
}

/** The end of the chain whose root name ends at INDEX: the `.name` and `[...]` segments that follow it directly. */
function chainEnd(bare: string, index: number, stops: Int32Array): number {
  let end = index;
  for (;;) {
    if (bare[end] === '.') {
      WORD.lastIndex = end + 1;
      if (WORD.exec(bare) === null) return end;
      end = WORD.lastIndex;
    } else if (bare[end] === '[' && bare[stops[end + 1]!] === ']') end = stops[end + 1]! + 1;
    else return end;
  }
}

function matchAt(re: RegExp, text: string, index: number): string | null {
  re.lastIndex = index;
  return re.exec(text)?.[0] ?? null;
}

/** The `++` or `--` right before a chain that starts at START (whitespace may stand between), or null. */
function stepBefore(bare: string, start: number): string | null {
  let end = start;
  while (end > 0 && /\s/.test(bare[end - 1]!)) end--;
  const step = bare.slice(Math.max(0, end - 2), end);
  return step === '++' || step === '--' ? step : null;
}

/** An assignment to, or an increment of, a member of anything but the few roots Ajv writes: `Object.hasOwn = isNaN`, `func9.call = f`, `data.x = 1`. */
function tamperingProblems(bare: string): string[] {
  const out: string[] = [];
  const stops = stopsOf(bare);
  for (const match of bare.matchAll(ROOT)) {
    const rootEnd = match.index + match[0].length;
    const end = chainEnd(bare, rootEnd, stops);
    if (end === rootEnd) continue; // a name with no member after it: bare assignments are decided by assignmentProblems
    const chain = bare.slice(match.index, end);
    const assigned = matchAt(ASSIGN_AFTER, bare, end);
    if (assigned !== null && !ASSIGNABLE_TARGET.test(chain)) out.push(`an assignment to a member of ${match[0]} (${chain}${assigned.trimEnd()}): Ajv assigns only to validate.errors, evaluated.props and the like`);
    const stepped = matchAt(STEP_AFTER, bare, end) ?? stepBefore(bare, match.index);
    if (stepped !== null) out.push(`an increment or decrement of a member (${chain}): Ajv writes none`);
  }
  return out;
}

/**
 * A bare name is assigned, compounded or stepped only if the module declares it with `let`, `const` or `var`: `isNaN = f`, `isFinite ||= f`, `undefined = 1`,
 * `Object++`, `func63 = f` (the import) and a parameter such as `data = f` all write to something Ajv's code never writes to. A declaration is checked on its own
 * (declarationProblems), and the heads of `for` are pinned whole, so a declared name is only a generated local or a declared export.
 */
// Three small patterns, not one: a name assigned or compounded, a name stepped after it (`x++`), and a name stepped before it (`++x`).
const ASSIGNED_NAME = new RegExp(String.raw`(?<![\w$.])([A-Za-z_$][\w$]*)\s*${ASSIGNMENT}`, 'g');
const STEPPED_AFTER = /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\+\+|--)/g;
const STEPPED_BEFORE = /(?:\+\+|--)\s*([A-Za-z_$][\w$]*)/g;
const DECLARED_NAME = /(?<![\w$])(const|let|var)\s+([A-Za-z_$][\w$]*)/g;

/** The names declared with let or var (a const name is never a target), and where each declared name stands in its own declaration (`const x = 1` declares x, it does not assign it). */
function declaredNames(bare: string): { assignable: Set<string>; heads: Set<number> } {
  const assignable = new Set<string>();
  const heads = new Set<number>();
  for (const match of bare.matchAll(DECLARED_NAME)) {
    if (match[1] !== 'const') assignable.add(match[2]!);
    heads.add(match.index + match[0].length - match[2]!.length);
  }
  for (const declarator of declarators(bare).list) {
    const found = nameOf(bare, declarator);
    if (found === null) continue;
    if (declarator.kind !== 'const') assignable.add(found.name);
    heads.add(declarator.start + found.lead);
  }
  return { assignable, heads };
}

function assignmentProblems(code: string): string[] {
  const bare = code.replace(SIGNATURE, ''); // the defaults of the one signature (`rootData=data`) are not assignments
  const { assignable, heads } = declaredNames(bare);
  const unknown = new Set<string>();
  for (const pattern of [ASSIGNED_NAME, STEPPED_AFTER, STEPPED_BEFORE]) {
    for (const match of bare.matchAll(pattern)) {
      if (!assignable.has(match[1]!) && !heads.has(match.index + match[0].indexOf(match[1]!))) unknown.add(match[1]!);
    }
  }
  return [...unknown].sort(byCodeUnit).map((name) => `an assignment to, or an increment of, ${name}, which the module does not declare with let or var (Ajv assigns only to its own let locals: a const name, a global such as isNaN, a parameter or the import is never a target)`);
}

/** `isNaN` and `isFinite` are the allowed globals that can be called; Ajv calls them on the input only, `isNaN(data1)`. Any other use (an alias, a read, `isNaN["k"]`) is refused. */
const GLOBAL_CALL = /(?<![\w$.])(?:isNaN|isFinite)(?![\w$])(?!\(data\d*\))/;

function globalCallProblems(bare: string): string[] {
  return GLOBAL_CALL.test(bare) ? ['isNaN or isFinite used other than as isNaN(dataN) or isFinite(dataN) (an alias, a read or a member: Ajv calls them on the input only)'] : [];
}

/**
 * What is wrong with the emitted module BODY (Ajv's code, without the header lines and without the one allowed import): a `require(`,
 * `eval(` or `Function(`, an import call, a constructor gadget, a timer, a `from` clause, a re-export, a `/` or quote or backtick
 * outside a double-quoted string, the word `import`, the text `constructor`, `prototype`, `__proto__` or an accessor hook outside a string,
 * an assignment to a member of anything Ajv does not write to, a destructuring target (`] =`, `} =`), a `for` head Ajv does not write, a use of
 * `Object`, `Array` or `RegExp` other than the pinned `members` of the list (with the arguments of assign, freeze and create pinned), or a pattern
 * site that is not the expected one. A banned word is matched as a whole token, so a property `prototype_id` passes. The forms Ajv emits for the variables
 * built on a built-in (`propsN`, `evaluatedN`, `validateN.evaluated`, `funcN`) are pinned too. That pins what was measured; it cannot prove that no other form
 * reaches a built-in, and `--check` at the exact head is the control for that. Computed keys are pinned (bracketProblems), arrows and method shorthands refused
 * (shapeProblems), every declarator is checked (declarationProblems), and the pinned right-hand sides, `for` heads and call arguments are whole statements.
 *
 * Limits: this is a lexical denylist. It refuses the text of the ways to a constructor or a prototype, but it cannot see
 * `x["constr"+"uctor"]` or `globalThis["Fun"+"ction"]`; the `/`, quote and backtick rule removes comments, regex literals and templates as a
 * way around it. A browser CSP (`script-src 'self'`, no `unsafe-eval`) refuses the function constructor, but specs, a build or a prerender run
 * under Node, where there is no CSP. Any other edit inside generated code, such as a validator body changed to `return true`, or tampering
 * that slips past these rules, is caught only by `--check` at the exact head, which is a written merge condition.
 */
export function emittedProblems(code: string, patterns: ReadonlySet<string>, members: readonly string[] = identifierList.members): string[] {
  return [...callProblems(code), ...lexicalProblems(code, members), ...patternProblems(code, patterns)];
}

/** The denylist over the raw text: a require, eval, Function, an import call, a timer, a constructor gadget, a from clause, a re-export. */
function callProblems(code: string): string[] {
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
  return out;
}

/** The rules over the text outside the double-quoted string literals. */
function lexicalProblems(code: string, members: readonly string[]): string[] {
  const out: string[] = [];
  // A comment may stand wherever `\s*` does (`export/**/* from/**/"x"`, `import/**/(...)`): after the string literals are gone, none of
  // these characters belongs in Ajv's output, so any is refused. If Ajv ever emits a regex literal or a division, this fails and must be reviewed.
  // Each literal becomes the quote-free placeholder ` 0 `, spaced so that no keyword fuses with it (`import"x"` would become `import0`), so what is left holds no quote of its own: a `"` or a `\` still there belongs to
  // a literal the pattern could not consume (an unterminated one, or one with a backslash-newline continuation, which hid a payload from
  // the first version of this check).
  const bare = code.replace(STRING_LITERAL, ' 0 ');
  if (/[^\t\n\x20-\x7e]/.test(bare)) out.push('a character outside printable ASCII (or a tab or newline) outside a double-quoted string in the generated validators (Ajv emits none: a non-ASCII name is read differently by different tools)');
  if (/[/'`"\\]/.test(bare)) out.push('a "/", quote, backtick or backslash outside a double-quoted one-line string in the generated validators (a comment, regex literal, division, template, line continuation or unterminated string: Ajv emits none, so a change in its output needs this check reviewed)');
  // `import"spec";` is a side-effect import with no space: the text import is refused anywhere, fused into a word or not. Likewise the only export
  // Ajv writes is `export const`, so any other export (default, a list, a re-export, a string) is refused by its text, with no word boundary.
  if (/import/.test(bare)) out.push('the text import in the generated validators, even fused into a word (the one import is added after this check)');
  if (/export(?! const )/.test(bare)) out.push('an export that is not `export const` in the generated validators');
  // Assignment targets and built-in calls are checked on the text as it stands, before the one allowed read is taken out of it, so that read cannot hide a target.
  pushAll(out, targetProblems(bare), builtinProblems(bare, members), aliasProblems(bare), shapeProblems(bare), tamperingProblems(bare), assignmentProblems(bare), globalCallProblems(bare));
  // Reaching a constructor, a prototype or the old accessor hooks needs no string trick: `Object.constructor?.("...")()`, `Object.getPrototypeOf(f).constructor`,
  // `Object.prototype.polluted = true`. Ajv writes none of these words outside a string literal, so each is refused as a whole token, member positions included
  // (`data.prototype_id` is a property of another name and passes).
  const unread = bare.replace(ALLOWED_READ, '');
  for (const word of BANNED_WORDS) {
    if (new RegExp(String.raw`(?<![\w$])${word}(?![\w$])`).test(unread)) out.push(`the text ${word} outside a string literal in the generated validators (a way to the function constructor or a prototype; Ajv emits none)`);
  }
  return out;
}

/** The `new RegExp(` sites: each is `new RegExp(<pattern>, "u")`, and together they are the patterns of the schema. */
function patternProblems(code: string, patterns: ReadonlySet<string>): string[] {
  const out: string[] = [];
  const sites = [...code.matchAll(REGEXP_SITE)];
  const all = [...code.replace(STRING_LITERAL, ' 0 ').matchAll(/(?<![\w$.])RegExp(?![\w$])/g)].length; // every RegExp token, however it is spaced, not only the literal `new RegExp(`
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
 * The exact contents of the five fixed groups of the list (names, globals, keywords, declared, members). A denylist of dangerous globals is never
 * complete (`top`, `open`, `Image` are reachable too), so these groups are pinned: adding or removing any entry fails until this constant
 * changes too, and harness/test_generated.py keeps its own copy, which a test compares with this one. Widening the check therefore takes
 * a change to the JSON and to both suites, in one reviewed diff. `locals` is not pinned, only shaped (LOCAL_SHAPE).
 */
export const PINNED_LISTS = {
  names: ['data', 'vErrors', 'errors', 'instancePath', 'parentData', 'parentDataProperty', 'rootData', 'dynamicAnchors', 'SCHEMA_DIGEST', 'requestValidators', 'responseValidators', 'eventValidators', 'errorValidator'],
  globals: ['Object', 'Array', 'RegExp', 'isFinite', 'isNaN', 'undefined'],
  keywords: ['if', 'else', 'const', 'let', 'var', 'function', 'for', 'of', 'break', 'return', 'typeof', 'new', 'export', 'true', 'false', 'null'],
  declared: ['vErrors', 'errors', 'SCHEMA_DIGEST', 'requestValidators', 'responseValidators', 'eventValidators', 'errorValidator'],
  members: ['Object.keys', 'Object.assign', 'Object.freeze', 'Object.create', 'Object.prototype.hasOwnProperty', 'Array.isArray']
} as const satisfies Record<'names' | 'globals' | 'keywords' | 'declared' | 'members', readonly string[]>;

/**
 * The free identifiers of BARE, a module text whose string literals are already stripped. An identifier is not free when it is a member
 * name (right after a single `.`, never after `...`) or an object key (followed by `:` when the previous non-space character is `{` or `,`).
 * Everything else is free, so `x?globalThis:0`, `...globalThis` and `1?document:0` are not hidden.
 */
function freeIdentifiers(bare: string): Set<string> {
  const free = new Set<string>();
  const { keys } = structureScan(bare);
  for (const match of bare.matchAll(IDENTIFIER)) {
    const start = match.index;
    if (bare[start - 1] === '.' && bare[start - 2] !== '.') continue;
    if (keys.has(start) && bare[start + match[0].length] === ':') continue; // an object key, as structureScan found it: not a label, not a ternary's branch
    free.add(match[0]);
  }
  return free;
}

/** What is wrong with the list itself: a `locals` entry that is not a literal prefix and `\\d+`, or a fixed group that is not its pinned contents. */
export function listProblems(list: IdentifierList): string[] {
  const out = list.locals.filter((entry) => !LOCAL_SHAPE.test(entry)).map((entry) => String.raw`generated-identifiers.json: the locals entry ${JSON.stringify(entry)} is not a lower-case prefix followed by \d+`);
  for (const group of ['names', 'globals', 'keywords', 'declared', 'members'] as const) {
    const have: readonly string[] = list[group];
    const extra = have.filter((n) => !PINNED_LISTS[group].includes(n as never)).sort(byCodeUnit);
    const missing = PINNED_LISTS[group].filter((n) => !have.includes(n)).sort(byCodeUnit);
    if (extra.length > 0 || missing.length > 0) {
      out.push(`generated-identifiers.json: ${group} is not its pinned contents (extra ${JSON.stringify(extra)}, missing ${JSON.stringify(missing)})`);
    }
  }
  return out;
}

const FUNCTION_NAME = /(?<![\w$])function\s+([A-Za-z_$][A-Za-z0-9_$]*)/g;
const DECLARATION = /(?<![\w$])(?:const|let|var)\s+/g;

/** True when the text before INDEX ends in `for(` (whitespace may stand around the paren): looked at from INDEX back, so a long text is not scanned for each declaration. */
function opensFor(bare: string, index: number): boolean {
  let end = index;
  while (end > 0 && /\s/.test(bare[end - 1]!)) end--;
  if (bare[end - 1] !== '(') return false;
  end--;
  while (end > 0 && /\s/.test(bare[end - 1]!)) end--;
  return /(?<![\w$])for$/.test(bare.slice(Math.max(0, end - 4), end));
}

/**
 * The declarators of every const, let and var statement, split at the commas outside brackets (the heads of `for` are pinned elsewhere and skipped), and whether a `(`,
 * `[` or `{` is still open inside a declaration at the end of the text. One pass over the text, each character visited once: a run is the declarations that began at the
 * same bracket depth and are still open, so a declaration nested in another (`let a = (let b = ...`) is a run of its own and costs nothing per character. The end of the
 * text ends every run, so an unclosed `const data(` ends the scan and is reported (declarationProblems), never waited for.
 */
interface Run {
  base: number; // the bracket depth of the declarations in this run
  firsts: { start: number; kind: string }[]; // where each declaration that has not met a comma yet began, and with which keyword
  shared: number | null; // where the segment after the last comma began: the same for every declaration of the run
  kinds: Set<string>; // the keywords (`const`, `let`, `var`) of the declarations of the run
}
/** One declarator: where it starts and ends in the text (never a copy of the text between), and the keyword of its statement. */
interface Declarator {
  start: number;
  end: number;
  kind: string;
}
interface Declarators {
  list: Declarator[];
  unclosed: boolean;
}

function joinRun(runs: Run[], depth: number, start: number, kind: string): void {
  const top = runs.at(-1);
  if (top?.base === depth) {
    top.firsts.push({ start, kind });
    top.kinds.add(kind);
  } else runs.push({ base: depth, firsts: [{ start, kind }], shared: null, kinds: new Set([kind]) });
}

function emitRun(run: Run, end: number, list: Declarator[]): void {
  for (const { start, kind } of run.firsts) list.push({ start, end, kind });
  if (run.shared !== null) for (const kind of run.kinds) list.push({ start: run.shared, end, kind });
  run.firsts = [];
}

/** A `,` at the depth of the top run ends its segment and starts the next. */
function splitRun(runs: Run[], depth: number, at: number, list: Declarator[]): void {
  const top = runs.at(-1);
  if (top?.base !== depth) return;
  emitRun(top, at, list);
  top.shared = at + 1;
}

/** A `;` or a closing bracket at the depth of the top run ends it. */
function endRun(runs: Run[], depth: number, at: number, list: Declarator[]): void {
  const top = runs.at(-1);
  if (top?.base !== depth) return;
  emitRun(top, at, list);
  runs.pop();
}

function declarators(bare: string): Declarators {
  const list: Declarator[] = [];
  const starts = [...bare.matchAll(DECLARATION)].filter((m) => !opensFor(bare, m.index)).map((m) => ({ at: m.index + m[0].length, kind: m[0].trim() }));
  const runs: Run[] = [];
  let depth = 0;
  let next = 0;
  for (let i = 0; i < bare.length; i++) {
    for (; starts[next]?.at === i; next++) joinRun(runs, depth, i, starts[next]!.kind);
    const ch = bare[i]!;
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) {
      endRun(runs, depth, i, list);
      depth = Math.max(0, depth - 1);
    } else if (ch === ';') endRun(runs, depth, i, list);
    else if (ch === ',') splitRun(runs, depth, i, list);
  }
  for (; next < starts.length; next++) joinRun(runs, depth, bare.length, starts[next]!.kind); // a declaration that begins at the very end is an empty declarator
  const unclosed = runs.length > 0 && depth > runs[0]!.base;
  for (const run of runs.reverse()) emitRun(run, bare.length, list);
  return { list, unclosed };
}

const NAME_AT = /(\s*)([A-Za-z_$][\w$]*)/y;

/** The name a declarator declares, and how much space comes before it, matched at its start: the delimiter that ends a declarator is no name or space character, so the match cannot run past it. */
function nameOf(bare: string, declarator: Declarator): { lead: number; name: string } | null {
  NAME_AT.lastIndex = declarator.start;
  const found = NAME_AT.exec(bare);
  return found === null ? null : { lead: found[1]!.length, name: found[2]! };
}

/** Every declarator, not only the first: a plain name that is a generated local or a declared export, never a loop variable or a function name, and no pattern. */
function declarationProblems(bare: string, locals: RegExp, declarable: ReadonlySet<string>): string[] {
  const out: string[] = [];
  const { list, unclosed } = declarators(bare);
  if (unclosed) out.push('a const, let or var with a ( [ or { still open at the end of the text: the declaration never ends');
  for (const declarator of list) {
    const name = nameOf(bare, declarator)?.name;
    if (name === undefined) out.push('a const, let or var that does not declare a plain name (a destructuring pattern)');
    else if (/^(?:key|i|validate)\d+$/.test(name)) out.push(`a declaration of ${name}: a loop variable or a function name is not declared as a variable`);
    else if (!locals.test(name) && !declarable.has(name)) out.push(`a declaration of ${name}, which is neither a generated local nor a declared export`);
  }
  return out;
}
/** The one signature Ajv writes, at the start of a line: a function keyword anywhere else (an expression, a statement after something else) is not a validator and is refused. */
const SIGNATURE = /^function validate\d+\(data, \{instancePath= 0 , parentData, parentDataProperty, rootData=data, dynamicAnchors=\{\}\}=\{\}\)\{/gm;

/**
 * The structure of the text, in one pass over its tokens. Every `{` is a statement block or an object literal, and nothing else: a block follows the signature, the
 * `)` of a `for` head or of an `if` at the start of a statement, or `else`; an object literal follows one of `=`, `[`, `,`, `:` and `||`, which are the only tokens Ajv
 * writes before a `{` that opens an object (measured on the committed validators and the broad fixture). Inside an object literal an entry is `key: value` or a
 * shorthand `key`, a key being a name or a number (a string key is a number once its literal is stripped); so a computed `[` key, a `*`, a key followed by `(` (a
 * method), a getter, a setter and an async or generator method are refused. A `:` is a ternary's (after a `?`) or an object entry's; any other is a label or a `case`.
 */
const STRUCT_TOKEN = new RegExp(`${SIGNATURE.source}|[A-Za-z_$][\\w$]*|\\d[\\w.]*|\\?\\?=?|\\|\\||&&|\\?\\.|=>|\\.\\.\\.|\\S`, 'gm');
const OBJECT_PREV = new Set(['=', '[', ',', ':', '||']);
const NAME_TOKEN = /^[A-Za-z_$][\w$]*$/;

interface Frame {
  kind: 'block' | 'object' | 'paren' | 'bracket';
  head: string; // for a paren: what it opened after (if, for, other)
  pending: number; // the `?` still waiting for their `:`
  expect: 'key' | 'after' | 'value'; // for an object: the state of its entry
  keyAt: number; // for an object: where the key is, when it is a name
}
interface Scan {
  frames: Frame[];
  prev: string;
  statement: boolean; // a statement may start here
  ifStatement: boolean; // the last `if` started a statement
  closed: string; // what the paren that closed last had opened after
  keys: Set<number>; // where the names that are object keys start
}

const frameOf = (kind: Frame['kind'], head = ''): Frame => ({ kind, head, pending: 0, expect: 'key', keyAt: -1 });

/** The end of an object literal. */
function closeObject(scan: Scan): void {
  scan.frames.pop();
  scan.statement = false;
}

/** A token where an object expects a key: a name or a number, or the `}` that ends the object. */
function keyEntry(scan: Scan, top: Frame, token: string, at: number): string | null {
  if (token === '}') {
    closeObject(scan);
    return null;
  }
  const isName = NAME_TOKEN.test(token);
  if (!isName && !/^\d/.test(token)) return `an object literal entry that is not a key (a computed [, a *, a spread or a { at the key): ${JSON.stringify(token)}`;
  top.expect = 'after';
  top.keyAt = isName ? at : -1;
  return null;
}

/** What follows a key: `:` and a value, or, after a name, a `,` or `}` (a shorthand entry, `{instancePath, schemaPath: ...}`). Nothing else: a `(` would be a method. */
function afterKey(scan: Scan, top: Frame, token: string): string | null {
  if (token === ':') {
    top.expect = 'value';
    if (top.keyAt >= 0) scan.keys.add(top.keyAt);
    return null;
  }
  if ((token === ',' || token === '}') && top.keyAt >= 0) {
    top.expect = 'key';
    if (token === '}') closeObject(scan);
    return null;
  }
  return `an object literal key followed by ${JSON.stringify(token)}, not ":" (a method, a getter, a setter or an async or generator method; Ajv writes only key: value and shorthand keys)`;
}

/** An opening `{`: a block after the signature, an if or for head, or else; an object literal after a token Ajv writes one after; nothing else. */
function brace(scan: Scan): string | null {
  if (scan.prev === ')' && !['if', 'for'].includes(scan.closed)) return 'a { after a ) that is not the signature, a for head or an if at the start of a statement (a function or method body, a while, a catch, a with)';
  if (scan.prev === 'else' || scan.prev === ')') {
    scan.frames.push(frameOf('block'));
    scan.statement = true;
  } else if (OBJECT_PREV.has(scan.prev)) {
    scan.frames.push(frameOf('object'));
    scan.statement = false;
  } else return `a { after ${JSON.stringify(scan.prev)}: it is neither a block nor an object literal in a form Ajv writes`;
  return null;
}

const CLOSES: Readonly<Record<string, readonly Frame['kind'][]>> = { ')': ['paren'], ']': ['bracket'], '}': ['block', 'object'] };

/** A closing `)`, `]` or `}`, which must close the bracket it matches. */
function closeBracket(scan: Scan, token: string): string | null {
  const top = scan.frames.at(-1)!;
  if (scan.frames.length === 1 || !CLOSES[token]!.includes(top.kind)) return `a ${token} that closes nothing, or the wrong bracket`;
  scan.frames.pop();
  scan.closed = top.head;
  scan.statement = top.kind === 'block' || (top.kind === 'paren' && ['if', 'for'].includes(top.head));
  return null;
}

function parenHead(scan: Scan): string {
  if (scan.prev === 'if' && scan.ifStatement) return 'if';
  return scan.prev === 'for' ? 'for' : 'other';
}

/** The tokens that are not names or numbers, in a place where an object does not expect a key. */
function punctuation(scan: Scan, top: Frame, token: string): string | null {
  if (token === '{') return brace(scan);
  if (token === ')' || token === ']' || token === '}') return closeBracket(scan, token);
  if (token === '(') scan.frames.push(frameOf('paren', parenHead(scan)));
  else if (token === '[') scan.frames.push(frameOf('bracket'));
  else if (token === '?') top.pending++;
  else if (token === ':') {
    if (top.pending === 0) return 'a label or case (a `name:` that starts a statement): Ajv writes none';
    top.pending--;
  } else if (token === ',') top.expect = 'key';
  scan.statement = token === ';';
  return null;
}

function feed(scan: Scan, token: string, at: number): string | null {
  const top = scan.frames.at(-1)!;
  let problem: string | null = null;
  if (token.startsWith('function ')) {
    // the one signature, its `{` included
    scan.frames.push(frameOf('block'));
    scan.statement = true;
  } else if (top.kind === 'object' && top.expect === 'key') problem = keyEntry(scan, top, token, at);
  else if (top.kind === 'object' && top.expect === 'after') problem = afterKey(scan, top, token);
  else if (/^[\w$]/.test(token)) {
    if (token === 'if') scan.ifStatement = scan.statement;
    scan.statement = token === 'else';
  } else problem = punctuation(scan, top, token);
  scan.prev = token;
  return problem;
}

/** The first thing in BARE that is not a structure Ajv writes (or null), and where the names are that are object keys. */
function structureScan(bare: string): { problem: string | null; keys: Set<number> } {
  const scan: Scan = { frames: [frameOf('block')], prev: '', statement: true, ifStatement: false, closed: '', keys: new Set() };
  for (const match of bare.matchAll(STRUCT_TOKEN)) {
    const problem = feed(scan, match[0], match.index);
    if (problem !== null) return { problem, keys: scan.keys };
  }
  return { problem: scan.frames.length === 1 ? null : 'a bracket that is never closed', keys: scan.keys };
}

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
 * The list itself is checked on every use (listProblems): a `locals` entry must be `prefix\d+`, and the five fixed groups must equal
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
  for (const [, name] of bare.matchAll(FUNCTION_NAME)) {
    if (!locals.test(name!) && !declarable.has(name!)) out.push(`a declaration of ${name}, which is neither a generated local nor a declared export`);
  }
  pushAll(out, declarationProblems(bare, locals, declarable));
  if ([...bare.matchAll(/\bfunction\b/g)].length !== [...bare.matchAll(SIGNATURE)].length) out.push('a function that does not have the one signature Ajv writes');
  pushAll(out, listProblems(list)); // last: a problem of the code comes before a problem of the list
  return out;
}

const IMPORT_LINE = /^import (func\d+) from "\.\.\/ucs2length";$/;

/**
 * The import rule for a whole validators module (the three header lines included): it imports the vendored length function exactly when it calls it. When the
 * module calls `funcN(` (the length of the input), it has exactly one import, `import funcN from "../ucs2length";`, of the name it calls; when it calls none, it has
 * no import. A module whose import was deleted would call a name that is not there, and an import with no call, a second import, another path or another name is
 * not something Ajv writes. A line that starts an import in any other form is refused too.
 */
export function importProblems(text: string): string[] {
  const lines = text.split('\n');
  const importLines = lines.filter((line) => /^\s*import\b/.test(line));
  const imported = importLines.flatMap((line) => IMPORT_LINE.exec(line)?.[1] ?? []);
  const bare = lines.filter((line) => !IMPORT_LINE.test(line)).join('\n').replace(STRING_LITERAL, ' 0 ');
  const called = new Set([...bare.matchAll(/(?<![\w$.])(func\d+)\(/g)].map((m) => m[1]!));
  if (importLines.length === imported.length && called.size <= 1 && imported.length === called.size && imported.every((name) => called.has(name))) return [];
  return ['want exactly one import funcN from "../ucs2length", of that form, when the module calls funcN( for a length, with the name it calls, and none when it does not'];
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
