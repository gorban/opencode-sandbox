// Regression tests for the ways past the lexical check of generated validators that an external review found, and the sweep that followed them. Each payload is
// held to the whole verdict of both checks (emittedProblems and identifierProblems), the one a hand edit of a generated file has to get past, and must be refused for the
// stated reason. harness/test_generated.py holds the Python mirror to the same payloads.
import { describe, expect, it } from 'vitest';
import { emittedProblems, identifierProblems } from './codegen-validators';

const verdict = (code: string): string[] => [...emittedProblems(code, new Set()), ...identifierProblems(code, new Set())];

const MEMBER = 'a "." that is not a member access';
const BRACKET = 'a bracket access that is not one Ajv writes';
const ASSIGN = 'which the module does not declare with let or var';
const MEMBER_ASSIGN = 'an assignment to a member of';
const STEP = 'an increment or decrement of a member';
const GLOBAL_CALL = 'isNaN or isFinite used other than as';
const NON_ASCII = 'a character outside printable ASCII';
const SIGNATURE = 'a function that does not have the one signature Ajv writes';
const LABEL = 'a label or case (';
const STRUCTURE_KEY = 'an object literal key followed by';
const STRUCTURE_ENTRY = 'an object literal entry that is not a key';
const STRUCTURE_BRACE = 'a { after';
const PAREN = 'a ( that starts a statement or follows ), ] or }';
const UNCLOSED = 'a const, let or var with a ( [ or { still open at the end of the text';
const IDENT = 'an identifier that is not on the list';
const SIG = 'function validate9999(data, {instancePath="", parentData, parentDataProperty, rootData=data, dynamicAnchors={}}={}){}';

/** [payload, reasons]: every reason must be among the problems. */
type Case = readonly [string, readonly string[]];

const refuses = (cases: readonly Case[]): void => {
  for (const [code, reasons] of cases) {
    const problems = verdict(code);
    for (const reason of reasons) expect(problems.some((p) => p.includes(reason)), `${JSON.stringify(code)} -> ${reason}: ${JSON.stringify(problems)}`).toBe(true);
  }
};

describe('the ways past the lexical check that a review found', () => {
  it('passes what Ajv writes, so that the refusals below are not an artefact of the harness', () => {
    for (const code of [
      'let err0 = 0; err0 = 1;',
      'let err0; err0 = isNaN(data1) && isFinite(data);',
      'let err0; err0 = schema1.properties.x; err0 = schema1.oneOf[0].properties;',
      'let err0; const len0 = data1.length; for(let i0=0; i0<len0; i0++){ err0 = data1[i0]; } err0 = 0.5; err0 = data > 0 ? 1 : 2;',
      'let err0; err0 = (valid1, err1);', // a comma expression only sequences what is allowed anyway
      'let err0; err0 = {err1: 1, get: 2};', // a key called get is a key
      `${SIG.replace('){}', '){\n  return true;\n}')}`
    ]) expect(verdict(code), code).toEqual([]);
  });

  it('S-P2-1 (1): `}` ends an expression, so `}[...]` is a computed member access', () => {
    refuses([
      ['let err0; err0 = {}[err0];', [BRACKET]],
      ['let err0; err0 = {a: 1}["a"];', [BRACKET]],
      ['let err0;\nif(err0){}\n["constr"+"uctor"]("return 6 * 7")();', [BRACKET]],
      ['let err0; err0 = {}["__pro" + "to__"];', [BRACKET]],
      ['let err0; if(err0){ err0 = 1; } ["x"];', [BRACKET]]
    ]);
  });

  it('S-P2-1 (2): a function keyword is only the one signature, at the start of a line', () => {
    refuses([
      [`const err999 = ${SIG}["constr" + "uctor"]("return 6 * 7")();`, [BRACKET, SIGNATURE]],
      [`const err999 = ${SIG};`, [SIGNATURE]],
      [`let err0; err0 = (${SIG});`, [SIGNATURE]],
      [` ${SIG}`, [SIGNATURE]],
      [`let err0; ${SIG}`, [SIGNATURE]],
      [`${SIG}\nlet err0; err0 = ${SIG};`, [SIGNATURE]],
      ['function validate1(data){}', [SIGNATURE]]
    ]);
  });

  it('S-P2-1 (3): a member is only a name or a pinned bracket access, a dot, and a name, with no space around the dot', () => {
    refuses([
      ['let err999;\nerr999 = {}["__pro" + "to__"];\nerr999 .polluted = true;', [BRACKET, MEMBER]],
      ['(data).pwn = 1;', [MEMBER]],
      ['data .pwn2 = 2;', [MEMBER]],
      ['(data).pwn++;', [MEMBER]],
      ['(data).x.y = 1;', [MEMBER, MEMBER_ASSIGN]],
      ['(data).x.y++;', [MEMBER, STEP]],
      ['data. pwn = 1;', [MEMBER]],
      ['data.\npwn = 1;', [MEMBER]],
      ['isNaN(data).x = 1;', [MEMBER]],
      ['{}.x = 1;', [MEMBER]],
      ['let err0; err0 = "s".length;', [MEMBER]],
      ['let err0; err0 = 1..x;', [MEMBER]],
      ['let err0; err0 = 1.5.x;', [MEMBER]],
      ['let err0; err0 = .5;', [MEMBER]],
      ['let err0; err0 = data?.x;', [MEMBER]],
      ['let err0; err0 = [...data];', [MEMBER]],
      ['.err1 = 1;', [MEMBER]], // a dot at the very start of the text
      ['let err0; err0 = data.', [MEMBER]], // and at the very end
      ['let err0, i0; data1[i0].polluted = 1;', [MEMBER_ASSIGN]],
      ['let err0, i0; err0 = data1 [i0];', [BRACKET]],
      ['let err0, i0; err0 = data1[i0] [i0];', [BRACKET]]
    ]);
  });

  it('S-P2-2: a name the module does not declare is never assigned, compounded or stepped, and isNaN and isFinite are only called on the input', () => {
    refuses([
      ['isNaN = valid1;', [ASSIGN]],
      ['isFinite = valid1;', [ASSIGN]],
      ['isNaN ||= valid1;', [ASSIGN]],
      ['isNaN &&= valid1;', [ASSIGN]],
      ['isNaN ??= valid1;', [ASSIGN]],
      ['isNaN++;', [ASSIGN]],
      ['isNaN--;', [ASSIGN]],
      ['++isFinite;', [ASSIGN]],
      ['--isNaN;', [ASSIGN]],
      ['undefined = 1;', [ASSIGN]],
      ['Object = valid1;', [ASSIGN]],
      ['Array += 1;', [ASSIGN]],
      ['RegExp = 1;', [ASSIGN]],
      ['data = valid1;', [ASSIGN]],
      ['rootData = valid1;', [ASSIGN]],
      ['errors = 1;', [ASSIGN]],
      ['vErrors++;', [ASSIGN]],
      ['func63 = valid1;', [ASSIGN]],
      ['let err0; err0 = isNaN;', [GLOBAL_CALL]],
      ['let err0; err0 = isNaN(valid1);', [GLOBAL_CALL]],
      ['let err0; err0 = isFinite(err0);', [GLOBAL_CALL]],
      ['let err0; err0 = isNaN["x"];', [GLOBAL_CALL, BRACKET]],
      ['let err0; err0 = isNaN ["x"];', [GLOBAL_CALL, BRACKET]]
    ]);
  });

  it('a name outside printable ASCII is refused outside a string literal, so no tool reads a name differently from another', () => {
    refuses([
      ['let err0; err0 = \u00aa[0];', [NON_ASCII]],
      ['let \u00aaerr1;', [NON_ASCII]],
      ['let err0; err0 = \u00badata;', [NON_ASCII]],
      ['let err0;\u00a0err0 = 1;', [NON_ASCII]],
      ['let err0; err0 = 1;\u2028err0 = 2;', [NON_ASCII]],
      ['let err0; err0 = 1;\u0000', [NON_ASCII]],
      ['let err0; err0 = 1;\u007f', [NON_ASCII]]
    ]);
    expect(verdict('let err0; err0 = "\u00e9 \u00aa";'), 'inside a string literal the characters are data').toEqual([]);
  });

  it('the sweep: computed access on any receiver, accessors, with, labels, import(), eval, globalThis, this, arguments and new globals', () => {
    refuses([
      ['let err0; err0 = isNaN(data)["x"];', [BRACKET]],
      ['let err0; err0 = (err0)["x"];', [BRACKET]],
      ['let err0; err0 = [1]["x"];', [BRACKET]],
      ['let err0; err0 = "s"["x"];', [BRACKET]],
      ['let err0; err0 = data?.["x"];', [BRACKET, MEMBER]],
      ['let err0; err0 = new RegExp("a", "u")["x"];', [BRACKET]],
      ['let err0; err0 = Object.keys(data)["x"];', [BRACKET]],
      ['let err0, i0; err0 = data1[i0]["x"];', [BRACKET]],
      ['let err0; err0 = data["x"];', [BRACKET]],
      ['let err0; err0 = err0 ["x"];', [BRACKET]],
      ['let err0; err0 = {get err1(){return 1}};', [IDENT]],
      ['let err0; err0 = {set err1(err2){}};', [IDENT]],
      ['with(data){}', [IDENT]],
      ['err1: if(err0){break err1;}', [LABEL]],
      ['let err0; err0 = 1; err1: for(;;){break err1;}', [LABEL]],
      ['let err0; if(err0){}err1: err0 = 2;', [LABEL]],
      ['err1: err0 = 2;', [LABEL]],
      ['let err0; err0 = import("x");', ['import(']],
      ['let err0; err0 = eval("1");', ['eval(']],
      ['let err0; err0 = globalThis;', [IDENT]],
      ['let err0; err0 = this;', [IDENT]],
      ['let err0; err0 = arguments;', [IDENT]],
      ['let err0; err0 = new.target;', ['new before anything other than RegExp']],
      ['let err0; err0 = Reflect;', [IDENT]],
      ['let err0; err0 = Proxy;', [IDENT]],
      ['let err0; err0 = Symbol;', [IDENT]],
      ['let err0; err0 = Number;', [IDENT]],
      ['let err0; err0 = JSON;', [IDENT]],
      ['let err0; err0 = parseInt;', [IDENT]],
      ['let err0; err0 = `x`;', ['backtick']],
      ['let err0; err0 = String.raw`x`;', ['backtick']],
      ['let err0; err0 = async()=>1;', ['an arrow function']],
      ['class valid5{}', [IDENT]],
      ['let err0; delete data.err2;', [IDENT]],
      ['let err0; err0 = void 0;', [IDENT]],
      ['let err0; err0 = 1 in data;', [IDENT]]
    ]);
  });

  it('P3: a `.` follows a `]` only when the bracket is a pinned access, not an array literal', () => {
    refuses([
      ['[data].length = 0;', [MEMBER]],
      ['[data].at(0);', [MEMBER]],
      ['[data].x.y = 1;', [MEMBER]],
      ['let err0; err0 = [data, err0].length;', [MEMBER]],
      ['let err0; err0 = [][0].x;', [MEMBER]],
      ['let err0; err0 = [[data]].x;', [MEMBER]],
      ['let err0; err0 = (data)[0].x;', [MEMBER, BRACKET]],
      ['let err0; err0 = data1[err0].x;', [MEMBER, BRACKET]]
    ]);
    for (const code of [
      'let err0; const len0 = data1.length; for(let i0=0; i0<len0; i0++){ err0 = data1[i0].kind; }',
      'let err0; err0 = schema1.oneOf[0].properties; err0 = schema1.properties.x.oneOf[1].properties.y;'
    ]) expect(verdict(code), code).toEqual([]);
  });

  it('a const, let or var with an opener left open at the end of the text is refused, and the scan ends there', () => {
    refuses([
      ['const data(', [UNCLOSED]],
      ['var data(', [UNCLOSED]],
      ['let err0 = (', [UNCLOSED]],
      ['let err0 = [1,', [UNCLOSED]],
      ['let err0 = {', [UNCLOSED]],
      ['const {', [UNCLOSED]],
      ['let (', [UNCLOSED]],
      ['let err0 = (1, [2, {3', [UNCLOSED]],
      ['let err0; let err1 = (let err2 = 1,', [UNCLOSED]]
    ]);
    for (const code of ['let err0 = (1), err1 = [2], err2 = {a: 3}; err0 = 1;', 'let err0 = 1, err1', 'let err0 = 1;\nlet err1 = 2;\n', 'let ']) {
      expect(verdict(code).filter((p) => p.includes(UNCLOSED)), code).toEqual([]);
    }
  });

  it('the declaration scan is one pass: 100,000 characters of unclosed openers take milliseconds, not seconds', () => {
    const n = 100_000;
    const inputs = [`${'let err1 = ('.repeat(400_000 / 12)}`, `${'let err1 = ('.repeat(n / 12)}`, `${'const data('.repeat(n / 11)}`, `let err0 = ${'['.repeat(n)}`, `${'let err1 = {'.repeat(n / 12)}`, `${'let err1 = 1, '.repeat(n / 14)}`, `${'let err1 = 1; '.repeat(n / 14)}`];
    for (const input of inputs) {
      const started = performance.now();
      const problems = verdict(input);
      const took = performance.now() - started;
      expect(Array.isArray(problems)).toBe(true);
      expect(took, `${input.slice(0, 24)}: ${took} ms`).toBeLessThan(500);
    }
  });

  it('a const name is never assigned, compounded or stepped: only a let or var name is a target', () => {
    refuses([
      ['const schema28 = 1; schema28 = null;', [ASSIGN]],
      ['const err0 = 1; err0++;', [ASSIGN]],
      ['const err0 = 1; --err0;', [ASSIGN]],
      ['const err0 = 1; err0 += 1;', [ASSIGN]],
      ['const err0 = 1; err0 ||= 1;', [ASSIGN]],
      ['const err0 = 1, err1 = 2; err1 = 3;', [ASSIGN]],
      ['let err0 = 1, err1 = 2; const err2 = 3; err2 = err0;', [ASSIGN]],
      ['for(const key0 of Object.keys(data)){ key0 = 1; }', [ASSIGN]],
      ['export const requestValidators = 1; requestValidators = 2;', [ASSIGN]]
    ]);
    for (const code of [
      'let err0 = 1; err0 = 2; err0++; --err0; err0 += 1;',
      'var err0 = 1; err0 = 2;',
      'let err0 = 1, err1 = 2; err1 = 3; const err2 = 3; err0 = err2;',
      'const err0 = {a: 1}, err1 = 2; let err2; err2 = err1;'
    ]) expect(verdict(code), code).toEqual([]);
  });

  it('a ( that starts a statement, or follows ), ] or }, is refused: Ajv never calls the result of an expression', () => {
    refuses([
      [`${SIG.replace('){}', '){\n  return true;\n}')}(schema28);`, [PAREN]],
      [`${SIG}(schema28);`, [PAREN]],
      ['let err0; if(err0){}(err0);', [PAREN]],
      ['let err0; if(err0){}\n(err0);', [PAREN]],
      ['let err0; err0 = isNaN(data)(1);', [PAREN]],
      ['let err0; err0 = (isNaN)(data);', [PAREN]],
      ['let err0; err0 = data1[err0](1);', [PAREN, BRACKET]],
      ['let err0; err0 = {}(1);', [PAREN]],
      ['let err0; err0 = 1;(err0);', [PAREN]],
      ['let err0; err0 = 1; {(err0);}', [PAREN]],
      ['(isNaN)(data);', [PAREN]],
      ['  \n (data);', [PAREN]]
    ]);
    for (const code of ['let err0; err0 = isNaN(data) && isFinite(data1);', 'let err0; if(err0){ err0 = (1); } for(let i0=0; i0<err0; i0++){}']) {
      expect(verdict(code).filter((p) => p.includes(PAREN)), code).toEqual([]);
    }
  });

  it('a hostile file with hundreds of thousands of problems is reported, not a RangeError from a spread', () => {
    // each problem list is appended with a loop: `out.push(...list)` throws "Maximum call stack size exceeded" beyond about 125,000 items
    for (const code of ['a['.repeat(200_000), 'a[k];'.repeat(130_000), `let err0; err0 = ${'[a]['.repeat(100_000)}`]) {
      let problems: string[] = [];
      expect(() => {
        problems = verdict(code);
      }, code.slice(0, 12)).not.toThrow();
      expect(problems.filter((p) => p.includes(BRACKET)).length, code.slice(0, 12)).toBeGreaterThanOrEqual(100_000);
    }
  });

  it('S-P2-1 (object literals): a { is a block or an object literal, an entry is key: value or a shorthand key, so no method binds a parameter', () => {
    const call = ' const err1 = err0.x(err0.x, "constr" + "uctor"); export const err2 = err1("return 6 * 7")();';
    refuses([
      [`const err0 = { ["x"](data0, i0) { return data0[i0]; } };${call}`, [STRUCTURE_ENTRY]],
      [`const err0 = { "x"(data0, i0) { return data0[i0]; } };${call}`, [STRUCTURE_KEY]],
      ['const err0 = { 1(data0, i0) { return data0[i0]; } };', [STRUCTURE_KEY]],
      ['const err0 = { if(data0, i0) { return data0[i0]; } }; const err1 = err0.if(err0.if, "constr" + "uctor"); export const err2 = err1("return 6 * 7")();', [STRUCTURE_KEY]],
      ['const err0 = { for(data0, i0) { return data0[i0]; } }; const err1 = err0.for(err0.for, "constr" + "uctor"); export const err2 = err1("return 6 * 7")();', [STRUCTURE_KEY]],
      [`const err0 = { *"x"(data0, i0) { return data0[i0]; } };${call}`, [STRUCTURE_ENTRY]],
      ['const err0 = { ["x"](data0, i0) { return data0[i0]; } }; const err1 = { "y"(props0, props1) { Object.assign(props0, props1); } }; err1.y(err0.x({}, "__pro" + "to__"), { polluted: true });', [STRUCTURE_ENTRY]],
      ['const err1 = { "y"(props0, props1) { Object.assign(props0, props1); } }; err1.y(err0.x({}, "__pro" + "to__"), { polluted: true });', [STRUCTURE_KEY]]
    ]);
  });

  it('S-P2-2a: a `$` is a name character wherever a name is scanned', () => {
    refuses([
      ['err0.$pwn = 1;', [MEMBER_ASSIGN]],
      ['err0.a$b = 2;', [MEMBER_ASSIGN]],
      ['err0.$pwn++;', [STEP]],
      ['++err0.$pwn;', [STEP]],
      ['data.$pwn = 1;', [MEMBER_ASSIGN]],
      ['data.$ = 1;', [MEMBER_ASSIGN]],
      ['let err0; err0 = Object.$x;', ['is not a built-in member Ajv writes']],
      ['let err0; err0 = Object.keys$(data);', ['is not a built-in member Ajv writes']],
      ['$const err0 = 1;', [IDENT]]
    ]);
  });

  it('S-P2-2b: RegExp is written exactly `new RegExp(`, and every RegExp token is counted against the pattern sites', () => {
    refuses([
      ['const err0 = new  RegExp("(a+)+$", "g");', ['new before anything other than RegExp', 'RegExp used other than as new RegExp(...)', 'site(s) are not new RegExp(<pattern>, "u")']],
      ['const err0 = new RegExp ("(b+)+$", "i");', ['new before anything other than RegExp', 'RegExp used other than as new RegExp(...)', 'site(s) are not new RegExp(<pattern>, "u")']],
      ['const err0 = new\nRegExp("(c+)+$", "g");', ['new before anything other than RegExp', 'site(s) are not new RegExp(<pattern>, "u")']],
      ['const err0 = new\tRegExp("(c+)+$", "g");', ['new before anything other than RegExp', 'site(s) are not new RegExp(<pattern>, "u")']],
      ['const err0 = RegExp("(d+)+$", "g");', ['RegExp used other than as new RegExp(...)', 'site(s) are not new RegExp(<pattern>, "u")']]
    ]);
    // the one form Ajv writes is exactly counted, and a RegExp inside a string literal is no token
    expect(emittedProblems('let err0; err0 = new RegExp("^a$", "u"); err0 = "RegExp new RegExp(";', new Set(['^a$']))).toEqual([]);
  });

  it('S-P3-1: a `name:` in a block, or after else, is a label; only an object key is a key', () => {
    refuses([
      ['if (err0) { err1: break err1; }', [LABEL]],
      ['let err0; if(err0){} else err2: break err2;', [LABEL]],
      ['else err2: break err2;', [LABEL]],
      ['let err0; if(err0){ arbitraryUnlistedName: err0 = 2; }', [LABEL]],
      ['{ arbitraryUnlistedName: err0 = 2; }', [IDENT, STRUCTURE_BRACE]],
      ['let err0; err0 = 1;\narbitraryUnlistedName: err0 = 2;', [LABEL]],
      ['let err0; err0 = {a: arbitraryUnlistedName};', [IDENT]]
    ]);
    // an object key is still not a free identifier, and a ternary's colon is not a label
    expect(verdict('let err0; err0 = {instancePath: 1, schemaPath: "#", params: {limit: 1}}; err0 = err0 ? 1 : 2;')).toEqual([]);
  });

  it('the sweep of every other way to make a callable or to mistake a { for a block or an object', () => {
    refuses([
      ['const err0 = class {};', [STRUCTURE_BRACE]],
      ['const err0 = class extends err1 { err2() {} };', [IDENT]],
      ['const err0 = { get err1() { return 1; } };', [STRUCTURE_KEY]],
      ['const err0 = { set err1(err2) {} };', [STRUCTURE_KEY]],
      ['const err0 = { async err1() {} };', [STRUCTURE_KEY]],
      ['const err0 = { *err1() {} };', [STRUCTURE_ENTRY]],
      ['const err0 = async function validate1(data) {};', [SIGNATURE]],
      ['function* validate1(data){}', [SIGNATURE]],
      ['const err0 = { err1: () => 1 };', ['an arrow function']],
      ['const err0 = { err1: err2 => 1 };', ['an arrow function']],
      ['const err0 = { err1: function(data0){ return data0; } };', [SIGNATURE]],
      ['let err0; err0 = 1\n{ err1: err0 = 2; }', [STRUCTURE_BRACE]],
      ['let err0; if(err0){ return\n{ err1: err0 = 2; } }', [STRUCTURE_BRACE]],
      ['let err0; if(err0){ case err0: err0 = 2; }', [LABEL]],
      ['let err0; if(err0){ default: err0 = 2; }', [LABEL]],
      ['let err0; do { err0 = 2; } while(err0);', [STRUCTURE_BRACE]],
      ['let err0; { err0 = 2; }', [STRUCTURE_BRACE]],
      ['let err0; err0 = 1; { err0 = 2; }', [STRUCTURE_BRACE]],
      ['let err0; while(err0){ err0 = 2; }', [STRUCTURE_BRACE]],
      ['let err0; switch(err0){ case err0: }', [STRUCTURE_BRACE]],
      ['try { } catch (err0) { }', [STRUCTURE_BRACE]],
      ['let err0; with(err0){ }', [STRUCTURE_BRACE]],
      ['let err0; err0 = isNaN({a: 1});', [STRUCTURE_BRACE]],
      ['let err0; err0 = {...err0};', [STRUCTURE_ENTRY]],
      ['let err0; err0 = {[err0]: 1};', [STRUCTURE_ENTRY]],
      ['let err0; err0 = {1(){}};', [STRUCTURE_KEY]],
      ['let err0; err0 = 1\nif(err0){ err0 = 2; }', [STRUCTURE_BRACE]],
      ['let err0; err0 = { a: 1', ['a bracket that is never closed']],
      ['let err0; err0 = 1 }', ['closes nothing, or the wrong bracket']]
    ]);
    for (const code of [
      'let err0; err0 = {}; err0 = {get: 1, set: 2}; err0 = err0 ? 1 : {a: 1}; err0 = err0 || {};',
      'let err0; if(err0){ err0 = 2; } else if(err0){ err0 = 3; } else { err0 = 4; } if(err0) err0 = 5; for(const key0 of Object.keys(data)){ err0 = 1; }',
      `${SIG.replace('){}', '){\n  let err0 = 1;\n  if(err0){ err0 = 2; }\n  return true;\n}')}`
    ]) expect(verdict(code), code).toEqual([]);
  });

  it('the structure scan is linear: 400,000 characters of nested objects, keys, blocks, parens and ternaries take well under a second or two', () => {
    const n = 400_000;
    const inputs = [
      `let err0; err0 = ${'{a:'.repeat(n / 3)}`,
      `let err0; err0 = {${'a:1,'.repeat(n / 4)}}`,
      `let err0; ${'if(err0){ err0 = 1; } else '.repeat(n / 28)}{ err0 = 2; }`,
      `let err0; err0 = ${'('.repeat(n)}`,
      `let err0; err0 = ${'err0 ? 1 : '.repeat(n / 10)}2`
    ];
    for (const input of inputs) {
      const started = performance.now();
      expect(Array.isArray(verdict(input))).toBe(true);
      const took = performance.now() - started;
      expect(took, `${input.slice(0, 30)}: ${took} ms`).toBeLessThan(2500);
    }
  });

  it('a matcher and the counter beside it agree: hasOwnProperty, the length function, isNaN, isFinite, Object.keys and Array.isArray are written exactly as Ajv writes them', () => {
    const fine = 'const func0 = Object.prototype.hasOwnProperty; let err0; err0 = func0.call(data, "a") && Array.isArray(data1) && Array.isArray(data) && isNaN(data) && isFinite(data1);';
    expect(verdict(fine), fine).toEqual([]);
    const refused = (code: string): void => {
      expect(verdict(code), code).not.toEqual([]);
    };
    for (const code of [
      'let err0; err0 = Object.prototype.hasOwnProperty;',
      'const  func0 = Object.prototype.hasOwnProperty;',
      'const func0 =  Object.prototype.hasOwnProperty;',
      'const func0 = Object.prototype.hasOwnProperty ;\nlet err0; err0 = func0 .call(data, "a");',
      'const func0 = Object.prototype.hasOwnProperty; let err0; err0 = func0.call (data, "a");',
      'const func0 = Object.prototype.hasOwnProperty; let err0; err0 = func0.call(data, "a" );',
      'let err0; err0 = isNaN (data);',
      'let err0; err0 = isNaN( data);',
      'let err0; err0 = isFinite(data, 1);',
      'let err0; err0 = Object.keys (data);',
      'let err0; err0 = Array.isArray(data1 );',
      'let err0; err0 = func63 (data);'
    ]) refused(code);
  });

  it('the member scan is linear: 100,000 segments take a few tens of milliseconds, not a minute', () => {
    const n = 100_000;
    const inputs = [
      `let err0; err0 = data${'.a'.repeat(n)};`,
      `data${'.a'.repeat(n)} = 1;`,
      `err0 = data${'[err0'.repeat(n / 2)}`,
      `data${'[0]'.repeat(n)} = 1;`,
      `schema1${'.oneOf[0]'.repeat(n)} = 1;`,
      `${'(data).x.y '.repeat(n / 10)}`,
      `${'a: '.repeat(n / 3)}`,
      `let err0; err0 = ${'{a:'.repeat(n / 3)}`,
      `${'{a:'.repeat(n / 3)}1${'}'.repeat(n / 3)}`,
      `let err0 = 1; ${'err0 = Object.prototype.hasOwnProperty; '.repeat(n / 40)}`,
      `let err0 = 1; ${'err0 = new RegExp("a", "u"); '.repeat(n / 30)}`,
      `x = ${'\u00aa'.repeat(n)}`
    ];
    for (const input of inputs) {
      const started = performance.now();
      expect(Array.isArray(verdict(input))).toBe(true);
      const took = performance.now() - started;
      expect(took, `${input.slice(0, 30)}: ${took} ms`).toBeLessThan(1000);
    }
  });
});
