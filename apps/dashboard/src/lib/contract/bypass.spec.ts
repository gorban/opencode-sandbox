// Regression tests for the ways past the lexical check of generated validators that an external review found, and the sweep that followed them. Each payload is
// held to the whole verdict of both checks (emittedProblems and identifierProblems), the one a hand edit of a generated file has to get past, and must be refused for the
// stated reason. harness/test_generated.py holds the Python mirror to the same payloads.
import { describe, expect, it } from 'vitest';
import { emittedProblems, identifierProblems } from './codegen-validators';

const verdict = (code: string): string[] => [...emittedProblems(code, new Set()), ...identifierProblems(code, new Set())];

const MEMBER = 'a "." that is not a member access';
const BRACKET = 'a bracket access that is not one Ajv writes';
const ASSIGN = 'which the module does not declare with let, const or var';
const MEMBER_ASSIGN = 'an assignment to a member of';
const STEP = 'an increment or decrement of a member';
const GLOBAL_CALL = 'isNaN or isFinite used other than as';
const NON_ASCII = 'a character outside printable ASCII';
const SIGNATURE = 'a function that does not have the one signature Ajv writes';
const LABEL = 'a label (';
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
      ['let err0; err0 = 1;}err1: err0 = 2;', [LABEL]],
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
    const inputs = [`${'let err1 = ('.repeat(n / 12)}`, `${'const data('.repeat(n / 11)}`, `let err0 = ${'['.repeat(n)}`, `${'let err1 = {'.repeat(n / 12)}`, `${'let err1 = 1, '.repeat(n / 14)}`, `${'let err1 = 1; '.repeat(n / 14)}`];
    for (const input of inputs) {
      const started = performance.now();
      const problems = verdict(input);
      const took = performance.now() - started;
      expect(Array.isArray(problems)).toBe(true);
      expect(took, `${input.slice(0, 24)}: ${took} ms`).toBeLessThan(500);
    }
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
