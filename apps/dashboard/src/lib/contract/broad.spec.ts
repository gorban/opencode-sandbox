// A standing test against the drift of the lexical rules from what Ajv can emit. The scratch schema of broad-fixture.ts uses every shape of the portable subset.
// Both generators render it, the rendered files are held to every rule (emittedProblems, importProblems, identifierProblems, typesProblems), the generated
// validators agree with Ajv's interpreter on frames built from it, and the files are committed under harness/broad-fixture/ so that harness/test_generated.py
// checks the same output with the Python rules, which cannot run the generators. `run.sh write-broad-fixture` refreshes them.
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { writeGenerated } from './codegen';
import { byCodeUnit, loadContract, parseRef, type Contract } from './codegen-model';
import { declaredNames, renderTypes, typesProblems } from './codegen-types';
import { emittedProblems, exportName, identifierProblems, importProblems, reachablePatterns, renderValidators } from './codegen-validators';
import { BROAD_NAMES, checkBroad, fixtureName, renderBroad, runBroadCli, writeBroad, writeBroadSchema } from './broad-fixture';
import { SCHEMA_BASE } from './schema-index';

const FIXTURE = fileURLToPath(new URL('../../../../../docs/prds/spikes/m/ui-contract/harness/broad-fixture/', import.meta.url));
const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
const scratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'broad-'));
  dirs.push(d);
  return d;
};
const broadDir = (): string => {
  const d = scratch();
  writeBroadSchema(d);
  return d;
};
const writeBroadInto = (dir: string): string[] => writeBroad(dir);
const read = (dir: string, name: string): string => readFileSync(join(dir, name), 'utf8');

describe('the broad scratch schema', () => {
  const contract = (): Contract => loadContract(broadDir());

  it('renders in both generators, and the rendered files pass every rule', () => {
    const c = contract();
    const types = renderTypes(c);
    expect(typesProblems(types, new Set(declaredNames(c)))).toEqual([]);
    const refs = [...Object.values(c.dispatch.requests), ...Object.values(c.dispatch.responses), ...Object.values(c.dispatch.events), c.dispatch.errors];
    const derived = new Set(refs.map((r) => exportName(parseRef(r, null))));
    for (const { name, text } of renderValidators(c)) {
      const body = text.split('\n').slice(3).join('\n').replace(/^import func\d+ from "\.\.\/ucs2length";\n/m, '');
      const group = name.replace('validators-', '').replace('.ts', '') as 'requests' | 'responses' | 'events';
      const entries = {
        requests: Object.values(c.dispatch.requests),
        responses: [...Object.values(c.dispatch.responses), c.dispatch.errors],
        events: Object.values(c.dispatch.events)
      }[group];
      const bodyOnly = body.slice(0, body.indexOf(`\nexport const ${group.slice(0, -1)}Validators`));
      expect(emittedProblems(bodyOnly, reachablePatterns(c, entries.map((r) => parseRef(r, null)))), name).toEqual([]);
      expect(identifierProblems(bodyOnly, derived), name).toEqual([]);
      expect(importProblems(text), name).toEqual([]);
    }
  });

  it('exercises the shapes it claims to: inline items of each type, nested loops, a oneOf in an array, and the long unions in the types', () => {
    const c = contract();
    const code = renderValidators(c).map((f) => f.text).join('\n');
    expect(code).toMatch(/let data\d+ = data\d*\[i\d+\];/); // an inline item read from an array
    expect(code).toMatch(/for\(let i\d+=0; i\d+<len\d+; i\d+\+\+\)\{/);
    expect(code).toMatch(/const len\d+ = data\d*\.length;/);
    expect(code).toMatch(/passing\d+ = \[passing\d+, \d+\]/);
    expect(code).toMatch(/func\d+\.call\(schema\d+\.properties,/); // a property check against the schema's own property list
    expect(code).toMatch(/evaluated\d+\.props = props\d+;/);
    expect(code).toMatch(/schema\d+\.properties\.nested_wide_one_of\.items\.items\.oneOf\[\d+\]\.properties/); // a branch of a oneOf below the root, checked against its own property list
    // a oneOf nested in a oneOf branch below a property (two levels), and three levels nested at the root of a def: the branches are read at oneOf[N] in the chain
    expect(code).toMatch(/schema\d+\.properties\.nested_obj\.properties\.pick\.oneOf\[1\]\.properties\.sub\.oneOf\[\d+\]\.properties/);
    expect(code).toMatch(/schema\d+\.oneOf\[1\]\.properties\.sub\.oneOf\[1\]\.properties\.deep\.oneOf\[\d+\]\.properties/);
    const types = renderTypes(c);
    expect(types).toMatch(/Array<\n\s+\| "member_00"/); // a long enum inside Array<...>
    expect(types).toMatch(/long_union_items\??:\s*Array<\n\s+\| LeafKindNumber1/); // a long union inside Array<...>
    expect(types).toMatch(/long_inline_union\??:\n\s+\| LeafKindNumber1/); // a long union as a property
    expect(types).toMatch(/\n\s+d: \{\n\s+leaf: number;/); // objects nested at depth
    expect(types).toMatch(/opt\?: string;/); // an optional property beside a required one
    expect(types).toMatch(/Array<Array<Array<number>>>/); // nested arrays
  });

  it('is decided by the generated validators as Ajv decides it, on frames built from each shape and on their mutations', async () => {
    const schema = broadDir();
    const root = mkdtempSync(join(tmpdir(), 'broad-run-'));
    dirs.push(root);
    mkdirSync(join(root, 'generated'));
    copyFileSync(fileURLToPath(new URL('./ucs2length.ts', import.meta.url)), join(root, 'ucs2length.ts'));
    writeGenerated('validators', schema, join(root, 'generated'));
    const responses = (await import(/* @vite-ignore */ join(root, 'generated', 'validators-responses.ts'))) as { responseValidators: { [op: string]: (d: unknown) => boolean } };
    const ajv = new Ajv2020({ strict: true, allErrors: true, ownProperties: true });
    ajv.addKeyword({ keyword: 'x-oc-max-bytes', metaSchema: { type: 'integer' } });
    for (const n of BROAD_NAMES) ajv.addSchema(JSON.parse(read(schema, `${n}.schema.json`)));
    const reference = ajv.getSchema(`${SCHEMA_BASE}queries.schema.json#/$defs/res_one`)!;
    const generated = responses.responseValidators['q.one']!;
    const frame = (): { [k: string]: unknown } => ({
      ok: true,
      inline_strings: ['ab', 'abcde'], inline_ints: [0, 9], inline_bools: [true, false], inline_nulls: [null],
      inline_objects: [{ a: 'x' }, { a: 'y', b: 3 }], nested_arrays: [['a', 'b'], []], nested_three: [[[1, 2], [3]], []],
      nested_one_of: [[{ kind: 'one', v: 1 }, { kind: 'two', w: 'hi' }], []], inline_one_of: [{ kind: 'x', n: 1 }, { kind: 'y', s: 'abc' }],
      long_enum_items: ['member_00', 'member_29'], long_union_items: [{ kind: 'kind_1' }, { kind: 'kind_8', n: 3 }], long_inline_union: { kind: 'kind_4' }, wrapped: { kind: 'one', v: 3 }, mixed: { k: 'ab' }, refs: [{ kind: 'one', v: 2 }],
      long_union: { kind: 'three', flag: true }, long_enum: 'member_10', deep: { a: { b: { c: { d: { leaf: 3, opt: 'z' } } } } }, nullable_inline: { x: 'q' }, optional_array: [{}], nested_pattern_one_of: [['ab', '12'], []], nested_wide_one_of: [[{ kind: 'w1', p1: 'ab' }, { kind: 'w2', p9: 'zz' }], []],
      nested_obj: { pick: { kind: 'b', sub: { kind: 'c1', p1: 'ab' } } }, deep_three: { kind: 'b', sub: { kind: 'd', deep: { kind: 'e2', p1: 'ab' } } }
    });
    expect(reference(frame())).toBe(true);
    expect(generated(frame())).toBe(true);
    // mutations of each property: removed, null, a wrong type, an extra key, a bound broken, a deeper leaf broken
    const wrong: unknown[] = [null, 5, 'x', [], {}, true, -1, 100, 'a'.repeat(9), '\u{1F600}'.repeat(7)];
    let checked = 0;
    let rejected = 0;
    for (const key of Object.keys(frame())) {
      const variants: { [k: string]: unknown }[] = [];
      const removed = frame();
      delete removed[key];
      variants.push(removed, { ...frame(), zz_extra: 1 });
      for (const w of wrong) variants.push({ ...frame(), [key]: w });
      for (const v of variants) {
        const a = reference(v);
        expect(generated(v), `${key}: ${JSON.stringify(v).slice(0, 80)}`).toBe(a);
        checked += 1;
        if (!a) rejected += 1;
      }
    }
    for (const v of [
      { ...frame(), deep: { a: { b: { c: { d: {} } } } } }, { ...frame(), deep: { a: { b: { c: { d: { leaf: 1, x: 1 } } } } } }, { ...frame(), nested_arrays: [['a', 'abcd']] },
      { ...frame(), nested_three: [[[1, 2, 3]]] }, { ...frame(), nested_one_of: [[{ kind: 'one' }]] }, { ...frame(), nested_one_of: [[{ kind: 'zzz', v: 1 }]] },
      { ...frame(), inline_one_of: [{ kind: 'x', s: 'a' }] }, { ...frame(), long_enum_items: ['member_30'] }, { ...frame(), long_union_items: [7.5] }, { ...frame(), inline_strings: ['abcdef'] },
      { ...frame(), inline_objects: [{ b: 1 }] }, { ...frame(), inline_ints: [10] }, { ...frame(), refs: [{ kind: 'three', flag: 1 }] }, { ...frame(), nested_pattern_one_of: [['ab1']] }, { ...frame(), nested_pattern_one_of: [['abcdef']] }, { ...frame(), nested_pattern_one_of: [[5]] }, { ...frame(), nested_pattern_one_of: [['AB']] }, { ...frame(), nested_wide_one_of: [[{ kind: 'w1', zz: 'a' }]] }, { ...frame(), nested_wide_one_of: [[{ kind: 'w2', p3: 'ABC' }]] }, { ...frame(), nested_wide_one_of: [[{ kind: 'w3' }]] }, { ...frame(), nested_wide_one_of: [[{ kind: 'w1', p4: 'abcdef' }]] },
      { ...frame(), nested_obj: { pick: { kind: 'a1', p1: 'x' } } }, { ...frame(), nested_obj: { pick: { kind: 'a1', p1: 'X' } } }, { ...frame(), nested_obj: { pick: { kind: 'b', sub: { kind: 'c2', p9: 'abcdef' } } } },
      { ...frame(), nested_obj: { pick: { kind: 'b', sub: { kind: 'c1', zz: 'a' } } } }, { ...frame(), nested_obj: { pick: { kind: 'b', sub: { kind: 'c3' } } } }, { ...frame(), nested_obj: { pick: {} } },
      { ...frame(), deep_three: { kind: 'a1', p1: 'x' } }, { ...frame(), deep_three: { kind: 'b', sub: { kind: 'c1', p9: 'ab' } } }, { ...frame(), deep_three: { kind: 'b', sub: { kind: 'c1', p9: 'ABC' } } },
      { ...frame(), deep_three: { kind: 'b', sub: { kind: 'd', deep: { kind: 'e1', zz: 'a' } } } }, { ...frame(), deep_three: { kind: 'b', sub: { kind: 'd', deep: { kind: 'e2', p2: 'ABC' } } } },
      { ...frame(), deep_three: { kind: 'b', sub: { kind: 'd', deep: { kind: 'e3' } } } }, { ...frame(), deep_three: { kind: 'b', sub: { kind: 'd' } } }, { ...frame(), deep_three: { kind: 'b', sub: { kind: 'z' } } }
    ]) {
      expect(generated(v), JSON.stringify(v).slice(0, 80)).toBe(reference(v));
      checked += 1;
      if (!reference(v)) rejected += 1;
    }
    expect(checked).toBeGreaterThan(200);
    expect(rejected).toBeGreaterThan(100);
  });

  it('is what harness/broad-fixture/ holds: the schema and the files both writers give, which test_generated.py checks with the Python rules', () => {
    // the fixture is the rendered files, byte for byte, and nothing else; a generated .ts file is stored with .txt added
    expect(checkBroad(FIXTURE), 'the fixture is stale: run run.sh write-broad-fixture (see README)').toEqual([]);
    const now = renderBroad();
    expect(Object.keys(now).filter((path) => path.startsWith('generated/')).sort(byCodeUnit)).toEqual([
      'generated/manifest.json', 'generated/types.ts.txt', 'generated/validators-events.ts.txt', 'generated/validators-requests.ts.txt', 'generated/validators-responses.ts.txt'
    ]);
    expect(Object.keys(now).filter((path) => path.startsWith('schema/')).sort(byCodeUnit)).toHaveLength(9);
  });

  it('reads and writes the fixture directory as a closed set of plain files, and the CLI says so', () => {
    const dir = scratch();
    expect(checkBroad(join(dir, 'absent'))).toEqual(expect.arrayContaining(['generated/: missing or unreadable', 'schema/: missing or unreadable']));
    const lines: string[] = [];
    const run = (argv: string[]): number => runBroadCli(argv, dir, (line) => lines.push(line));
    expect(run([])).toBe(0);
    expect(lines).toHaveLength(14);
    expect(lines[0]).toBe('wrote schema/DIGEST');
    expect(fixtureName('types.ts')).toBe('types.ts.txt');
    expect(fixtureName('manifest.json')).toBe('manifest.json');
    expect(checkBroad(dir)).toEqual([]);
    expect(run(['--check'])).toBe(0);
    expect(lines.at(-1)).toBe('broad-fixture ok');
    // drift: a stale file, a missing file, a name nothing writes, and a link or a directory where a file belongs
    writeFileSync(join(dir, 'generated', 'types.ts.txt'), 'stale\n');
    rmSync(join(dir, 'schema', 'DIGEST'));
    writeFileSync(join(dir, 'generated', 'hand.ts'), 'export {};\n');
    mkdirSync(join(dir, 'schema', 'sub'));
    expect(checkBroad(dir)).toEqual([
      'generated/hand.ts: not written by the generators (broad-fixture/ holds only generator output)', 'generated/types.ts.txt: stale (run.sh write-broad-fixture)', 'schema/DIGEST: missing',
      'schema/sub: not a regular file'
    ]);
    lines.length = 0;
    expect(run(['--check'])).toBe(1);
    expect(lines).toHaveLength(4);
    rmSync(join(dir, 'schema', 'sub'), { recursive: true });
    // a write refuses to go through a link or a directory at a target
    rmSync(join(dir, 'generated', 'manifest.json'));
    symlinkSync(join(dir, 'schema', 'index.json'), join(dir, 'generated', 'manifest.json'));
    lines.length = 0;
    expect(run([])).toBe(1);
    expect(lines).toEqual(['generated/manifest.json: not a real directory or a regular file (a link, or something else)']);
    rmSync(join(dir, 'generated', 'manifest.json'));
    rmSync(join(dir, 'schema'), { recursive: true });
    writeFileSync(join(dir, 'schema'), 'a file where a directory belongs');
    lines.length = 0;
    expect(run([])).toBe(1);
    expect(lines[0]).toMatch(/^schema: not a real directory or a regular file/);
    for (const argv of [['--bogus'], ['--check', '--check'], ['write']]) {
      lines.length = 0;
      expect(run(argv), argv.join(' ')).toBe(2);
      expect(lines).toEqual(['usage: broad-fixture [--check]']);
    }
  });

  it('neither reads nor writes through a link at the fixture directory or at schema/ or generated/', () => {
    const base = scratch();
    const real = join(base, 'real');
    const outside = join(base, 'outside');
    mkdirSync(outside);
    expect(writeBroadInto(real)).toHaveLength(14);
    expect(checkBroad(real)).toEqual([]);
    const sentinel = (): string[] => readdirSync(outside);
    // the fixture directory itself is a link to a real fixture: nothing is written through it, and it is not read as a fixture
    const linked = join(base, 'linked');
    symlinkSync(real, linked);
    const before = readFileSync(join(real, 'generated', 'types.ts.txt'), 'utf8');
    writeFileSync(join(real, 'generated', 'types.ts.txt'), 'stale\n');
    expect(() => writeBroadInto(linked)).toThrow(/linked: not a real directory or a regular file/);
    expect(readFileSync(join(real, 'generated', 'types.ts.txt'), 'utf8')).toBe('stale\n');
    expect(checkBroad(linked)).toEqual(['the fixture directory is not a real directory (a link or a file)']);
    writeFileSync(join(real, 'generated', 'types.ts.txt'), before);
    // schema/ and generated/ are links to a directory elsewhere: nothing is written into it, and nothing is read from it
    for (const part of ['schema', 'generated']) {
      const dir = join(base, `part-${part}`);
      expect(writeBroadInto(dir)).toHaveLength(14);
      rmSync(join(dir, part), { recursive: true });
      symlinkSync(outside, join(dir, part));
      expect(() => writeBroadInto(dir), part).toThrow(new RegExp(`^${part}: not a real directory or a regular file`));
      expect(sentinel(), part).toEqual([]);
      expect(checkBroad(dir)).toContain(`${part}/: not a real directory (a link or a file)`);
    }
  });

  it('runs against the committed fixture by default, and sets the exit code', async () => {
    const argv = process.argv;
    const out: string[] = [];
    vi.spyOn(process.stdout, 'write').mockImplementation(((s: string) => (out.push(s), true)) as never);
    try {
      process.argv = ['node', 'broad-fixture.cli.ts', '--check'];
      vi.resetModules();
      await import('./broad-fixture.cli');
      expect(out).toEqual(['broad-fixture ok\n']);
      expect(process.exitCode).toBe(0);
    } finally {
      process.argv = argv;
      process.exitCode = 0;
    }
  });
});
