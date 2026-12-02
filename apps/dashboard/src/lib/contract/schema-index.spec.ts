// schema-index.ts: index.json `files` and DIGEST (WALKTHROUGH 2.1). Every case works on byte arrays or a scratch directory, and
// only the last block reads the real schema/ directory, read-only: it must be canonical (what `run.sh write-schema-index --check`
// reports), so drift of any kind fails the normal test run and not only that command.
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ALLOWED_FILES, SCHEMA_BASE, checkIndex, comparePathBytes, computeDigest, computeEntries, drift, idOf, readSchemaDir, rebuild, renderDigest,
  renderIndex, runCli, sha256Hex, validateFiles, writeIndex, type SchemaFile
} from './schema-index';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const f = (path: string, text: string): SchemaFile => ({ path, bytes: enc(text) });
const sha = (s: string): string => createHash('sha256').update(s).digest('hex');
const dirs: string[] = [];
function scratch(files: Record<string, string> = {}): string {
  const d = mkdtempSync(join(tmpdir(), 'schema-index-'));
  dirs.push(d);
  for (const [k, v] of Object.entries(files)) writeFileSync(join(d, k), v);
  return d;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  vi.restoreAllMocks();
});

const INDEX = '{\n  "contract": "oc.dashboard@1",\n  "files": []\n}\n';
const R = (name: string, from: string, to: string) => ({ name, from, to });
const POLICY_OBJECT = {
  description: 'd', version: 1, replacement: 'U+FFFD', sanitise: [R('c0', 'U+0000', 'U+001F')], reject: [R('nul', 'U+0000', 'U+0000')],
  line_modes: { multi_line: { keep: ['U+000A'], crlf_to_lf: true }, single_line: { keep: [], crlf_to_lf: false } },
  joiners: [R('zwj', 'U+200D', 'U+200D')], blank: [R('space', 'U+0020', 'U+0020')]
};
const POLICY = `${JSON.stringify(POLICY_OBJECT, null, 2)}\n`;
const schemaText = (name: string): string => `{\n  "$id": "${SCHEMA_BASE}${name}"\n}\n`;
const A = schemaText('common.schema.json');
/** All eight files the writer needs (DIGEST is the ninth, which the writer creates). */
const set = (): Record<string, string> => {
  const out: Record<string, string> = { 'index.json': INDEX, 'unicode-policy.json': POLICY };
  for (const n of ALLOWED_FILES) if (n.endsWith('.schema.json')) out[n] = schemaText(n);
  return out;
};
const setFiles = (): SchemaFile[] => Object.entries(set()).map(([k, v]) => f(k, v));

describe('hashing and ordering', () => {
  it('hashes raw bytes as lower-case hex', () => {
    expect(sha256Hex(enc('abc'))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256Hex(new Uint8Array(0))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex(enc('\r\n'))).not.toBe(sha256Hex(enc('\n')));
  });
  it('orders paths by UTF-8 bytes, not UTF-16 code units', () => {
    expect(comparePathBytes('a', 'b')).toBeLessThan(0);
    expect(comparePathBytes('b', 'a')).toBeGreaterThan(0);
    expect(comparePathBytes('a', 'a')).toBe(0);
    expect(comparePathBytes('A', 'a')).toBeLessThan(0);
    expect(comparePathBytes('a', 'ab')).toBeLessThan(0);
    // U+1F600 is the pair D83D DE00 in UTF-16 (before U+FFFD) but F0 9F 98 80 in UTF-8 (after EF BF BD).
    expect('\u{1F600}' < '\ufffd').toBe(true);
    expect(comparePathBytes('\u{1F600}', '\ufffd')).toBeGreaterThan(0);
  });
});

describe('idOf (strict parsing profile)', () => {
  it('returns the $id, or null for a data file or a non-string $id', () => {
    expect(idOf(f('a.json', '{"$id":"https://x.invalid/a"}'))).toBe('https://x.invalid/a');
    expect(idOf(f('p.json', '{"sanitise":[]}'))).toBeNull();
    expect(idOf(f('p.json', '{"$id":5}'))).toBeNull();
  });
  it('refuses what the profile refuses: syntax, duplicate keys, floats, a non-object, invalid UTF-8, a BOM, depth', () => {
    expect(() => idOf(f('p.json', '{'))).toThrow('p.json: refused by the strict parsing profile (parse.syntax)');
    expect(() => idOf(f('p.json', '{"a":1,"a":2}'))).toThrow('(parse.duplicate_key)');
    expect(() => idOf(f('p.json', '{"a":1.0}'))).toThrow('(parse.number)');
    expect(() => idOf(f('p.json', '[1]'))).toThrow('p.json: refused');
    expect(() => idOf(f('p.json', 'null'))).toThrow('p.json: refused');
    expect(() => idOf({ path: 'p.json', bytes: new Uint8Array([0x7b, 0xff, 0x7d]) })).toThrow('(parse.encoding)');
    expect(() => idOf({ path: 'p.json', bytes: new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]) })).toThrow('(parse.encoding)');
    expect(() => idOf(f('p.json', `${'{"a":'.repeat(17)}1${'}'.repeat(17)}`))).toThrow('(parse.depth)');
    expect(() => idOf(f('p.json', ''))).toThrow('(parse.size)');
  });
});

describe('computeEntries and computeDigest', () => {
  const files = [f('z.json', '{}'), f('index.json', INDEX), f('DIGEST', 'x\n'), f('a.json', '{"$id":"https://x.invalid/a"}'), f('B.json', '{}')];
  it('lists every file except index.json and DIGEST, sorted by path bytes', () => {
    const e = computeEntries(files);
    expect(e.map((x) => x.path)).toEqual(['B.json', 'a.json', 'z.json']);
    expect(e[1]).toEqual({ path: 'a.json', id: 'https://x.invalid/a', sha256: sha('{"$id":"https://x.invalid/a"}') });
    expect(e[0]!.id).toBeNull();
  });
  it('hashes <path> TAB <sha256> LF lines over every file except DIGEST, index.json included', () => {
    const want = createHash('sha256')
      .update(`B.json\t${sha('{}')}\na.json\t${sha('{"$id":"https://x.invalid/a"}')}\nindex.json\t${sha(INDEX)}\nz.json\t${sha('{}')}\n`)
      .digest('hex');
    expect(computeDigest(files)).toBe(want);
    expect(computeDigest([...files].reverse())).toBe(want);
    expect(computeDigest(files.filter((x) => x.path !== 'DIGEST'))).toBe(want);
    expect(computeDigest([...files, f('c.json', '{}')])).not.toBe(want);
    expect(computeDigest(files.map((x) => (x.path === 'z.json' ? f('z.json', '{} ') : x)))).not.toBe(want);
    expect(computeDigest(files.map((x) => (x.path === 'z.json' ? f('y.json', '{}') : x)))).not.toBe(want);
  });
  it('renders index.json with 2-space indent, LF and a final newline, and DIGEST as one line', () => {
    const e = computeEntries([f('a.json', '{"$id":"i"}')]);
    const text = new TextDecoder().decode(renderIndex({ contract: 'c', files: [{ stale: true }] }, e));
    expect(text).toBe(`{\n  "contract": "c",\n  "files": [\n    {\n      "path": "a.json",\n      "id": "i",\n      "sha256": "${sha('{"$id":"i"}')}"\n    }\n  ]\n}\n`);
    expect(new TextDecoder().decode(renderDigest('ab'))).toBe('ab\n');
  });
});

describe('validateFiles (a canonical directory)', () => {
  const without = (p: string): SchemaFile[] => setFiles().filter((x) => x.path !== p);
  const swap = (p: string, text: string): SchemaFile[] => [...without(p), f(p, text)];
  it('accepts the 2.1 names with the $id form', () => {
    expect(validateFiles(setFiles())).toEqual([]);
    expect(validateFiles([...setFiles(), f('DIGEST', 'x\n')])).toEqual([]);
    expect(ALLOWED_FILES).toHaveLength(9);
    expect([...ALLOWED_FILES]).toEqual([...ALLOWED_FILES].sort((a, b) => comparePathBytes(a, b)));
  });
  it('requires every file of the layout (DIGEST is created by the writer)', () => {
    for (const n of ALLOWED_FILES.filter((x) => x !== 'DIGEST')) expect(validateFiles(without(n)), n).toEqual([`${n}: missing`]);
    expect(validateFiles([])).toHaveLength(8);
  });
  it('refuses a file the layout does not name, a hidden file and a name with control characters', () => {
    expect(validateFiles([...setFiles(), f('notes.json', '{}')])).toEqual(['"notes.json": not a file the layout allows']);
    expect(validateFiles([...setFiles(), f('.hidden.json', '{}')])).toEqual(['".hidden.json": not a file the layout allows']);
    expect(validateFiles([...setFiles(), f('x\nunicode-policy.json\tffff', '{}')])).toEqual(['"x\\nunicode-policy.json\\tffff": control character in the file name']);
    expect(validateFiles([...setFiles(), f('a\tb', '{}')])).toHaveLength(1);
    expect(validateFiles([...setFiles(), f('a\u007f', '{}')])).toHaveLength(1);
  });
  it('refuses CR bytes and a byte order mark in any file', () => {
    expect(validateFiles(swap('common.schema.json', A.replace('\n', '\r\n')))).toEqual(['common.schema.json: contains a CR byte (LF line endings only)']);
    expect(validateFiles([...setFiles(), f('DIGEST', 'x\r\n')])).toEqual(['DIGEST: contains a CR byte (LF line endings only)']);
    const bom = (p: string): SchemaFile => ({ path: p, bytes: new Uint8Array([0xef, 0xbb, 0xbf, ...enc(set()[p]!)]) });
    expect(validateFiles([...without('index.json'), bom('index.json')])).toEqual(['index.json: starts with a byte order mark', 'index.json: refused by the strict parsing profile (parse.encoding)']);
    const two = { path: 'index.json', bytes: new Uint8Array([0xef, 0xbb, 0x7b]) };
    expect(validateFiles([...without('index.json'), two])).toEqual(['index.json: refused by the strict parsing profile (parse.encoding)']);
  });
  it('refuses a file the strict profile refuses: duplicate keys, floats, invalid UTF-8, a non-object', () => {
    expect(validateFiles(swap('index.json', '{"a":1,"a":2}'))).toEqual(['index.json: refused by the strict parsing profile (parse.duplicate_key)']);
    expect(validateFiles(swap('queries.schema.json', `{"$id":"${SCHEMA_BASE}queries.schema.json","maxItems":16.0}`))).toEqual(['queries.schema.json: refused by the strict parsing profile (parse.number)']);
    expect(validateFiles([...without('events.schema.json'), { path: 'events.schema.json', bytes: new Uint8Array([0x7b, 0xc3, 0x28, 0x7d]) }])).toEqual(['events.schema.json: refused by the strict parsing profile (parse.encoding)']);
    expect(validateFiles(swap('unicode-policy.json', '[]'))).toEqual(['unicode-policy.json: refused by the strict parsing profile (parse.syntax)']);
    expect(validateFiles(swap('common.schema.json', '{'))).toEqual(['common.schema.json: refused by the strict parsing profile (parse.syntax)']);
  });
  it('requires $id to be the 2.1 scheme for the file name', () => {
    const bad = (name: string, text: string) => validateFiles(swap(name, text));
    expect(bad('events.schema.json', '{"$schema":"x"}')).toEqual([`events.schema.json: $id is missing, want ${SCHEMA_BASE}events.schema.json`]);
    expect(bad('events.schema.json', '{"$id":"https://attacker.example/events.schema.json"}')[0]).toContain('attacker.example');
    expect(bad('events.schema.json', `{"$id":"${SCHEMA_BASE}queries.schema.json"}`)[0]).toContain(`want ${SCHEMA_BASE}events.schema.json`);
    expect(bad('events.schema.json', '{"$id":5}')[0]).toContain('$id is missing');
  });
  it('requires unicode-policy.json to be a data file: no $id and no $schema', () => {
    const bad = (text: string) => validateFiles(swap('unicode-policy.json', text));
    expect(bad(`{"$id":"${SCHEMA_BASE}unicode-policy.json"}`)[0]).toBe('unicode-policy.json: a data file has no $id or $schema');
    expect(bad('{"$schema":"https://json-schema.org/draft/2020-12/schema"}')[0]).toBe('unicode-policy.json: a data file has no $id or $schema');
    expect(bad(JSON.stringify({ ...POLICY_OBJECT, $id: 'x' }))).toEqual(['unicode-policy.json: a data file has no $id or $schema', expect.stringContaining('exactly the keys')]);
    expect(bad(POLICY)).toEqual([]);
  });
  it('compiles unicode-policy.json with compilePolicy: keys, emptied or overlapping ranges, and line modes (P3-R5-1)', () => {
    const bad = (o: object) => validateFiles(swap('unicode-policy.json', JSON.stringify(o)));
    const keyMsg = 'unicode-policy.json: the policy must have exactly the keys';
    expect(bad(POLICY_OBJECT)).toEqual([]);
    expect(bad({ sanitise: [] })[0]).toContain(keyMsg);
    expect(bad({})[0]).toContain(keyMsg);
    expect(bad({ ...POLICY_OBJECT, extra: 1 })[0]).toContain(keyMsg);
    for (const k of Object.keys(POLICY_OBJECT)) {
      const { [k]: _omit, ...rest } = POLICY_OBJECT as Record<string, unknown>;
      expect(bad(rest)[0], k).toContain(keyMsg);
    }
    for (const k of ['sanitise', 'reject', 'joiners', 'blank'])
      expect(bad({ ...POLICY_OBJECT, [k]: [] }), `emptied ${k}`).toEqual([`unicode-policy.json: ${k} must be a non-empty array`]);
    expect(bad({ ...POLICY_OBJECT, sanitise: [R('a', 'U+0000', 'U+0010'), R('b', 'U+0008', 'U+001F')] })[0]).toContain('ascending, no overlap');
    expect(bad({ ...POLICY_OBJECT, sanitise: [R('c0', 'U+0000', 'U+FFFD')] })[0]).toContain('replacement is in the sanitise set');
    expect(bad({ ...POLICY_OBJECT, version: 2 })[0]).toContain('version must be 1');
    expect(bad({ ...POLICY_OBJECT, replacement: 'U+fffd' })[0]).toContain('upper-case hex');
    expect(bad({ ...POLICY_OBJECT, joiners: [R('j', 'U+0010', 'U+0010')] })[0]).toContain('overlaps the sanitise set');
    expect(bad({ ...POLICY_OBJECT, line_modes: { ...POLICY_OBJECT.line_modes, multi_line: { keep: [], crlf_to_lf: true } } })[0]).toContain('does not keep LF');
    expect(bad({ ...POLICY_OBJECT, line_modes: 5 })[0]).toContain('line_modes must be an object');
  });
  it('makes rebuild and drift refuse such a directory', () => {
    const bad = [...setFiles(), f('notes.json', '{}')];
    expect(() => rebuild(bad)).toThrow('not a file the layout allows');
    expect(drift(bad)).toEqual(['"notes.json": not a file the layout allows']);
    expect(() => rebuild(without('index.json'))).toThrow('index.json: missing');
  });
});

describe('rebuild', () => {
  it('recomputes files and the digest from the existing index', () => {
    const files = setFiles();
    const r = rebuild(files);
    expect(r.entries.map((e) => e.path)).toEqual(['commands.schema.json', 'common.schema.json', 'envelope.schema.json', 'events.schema.json', 'queries.schema.json', 'surface.schema.json', 'unicode-policy.json']);
    expect(r.entries[6]!.id).toBeNull();
    const idx = JSON.parse(new TextDecoder().decode(r.index));
    expect(idx.contract).toBe('oc.dashboard@1');
    expect(idx.files).toHaveLength(7);
    expect(r.digest).toBe(computeDigest([...files.filter((x) => x.path !== 'index.json'), { path: 'index.json', bytes: r.index }]));
  });
});

describe('drift', () => {
  const clean = (): SchemaFile[] => {
    const base = setFiles();
    const r = rebuild(base);
    return [...base.filter((x) => x.path !== 'index.json'), { path: 'index.json', bytes: r.index }, { path: 'DIGEST', bytes: renderDigest(r.digest) }];
  };
  const replace = (files: SchemaFile[], path: string, text: string): SchemaFile[] => files.map((x) => (x.path === path ? f(path, text) : x));
  const text = (files: SchemaFile[], path: string): string => new TextDecoder().decode(files.find((x) => x.path === path)!.bytes);
  const withIndex = (c: SchemaFile[], edit: (idx: { files: unknown }) => void): SchemaFile[] => {
    const idx = JSON.parse(text(c, 'index.json'));
    edit(idx);
    return replace(c, 'index.json', `${JSON.stringify(idx, null, 2)}\n`);
  };

  it('is empty for a consistent directory', () => {
    expect(drift(clean())).toEqual([]);
  });
  it('reports a changed file (stale entry and DIGEST)', () => {
    const d = drift(replace(clean(), 'common.schema.json', `${A.trimEnd()}\n\n`));
    expect(d.some((l) => l.startsWith('index.json files: stale entry for common.schema.json'))).toBe(true);
    expect(d.some((l) => l.startsWith('DIGEST: recorded value differs'))).toBe(true);
  });
  it('reports a changed $id as a non-canonical directory, not as drift', () => {
    const d = drift(replace(clean(), 'common.schema.json', A.replace('/common.schema', '/b.schema')));
    expect(d).toEqual([expect.stringContaining('common.schema.json: $id is "https://oc-sandbox.invalid/contract/oc.dashboard/1/b.schema.json", want')]);
  });
  it('reports a file missing from the list and one listed but absent', () => {
    const d = drift(withIndex(clean(), (idx) => {
      idx.files = (idx.files as { path: string }[]).filter((e) => e.path !== 'common.schema.json');
      (idx.files as unknown[]).push({ path: 'gone.json', id: null, sha256: sha('x') });
    }));
    expect(d).toContain(`index.json files: missing common.schema.json (${SCHEMA_BASE}common.schema.json, ${sha(A)})`);
    expect(d).toContain('index.json files: gone.json is listed but not in the directory');
  });
  it('describes a data file without a $id', () => {
    const d = drift(withIndex(clean(), (idx) => { idx.files = (idx.files as { path: string }[]).filter((e) => e.path !== 'unicode-policy.json'); }));
    expect(d).toContain(`index.json files: missing unicode-policy.json (no $id, ${sha(POLICY)})`);
  });
  it('reports a files value that is not an array and rows without a path', () => {
    expect(drift(withIndex(clean(), (idx) => { idx.files = 5; }))).toContain('index.json files: not an array');
    const junk = drift(withIndex(clean(), (idx) => { idx.files = [1, null, {}, { path: 5 }]; }));
    expect(junk.filter((l) => l.startsWith('index.json files: missing'))).toHaveLength(7);
  });
  it('reports index.json bytes that are not the canonical rendering', () => {
    const c = clean();
    const d = drift(replace(c, 'index.json', JSON.stringify(JSON.parse(text(c, 'index.json')))));
    expect(d).toContain('index.json bytes differ from the canonical rendering (order, indentation or a non-files change)');
  });
  it('reports a missing or wrong DIGEST', () => {
    const c = clean();
    expect(drift(c.filter((x) => x.path !== 'DIGEST'))).toEqual(['DIGEST: missing']);
    expect(drift(replace(c, 'DIGEST', `${'0'.repeat(64)}\n`))).toEqual([expect.stringMatching(/^DIGEST: recorded value differs from [0-9a-f]{64}$/)]);
    expect(drift(replace(c, 'DIGEST', text(c, 'DIGEST').trim()))).toHaveLength(1);
  });
});

describe('directory I/O', () => {
  it('reads regular files sorted by path bytes and refuses anything else', () => {
    const d = scratch({ 'b.json': '{}', 'a.json': '{}' });
    expect(readSchemaDir(d).map((x) => x.path)).toEqual(['a.json', 'b.json']);
    mkdirSync(join(d, 'sub'));
    expect(() => readSchemaDir(d)).toThrow('sub: not a regular file');
    const e = scratch({ 'a.json': '{}' });
    symlinkSync(join(e, 'a.json'), join(e, 'link.json'));
    expect(() => readSchemaDir(e)).toThrow('link.json: not a regular file');
  });
  it('writes index.json and DIGEST, then checks clean, byte for byte', () => {
    const d = scratch(set());
    const digest = writeIndex(d);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    expect(readFileSync(join(d, 'DIGEST'), 'utf8')).toBe(`${digest}\n`);
    expect(checkIndex(d)).toEqual([]);
    expect(writeIndex(d)).toBe(digest);
    expect(computeDigest(readSchemaDir(d))).toBe(digest);
    writeFileSync(join(d, 'common.schema.json'), `${A}\n`);
    expect(checkIndex(d).length).toBeGreaterThan(0);
    expect(writeIndex(d)).not.toBe(digest);
    expect(checkIndex(d)).toEqual([]);
  });
  it('reports an unreadable directory, a missing file or a stray file as lines, and refuses to write', () => {
    expect(checkIndex(join(scratch(), 'missing'))[0]).toMatch(/ENOENT/);
    const noIndex = set();
    delete noIndex['index.json'];
    expect(checkIndex(scratch(noIndex))).toEqual(['index.json: missing']);
    expect(() => writeIndex(scratch(noIndex))).toThrow('index.json: missing');
    expect(checkIndex(scratch({ ...set(), 'a.json': '{}' }))).toEqual(['"a.json": not a file the layout allows']);
    expect(() => writeIndex(scratch({ ...set(), 'a.json': '{}' }))).toThrow('not a file the layout allows');
    expect(checkIndex(scratch({ 'common.schema.json': A }))[0]).toBe('commands.schema.json: missing');
  });
});

describe('runCli', () => {
  const run = (argv: string[], dir: string): { code: number; out: string[] } => {
    const out: string[] = [];
    return { code: runCli(argv, dir, (l) => out.push(l)), out };
  };
  it('writes by default and checks with --check', () => {
    const d = scratch(set());
    const w = run([], d);
    expect(w.code).toBe(0);
    expect(w.out[0]).toMatch(/^wrote index.json and DIGEST [0-9a-f]{64}$/);
    expect(run(['--check'], d)).toEqual({ code: 0, out: ['schema index ok'] });
    writeFileSync(join(d, 'common.schema.json'), '{"$id":"x"}');
    const c = run(['--check'], d);
    expect(c.code).toBe(1);
    expect(c.out.length).toBeGreaterThan(0);
  });
  it('takes --dir and rejects a bad argument or a --dir without a value', () => {
    const d = scratch(set());
    expect(run(['--dir', d], '/nonexistent').code).toBe(0);
    expect(run(['--check', '--dir', d], '/nonexistent').code).toBe(0);
    expect(run(['--bogus'], d)).toEqual({ code: 2, out: ['usage: schema-index [--check] [--dir <schema directory>]'] });
    expect(run(['--dir'], d).code).toBe(2);
  });
  it('fails a write whose directory is not complete', () => {
    expect(run([], scratch({ 'common.schema.json': A }))).toEqual({ code: 1, out: ['commands.schema.json: missing'] });
  });
});

describe('cli entry', () => {
  it('runs against --dir and sets the exit code', async () => {
    const d = scratch(set());
    const argv = process.argv;
    const out: string[] = [];
    vi.spyOn(process.stdout, 'write').mockImplementation(((s: string) => (out.push(s), true)) as never);
    try {
      process.argv = ['node', 'schema-index.cli.ts', '--dir', d];
      vi.resetModules();
      await import('./schema-index.cli');
      expect(process.exitCode).toBe(0);
      expect(out[0]).toMatch(/^wrote index.json and DIGEST /);
      process.argv = ['node', 'schema-index.cli.ts', '--check', '--dir', d];
      vi.resetModules();
      await import('./schema-index.cli');
      expect(out[1]).toBe('schema index ok\n');
    } finally {
      process.argv = argv;
      process.exitCode = 0;
    }
  });
});

describe('the committed schema directory', () => {
  const REAL_SCHEMA_DIR = fileURLToPath(new URL('./schema/', import.meta.url));
  /** A scratch copy of the real schema/ directory. */
  const copyOfReal = (): string => {
    const d = scratch();
    for (const name of readdirSync(REAL_SCHEMA_DIR)) copyFileSync(join(REAL_SCHEMA_DIR, name), join(d, name));
    return d;
  };

  it('is canonical: index.json and DIGEST match the files, with no BOM, CR or missing final newline', () => {
    expect(checkIndex(REAL_SCHEMA_DIR)).toEqual([]);
  });

  it('is found drifting by the same check when a copy has a stale DIGEST, a BOM, a lost final newline or a stale index', () => {
    expect(checkIndex(copyOfReal())).toEqual([]);
    const digest = copyOfReal();
    writeFileSync(join(digest, 'DIGEST'), `${'0'.repeat(64)}\n`);
    expect(checkIndex(digest)).toEqual([expect.stringContaining('DIGEST: recorded value differs')]);
    const bom = copyOfReal();
    writeFileSync(join(bom, 'common.schema.json'), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), readFileSync(join(bom, 'common.schema.json'))]));
    expect(checkIndex(bom)).toContain('common.schema.json: starts with a byte order mark');
    const newline = copyOfReal();
    writeFileSync(join(newline, 'common.schema.json'), readFileSync(join(newline, 'common.schema.json'), 'utf8').replace(/\n$/, ''));
    expect(checkIndex(newline).length).toBeGreaterThan(0);
    const stale = copyOfReal();
    writeFileSync(join(stale, 'index.json'), readFileSync(join(stale, 'index.json'), 'utf8').replace(/"sha256": "[0-9a-f]{64}"/, `"sha256": "${'1'.repeat(64)}"`));
    expect(checkIndex(stale).length).toBeGreaterThan(0);
  });
});
