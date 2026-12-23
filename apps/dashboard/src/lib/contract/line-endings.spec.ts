// No committed file under contract/ or fixtures/ holds a CR byte (0x0d), and neither does any spike source the generator reads.
// There is no .gitattributes: the contract and fixture digests hash raw bytes, and a checkout that converts LF to CRLF
// (core.autocrlf=true) must fail here, loudly, instead of passing silently.
// This is a raw-byte check on purpose. JSON.parse treats CR as whitespace, so a digest over parsed data would not see it, and the
// .ts and .mjs sources have no digest at all. The schema/ files and DIGEST are also refused by validateFiles (schema-index.ts).
// The two spike source directories are what fixtures/generate/ reads as bytes (DESIGN_SRC and WEBUI_SRC, and the files the merge
// map names beside them); CRLF there changes manifest.json and merge-map.json, and only some of those files are hashed.
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const LIB = fileURLToPath(new URL('..', import.meta.url));
const REPO = join(LIB, '..', '..', '..', '..');
const TREES = [
  join(LIB, 'contract'),
  join(LIB, 'fixtures'),
  join(REPO, 'docs/prds/spikes/m/dashboard-design/brief/fixtures'),
  join(REPO, 'docs/prds/spikes/m/web-ui/fixtures')
];
const CR = 0x0d;

/** Every file under `dir` (relative to `base`, sorted); anything that is not a plain file or directory is an error. */
function filesUnder(dir: string, base: string = dir): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...filesUnder(full, base));
    else if (entry.isFile()) out.push(relative(base, full));
    else throw new Error(`${full}: not a plain file or directory`);
  }
  return out;
}

/** The files under `dir` that hold at least one CR byte, each with the offset of its first one. */
function withCr(dir: string): string[] {
  const out: string[] = [];
  for (const rel of filesUnder(dir)) {
    const at = readFileSync(join(dir, rel)).indexOf(CR);
    if (at >= 0) out.push(`${rel}: CR byte at offset ${at}`);
  }
  return out;
}

describe('line endings of the committed files', () => {
  it('finds the schema, the fixture data, the generator and the sources', () => {
    const contract = filesUnder(join(LIB, 'contract'));
    const fixtures = filesUnder(join(LIB, 'fixtures'));
    expect(contract).toContain('schema/DIGEST');
    expect(contract).toContain('schema/index.json');
    expect(contract).toContain('schema/commands.schema.json');
    expect(contract).toContain('schema-index.ts');
    expect(fixtures).toContain('manifest.json');
    expect(fixtures).toContain('generate/main.mjs');
    expect(fixtures).toContain('digests.ts');
    expect(fixtures.filter((rel) => rel.endsWith('.json')).length).toBeGreaterThan(100);
  });

  it('finds the four spike source files the generator reads', () => {
    expect(filesUnder(TREES[2]!)).toContain('workspace.json');
    for (const name of ['bootstrap.html', 'csp-manifest.json', 'workspace.mjs']) expect(filesUnder(TREES[3]!)).toContain(name);
  });

  for (const tree of TREES) {
    it(`holds no CR byte anywhere under ${relative(REPO, tree)}/`, () => {
      expect(withCr(tree)).toEqual([]);
    });
  }

  it('reports a CR byte (a CRLF conversion) in a data file, a generator file and a source file', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'oc-line-endings-'));
    try {
      mkdirSync(join(scratch, 'generate'));
      writeFileSync(join(scratch, 'clean.json'), '{\n  "a": 1\n}\n');
      writeFileSync(join(scratch, 'crlf.json'), '{\r\n  "a": 1\r\n}\r\n');
      writeFileSync(join(scratch, 'generate', 'main.mjs'), 'export {};\r\n');
      writeFileSync(join(scratch, 'lone.ts'), 'a\rb\n');
      expect(withCr(scratch)).toEqual([
        'crlf.json: CR byte at offset 1',
        'generate/main.mjs: CR byte at offset 10',
        'lone.ts: CR byte at offset 1'
      ]);
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });

  it('refuses an entry that is not a plain file or directory', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'oc-line-endings-'));
    try {
      writeFileSync(join(scratch, 'target'), 'x\n');
      symlinkSync('target', join(scratch, 'link'));
      expect(() => filesUnder(scratch)).toThrow(/not a plain file or directory/);
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });
});
