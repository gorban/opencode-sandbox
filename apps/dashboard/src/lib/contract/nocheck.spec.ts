// The generated validators carry `// @ts-nocheck`, because Ajv's code is plain JavaScript with untyped parameters. That pragma would also hide
// an undefined name, which is what a broken generated import or a missing scope value looks like. This spec type-checks each module
// with the pragma removed and the implicit-any family off, and requires that no diagnostic says a name is undefined (TS2304, TS2552) or
// that an import does not resolve (TS2307, TS2305, TS2614).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { VALIDATOR_FILES } from './codegen-validators';

const GENERATED_DIR = fileURLToPath(new URL('./generated/', import.meta.url));
const NAME_ERRORS = [2304, 2552, 2307, 2305, 2614];
const PRAGMA = /^\/\/ @ts-nocheck\n/m;

/** The diagnostics of one file's text, checked as if it sat at PATH, the other files read from disk. */
export function diagnosticsOf(path: string, text: string): ts.Diagnostic[] {
  const options: ts.CompilerOptions = {
    noEmit: true, target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: false, noImplicitAny: false, skipLibCheck: true, types: [], allowImportingTsExtensions: false
  };
  const host = ts.createCompilerHost(options);
  const read = host.getSourceFile.bind(host);
  host.getSourceFile = (name, ...rest) => (name === path ? ts.createSourceFile(name, text, ts.ScriptTarget.ES2023, true) : read(name, ...rest));
  const program = ts.createProgram([path], options, host);
  return [...program.getSyntacticDiagnostics(program.getSourceFile(path)), ...program.getSemanticDiagnostics(program.getSourceFile(path))];
}

describe('the generated validators without the @ts-nocheck pragma', () => {
  for (const name of Object.values(VALIDATOR_FILES)) {
    it(`${name} has no undefined name and no unresolved import`, { timeout: 120_000 }, () => {
      const path = `${GENERATED_DIR}${name}`;
      const text = readFileSync(path, 'utf8');
      expect(text).toMatch(PRAGMA);
      const found = diagnosticsOf(path, text.replace(PRAGMA, '// (pragma removed for this check)\n'));
      const names = found.filter((d) => NAME_ERRORS.includes(d.code));
      expect(names.map((d) => `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`)).toEqual([]);
      console.info(`${name}: ${found.length} other diagnostics (untyped Ajv code), none about a name or an import`);
    });
  }

  it('does find an undefined name and an unresolved import when there is one (the check can fail)', () => {
    const path = `${GENERATED_DIR}validators-events.ts`;
    const bad = `import x from "../no-such-file";\nexport const y = notDefinedAnywhere + x;\n`;
    const codes = diagnosticsOf(path, bad).map((d) => d.code);
    expect(codes).toContain(2304);
    expect(codes).toContain(2307);
  });
});
