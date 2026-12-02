// The writers of contract/generated/ and their `--check` mode (WALKTHROUGH 2.3: "committed under contract/generated/ with a
// --check mode"). The model is schema-index.ts's: a pure render, a write that overwrites in place, and a check that compares the
// committed bytes with what the render gives and reports the first difference.
import { lstatSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { byCodeUnit, loadContract, type Contract } from './codegen-model';
import { declaredNames, renderTypes } from './codegen-types';
import { VALIDATOR_FILES, renderValidators } from './codegen-validators';

/**
 * The files each writer owns inside contract/generated/. The harness copy-back lists exactly these names, and the manifest beside them.
 * generated/ is outside the Sonar scan, so its contents are a closed set: these files and MANIFEST, and nothing else.
 */
export type Kind = 'validators' | 'types';
export const GENERATED: Readonly<Record<Kind, readonly string[]>> = { validators: Object.values(VALIDATOR_FILES), types: ['types.ts'] };

/** The list of the files the generators wrote, itself one of them. Both writers write the same bytes. */
export const MANIFEST = 'manifest.json';

/** Every name generated/ may hold, sorted. */
export const ALL_GENERATED: readonly string[] = [...GENERATED.types, ...GENERATED.validators, MANIFEST].sort(byCodeUnit);

/**
 * The manifest text: the generated files other than itself, sorted, and the type names types.ts declares. A check that does not read the
 * schema can compare a folder, and the declarations of types.ts, with it.
 */
export function renderManifest(typeNames: readonly string[]): string {
  const files = ALL_GENERATED.filter((name) => name !== MANIFEST);
  return `${JSON.stringify({ generator: 'contract/codegen.ts', files, type_names: typeNames }, null, 2)}\n`;
}

/**
 * The most bytes a generated file may have. The Sonar consumer (tools/ci/sonar_checkout.py FILE_LIMIT) refuses the whole tree when any
 * one file is above 2,000,000 bytes, and the copy-back cap is 4 MiB; this leaves headroom under the first. A writer that would
 * exceed it fails, and the fix is to split the output further, not to raise this.
 */
export const MAX_GENERATED_BYTES = 1_800_000;

const RENDER: Readonly<Record<Kind, (contract: Contract) => { name: string; text: string }[]>> = {
  validators: renderValidators,
  types: (contract) => [{ name: 'types.ts', text: renderTypes(contract) }]
};

export interface GeneratedFile {
  readonly name: string;
  readonly bytes: Uint8Array;
}

/** The files the generator gives for KIND from the schema directory SCHEMA_DIR; a file of more than BUDGET bytes is an error. */
export function generate(kind: Kind, schemaDir: string, budget: number = MAX_GENERATED_BYTES): GeneratedFile[] {
  const contract = loadContract(schemaDir);
  const files = RENDER[kind](contract).map(({ name, text }) => {
    const bytes = Buffer.from(text, 'utf8');
    if (bytes.length > budget) throw new Error(`${name}: ${bytes.length} bytes is over the ${budget} byte budget for a generated file (split the output)`);
    return { name, bytes };
  });
  return [...files, { name: MANIFEST, bytes: Buffer.from(renderManifest(declaredNames(contract)), 'utf8') }];
}

/** Where the first byte that differs sits (the shorter length when one is a prefix of the other). */
function firstDifference(a: Uint8Array, b: Uint8Array): number {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return i;
}

/** The drift of one committed file from the bytes WANT. */
function fileDrift(outDir: string, file: GeneratedFile): string[] {
  let have: Uint8Array;
  try {
    if (!lstatSync(join(outDir, file.name)).isFile()) return [`${file.name}: not a regular file`];
    have = readFileSync(join(outDir, file.name));
  } catch {
    return [`${file.name}: missing or unreadable`];
  }
  if (Buffer.compare(have, file.bytes) === 0) return [];
  return [`${file.name}: stale, committed ${have.length} bytes, generated ${file.bytes.length}, first difference at byte ${firstDifference(have, file.bytes)}`];
}

/**
 * The folder against the closed set: a name no generator writes (a hand-written file, a link, a directory, a leftover), and a file
 * the other writer should have written. A file of KIND itself is reported by fileDrift.
 */
function closedSetProblems(kind: Kind, outDir: string): string[] {
  let names: string[];
  try {
    names = readdirSync(outDir).sort(byCodeUnit);
  } catch {
    return [`${outDir}: the generated directory is missing or unreadable`];
  }
  const own = new Set([...GENERATED[kind], MANIFEST]);
  const out = names.filter((name) => !ALL_GENERATED.includes(name)).map((name) => `${name}: not written by the generators (generated/ holds only generator output)`);
  for (const name of ALL_GENERATED) if (!own.has(name) && !names.includes(name)) out.push(`${name}: missing (the other writer's file)`);
  return out;
}

/** Check mode: the drift lines (empty when every committed file is exactly what the generator gives, and generated/ holds nothing else). */
export function checkGenerated(kind: Kind, schemaDir: string, outDir: string): string[] {
  let want: GeneratedFile[];
  try {
    want = generate(kind, schemaDir);
  } catch (e) {
    return [(e as Error).message];
  }
  return [...want.flatMap((file) => fileDrift(outDir, file)), ...closedSetProblems(kind, outDir)];
}

/** Write KIND's files into OUT_DIR, replacing what is there; refuses to write through anything but a regular file. Returns the sizes. */
export function writeGenerated(kind: Kind, schemaDir: string, outDir: string): { name: string; size: number }[] {
  const files = generate(kind, schemaDir);
  for (const { name } of files) {
    try {
      if (!lstatSync(join(outDir, name)).isFile()) throw new Error(`${name}: not a regular file`);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }
  for (const { name, bytes } of files) writeFileSync(join(outDir, name), bytes);
  return files.map(({ name, bytes }) => ({ name, size: bytes.length }));
}

const USAGE = 'usage: codegen <validators|types> [--check] [--dir <schema directory>] [--out <generated directory>]';

interface CliArgs {
  check: boolean;
  schemaDir: string;
  outDir: string;
}

/** The flags after the kind, or null when one is unknown or lacks its value. */
function parseFlags(rest: readonly string[], defaults: { schemaDir: string; outDir: string }): CliArgs | null {
  const args: CliArgs = { check: false, schemaDir: defaults.schemaDir, outDir: defaults.outDir };
  let i = 0;
  while (i < rest.length) {
    const arg = rest[i++];
    if (arg === '--check') args.check = true;
    else if (arg === '--dir' && i < rest.length) args.schemaDir = rest[i++]!;
    else if (arg === '--out' && i < rest.length) args.outDir = rest[i++]!;
    else return null;
  }
  return args;
}

function runCheck(kind: Kind, args: CliArgs, out: (line: string) => void): number {
  const lines = checkGenerated(kind, args.schemaDir, args.outDir);
  for (const line of lines) out(line);
  if (lines.length > 0) return 1;
  out(`${GENERATED[kind].join(', ')} ok`);
  return 0;
}

function runWrite(kind: Kind, args: CliArgs, out: (line: string) => void): number {
  try {
    for (const { name, size } of writeGenerated(kind, args.schemaDir, args.outDir)) out(`wrote ${name} (${size} bytes)`);
    return 0;
  } catch (e) {
    out((e as Error).message);
    return 1;
  }
}

/** The CLI body: returns the exit code (0 ok, 1 drift or failure, 2 usage). */
export function runCli(argv: readonly string[], defaults: { schemaDir: string; outDir: string }, out: (line: string) => void): number {
  const [kind, ...rest] = argv;
  const args = parseFlags(rest, defaults);
  if ((kind !== 'validators' && kind !== 'types') || args === null) {
    out(USAGE);
    return 2;
  }
  return args.check ? runCheck(kind, args, out) : runWrite(kind, args, out);
}
