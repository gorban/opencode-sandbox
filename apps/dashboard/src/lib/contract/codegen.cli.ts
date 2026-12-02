// Thin CLI entry. Run with tsx through the harness (run.sh write-validators, write-types, each with an optional --check):
//   run.sh exec node /work/node_modules/tsx/dist/cli.mjs apps/dashboard/src/lib/contract/codegen.cli.ts validators|types [--check]
import { fileURLToPath } from 'node:url';
import { runCli } from './codegen';

process.exitCode = runCli(
  process.argv.slice(2),
  { schemaDir: fileURLToPath(new URL('./schema/', import.meta.url)), outDir: fileURLToPath(new URL('./generated/', import.meta.url)) },
  (line) => {
    process.stdout.write(`${line}\n`);
  }
);
