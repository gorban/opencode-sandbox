// Thin CLI entry. Run with tsx through the harness:
//   run.sh exec node /work/node_modules/tsx/dist/cli.mjs apps/dashboard/src/lib/contract/schema-index.cli.ts [--check]
import { fileURLToPath } from 'node:url';
import { runCli } from './schema-index';

process.exitCode = runCli(process.argv.slice(2), fileURLToPath(new URL('./schema/', import.meta.url)), (line) => {
  process.stdout.write(`${line}\n`);
});
