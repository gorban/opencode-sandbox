// Thin CLI entry. Run with tsx through the harness (run.sh write-broad-fixture [--check]):
//   run.sh exec node /work/node_modules/tsx/dist/cli.mjs apps/dashboard/src/lib/contract/broad-fixture.cli.ts [--check]
import { fileURLToPath } from 'node:url';
import { runBroadCli } from './broad-fixture';

process.exitCode = runBroadCli(process.argv.slice(2), fileURLToPath(new URL('../../../../../docs/prds/spikes/m/ui-contract/harness/broad-fixture/', import.meta.url)), (line) => {
  process.stdout.write(`${line}\n`);
});
