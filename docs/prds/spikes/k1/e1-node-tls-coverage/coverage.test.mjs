import { strict as assert } from 'node:assert';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { runProbe } from '../../docs/prds/spikes/e1/clients/node_tls_probe.mjs';

test('the unchanged CLI filters the unrelated row in its real private matrix', async () => {
  const originalArgs = process.argv;
  const originalExitCode = process.exitCode;
  const { log, error } = console;
  const output = [];
  try {
    process.argv = [process.execPath, originalArgs[1], 'proof'];
    console.log = (...items) => output.push(items);
    console.error = (...items) => output.push(items);
    await import('../../docs/prds/spikes/e1/clients/node_tls.mjs');
    assert.equal(process.exitCode, 0);
    assert.deepEqual(output, []);
  } finally {
    process.argv = originalArgs;
    process.exitCode = originalExitCode;
    console.log = log;
    console.error = error;
  }
});

test('a TLS error without a code preserves the diagnostic', async () => {
  const rows = [];
  const errors = [];
  let destroys = 0;
  const exitCode = await runProbe('proof', {
    read(path, encoding) {
      assert.equal(path, '/w/combos.tsv');
      assert.equal(encoding, 'utf8');
      return 'proof\tplain-error\t0\tfixture.invalid\tip\n';
    },
    connect() {
      const socket = new EventEmitter();
      socket.destroy = () => { destroys++; };
      process.nextTick(() => socket.emit('error', new Error('synthetic TLS result')));
      return socket;
    },
    log: (row) => rows.push(row),
    logError: (diagnostic) => errors.push(diagnostic),
  });
  assert.equal(exitCode, 0);
  assert.deepEqual(errors, []);
  assert.deepEqual(rows, [
    'node-' + process.version + '-openssl-' + process.versions.openssl +
    '\tproof\tplain-error\tFAIL\t synthetic TLS result',
  ]);
  assert.equal(destroys, 1);
});
