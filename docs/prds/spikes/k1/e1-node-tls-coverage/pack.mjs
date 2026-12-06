import { closeSync, constants, fstatSync, openSync, readdirSync, readSync } from 'node:fs';

const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const profileName = /^coverage-[1-9][0-9]{0,8}-[1-9][0-9]{12}-0\.json$/;

function withDirectory(path, callback) {
  const fd = openSync(path, flags | constants.O_DIRECTORY);
  try { return callback('/proc/self/fd/' + fd); }
  finally { closeSync(fd); }
}

function readFileAt(root, name, limit) {
  const fd = openSync(root + '/' + name, flags);
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.nlink !== 1 || before.size < 1 || before.size > limit) {
      throw new Error('Invalid proof report file');
    }
    const bytes = Buffer.alloc(before.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(fd, bytes, length, bytes.length - length, null);
      if (count === 0) break;
      length += count;
    }
    if (length !== before.size || fstatSync(fd).size !== before.size) {
      throw new Error('Proof report changed during read');
    }
    return bytes.subarray(0, length).toString('base64');
  } finally {
    closeSync(fd);
  }
}

const coverage = withDirectory('/reports/v8', (directory) => {
  const names = readdirSync(directory).sort();
  if (names.length !== 2 || !names.every((name) => profileName.test(name))) {
    throw new Error('Expected two named worker profiles');
  }
  return names.map((name) => ({name, data: readFileAt(directory, name, 1_048_576)}));
});
const lcov = withDirectory('/reports', (directory) => readFileAt(directory, 'coverage.lcov', 32_768));
process.stdout.write('OC-E1-NODE-COVERAGE 1\n' + JSON.stringify({lcov, coverage}) + '\n');
