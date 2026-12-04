'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const cacache = require('/usr/local/lib/node_modules/npm/node_modules/cacache');

async function seed() {
  const selected = JSON.parse(fs.readFileSync('/inputs/selected.json', 'utf8'));
  const lock = JSON.parse(fs.readFileSync('/work/package-lock.json', 'utf8'));
  const eligible = Object.entries(lock.packages).filter(([name, record]) => name
    && (record.os === undefined || record.os.includes('linux'))
    && (record.cpu === undefined || record.cpu.includes('x64'))
    && (record.libc === undefined || record.libc.includes('musl')));
  if (eligible.length !== 58 || Object.keys(selected).length !== 58) throw Error('npm pin count mismatch');

  for (const [, { resolved, integrity }] of eligible) {
    if (selected[resolved] !== integrity) throw Error('npm lock pin mismatch');
    const digest = Buffer.from(integrity.slice('sha512-'.length), 'base64').toString('hex');
    const file = '/tarballs/' + digest + '.tgz';
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    let data;
    try {
      const info = fs.fstatSync(fd);
      if (!info.isFile() || info.nlink !== 1 || info.size === 0 || info.size > 16 * 1024 ** 2) {
        throw Error('Unexpected npm tarball type or size');
      }
      data = fs.readFileSync(fd);
      if (data.length !== info.size || createHash('sha512').update(data).digest('hex') !== digest) {
        throw Error('npm tarball digest mismatch');
      }
    } finally {
      fs.closeSync(fd);
    }
    await pipeline(Readable.from([data]), cacache.put.stream('/cache/npm/_cacache',
      'oc-coverage-pinned:' + resolved, { integrity, algorithms: ['sha512'] }));
  }
}

seed().catch((error) => {
  process.stderr.write(error.message + '\n');
  process.exitCode = 1;
});
