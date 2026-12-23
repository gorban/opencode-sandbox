import { constants, closeSync, fstatSync, openSync, readFileSync, readSync, readdirSync } from 'node:fs';

const mode = process.argv[2];
const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const allow = JSON.parse(readFileSync('/trusted/fixture-paths.json', 'utf8'));
const masks = new Set(['generate', 'canary.ts', 'clean.ts', 'digests.ts', 'hello.ts', 'patch.ts']);
const mountInfo = readFileSync('/proc/self/mountinfo', 'utf8').trim().split('\n').map((line) => line.split(' '));
const fixtureRoot = '/work/repo/apps/dashboard/src/lib/fixtures';
const namePattern = /^[A-Za-z0-9_.-]+$/;
function checkMount(path, access, fs = null) {
  const match = mountInfo.filter((row) => row[4] === path);
  if (match.length !== 1 || !match[0][5].split(',').includes(access) ||
      (fs !== null && match[0][match[0].indexOf('-') + 1] !== fs)) throw Error('wrong proof mount');
}
checkMount('/work/repo', 'ro');
checkMount('/trusted', 'ro');
checkMount('/reports', 'rw', 'tmpfs');
checkMount('/tmp', 'rw', 'tmpfs');
checkMount('/home/proof', 'rw', 'tmpfs');
checkMount('/etc/resolv.conf', 'ro');
checkMount(fixtureRoot, 'rw', 'tmpfs');
for (const name of masks) checkMount(fixtureRoot + '/' + name, 'ro');
const expected = new Set(allow);
const prefixes = new Set(allow.flatMap((path) => path.split('/').slice(0,-1).map((_, i) => path.split('/').slice(0,i+1).join('/'))));
const fdPath = (fd) => `/proc/self/fd/${fd}`;
function packFile(dir, name, maximum, outputDevice = null) {
  const fd = openSync(`${fdPath(dir)}/${name}`, flags);
  try {
    const stat = fstatSync(fd);
    if (outputDevice !== null && stat.dev !== outputDevice) throw Error('unexpected fixture filesystem');
    if (!stat.isFile() || stat.nlink !== 1 || stat.size === 0 || stat.size > maximum) throw Error('invalid proof output');
    const buffer = Buffer.alloc(stat.size + 1);
    let size = 0;
    while (size < buffer.length) {
      const read = readSync(fd, buffer, size, buffer.length - size, null);
      if (!read) break;
      size += read;
    }
    if (size !== stat.size || fstatSync(fd).size !== size) throw Error('proof output changed');
    return buffer.subarray(0, size);
  } finally { closeSync(fd); }
}
const output = [];
let total = 0;
function walkFixtures(dir, rootDevice, relative = '') {
  for (const entry of readdirSync(fdPath(dir))) {
    if (!namePattern.test(entry) || entry === '.' || entry === '..') throw Error('unexpected fixture entry name');
    if (!relative && masks.has(entry)) continue;
    const path = relative + entry;
    if (prefixes.has(path)) {
      if (relative) throw Error('unexpected fixture depth');
      const child = openSync(`${fdPath(dir)}/${entry}`, flags | constants.O_DIRECTORY);
      try {
        if (fstatSync(child).dev !== rootDevice) throw Error('unexpected filesystem in fixture output');
        walkFixtures(child, rootDevice, path + '/');
      } finally { closeSync(child); }
    } else {
      if (!expected.delete(path)) throw Error('unexpected fixture output');
      const bytes = packFile(dir, entry, 262_144, rootDevice);
      total += bytes.length;
      if (total > 3_145_728) throw Error('fixture output too large');
      if (mode === 'golden') output.push({path, data: bytes.toString('base64')});
    }
  }
}
const fixtures = openSync('/work/repo/apps/dashboard/src/lib/fixtures', flags | constants.O_DIRECTORY);
try {
  const rootNames = new Set(readdirSync(fdPath(fixtures)));
  for (const path of masks) if (!rootNames.has(path)) throw Error('missing input mountpoint');
  walkFixtures(fixtures, fstatSync(fixtures).dev);
} finally { closeSync(fixtures); }
if (expected.size) throw Error('missing expected fixtures');
let report;
if (mode === 'golden') {
  report = {fixtures: output.sort((a,b) => (a.path > b.path) - (a.path < b.path))};
} else {
  const prof = openSync('/reports/v8', flags | constants.O_DIRECTORY);
  try {
    const names = readdirSync(fdPath(prof)).sort();
    if (names.length !== 2 || !names.every((path) => /^coverage-[1-9][0-9]{0,8}-[1-9][0-9]{12}-0\.json$/.test(path))) throw Error('wrong worker profile set');
    const coverage = names.map(name => ({name, data: packFile(prof, name, 1_048_576).toString('base64')}));
    const reports = openSync('/reports', flags | constants.O_DIRECTORY);
    try { report = {coverage, lcov: packFile(reports,'coverage.lcov',131_072).toString('base64')}; }
    finally { closeSync(reports); }
  } finally { closeSync(prof); }
}
process.stdout.write('OC-JS-COVERAGE 1\n' + JSON.stringify(report) + '\n');
