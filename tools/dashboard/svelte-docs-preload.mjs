// Serve the two svelte.dev documentation endpoints that @sveltejs/mcp reads from a locked local snapshot,
// and refuse every other global fetch. Started as `node --import=/opt/svelte-docs/preload.mjs <server>`; there
// is no NODE_OPTIONS and this file reads no environment variable.
//
// This is NOT a network control. https.get, net, dns, WebSocket, a worker thread and a child process all bypass
// a replaced global fetch. The control is the container (--network=none). What this file does is make the
// stock server work offline: it calls list_sections() at module load and dies on a rejected fetch.
//
// The file holds no constant that changes on a docs refresh (decision 2). Layout beside this file, as copied
// from git objects by box.py:
//
//   svelte-docs.lock      JSON; this file reads only "manifest_sha256" (64 hex)
//   snapshot/manifest.json   {"files": [{"path", "bytes", "sha256", "class"?}, ...]}  (path is relative to snapshot/)
//   snapshot/sections.json
//   snapshot/pages/docs/<topic>/<name>.txt
//
// Two modes, decided by what exists beside this file:
//   - neither svelte-docs.lock nor snapshot/ exists: no-snapshot mode (before the docs PR). sections.json is
//     served as the empty object and every page is a 404, so list-sections returns its header with no sections
//     and get-documentation answers `Section not found` per section. The server stays up offline.
//   - both exist: the manifest hash must equal the lock's, every manifest entry must match its file, and
//     every file must be a regular file opened without following links. Any mismatch exits 1 before the
//     server loads. One of the two alone also exits 1.
// This check is integrity, not authenticity: anyone who can edit the manifest can edit the data and the lock.
// The trust anchor is the reviewed commit and main's gate.py.
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = fileURLToPath(new URL('./', import.meta.url));
const LOCK = HERE + 'svelte-docs.lock';
const SNAP = HERE + 'snapshot/';

const SECTIONS_PATH = 'sections.json';
const PAGE_PATH = /^pages\/docs\/(cli|kit|svelte)\/([A-Za-z0-9$@_-][A-Za-z0-9$@_.-]*)\.txt$/;
const SECTIONS_URL_PATH = '/docs/experimental/sections.json';
// Any docs page URL shape is looked up in a map (an unknown slug is a 404; no file path is built from it).
const PAGE_URL_PATH = /^\/(docs\/[^/]+\/[^/]+)\/llms\.txt$/;
const MAX_FILES = 1000;
const MAX_BYTES = 4 * 1024 * 1024;

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const die = (m) => {
  process.stderr.write('svelte-docs: ' + m + '\n');
  process.exit(1);
};

// Read a regular file without following a link, with a size bound; never a path built from a request.
function readRegular(path, limit) {
  const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  let fd;
  try {
    fd = openSync(path, flags);
  } catch {
    die('cannot open ' + path.slice(HERE.length));
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) die('not a regular file: ' + path.slice(HERE.length));
    if (st.size > limit) die('file too large: ' + path.slice(HERE.length));
    const buf = readFileSync(fd);
    if (buf.length !== st.size) die('short read: ' + path.slice(HERE.length));
    return buf;
  } finally {
    closeSync(fd);
  }
}

function lexists(p) {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

let sectionsBody;
const pages = new Map();

const haveLock = lexists(LOCK);
const haveSnap = lexists(SNAP);
if (!haveLock && !haveSnap) {
  sectionsBody = Buffer.from('{}', 'utf8');
} else if (haveLock !== haveSnap) {
  die('lock and snapshot must both exist or both be absent');
} else {
  let lock;
  try {
    lock = JSON.parse(readRegular(LOCK, MAX_BYTES).toString('utf8'));
  } catch {
    die('lock is not valid JSON');
  }
  const want = lock && typeof lock === 'object' ? lock.manifest_sha256 : undefined;
  if (typeof want !== 'string' || !/^[0-9a-f]{64}$/.test(want)) die('lock has no manifest_sha256');
  const manifestBytes = readRegular(SNAP + 'manifest.json', MAX_BYTES);
  if (sha256(manifestBytes) !== want) die('manifest hash mismatch');
  let manifest;
  try {
    manifest = JSON.parse(manifestBytes.toString('utf8'));
  } catch {
    die('manifest is not valid JSON');
  }
  const files = manifest && typeof manifest === 'object' ? manifest.files : undefined;
  if (!Array.isArray(files) || files.length < 1 || files.length > MAX_FILES) die('manifest has no usable file list');
  const seen = new Set();
  for (const e of files) {
    if (!e || typeof e !== 'object') die('bad manifest entry');
    const { path, bytes, sha256: digest } = e;
    if (typeof path !== 'string' || (path !== SECTIONS_PATH && !PAGE_PATH.test(path))) die('bad path in manifest: ' + String(path).slice(0, 80));
    if (seen.has(path)) die('duplicate path in manifest: ' + path);
    seen.add(path);
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > MAX_BYTES) die('bad size in manifest: ' + path);
    if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) die('bad digest in manifest: ' + path);
    const buf = readRegular(SNAP + path, MAX_BYTES);
    if (buf.length !== bytes || sha256(buf) !== digest) die('file hash mismatch: ' + path);
    if (path === SECTIONS_PATH) {
      sectionsBody = buf;
    } else {
      const m = PAGE_PATH.exec(path);
      pages.set('docs/' + m[1] + '/' + m[2], buf);
    }
  }
  if (sectionsBody === undefined) die('manifest has no sections.json');
}

const respond = (body, type, status = 200) =>
  new Response(body, { status, headers: { 'content-type': type } });

function requestOf(input, init) {
  let raw;
  let method = 'GET';
  if (typeof input === 'string') raw = input;
  else if (input instanceof URL) raw = input.href;
  else if (typeof input?.url === 'string') {
    raw = input.url;
    if (typeof input.method === 'string') method = input.method;
  }
  if (init && init.method !== undefined) method = String(init.method);
  return { raw, method: method.toUpperCase() };
}

function parsedUrl(raw) {
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

function isPlainSvelteGet(u, method) {
  return (
    u !== null && method === 'GET' && u.protocol === 'https:' && u.hostname === 'svelte.dev' &&
    u.port === '' && u.username === '' && u.password === '' && u.search === '' && u.hash === ''
  );
}

globalThis.fetch = async function fetch(input, init) {
  const { raw, method } = requestOf(input, init);
  const u = parsedUrl(raw);
  const ok = isPlainSvelteGet(u, method);
  if (ok && u.pathname === SECTIONS_URL_PATH) {
    return respond(sectionsBody, 'application/json; charset=utf-8');
  }
  const m = ok ? PAGE_URL_PATH.exec(u.pathname) : null;
  if (m) {
    const body = pages.get(m[1]);
    return body !== undefined ? respond(body, 'text/plain; charset=utf-8') : respond('Not Found', 'text/plain', 404);
  }
  process.stderr.write('svelte-docs: refused ' + method + ' ' + (u ? u.origin + u.pathname : '(unparseable URL)') + '\n');
  throw new TypeError('svelte-docs: network access refused');
};
