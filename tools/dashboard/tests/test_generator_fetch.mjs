// Offline loopback unit tests for tools/dashboard/generator-fetch.mjs (zero external network).
// Recommended invocation (network-isolated, memory-capped, bounded runtime):
//   systemd-run --user --scope -p MemoryMax=3G -p MemorySwapMax=0 -- timeout 60 \
//     bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --unshare-net --unshare-pid \
//     --die-with-parent -- node --test tools/dashboard/tests/test_generator_fetch.mjs

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { fetchAll, ITEMS, parseProxyPort } from '../generator-fetch.mjs';

// RFC 2606 reserved TLD: can never resolve externally even if a test were run outside an isolated netns.
const TEST_HOST = 'registry.invalid';
const TEST_TIMEOUT_MS = 10_000;
const REQUEST_TIMEOUT_MS = 5_000;

function assertBuffersEqual(actual, expected, label) {
  assert.ok(Buffer.isBuffer(actual) && Buffer.isBuffer(expected), `${label}: expected Buffer operands`);
  assert.equal(actual.length, expected.length, `${label}: length mismatch`);
  assert.ok(actual.equals(expected), `${label}: content mismatch`);
}

function makeTempDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function generateSelfSignedCert(dir, cn = TEST_HOST) {
  const keyPath = path.join(dir, 'server.key');
  const certPath = path.join(dir, 'server.crt');
  const confPath = path.join(dir, 'openssl.cnf');
  fs.writeFileSync(
    confPath,
    `[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=${cn}\n[ext]\nsubjectAltName=DNS:${cn}\n`,
    'ascii',
  );
  execFileSync(
    '/usr/bin/openssl',
    ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
     '-keyout', keyPath, '-out', certPath, '-days', '1', '-nodes', '-config', confPath],
    { stdio: 'pipe' },
  );
  return {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
  };
}

function startFakeConnectAndTls(handler, tlsCreds, { connectStatus = 200 } = {}) {
  return new Promise((resolve, reject) => {
    const connects = [];
    const requests = [];
    const tunnelSockets = new Set();
    const trackSocket = (sock) => {
      tunnelSockets.add(sock);
      sock.once('close', () => tunnelSockets.delete(sock));
    };
    const tlsServer = https.createServer({ key: tlsCreds.key, cert: tlsCreds.cert }, (req, res) => {
      requests.push({ method: req.method, url: req.url, host: req.headers.host });
      handler(req, res);
    });
    tlsServer.once('error', reject);
    tlsServer.listen(0, '127.0.0.1', () => {
      const tlsPort = tlsServer.address().port;
      const proxy = http.createServer((_req, res) => {
        res.writeHead(405);
        res.end();
      });
      proxy.on('connect', (req, clientSocket, head) => {
        connects.push(req.url);
        if (connectStatus !== 200) {
          clientSocket.write(`HTTP/1.1 ${connectStatus} Forbidden\r\n\r\n`);
          clientSocket.destroy();
          return;
        }
        trackSocket(clientSocket);
        const upstream = net.connect(tlsPort, '127.0.0.1', () => {
          clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head && head.length > 0) upstream.write(head);
          upstream.pipe(clientSocket);
          clientSocket.pipe(upstream);
        });
        trackSocket(upstream);
        upstream.on('error', () => clientSocket.destroy());
        clientSocket.on('error', () => upstream.destroy());
        upstream.on('close', () => clientSocket.destroy());
        clientSocket.on('close', () => upstream.destroy());
      });
      proxy.once('error', (err) => {
        tlsServer.close();
        reject(err);
      });
      proxy.listen(0, '127.0.0.1', () => {
        const proxyPort = proxy.address().port;
        resolve({
          proxyUrl: `http://127.0.0.1:${proxyPort}`,
          connects,
          requests,
          openTunnelSockets: () => tunnelSockets.size,
          waitForTunnelsClosed: async (timeoutMs = 2_000) => {
            const deadline = Date.now() + timeoutMs;
            while (tunnelSockets.size > 0 && Date.now() < deadline) {
              await new Promise((r) => setTimeout(r, 10));
            }
            return tunnelSockets.size;
          },
          close: async () => {
            for (const sock of tunnelSockets) sock.destroy();
            proxy.closeAllConnections?.();
            tlsServer.closeAllConnections?.();
            await new Promise((r) => proxy.close(r));
            await new Promise((r) => tlsServer.close(r));
          },
        });
      });
    });
  });
}

test('parseProxyPort accepts only http://127.0.0.1:<1..65535>', { timeout: TEST_TIMEOUT_MS }, () => {
  assert.equal(parseProxyPort('http://127.0.0.1:8080'), 8080);
  assert.throws(() => parseProxyPort(undefined), { name: 'TypeError', message: 'HTTPS_PROXY is missing' });
  for (const bad of ['', 'http://127.0.0.1:0', 'http://127.0.0.1:65536',
    'https://127.0.0.1:8080', 'http://localhost:8080', 'http://127.0.0.1:8080/']) {
    assert.throws(() => parseProxyPort(bad));
  }
});

test('fetchAll tunnels every request through loopback CONNECT+TLS and writes exact 0600 files', { timeout: TEST_TIMEOUT_MS }, async () => {
  const dir = makeTempDir('oc-gen-fetch-ok-');
  const outDir = path.join(dir, 'work');
  fs.mkdirSync(outDir, { mode: 0o700 });
  const creds = generateSelfSignedCert(dir);
  const bodies = {
    '/sv': Buffer.from('{"name":"sv"}'),
    '/@sveltejs%2Fsv-utils': Buffer.from('{"name":"@sveltejs/sv-utils"}'),
    '/sv/-/sv-1.7.1.tgz': Buffer.from('sv-tgz-bytes'),
    '/@sveltejs/sv-utils/-/sv-utils-1.1.4.tgz': Buffer.from('utils-tgz-bytes'),
  };
  const srv = await startFakeConnectAndTls((req, res) => {
    const body = bodies[req.url];
    assert.ok(body, `unexpected path ${req.url}`);
    res.writeHead(200, { 'Content-Length': String(body.length) });
    res.end(body);
  }, creds);
  try {
    const got = await fetchAll({
      proxyUrl: srv.proxyUrl,
      host: TEST_HOST,
      outDir,
      tlsOptions: { ca: creds.cert },
      timeoutMs: REQUEST_TIMEOUT_MS,
    });
    assert.equal(Object.keys(got).length, ITEMS.length);
    assert.equal(await srv.waitForTunnelsClosed(), 0, 'fetchAll must close every CONNECT tunnel socket');
    assert.deepEqual(srv.connects, ITEMS.map(() => `${TEST_HOST}:443`));
    assert.deepEqual(
      srv.requests,
      ITEMS.map((item) => ({ method: 'GET', url: item.path, host: TEST_HOST })),
    );
    for (const item of ITEMS) {
      const p = path.join(outDir, item.filename);
      const st = fs.lstatSync(p);
      assert.equal(st.mode & 0o777, 0o600);
      assertBuffersEqual(fs.readFileSync(p), bodies[item.path], item.filename);
    }
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('fetchAll refuses non-200 CONNECT, untrusted cert, redirect, gzip, cap, truncation, and O_EXCL', { timeout: TEST_TIMEOUT_MS }, async () => {
  const dir = makeTempDir('oc-gen-fetch-neg-');
  const creds = generateSelfSignedCert(dir);
  const oneItem = [Object.freeze({ path: '/sv/-/sv-1.7.1.tgz', filename: 'sv-1.7.1.tgz', cap: 10, accept: '*/*' })];

  // 1. CONNECT 403
  const s403 = await startFakeConnectAndTls((_req, res) => res.end('ok'), creds, { connectStatus: 403 });
  try {
    await assert.rejects(
      () => fetchAll({
        proxyUrl: s403.proxyUrl,
        host: TEST_HOST,
        outDir: dir,
        items: oneItem,
        tlsOptions: { ca: creds.cert },
        timeoutMs: REQUEST_TIMEOUT_MS,
      }),
      /CONNECT refused with HTTP 403/,
    );
    assert.deepEqual(s403.connects, [`${TEST_HOST}:443`]);
    assert.equal(s403.requests.length, 0);
  } finally {
    await s403.close();
  }

  // 2. Untrusted TLS cert (no ca passed)
  const sTls = await startFakeConnectAndTls((_req, res) => res.end('ok'), creds);
  try {
    await assert.rejects(() => fetchAll({
      proxyUrl: sTls.proxyUrl,
      host: TEST_HOST,
      outDir: dir,
      items: oneItem,
      timeoutMs: REQUEST_TIMEOUT_MS,
    }));
    assert.deepEqual(sTls.connects, [`${TEST_HOST}:443`]);
    assert.equal(sTls.requests.length, 0);
  } finally {
    await sTls.close();
  }

  // 3. HTTP 302 redirect, 200+Location, Content-Encoding gzip, chunked oversize cap, truncated response
  const cases = [
    ['redirect', (res) => { res.writeHead(302, { Location: 'https://evil.invalid/x' }); res.end(); }, /refused HTTP status 302/],
    ['location', (res) => { res.writeHead(200, { Location: 'https://evil.invalid/x' }); res.end('ok'); }, /refused redirect Location/],
    ['gzip', (res) => { res.writeHead(200, { 'Content-Encoding': 'gzip' }); res.end('ok'); }, /refused Content-Encoding gzip/],
    ['cl-oversize', (res) => { res.writeHead(200, { 'Content-Length': '15' }); res.end('0123456789EXTRA'); }, /Content-Length exceeded 10 byte cap/],
    ['oversize', (res) => { res.writeHead(200); res.write('012345'); res.write('6789EXTRA'); res.end(); }, /exceeded 10 byte cap/],
    ['truncated', (res) => {
      res.writeHead(200, { 'Content-Length': '8' });
      res.flushHeaders();
      res.write('abc', () => {
        res.socket.destroy();
      });
    }, /aborted|incomplete|closed before completion/],
  ];
  for (const [name, respond, pattern] of cases) {
    const outDir = path.join(dir, `case-${name}`);
    fs.mkdirSync(outDir, { mode: 0o700 });
    const srv = await startFakeConnectAndTls((_req, res) => respond(res), creds);
    try {
      await assert.rejects(
        () => fetchAll({
          proxyUrl: srv.proxyUrl,
          host: TEST_HOST,
          outDir,
          items: oneItem,
          tlsOptions: { ca: creds.cert },
          timeoutMs: REQUEST_TIMEOUT_MS,
        }),
        pattern,
      );
      assert.deepEqual(srv.connects, [`${TEST_HOST}:443`], `${name} must tunnel via proxy`);
      assert.equal(srv.requests.length, 1, `${name} must hit the fake TLS server`);
      assert.deepEqual(fs.readdirSync(outDir), [], `${name} must leave zero partial files`);
    } finally {
      await srv.close();
    }
  }

  // 4. Pre-existing file refused by O_EXCL and NOT unlinked
  const existDir = path.join(dir, 'case-exist');
  fs.mkdirSync(existDir, { mode: 0o700 });
  const existing = path.join(existDir, 'sv-1.7.1.tgz');
  fs.writeFileSync(existing, 'keep-me');
  const sOk = await startFakeConnectAndTls((_req, res) => { res.writeHead(200); res.end('new'); }, creds);
  try {
    await assert.rejects(
      () => fetchAll({
        proxyUrl: sOk.proxyUrl,
        host: TEST_HOST,
        outDir: existDir,
        items: oneItem,
        tlsOptions: { ca: creds.cert },
        timeoutMs: REQUEST_TIMEOUT_MS,
      }),
      /EEXIST/,
    );
    assert.deepEqual(sOk.connects, [`${TEST_HOST}:443`]);
    assert.equal(sOk.requests.length, 1);
    assertBuffersEqual(fs.readFileSync(existing), Buffer.from('keep-me'), 'existing');
  } finally {
    await sOk.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
