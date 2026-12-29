// Pinned zero-dependency fetcher for the two dashboard generator archives and their full packuments.
// Runs inside a --network=none, --read-only container behind egress-shim.mjs and Placement 4-D oc_egress.
// Performs zero npm execution, zero redirects, zero host unpacking, and zero policy decisions.

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import process from 'node:process';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';

export const REGISTRY_HOST = 'registry.npmjs.org';
export const REGISTRY_PORT = 443;
export const OUT_DIR = '/work';
export const TARBALL_CAP = 4 * 1024 * 1024;
export const PACKUMENT_CAP = 64 * 1024 * 1024;
export const REQUEST_TIMEOUT_MS = 60_000;
export const USER_AGENT = 'dashboard-generator-fetch/1';

export const ITEMS = Object.freeze([
  Object.freeze({
    path: '/sv',
    filename: 'sv-packument.json',
    cap: PACKUMENT_CAP,
    accept: 'application/json',
  }),
  Object.freeze({
    path: '/@sveltejs%2Fsv-utils',
    filename: 'sv-utils-packument.json',
    cap: PACKUMENT_CAP,
    accept: 'application/json',
  }),
  Object.freeze({
    path: '/sv/-/sv-1.7.1.tgz',
    filename: 'sv-1.7.1.tgz',
    cap: TARBALL_CAP,
    accept: 'application/octet-stream',
  }),
  Object.freeze({
    path: '/@sveltejs/sv-utils/-/sv-utils-1.1.4.tgz',
    filename: 'sv-utils-1.1.4.tgz',
    cap: TARBALL_CAP,
    accept: 'application/octet-stream',
  }),
]);

const PROXY_RE = /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/;

export function parseProxyPort(proxyUrl) {
  if (typeof proxyUrl !== 'string') {
    throw new TypeError('HTTPS_PROXY is missing');
  }
  const match = PROXY_RE.exec(proxyUrl);
  if (!match) {
    throw new Error('HTTPS_PROXY must be http://127.0.0.1:<port>');
  }
  const port = Number(match[1]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('HTTPS_PROXY port out of range');
  }
  return port;
}

function openConnectTunnel(proxyPort, host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, sock) => {
      if (settled) return;
      settled = true;
      if (err) {
        if (sock) sock.destroy();
        reject(err);
      } else {
        resolve(sock);
      }
    };
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${host}:${port}`,
      agent: false,
      headers: { Host: `${host}:${port}` },
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('CONNECT tunnel timed out'));
    });
    req.once('error', (err) => finish(err));
    req.once('close', () => finish(new Error('CONNECT closed before tunnel established')));
    req.once('connect', (res, socket, head) => {
      req.setTimeout(0);
      if (res.statusCode !== 200) {
        finish(new Error(`CONNECT refused with HTTP ${res.statusCode}`), socket);
        return;
      }
      if (head && head.length > 0) {
        socket.unshift(head);
      }
      finish(null, socket);
    });
    req.end();
  });
}

function upgradeTlsSocket(rawSocket, host, tlsOptions, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, sock) => {
      if (settled) return;
      settled = true;
      if (err) {
        if (sock) sock.destroy();
        rawSocket.destroy();
        reject(err);
      } else {
        resolve(sock);
      }
    };
    const tlsSocket = tls.connect({
      ...tlsOptions,
      socket: rawSocket,
      servername: host,
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
    });
    const onError = (err) => finish(err, tlsSocket);
    const onClose = () => finish(new Error('TLS socket closed before handshake'), tlsSocket);
    tlsSocket.setTimeout(timeoutMs, () => {
      tlsSocket.destroy(new Error('TLS handshake timed out'));
    });
    tlsSocket.once('error', onError);
    tlsSocket.once('close', onClose);
    tlsSocket.once('secureConnect', () => {
      tlsSocket.removeListener('error', onError);
      tlsSocket.removeListener('close', onClose);
      if (tlsSocket.authorized !== true) {
        finish(new Error(`TLS certificate unauthorized: ${tlsSocket.authorizationError || 'unknown'}`), tlsSocket);
        return;
      }
      tlsSocket.setTimeout(0);
      finish(null, tlsSocket);
    });
  });
}

function validateResponseHeaders(res, item) {
  if (res.statusCode !== 200) {
    throw new Error(`${item.filename}: refused HTTP status ${res.statusCode}`);
  }
  if (res.headers.location !== undefined) {
    throw new Error(`${item.filename}: refused redirect Location header`);
  }
  const encoding = res.headers['content-encoding'];
  if (encoding !== undefined) {
    const normalized = String(encoding).trim().toLowerCase();
    if (normalized !== '' && normalized !== 'identity') {
      throw new Error(`${item.filename}: refused Content-Encoding ${encoding}`);
    }
  }
  const cl = res.headers['content-length'];
  if (cl !== undefined) {
    const clStr = String(cl).trim();
    if (!/^\d+$/.test(clStr)) {
      throw new Error(`${item.filename}: refused invalid Content-Length`);
    }
    if (Number(clStr) > item.cap) {
      throw new Error(`${item.filename}: Content-Length exceeded ${item.cap} byte cap`);
    }
  }
}

function streamResponseToFile(req, res, tlsSocket, targetPath, item, timeoutMs) {
  return new Promise((resolve, reject) => {
    let fd = null;
    let opened = false;
    let settled = false;
    let written = 0;

    const closeAndUnlink = () => {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close errors during cleanup
        }
        fd = null;
      }
      if (opened) {
        try {
          fs.unlinkSync(targetPath);
        } catch {
          // ignore missing file during cleanup
        }
        opened = false;
      }
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      req.destroy();
      res.destroy();
      tlsSocket.destroy();
      closeAndUnlink();
      reject(err);
    };

    const timer = setTimeout(() => fail(new Error(`${item.filename}: response timed out`)), timeoutMs);
    const finishOk = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        fs.fsyncSync(fd);
        fs.closeSync(fd);
        fd = null;
      } catch (err) {
        tlsSocket.destroy();
        closeAndUnlink();
        reject(err);
        return;
      }
      tlsSocket.destroy();
      resolve(written);
    };

    try {
      validateResponseHeaders(res, item);
      const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
      fd = fs.openSync(targetPath, flags, 0o600);
      opened = true;
    } catch (err) {
      fail(err);
      return;
    }

    res.on('data', (chunk) => {
      if (settled) return;
      written += chunk.length;
      if (written > item.cap) {
        fail(new Error(`${item.filename}: exceeded ${item.cap} byte cap`));
        return;
      }
      try {
        let offset = 0;
        while (offset < chunk.length) {
          offset += fs.writeSync(fd, chunk, offset, chunk.length - offset);
        }
      } catch (err) {
        fail(err);
      }
    });

    res.once('aborted', () => {
      fail(new Error(`${item.filename}: response aborted`));
    });
    res.once('error', (err) => {
      fail(err);
    });
    res.once('end', () => {
      if (settled) return;
      if (res.complete !== true) {
        fail(new Error(`${item.filename}: incomplete HTTP response`));
        return;
      }
      finishOk();
    });
    res.once('close', () => {
      if (settled) return;
      fail(new Error(`${item.filename}: response closed before completion`));
    });
  });
}

async function fetchItem({ proxyPort, host, port, item, outDir, tlsOptions, timeoutMs }) {
  const rawSocket = await openConnectTunnel(proxyPort, host, port, timeoutMs);
  let tlsSocket = null;
  try {
    tlsSocket = await upgradeTlsSocket(rawSocket, host, tlsOptions, timeoutMs);
    const targetPath = path.join(outDir, item.filename);
    return await new Promise((resolve, reject) => {
      let handled = false;
      let usedTunnel = false;
      // Omit agent/host/port so Node invokes createConnection synchronously with our upgraded TLS socket
      // instead of creating a default agent that opens a direct connection.
      const req = http.request({
        path: item.path,
        method: 'GET',
        createConnection: () => {
          if (usedTunnel) {
            throw new Error(`${item.filename}: unexpected second connection`);
          }
          usedTunnel = true;
          return tlsSocket;
        },
        headers: {
          Host: host,
          'User-Agent': USER_AGENT,
          Accept: item.accept,
          'Accept-Encoding': 'identity',
          Connection: 'close',
        },
      });
      if (!usedTunnel) {
        handled = true;
        req.destroy();
        reject(new Error(`${item.filename}: HTTP request did not use CONNECT tunnel`));
        return;
      }
      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error(`${item.filename}: request timed out`));
      });
      req.on('error', (err) => {
        if (!handled) {
          handled = true;
          reject(err);
        }
      });
      req.once('close', () => {
        if (!handled) {
          handled = true;
          reject(new Error(`${item.filename}: request closed before response`));
        }
      });
      req.once('response', (res) => {
        handled = true;
        req.setTimeout(0);
        streamResponseToFile(req, res, tlsSocket, targetPath, item, timeoutMs).then(resolve, reject);
      });
      req.end();
    });
  } finally {
    if (tlsSocket) tlsSocket.destroy();
    rawSocket.destroy();
  }
}

export async function fetchAll({
  proxyUrl = process.env.HTTPS_PROXY,
  host = REGISTRY_HOST,
  port = REGISTRY_PORT,
  outDir = OUT_DIR,
  items = ITEMS,
  tlsOptions = {},
  timeoutMs = REQUEST_TIMEOUT_MS,
} = {}) {
  const proxyPort = parseProxyPort(proxyUrl);
  const results = {};
  for (const item of items) {
    results[item.filename] = await fetchItem({
      proxyPort,
      host,
      port,
      item,
      outDir,
      tlsOptions,
      timeoutMs,
    });
  }
  return results;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  if (process.argv.length !== 2) {
    process.stderr.write('generator-fetch: unexpected arguments\n');
    process.exit(2);
  }
  try {
    await fetchAll();
  } catch (err) {
    process.stderr.write(`generator-fetch: ${err?.message || String(err)}\n`);
    process.exit(1);
  }
}
