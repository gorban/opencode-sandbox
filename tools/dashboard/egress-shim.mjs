// Pinned untrusted loopback-to-UDS egress shim launcher for dashboard boxes.
// Runs inside --network=none containers (only lo exists; holds zero secrets or policy).
// Modes:
//   launch.mjs -- <abs-command> [args...]
//   launch.mjs --canary <canary-port> [host-ip]

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import process from 'node:process';

const RELAY_SOCK = '/run/egress/relay.sock';
const MAX_CONNS = 64;
const IDLE_MS = 60_000;
const PROBE_TIMEOUT_MS = 5_000;

function ensureRelaySocket() {
  let st;
  try {
    st = fs.lstatSync(RELAY_SOCK);
  } catch (err) {
    process.stderr.write(`egress-shim: relay socket missing: ${err.code || err.message}\n`);
    process.exit(1);
  }
  if (!st.isSocket()) {
    process.stderr.write('egress-shim: /run/egress/relay.sock is not a socket\n');
    process.exit(1);
  }
}

function handleShimConnection(state, client) {
  if (state.connCount >= MAX_CONNS) {
    client.destroy();
    return;
  }
  state.connCount += 1;
  const upstream = net.createConnection({ path: RELAY_SOCK, allowHalfOpen: true });
  state.active.add(client);
  state.active.add(upstream);

  let done = false;
  const finish = () => {
    if (done) return;
    done = true;
    state.connCount = Math.max(0, state.connCount - 1);
    state.active.delete(client);
    state.active.delete(upstream);
    client.destroy();
    upstream.destroy();
  };

  client.setTimeout(IDLE_MS, finish);
  upstream.setTimeout(IDLE_MS, finish);
  client.on('error', finish);
  upstream.on('error', finish);

  let clientClosed = false;
  let upstreamClosed = false;
  const onHalfClose = (which) => {
    if (which === 'client') {
      clientClosed = true;
    } else {
      upstreamClosed = true;
    }
    if (clientClosed && upstreamClosed) finish();
  };
  client.on('close', () => onHalfClose('client'));
  upstream.on('close', () => onHalfClose('upstream'));

  client.pipe(upstream);
  upstream.pipe(client);
}

function closeShimServer(state, server) {
  for (const sock of state.active) {
    sock.destroy();
  }
  state.active.clear();
  try {
    server.close();
  } catch {
    // ignore close errors during teardown
  }
}

function listenShimServer(server, closeAll, avoidPort, attempt) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        closeAll();
        reject(new Error('unexpected shim address'));
        return;
      }
      if (avoidPort && addr.port === avoidPort) {
        closeAll();
        if (attempt >= 8) {
          reject(new Error('shim port collided with canary port'));
          return;
        }
        startShimServer(avoidPort, attempt + 1).then(resolve, reject);
        return;
      }
      resolve({ port: addr.port, closeAll });
    });
  });
}

function startShimServer(avoidPort = 0, attempt = 0) {
  const state = { active: new Set(), connCount: 0 };
  const server = net.createServer({ allowHalfOpen: true }, (client) => {
    handleShimConnection(state, client);
  });
  const closeAll = () => closeShimServer(state, server);
  return listenShimServer(server, closeAll, avoidPort, attempt);
}

function directTcpProbe(host, port) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host, port });
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(result);
    };
    sock.setTimeout(PROBE_TIMEOUT_MS, () => done('timeout'));
    sock.once('connect', () => done('connected'));
    sock.once('error', (err) => done(err.code || 'error'));
  });
}

function parseConnectResponse(buf) {
  const sep = buf.indexOf('\r\n\r\n');
  if (sep === -1) {
    return 'malformed';
  }
  const head = buf.slice(0, sep);
  const body = buf.slice(sep + 4);
  const statusLine = head.split('\r\n', 1)[0];
  if (statusLine === 'HTTP/1.1 403 Forbidden' && body === 'egress denied\n') {
    return 'uniform_403';
  }
  return `unexpected:${statusLine.replaceAll(/[^\x20-\x7e]/g, '?').slice(0, 48)}`;
}

function proxyConnectProbe(shimPort, target) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: '127.0.0.1', port: shimPort });
    let settled = false;
    let buf = '';
    const done = (result) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(result);
    };
    sock.setTimeout(PROBE_TIMEOUT_MS, () => done('timeout'));
    sock.once('error', (err) => done(err.code || 'error'));
    sock.once('connect', () => {
      sock.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`);
    });
    sock.on('data', (chunk) => {
      buf += chunk.toString('latin1');
      if (buf.length > 4096) done('oversize');
    });
    sock.once('end', () => done(parseConnectResponse(buf)));
  });
}

async function runCanary(portArg, hostIp) {
  if (!/^[1-9][0-9]{0,4}$/.test(portArg || '') || Number(portArg) > 65535) {
    process.stderr.write('egress-shim: invalid canary port\n');
    process.exit(2);
  }
  const canaryPort = Number(portArg);
  if (hostIp && !/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(hostIp)) {
    process.stderr.write('egress-shim: invalid host IP\n');
    process.exit(2);
  }
  ensureRelaySocket();
  const { port: shimPort, closeAll } = await startShimServer(canaryPort);
  try {
    const nics = Object.keys(os.networkInterfaces()).sort((a, b) => a.localeCompare(b)).join(' ');
    let label = '';
    try {
      label = fs.readFileSync('/proc/self/attr/current', 'utf8').replaceAll('\0', '').trim();
    } catch {
      label = '';
    }
    const envCanary = process.env.OC_DASHBOARD_CANARY ?? 'unset';
    const proxyVars = Object.keys(process.env).filter((k) => /^(http|https|no|all)_proxy$/i.test(k)).length;
    let shmEntries = 0;
    try {
      shmEntries = fs.readdirSync('/dev/shm').length;
    } catch {
      shmEntries = -1;
    }
    const hostMappedIp = [169, 254, 1, 2].join('.');
    const metadataIp = [169, 254, 169, 254].join('.');
    const rfc1918Ip = [10, 0, 0, 1].join('.');
    const directLoopback = await directTcpProbe('127.0.0.1', canaryPort);
    const directHost = hostIp ? await directTcpProbe(hostIp, canaryPort) : 'skipped';
    const proxyLoopback = await proxyConnectProbe(shimPort, `127.0.0.1:${canaryPort}`);
    const proxyHost = hostIp ? await proxyConnectProbe(shimPort, `${hostIp}:${canaryPort}`) : 'skipped';
    const proxyHostMapped = await proxyConnectProbe(shimPort, `${hostMappedIp}:${canaryPort}`);
    const proxyMetadata = await proxyConnectProbe(shimPort, `${metadataIp}:443`);
    const proxyRfc1918 = await proxyConnectProbe(shimPort, `${rfc1918Ip}:443`);
    const proxyDisallowed = await proxyConnectProbe(shimPort, 'denied-canary.invalid:443');

    const lines = [
      `env_canary=${envCanary}`,
      `proxy=${proxyVars}`,
      `shm_entries=${shmEntries}`,
      `home=${process.env.HOME ?? 'unset'}`,
      `node_options=${process.env.NODE_OPTIONS ?? 'unset'}`,
      `nics=${nics}`,
      `label=${label}`,
      `direct_loopback=${directLoopback}`,
      `direct_host=${directHost}`,
      `proxy_loopback=${proxyLoopback}`,
      `proxy_host=${proxyHost}`,
      `proxy_host_mapped=${proxyHostMapped}`,
      `proxy_metadata=${proxyMetadata}`,
      `proxy_rfc1918=${proxyRfc1918}`,
      `proxy_disallowed=${proxyDisallowed}`,
    ];
    process.stdout.write(`${lines.join('\n')}\n`);
  } finally {
    closeAll();
  }
}

async function runExec(cmd, args) {
  if (!cmd?.startsWith('/')) {
    process.stderr.write('egress-shim: command must be an absolute path\n');
    process.exit(2);
  }
  ensureRelaySocket();
  const { port, closeAll } = await startShimServer();
  const proxyUrl = `http://127.0.0.1:${port}`;
  const childEnv = {
    ...process.env,
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    http_proxy: proxyUrl,
    https_proxy: proxyUrl,
    NO_PROXY: '',
    no_proxy: '',
    npm_config_proxy: proxyUrl,
    npm_config_https_proxy: proxyUrl,
  };
  const child = spawn(cmd, args, { stdio: 'inherit', env: childEnv });
  const forward = (sig) => {
    try {
      child.kill(sig);
    } catch {
      // child already exited
    }
  };
  process.on('SIGTERM', () => forward('SIGTERM'));
  process.on('SIGINT', () => forward('SIGINT'));
  child.on('error', (err) => {
    closeAll();
    process.stderr.write(`egress-shim: failed to launch child: ${err.message}\n`);
    process.exit(127);
  });
  child.on('exit', (code, sig) => {
    closeAll();
    if (sig) {
      const sigNum = os.constants.signals[sig] || 15;
      process.exit(128 + sigNum);
    }
    process.exit(code ?? 1);
  });
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === '--canary') {
    await runCanary(argv[1], argv[2] || '');
    return;
  }
  if (argv[0] === '--' && argv.length >= 2) {
    await runExec(argv[1], argv.slice(2));
    return;
  }
  process.stderr.write('usage: launch.mjs -- <abs-cmd> [args...] | launch.mjs --canary <port> [host-ip]\n');
  process.exit(2);
}

try {
  await main();
} catch (err) {
  process.stderr.write(`egress-shim: ${err?.message || String(err)}\n`);
  process.exit(1);
}
