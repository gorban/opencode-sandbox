// The bridge hello proofs of Walkthrough 1.8 (Hello row), for the vectors in host/hello-vectors.json.
import { createHmac, hkdfSync } from 'node:crypto';

const enc = (text: string): Buffer => Buffer.from(text, 'utf8');
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/** Strict wire decode: exactly 32 lower-case hex characters, 16 raw bytes. */
export function decodeHex16(value: string): Buffer {
  if (!/^[0-9a-f]{32}$/.test(value)) {
    throw new Error('expected 32 lower-case hex characters');
  }
  return Buffer.from(value, 'hex');
}

/** `K = HKDF-SHA-256(IKM = credential bytes, salt = empty, info = "oc.bridge.key", L = 32)`. */
export function deriveProofKey(credential: Uint8Array): Buffer {
  return Buffer.from(hkdfSync('sha256', credential, Buffer.alloc(0), 'oc.bridge.key', 32));
}

/** `len16(host)`: the byte length of the UTF-8 host as a 2-byte big-endian integer; 1 to 255 bytes only. */
export function len16(hostBytes: Buffer): Buffer {
  if (hostBytes.length < 1 || hostBytes.length > 255) {
    throw new Error('host must be 1 to 255 bytes');
  }
  const out = Buffer.alloc(2);
  out.writeUInt16BE(hostBytes.length);
  return out;
}

/** `proof = HMAC-SHA-256(K, "oc.bridge.daemon" || nonce || daemon_nonce || runtime_id || len16(host) || host)`, hex. */
export function daemonProof(key: Buffer, nonceHex: string, daemonNonceHex: string, runtimeIdHex: string, host: string): string {
  // A host with a lone surrogate or U+0000 is malformed (1.8): refuse it before any byte is built, never let Buffer.from replace it.
  if (LONE_SURROGATE.test(host) || host.includes('\u0000')) {
    throw new Error('host holds a lone surrogate or U+0000');
  }
  const hostBytes = enc(host);
  const input = Buffer.concat([enc('oc.bridge.daemon'), decodeHex16(nonceHex), decodeHex16(daemonNonceHex), decodeHex16(runtimeIdHex), len16(hostBytes), hostBytes]);
  return createHmac('sha256', key).update(input).digest('hex');
}

/** `client_proof = HMAC-SHA-256(K, "oc.bridge.client" || daemon_nonce || runtime_id)`, hex. */
export function clientProof(key: Buffer, daemonNonceHex: string, runtimeIdHex: string): string {
  const input = Buffer.concat([enc('oc.bridge.client'), decodeHex16(daemonNonceHex), decodeHex16(runtimeIdHex)]);
  return createHmac('sha256', key).update(input).digest('hex');
}
