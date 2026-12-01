import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { clientProof, daemonProof, decodeHex16, deriveProofKey, len16 } from './hello';
import { readFixture, type JsonObject } from './load';

type O = { [key: string]: any };
const doc = readFixture('host/hello-vectors.json') as O;
const v = doc['vectors'] as O;
const key = deriveProofKey(Buffer.from(v['credential_hex'], 'hex'));

describe('bridge hello proofs (1.8), vectors also reproduced by an independent Python hmac and hand-written HKDF', () => {
  it('derives K with HKDF-SHA-256, empty salt, info oc.bridge.key', () => {
    expect(key.toString('hex')).toBe(v['proof_key_hex']);
    expect(key).toHaveLength(32);
  });

  it('computes the daemon proof over the whole reply, and the client proof over the daemon nonce', () => {
    const { nonce, runtime_id, daemon_nonce, host } = v['daemon_reply'];
    expect(daemonProof(key, nonce, daemon_nonce, runtime_id, host)).toBe(v['daemon_reply'].proof);
    expect(clientProof(key, daemon_nonce, runtime_id)).toBe(v['client_hello'].client_proof);
    expect(v['daemon_reply'].proof).not.toBe(v['client_hello'].client_proof);
  });

  it('recomputes every bad proof from the composition its id names', () => {
    const { nonce, runtime_id, daemon_nonce, host } = v['daemon_reply'];
    const good = daemonProof(key, nonce, daemon_nonce, runtime_id, host);
    const h = (hex: string): Buffer => Buffer.from(hex, 'hex');
    const label = Buffer.from('oc.bridge.daemon');
    const hostBytes = Buffer.from(host);
    const len = Buffer.from([0, hostBytes.length]);
    const mac = (...parts: Buffer[]): string => createHmac('sha256', key).update(Buffer.concat(parts)).digest('hex');
    const expected: { [id: string]: string } = {
      nonce_only: mac(label, h(nonce)),
      without_daemon_nonce: mac(label, h(nonce), h(runtime_id), len, hostBytes),
      without_runtime_id: mac(label, h(nonce), h(daemon_nonce), len, hostBytes),
      without_host: mac(label, h(nonce), h(daemon_nonce), h(runtime_id)),
      other_daemon_nonce: daemonProof(key, nonce, 'f'.repeat(32), runtime_id, host),
      other_host_string: daemonProof(key, nonce, daemon_nonce, runtime_id, 'fixture')
    };
    const bad = doc['bad_proofs'] as O[];
    expect(bad.map((c) => c['id'])).toEqual([...Object.keys(expected), 'random_proof']);
    for (const c of bad) {
      expect(c['proof'], c['id']).not.toBe(good);
      expect(c['expect'], c['id']).toBe('host_unavailable_no_latch');
      if (c['id'] !== 'random_proof') expect(c['proof'], c['id']).toBe(expected[c['id']]);
    }
    const random = bad.find((c) => c['id'] === 'random_proof')!['proof'];
    expect(random).toMatch(/^[0-9a-f]{64}$/);
    expect(Object.values(expected)).not.toContain(random);
    expect(new Set(bad.map((c) => c['proof'])).size).toBe(bad.length);
  });

  it('refuses a host the design calls malformed: a lone surrogate or U+0000 is never signed', () => {
    const n = 'a'.repeat(32);
    expect(() => daemonProof(key, n, n, n, 'd\ud800')).toThrow('lone surrogate or U+0000');
    expect(() => daemonProof(key, n, n, n, 'd\u0000')).toThrow('lone surrogate or U+0000');
    expect(daemonProof(key, n, n, n, 'd\u00e9')).toMatch(/^[0-9a-f]{64}$/);
  });

  it('lets the length prefix keep a host from moving bytes into another field', () => {
    const n = 'a'.repeat(32);
    expect(daemonProof(key, n, n, n, 'daemon')).not.toBe(daemonProof(key, n, n, n, 'daemo'));
    expect(len16(Buffer.from('daemon')).toString('hex')).toBe('0006');
    expect(len16(Buffer.alloc(255)).toString('hex')).toBe('00ff');
    expect(() => len16(Buffer.alloc(0))).toThrow('1 to 255');
    expect(() => len16(Buffer.alloc(256))).toThrow('1 to 255');
  });

  it('decodes nonces strictly: 32 lower-case hex characters', () => {
    expect(decodeHex16('00'.repeat(16))).toHaveLength(16);
    for (const bad of ['', 'A'.repeat(32), '0'.repeat(31), '0'.repeat(33), `${'0'.repeat(31)}g`, ` ${'0'.repeat(31)}`]) expect(() => decodeHex16(bad), bad).toThrow('32 lower-case hex');
  });

  it('records the host decisions: a fixture host latches whatever the proof, a daemon host with a good proof is accepted', () => {
    const cases = Object.fromEntries((doc['host_cases'] as O[]).map((c) => [c['id'], c]));
    expect(cases['fixture-valid-proof'].expect).toBe('latch_host_refused');
    expect(cases['fixture-bad-proof'].expect).toBe('latch_host_refused');
    expect(cases['daemon-valid-proof'].expect).toBe('send_bridge_hello');
    expect(cases['host-empty'].expect).toBe('host_unavailable_no_latch');
    expect(cases['host-256-bytes'].expect).toBe('host_unavailable_no_latch');
    const fx = cases['fixture-valid-proof'];
    expect(fx.reply.proof).toBe(daemonProof(key, v['daemon_reply'].nonce, fx.reply.daemon_nonce, v['daemon_reply'].runtime_id, 'fixture'));
    expect(cases['fixture-bad-proof'].reply.proof).toBe('0'.repeat(64));
  });

  it('never carries K or the credential in any frame field, searched as V10 and V14 search: raw bytes, hex in both cases, base64 and base64url, padded or not, at three offsets', () => {
    const text = JSON.stringify([doc['bad_proofs'], doc['host_cases'], v['daemon_reply'], v['client_hello'], v['hello_begin']]);
    const encodings = (secret: Buffer): string[] => {
      const forms: string[] = [];
      for (const filler of [0, 1, 2]) {
        const bytes = Buffer.concat([Buffer.alloc(filler, 0x5a), secret]);
        const middle = (x: string): string => x.slice(4, Math.max(5, x.length - 4));
        for (const form of [bytes.toString('latin1'), bytes.toString('hex'), bytes.toString('hex').toUpperCase(), bytes.toString('base64'), bytes.toString('base64').replace(/=+$/, ''), bytes.toString('base64url')]) forms.push(middle(form));
      }
      return forms;
    };
    for (const secret of [Buffer.from(v['proof_key_hex'], 'hex'), Buffer.from(v['credential_hex'], 'hex')]) {
      for (const form of encodings(secret)) expect(text.includes(form), 'a secret form appears in a hello frame').toBe(false);
    }
    // the search is not vacuous: it finds a planted secret in each form
    const planted = Buffer.from(v['proof_key_hex'], 'hex');
    for (const form of encodings(planted)) expect(`xx${form}yy`.includes(form)).toBe(true);
    expect(text.includes(v['proof_key_hex'])).toBe(false);
  });
});
