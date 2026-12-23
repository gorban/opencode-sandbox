// host/ data (digest vectors, payloads, inbox rows), session/ files, crew/generation-log.json.
import { putFile, MARKER, canaryFor, t, files } from './lib.mjs';
import { payloadDigest, canonicalJson, pyDumps, runParametersCanonical, runParametersDigest, sha256Hex } from '../digests.ts';
import { LEASE_INPUTS_RAW } from './crew-parts.mjs';
import { clientProof, daemonProof, deriveProofKey } from '../hello.ts';
import { createHash, createHmac } from 'node:crypto';

const synthPayload = (n, o = {}) => ({
  format_version: 1, incarnation: 'c0ffee00c0ffee00c0ffee00c0ffee01', request_id: `req-synth-${n}`, revision: 1,
  subject: { worker_enrollment: 'local', job_incarnation: 'inc-synth-01', channel: 'dashboard' }, operator_session: 'op-session-synth',
  intent: 'apply_once', operation: 'apply', alias: 'synth-alias', pin: { target: 'synth-target', revision: 'rev-synth', alias_generation: 1 },
  scope: 'synthetic-scope', reference: 'ref-synth', capability: 'cap-synth', expires_at: 1000, ...o
});
export const PAYLOADS = [
  ['ascii', synthPayload('ascii')],
  ['non-ascii', synthPayload('non-ascii', { alias: 'caf\u00e9-alias' })],
  ['astral', synthPayload('astral', { scope: 'tree-\u{1F332}' })],
  ['u2028', synthPayload('u2028', { scope: 'line\u2028break' })],
  ['del', synthPayload('del', { scope: 'del\u007fchar' })],
  ['quotes-and-controls', synthPayload('qc', { scope: 'q"uote\\back\ttab\nnl' })]
];

export function buildHost() {
  putFile('host/payloads.json', { scenario: 'host-vectors', origin: 'm3.6-new', extra: { note: 'Synthetic oc_controller.Payload records of the current format_version 1 shape (14 fields). The DP-47 Payload (kind, expires_at_ms, body) has not landed, so Tier A card digests in the frames are placeholders.', payloads: PAYLOADS.map(([id, payload]) => ({ id, payload })) } });

  const canon = runParametersCanonical(LEASE_INPUTS_RAW);
  const domain = 'oc-wf-params-v1:';
  const wrongs = {
    canonical_through_json_dumps_twice: sha256Hex(domain + pyDumps(canon, { ensureAscii: false })),
    ensure_ascii_true: sha256Hex(domain + pyDumps(LEASE_INPUTS_RAW, { ensureAscii: true })),
    no_domain_tag: sha256Hex(canon)
  };
  const canonVectors = [['ascii', { a: 1, b: 'x' }], ['non-ascii', { s: 'caf\u00e9' }], ['astral', { s: '\u{1F332}' }], ['u2028', { s: 'a\u2028b' }], ['del', { s: 'a\u007fb' }], ['sorted-keys', { b: 1, a: { d: 2, c: [3, null, true] } }]]
    .map(([id, value]) => ({ id, value, canonical_ensure_ascii_false: canonicalJson(value), sha256_ensure_ascii_false: sha256Hex(canonicalJson(value)), canonical_ensure_ascii_true: pyDumps(value, { ensureAscii: true }), sha256_ensure_ascii_true: sha256Hex(pyDumps(value, { ensureAscii: true })) }));
  putFile('host/digest-vectors.json', {
    scenario: 'host-vectors', origin: 'm3.6-new',
    extra: {
      note: 'run_parameters is fixed by hand (V16(d)); a second implementation (Python hashlib) reproduced it independently. Only payload, canonical_json and run_parameters kinds are computed here; every other digest kind in the frames is a marked placeholder (host/placeholders.json).',
      vectors: {
        payload: PAYLOADS.map(([id, payload]) => ({ id, digest: payloadDigest(payload) })),
        canonical_json: canonVectors,
        run_parameters: { id: 'pl-lease-pending', inputs: LEASE_INPUTS_RAW, canonical: canon, digest: runParametersDigest(LEASE_INPUTS_RAW), must_not_equal: wrongs }
      }
    }
  });

  putFile('host/inbox-rows.json', {
    scenario: 'host-rows', origin: 'm3.6-new',
    extra: {
      note: 'Host-side rows for the T8 partition and the lane_paused clamp; invisible in a projection (3.4 (c)). Column names follow prd_n3 and the 1.3 text; the row shape is a guess.',
      rows: [
        { id: 't8-operator-gate', source_kind: 'host_workflow_engine', dedupe_key: 'dk-pl-t8', lane_paused: 1, expect: { partition: 'operator_gate', projected_lane_paused: 1 } },
        { id: 't8-advisory-same-dedupe-key', source_kind: 'orchestrator_advisory', dedupe_key: 'dk-pl-t8', lane_paused: 0, expect: { partition: 'advisory', projected_lane_paused: 0, separate_item_from: 't8-operator-gate' } },
        { id: 'advisory-claims-lane-paused', source_kind: 'orchestrator_advisory', dedupe_key: 'dk-pl-clamp', claimed_lane_paused: 1, expect: { stored_lane_paused: 0, projected_lane_paused: 0 } }
      ]
    }
  });
}

// ---- generation log (fixtures.md "Restart runs, scenarios and pairs") --------------------------
const G = (n, branch, kind, run_id, generation, at, ...rest) => {
  const [approved_at = null, extra = {}] = rest;
  return { n, branch, kind, run_id, generation, at: t(at), approved_at: approved_at ? t(approved_at) : null, ...extra };
};
export const GEN_LOG = {
  branches: [
    { id: 'main', parent: null, fork_at: null, scenarios: ['pl-idle', 'pl-lease-pending', 'pl-lease-withheld', 'pl-ship-running', 'pl-verify-running', 'pl-verify-failed', 'pl-gate-open', 'pl-gate-evidence-spooled', 'pl-gate-too-large', 'pl-gate-too-large-17', 'pl-gate-pin-anomaly', 'pl-gate-pin-anomaly-badid', 'pl-gate-pin-anomaly-norun', 'pl-gate-pin-anomaly-noplan', 'pl-gate-revised', 'pl-gate-target-changed', 'pl-gate-superseded', 'pl-gate-expired', 'pl-completed'] },
    { id: 'gate-run-paused', parent: 'main', fork_at: t('15:53:12'), scenarios: ['pl-gate-run-paused'] },
    { id: 'decision-side', parent: null, fork_at: null, scenarios: ['pl-decision-open', 'pl-decision-open-reject', 'pl-decision-revised'] },
    { id: 'restart', parent: null, fork_at: null, scenarios: ['pl-restart-paused', 'pl-restart-degraded', 'pl-restart-recovered', 'pl-resumed', 'pl-restart-observe-only'] },
    { id: 'restart-changed', parent: 'restart', fork_at: t('15:42:30'), scenarios: ['pl-restart-changed', 'pl-restart-reissued'] },
    { id: 'restart-twice', parent: 'restart', fork_at: t('15:42:30'), scenarios: ['pl-restart-twice', 'pl-restart-twice-observe-only'] }
  ],
  allocations: [
    G(1, 'main', 'first_lease', 'run-pl-01', 1, '15:33:10', '15:33:10'),
    G(2, 'gate-run-paused', 'card_entry', 'run-pl-01', 2, '15:57:10', null, { request_id: 'apr-pl-06' }),
    G(3, 'decision-side', 'first_lease', 'run-pl-06', 1, '15:34:00', '15:34:00'),
    G(1, 'restart', 'first_lease', 'run-pl-01', 1, '15:33:10', '15:33:10'),
    G(2, 'restart', 'first_lease', 'run-pl-05', 2, '15:34:10', '15:34:10'),
    G(3, 'restart', 'first_lease', 'run-pl-02', 3, '15:34:40', '15:34:40'),
    G(4, 'restart', 'first_lease', 'run-pl-04', 4, '15:35:00', '15:35:00'),
    G(5, 'restart', 'first_lease', 'run-pl-03', 5, '15:35:20', '15:35:20'),
    G(6, 'restart', 'auto_resume', 'run-pl-03', 6, '15:41:06', '15:41:06'),
    G(7, 'restart', 'card_entry', 'run-pl-01', 7, '15:41:30', '15:43:10', { request_id: 'apr-pl-02' }),
    G(8, 'restart', 'card_entry', 'run-pl-05', 8, '15:41:30', '15:43:10', { request_id: 'apr-pl-02' }),
    G(9, 'restart-changed', 'card_entry', 'run-pl-01', 9, '15:43:30', null, { request_id: 'apr-pl-05' }),
    G(9, 'restart-twice', 'auto_resume', 'run-pl-03', 9, '15:48:06', '15:48:06'),
    G(10, 'restart-twice', 'card_entry', 'run-pl-01', 10, '15:48:30', null, { request_id: 'apr-pl-03' }),
    G(11, 'restart-twice', 'card_entry', 'run-pl-05', 11, '15:48:30', null, { request_id: 'apr-pl-03' })
  ]
};
export function buildGenLog() {
  putFile('crew/generation-log.json', { scenario: 'generation-log', origin: 'm3.6-new', now: t('15:30'), extra: { note: 'One monotonic sequence per world; branches are alternative timelines (numbers repeat across them). An ancestor record counts in a branch as of the fork time: its approved_at is effective only when it is at or before the fork. run-pl-03 is a Wave 2 shape: its frames are in pl-restart-observe-only (generation 6) and pl-restart-twice-observe-only (generation 9), not in the Wave 1 restart scenarios.', ...GEN_LOG } });
}

// ---- session/ -----------------------------------------------------------------------------------
export function buildSession() {
  // The auth-plane files carry the file canary as the session alias (a 32 character [a-z2-7] value is a valid read_session_id) and in `canary`.
  const auth = (rel, generation, ttl) => putFileAuth(rel, (canary) => ({ session: { read_session_id: canary, session_generation: generation, csrf_token: 'c'.repeat(43), expires_in_ms: ttl, canary } }));
  auth('session/session.gen1.json', 1, 60000);
  auth('session/session.gen2.json', 2, 60000);
  auth('session/session.ttl50.json', 1, 50);
  auth('session/session.gen2-ttl50.json', 2, 50);
  const rejects = [
    ['H24-session-id-blank', 'read_session_id', ' ', 'web-ui workspace.test.mjs:43'],
    ['H24-code-bad', 'code', 'bad', 'transport.test.mjs'], ['H24-code-44', 'code', null, 'transport.test.mjs', { unit: 'a', count: 44 }],
    ['H24-code-42-dot', 'code', null, 'transport.test.mjs', { unit: 'a', count: 42, suffix: '.' }], ['H24-code-42-space', 'code', null, 'transport.test.mjs', { unit: 'a', count: 42, suffix: ' ' }],
    ['H24-code-bad-code', 'code', 'bad-code', 'dashboard.spec.mjs:90'],
    ['H25-ttl-0', 'expires_in_ms', 0, 'transport.test.mjs'], ['H25-ttl-1800001', 'expires_in_ms', 1800001, 'transport.test.mjs'], ['H25-ttl-float', 'expires_in_ms', 1.5, 'transport.test.mjs'],
    ['H25-generation-object', 'session_generation', { bad: true }, 'transport.test.mjs'], ['H25-body-4097', 'body', null, 'transport.test.mjs', { bytes: 4097 }]
  ];
  putFileAuth('session/auth.json', (canary) => ({
    auth: { code: 'q'.repeat(43), canary, note: 'spike data; the fixture server mints its own random code (1.8), so no host accepts this value' },
    rejects: rejects.map(([id, field, value, source, expand]) => ({ id, field, value, ...(expand ? { expand } : {}), expect: 'R', source, canary }))
  }));
}

/** Auth-plane file: not a contract frame, validated by auth-file.schema.json (no `contract` key). */
function putFileAuth(rel, build) {
  if (files.has(rel)) throw new Error(`duplicate ${rel}`);
  files.set(rel, { _fixture_marker: MARKER, scenario: 'session', _origin: 'web-ui-spike', ...build(canaryFor(rel)) });
}

// ---- host/hello-vectors.json (1.8 Hello row; V14, V10) -------------------------------------------
export function buildHello() {
  const lab = (l) => createHash('sha256').update(`oc-fixture/hello/${l}`).digest();
  const hex16 = (l) => lab(l).subarray(0, 16).toString('hex');
  const credential = lab('credential'); // synthetic; the real credential is never in a fixture
  const key = deriveProofKey(credential);
  const nonce = hex16('nonce'), runtime_id = hex16('runtime_id'), daemon_nonce = hex16('daemon_nonce');
  const proof = daemonProof(key, nonce, daemon_nonce, runtime_id, 'daemon');
  const bad = (id, p) => ({ id, proof: p, expect: 'host_unavailable_no_latch' });
  const other = 'f'.repeat(32);
  // compositions that leave one input out, built with the same label and byte rules
  const wrong = {
    nonce_only: hmacOf(key, [Buffer.from('oc.bridge.daemon'), Buffer.from(nonce, 'hex')]),
    without_daemon_nonce: hmacOf(key, [Buffer.from('oc.bridge.daemon'), Buffer.from(nonce, 'hex'), Buffer.from(runtime_id, 'hex'), Buffer.from([0, 6]), Buffer.from('daemon')]),
    without_runtime_id: hmacOf(key, [Buffer.from('oc.bridge.daemon'), Buffer.from(nonce, 'hex'), Buffer.from(daemon_nonce, 'hex'), Buffer.from([0, 6]), Buffer.from('daemon')]),
    without_host: hmacOf(key, [Buffer.from('oc.bridge.daemon'), Buffer.from(nonce, 'hex'), Buffer.from(daemon_nonce, 'hex'), Buffer.from(runtime_id, 'hex')])
  };
  const fixtureReply = (p) => ({ host: 'fixture', proof: p, daemon_nonce });
  putFile('host/hello-vectors.json', {
    scenario: 'hello-vectors', origin: 'm3.6-new',
    extra: {
      note: 'Bridge hello vectors (1.8 Hello row). The credential is a synthetic 32-byte value derived from a label; no real credential is ever in a fixture. The Tauri lane supplies its own reference computation to compare with; these were also reproduced by an independent Python hmac with a hand-written HKDF.',
      vectors: {
        credential_hex: credential.toString('hex'), proof_key_hex: key.toString('hex'),
        hello_begin: { nonce, runtime_id },
        daemon_reply: { nonce, runtime_id, host: 'daemon', daemon_nonce, proof },
        client_hello: { runtime_id, daemon_nonce, client_proof: clientProof(key, daemon_nonce, runtime_id) }
      },
      bad_proofs: [
        bad('nonce_only', wrong.nonce_only), bad('without_daemon_nonce', wrong.without_daemon_nonce), bad('without_runtime_id', wrong.without_runtime_id), bad('without_host', wrong.without_host),
        bad('other_daemon_nonce', daemonProof(key, nonce, other, runtime_id, 'daemon')), bad('other_host_string', daemonProof(key, nonce, daemon_nonce, runtime_id, 'fixture')),
        bad('random_proof', lab('random-proof').toString('hex'))
      ],
      host_cases: [
        { id: 'daemon-valid-proof', reply: { host: 'daemon', proof, daemon_nonce }, expect: 'send_bridge_hello' },
        { id: 'fixture-valid-proof', reply: fixtureReply(daemonProof(key, nonce, daemon_nonce, runtime_id, 'fixture')), expect: 'latch_host_refused' },
        { id: 'fixture-bad-proof', reply: fixtureReply('0'.repeat(64)), expect: 'latch_host_refused' },
        { id: 'host-empty', reply: { host: '', proof: '0'.repeat(64), daemon_nonce }, expect: 'host_unavailable_no_latch' },
        { id: 'host-256-bytes', reply: { host: 'h'.repeat(256), proof: '0'.repeat(64), daemon_nonce }, expect: 'host_unavailable_no_latch' }
      ]
    }
  });
}
function hmacOf(key, parts) { return createHmac('sha256', key).update(Buffer.concat(parts)).digest('hex'); }
