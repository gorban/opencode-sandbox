# prd_e: Local HTTPS / TLS per instance

[Index](README.md) · children: [prd_e1](prd_e1.md) (CA and trust), [prd_e2](prd_e2.md) (per-instance certificates), [prd_e3](prd_e3.md) (Postgres TLS) · [Gate 1 walkthrough](spikes/e1/GATE1_WALKTHROUGH.md)

## Goal

An app in instance `feat-a` serves `https://feat-a.<suffix>` with a certificate that is trusted both by
the pod's Chromium and by the host's browsers and tools, using the same URL on the same port. Postgres
at `feat-a.<suffix>:5432` uses TLS by default. Depends on [prd_d](prd_d.md) for the name and address.

## Reference: api-agent (`~/construct/api-agent`)

- Tools are pinned in `mise.toml` with `locked = true` and checksums in `mise.lock`:
  `"aqua:FiloSottile/mkcert" = { version = "1.4.4", lazy = true }` and
  `"conda:openssl" = { version = "3.5.9", lazy = true }`.
- `src/api_agent/runtime/https.py`: runs `mkcert -install` interactively (the trust prompt), reads
  `mkcert -CAROOT`, and issues certificates into a staging directory under a directory lock. Keys must
  be regular files, owned by the user, mode 0600 (no symlinks). Existing certificates are reused while
  their SANs match and they aren't close to expiry.

## Security stance

**The CA private key never enters a sandbox.** An agent holding a CA that the host trusts could mint a
certificate for any site (your bank, GitHub) and intercept host traffic. Therefore:

- A dedicated CA for oc-sandbox, separate from the mkcert CA that api-agent uses.
- Constrain the CA's names, including explicit IP constraints. The E1 spike found that a DNS-only
  constraint leaves IP identities unconstrained, while profiles permitting localhost also allow
  impersonation of unrelated loopback services. **Decision (2026-12-04): variant E selected**
  (`*.oc-sandbox.internal` and bare `oc-sandbox.internal` only; all IPv4/IPv6 SANs excluded). Even
  E permits misuse of allowed names if the key leaks, so `ca.key` stays host-only (`0600`) and
  never enters any pod. The spike measured a client matrix and a limited Firefox/Chrome host
  subset; see [prd_e1](prd_e1.md) for results. `mkcert` cannot create constrained CAs; OpenSSL can.
  Direct pinned tools handle both trust installation (`certutil`) and leaf issuance (`openssl`),
  dropping `mkcert` (Option A, 2026-12-02, [prd_f](prd_f.md)).
- Only the instance's **leaf** key and certificate go into its pod, valid solely for
  `feat-a.<suffix>` (DNS-only under selected variant E; see [prd_e2](prd_e2.md)).
- **Cryptographic alignment (2026-12-04, NSA PP-26-4956 / CNSA 2.0):** CA and leaf certificates use
  ECDSA P-384 (`secp384r1`) with `ecdsa-with-SHA384` (avoiding P-256, Ed25519, and RSA < 3072),
  kept behind a single `ALGO_PROFILE` constant in `tools/oc_tls.py` so swapping to `ML-DSA-87`
  (`id-ml-dsa-87`, OID `2.16.840.1.101.3.4.3.19`) is clean once sandbox client runtimes verify
  ML-DSA X.509 chains. TLS transport targets TLS 1.3 minimum, `TLS_AES_256_GCM_SHA384`, and hybrid
  post-quantum key exchange (`SecP384r1MLKEM1024` / `X25519MLKEM768`) where supported by the server
  and runtime (e.g., PostgreSQL 18+ `ssl_groups` with OpenSSL 3.5+, or Go 1.24+), falling back to
  classical `secp384r1` on PostgreSQL 17 (whose `initialize_ecdh()` overrides `OPENSSL_CONF`
  `Groups`) or older runtimes lacking ML-KEM.

## Items

- [ ] CA creation and trust installation on the host and in pods ([prd_e1](prd_e1.md)).
- [ ] Per-instance leaf certificates, renewal, and where apps find them ([prd_e2](prd_e2.md)).
- [ ] Postgres with TLS by default ([prd_e3](prd_e3.md)).
- [ ] Tool pinning via mise ([prd_f](prd_f.md); pinned tools and NSS trust landed on `main` in
      PRs #289, #303, #307, #308; caller wiring in `oc-sandbox` follows in PR-E2).
- [x] Certificates for brokered data-source names and the CA they chain to (**Decision 2026-12-04,
      Option 1 — sandbox-only per-instance CA**): brokered external data-source certificates chain
      to a separate per-instance CA constrained to that instance's subtree and trusted **only**
      inside that sandbox pod (never installed in host trust stores), keeping host-trusted Option E
      CA scope strictly limited to user-facing instance leaves (web apps, managed Postgres, and
      Docker-in-Docker services). **Mirror of [prd_l1a decision 15](prd_l1a.md#decisions-and-open-items)**
      (mirrored in `docs/prds/prd_l1a.md` via the coordinated companion PRD L1a decisions PR before
      E1/E2 implementation begins). The broker's leaf keys stay out of the pod, unlike the app leaf
      of [prd_e2](prd_e2.md).

Estimated time: 2–4 days after [prd_d](prd_d.md).

- [ ] **Human review**: checked only when the user says so
