# prd_e3: Postgres with TLS by default

Parent: [prd_e](prd_e.md) · related: [prd_a](prd_a.md)

- [ ] Start Postgres with `ssl=on`, using the instance leaf (`ssl_cert_file`, `ssl_key_file`; the key
      copied with the `postgres` owner and mode 0600, as Postgres requires), enforcing **TLS 1.3
      minimum** (`ssl_min_protocol_version=TLSv1.3`) and `TLS_AES_256_GCM_SHA384` with ECDSA
      P-384/SHA-384 leaf certificates (NSA PP-26-4956 / CNSA 2.0 alignment, 2026-12-04):
      - **PostgreSQL 18+:** enforce `ssl_tls13_ciphers=TLS_AES_256_GCM_SHA384` and hybrid
        post-quantum key exchange (`ssl_groups=SecP384r1MLKEM1024:X25519MLKEM768:secp384r1` when
        `$PG_IMAGE`'s OpenSSL 3.5+ supports ML-KEM, falling back to `secp384r1` on OpenSSL < 3.5).
      - **PostgreSQL 17:** enforce `TLS_AES_256_GCM_SHA384` via a complete host-rendered OpenSSL 3.x
        `OPENSSL_CONF` secret (with `config_diagnostics = 1`) and classical `-c ssl_ecdh_curve=secp384r1`
        (hybrid ML-KEM on managed Postgres requires PostgreSQL 18+ because PostgreSQL 17's
        `initialize_ecdh()` overrides `OPENSSL_CONF` `Groups`). Refuse unsupported PostgreSQL major
        versions (`< 17` or unknown builds) and verify server enforcement unconditionally on every
        startup via an independent pod-local `$AGENT_IMG` (`OPENSSL_CONF=/dev/null`) probe rejecting
        plain TCP, TLS 1.2, `TLS_AES_128_GCM_SHA256`, and `prime256v1` (even when `$PG_IMAGE` lacks
        an `openssl` CLI binary).
- [ ] `pg_hba.conf` (the script-owned template from [prd_a](prd_a.md)): `hostssl … scram-sha-256` for
      TCP and `hostnossl all all all reject`. **Decision (2026-11-15): TLS required**; plain TCP is
      rejected.
- [ ] The agent and the host use `sslmode=verify-full` against the CA, with host `feat-a.<suffix>`.
- [ ] Print the host connection string with `sslmode=verify-full&sslrootcert=…`.
