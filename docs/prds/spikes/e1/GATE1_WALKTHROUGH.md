# PRD E Gate 1 Implementation Walkthrough — Local HTTPS / TLS per Instance

Parent PRD: [prd_e.md](../../prd_e.md) · Children: [prd_e1.md](../../prd_e1.md) (CA and trust), [prd_e2.md](../../prd_e2.md) (per-instance leaf certificates), [prd_e3.md](../../prd_e3.md) (Postgres TLS) · Related: [prd_f.md](../../prd_f.md) (pinned host tools & NSS trust), [prd_d.md](../../prd_d.md) (per-instance loopback & DNS), [prd_l1a.md](../../prd_l1a.md) (brokered data-source CA boundary)

## Goal & Scope

Give every `oc-sandbox` instance a host-issued, short-lived TLS leaf certificate valid solely for its instance hostname (`oc-sandbox.internal` for `default`, `<instance>.oc-sandbox.internal` for named instances), signed by a dedicated, name-constrained local CA (**Option E**), trusted automatically by host browsers/tools, in-pod agent runtimes (OpenSSL/`curl`/Python/Node/Go/`libpq`), and pod Chromium, with Postgres requiring TLS (`ssl=on`, `hostssl`, `hostnossl reject`, `sslmode=verify-full`) by default.

### Recorded Decisions Governing This Design

1. **Direct pinned tools — no `mkcert` (`prd_f.md`, Option A, 2026-12-02):** Pinned `openssl` (3.5.9) and `nss` `certutil` (3.118) via `tools/host_tools.py` + `tools/nss_trust.py` handle CA creation, leaf issuance/verification, and host browser NSS trust installation/removal. `mkcert` is dropped.
2. **CA name-constraint profile — Option E (`prd_e1.md`, 2026-12-04):** Permitted strictly for `*.oc-sandbox.internal` and bare `oc-sandbox.internal`; all IPv4 (`0.0.0.0/0.0.0.0`) and IPv6 (`0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0`) SANs are explicitly excluded. Leaf certificates carry `SAN=DNS:<instance-hostname>` only (no `localhost`, `127.0.0.1`, `::1`, IP literals, or wildcards).
3. **Strict two-CA boundary — Decision 15 Option 1 (`prd_e.md` / `prd_l1a.md`, 2026-12-04):**
   - **Host-trusted Option E CA (`$STATE/ca/`):** Serves user-facing instance leaves (`<instance>.oc-sandbox.internal`) for in-pod web apps, managed Postgres, and opt-in Docker-in-Docker (`-D`) services whose ports are opened from the workstation.
   - **Sandbox-only per-instance CA (future `prd_l1a`):** Brokered *external* data-source certificates chain to a completely separate per-instance CA constrained to that instance's subtree and trusted **only** inside that sandbox pod — never installed in host system or host browser trust stores. Out of scope for PRD E PRs; PRD E keeps `$STATE/ca/` and host trust completely separate so `prd_l1a` never touches the host-trusted CA.
   - **Companion mirror ordering:** Decision 15 Option 1 is recorded in `docs/prds/prd_e.md` in PR-E0 and mirrored in `docs/prds/prd_l1a.md` via the coordinated companion PRD L1a decisions PR **before PR-E2 (E1/E2 implementation) begins** (avoiding cross-lane edits to `prd_l1a.md` in PR-E0).
4. **Postgres TLS required (`prd_e3.md`, 2026-11-15):** Plain TCP connections to managed Postgres are unconditionally rejected (`hostnossl all all all reject`); TCP clients use `hostssl … scram-sha-256` with `sslmode=verify-full` against `<instance-hostname>`.
5. **NSA PP-26-4956 / CNSA 2.0 cryptographic alignment (`prd_e.md`, 2026-12-04):**
   - **CA & leaf keys and signatures:** ECDSA P-384 (`secp384r1`, OID `1.3.132.0.34`) with `ecdsa-with-SHA384` (OID `1.2.840.10045.4.3.3`), avoiding P-256, Ed25519, and RSA < 3072.
   - **Crypto agility for `ML-DSA-87`:** Keep all OpenSSL keygen/signing argv and DER ASN.1 SPKI/signature OID expectations behind a single `ALGO_PROFILE` constant (`"ECDSA_P384_SHA384"` today) in `tools/oc_tls.py` so swapping to `ML-DSA-87` (`id-ml-dsa-87`, OID `2.16.840.1.101.3.4.3.19`, already present in pinned OpenSSL 3.5.9) is a single-profile switch once in-sandbox client runtimes verify ML-DSA X.509 chains.
   - **TLS transport profile:** Enforce TLS 1.3 minimum (`ssl_min_protocol_version=TLSv1.3` on managed Postgres and TLS 1.3 minimum in app/DinD examples), AEAD `TLS_AES_256_GCM_SHA384`, and hybrid post-quantum key exchange (`SecP384r1MLKEM1024:X25519MLKEM768:secp384r1`) where supported by both the server and OpenSSL 3.5+ / Go 1.24+ (on managed Postgres, hybrid ML-KEM requires PG 18+ `ssl_groups` + OpenSSL 3.5+; on PG 17, `initialize_ecdh()` overwrites `OPENSSL_CONF` `Groups`, so PG 17 enforces TLS 1.3 + `TLS_AES_256_GCM_SHA384` via full OpenSSL 3.x `OPENSSL_CONF` with classical `-c ssl_ecdh_curve=secp384r1`).
   - **Local integrity/ownership digests:** Local state identifiers (`ca_der_fp`, `leaf_der_fp`, `oc.sha256`, `trust-record.json`, `system-trust.json`) remain SHA-256 to match merged `tools/nss_trust.py` and existing Podman secret labels (local lookup fingerprints, orthogonal to X.509 signing and TLS transport).

### Clean PR Sequence (Zero Sonar Coverage Exclusions, K1-A Compliant)

1. **PR-E0 (this branch `prd-e-gate1`, docs-only Gate 1 walkthrough):** Add `docs/prds/spikes/e1/GATE1_WALKTHROUGH.md`, link it from `docs/prds/prd_e.md`, and record Option E, Decision 15 Option 1, and NSA PP-26-4956 / CNSA 2.0 cryptographic alignment in `docs/prds/prd_e.md`, `docs/prds/prd_e1.md`, `docs/prds/prd_e2.md`, and `docs/prds/prd_e3.md`. Leaves `docs/prds/prd_l1a.md` (mirrored in the coordinated companion PRD L1a decisions PR before PR-E2) untouched.
2. **PR-E1 (K1-A coverage pre-registration):** Register minimal passing placeholder suite `tests/test_oc_tls.py` in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py` (same K1-A pattern as PR-F0 and PR-D1; wait for post-merge `main` SonarCloud green before opening PR-E2).
3. **PR-E2 (`tools/oc_tls.py` + CA, host trust, leaf lifecycle, pod/Chromium/DinD delivery — PRD E1 + E2 + PRD F wiring):**
   - `tools/oc_tls.py`: pure-Python stdlib helper invoking pinned `openssl` via `tools/host_tools.py` and host browser NSS trust via `tools/nss_trust.py`, with a single `ALGO_PROFILE` table (`ECDSA_P384_SHA384` today, extensible to `ML-DSA-87`), pure-Python DER ASN.1 X.509 profile verification, and read-only `inspect-tls` for `-x` attach (100.0% statement & branch coverage, CogC `<= 15`, params `<= 7`, 0 S1192, 0 pragmas, 0 asserts).
   - `oc-sandbox` & `tools/oc_net.py`: reserve `tls` in `RESERVED_NAMES`, wire host-invoked CA creation/verification, elevated system trust anchor install/uninstall + `nss_trust` wiring, per-instance leaf issuance/renewal, content-addressed Podman secrets delivery to `oc-agent` (including merged `ca-bundle.pem`), `oc-chromium` (`nss-tools` + hardened fail-closed NSS init), and `oc-dind` (`/run/oc-tls` read-only for nested DinD services), `running_agent_current()` / `dind_attachable()` drift checks, `-d -i NAME -a` leaf + dynamic secret cleanup, and fail-closed `-d -a` full CA + trust teardown.
   - `tests/test_oc_tls.py` (including all E1 spike matrix assertions, P-384/SHA-384 enforcement and P-256/SHA-256 rejection, invalid CA self-signature, different-anchor refusal, and mixed-success NSS removal tests), `tests/security.sh`, `tests/parallel.sh`, `docs/services.md` & `README.md` (Vite, Next, Node, Python, Caddy, and DinD TLS 1.3 + `TLS_AES_256_GCM_SHA384` + hybrid PQ examples).
4. **PR-E3 (Postgres TLS by default — PRD E3):**
   - `oc-sandbox` & `tools/oc_net.py`: add `openssl` to `Containerfile.agent` so `ensure_postgres` runs an unconditional, independent pod-local TLS enforcement probe on every startup (even when `$PG_IMAGE` omits the `openssl` CLI); validate explicit supported PostgreSQL major version (`>= 17`, refusing `< 17` or unknown builds); upgrade `ensure_postgres` to `v4:scram-tls`, enforce pre-publication/reuse/restart/attach legacy-Postgres quiescence, `hostssl` + `hostnossl reject`, `ssl_min_protocol_version=TLSv1.3` + `TLS_AES_256_GCM_SHA384` (PG 18+ via `ssl_tls13_ciphers` + `ssl_groups` with OpenSSL 3.5+ hybrid PQ `SecP384r1MLKEM1024:X25519MLKEM768:secp384r1` or `secp384r1` fallback; PG 17 via full OpenSSL 3.x `OPENSSL_CONF` secret + classical `-c ssl_ecdh_curve=secp384r1`), `postgres`-owned `0600` leaf key Podman secret, `verify-full` + TLS 1.3/cipher readiness & unconditional negative downgrade-refusal checks (plain TCP, TLS 1.2, `TLS_AES_128_GCM_SHA256`, `prime256v1`), `PGSSLMODE=verify-full` + `PGSSLROOTCERT=/run/oc-tls/ca.pem` in `oc-agent`, updated in-pod `DATABASE_URL` (`postgresql://<user>@${INST_HOST}:5432/<db>?sslmode=verify-full&sslrootcert=/run/oc-tls/ca.pem`), and dual host-side loopback publication (`127.0.0.1:<hp>` + `${INST_ADDR}:<hp>`) forwarding to Postgres's single pod-side `127.0.0.1:5432` listener for explicit `-P <hp>:5432` with matching `validate_existing_ports` / `oc_net.verify_pasta_proc` rules.
   - Full regression tests in `tests/security.sh`, `tests/test_oc_net.py`, and `tests/parallel.sh`.
5. **Interactive Host-Browser Verification (PRD F + PRD E acceptance):** Operator-observed trust check in real Flatpak Firefox and Flatpak Chrome on the workstation (accepts valid instance leaf; rejects out-of-constraint DNS and IP leaves).

### Seam Coordination

- **PRD F (`tools/host_tools.py`, `tools/nss_trust.py`):** Already merged on `main`. PRD E is the production caller that wires `HostToolsRunner`, `nss_trust.discover_nss_dbs`, `nss_trust.install_ca`, and `nss_trust.uninstall_all` into `oc-sandbox` without altering `tools/ci/mise.{toml,lock}` or `tools/dashboard/**`.
- **PRD D (`tools/oc_net.py`, `tools/oc_dns.py`):** PRD E depends on PRD D's canonical pod/instance hostname mapping (`oc` <-> `default` <-> `oc-sandbox.internal`; `oc-<inst>` <-> `<inst>` <-> `<inst>.oc-sandbox.internal`), `--add-host <INST_HOST>:127.0.0.1`, and host split-DNS routing. PR-E2 begins after PRD D lands on `main`.
- **Managed-mode seam (`oc_openai/`, `oc_providers/`):** PR-E2 and PR-E3 do not modify `oc_openai/` or `oc_providers/`. Direct/standard `oc-sandbox` launches receive full TLS secret mounts and env vars immediately; managed-mode `session_spec` TLS secret forwarding will be coordinated separately with the managed-mode owner.

---

## Core Design & Pseudocode

### A. `tools/oc_tls.py` — Option E CA, Leaf Lifecycle, and System Trust Anchor

All `tools/oc_tls.py` commands execute on the host (`"${H[@]}" /usr/bin/python3 -I "$TLS_HELPER" ...`) and reuse `tools/host_tools.py` path-trust primitives (`sandbox_roots`, `validate_private_dir`, `validate_private_regular`, `persistent_flock`, `read_dir_bounded_regular`, `has_control_chars`, `unique_json_object`, `trusted_walk`) plus `tools/nss_trust.py` (`extract_strict_pem_blocks`, `discover_nss_dbs`, `install_ca`, `uninstall_all`, `load_and_validate_records`). Host CA state lives in `$STATE/ca/` (`0700`, never resolving through lexical or resolved `~/opencode-sandbox`).

#### Lock Ordering & Private-File Creation Discipline

- **Lock ordering:** `CA_LOCK_FILE = "ca.lock"` (distinct from `nss_trust.LOCK_FILENAME = "trust-record.lock"`). Whenever both locks are needed, `ca.lock` is ALWAYS acquired before calling `nss_trust.install_ca` / `nss_trust.uninstall_all` (which internally acquire `trust-record.lock`), guaranteeing a strict deadlock-free hierarchy.
- **Zero-window private key creation:** Every key-generation block runs under `old_umask = os.umask(0o077)` restored in `finally`. `openssl genpkey` emits PEM to **stdout** (captured in memory — never creating an ambient-umask file before `chmod`); whenever OpenSSL must read a key by path, `oc_tls.py` writes it through an `os.open(..., os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)` descriptor inside a `0700` per-operation temp directory.
- **No symlink-following `.exists()` checks:** Every presence/identity check uses `os.path.lexists` / `os.lstat` and descriptor-relative `O_DIRECTORY | O_NOFOLLOW` opens (`dir_fd`), requiring regular files (`S_ISREG`), `st_uid == os.geteuid()`, `st_nlink == 1`, and exact mode (`0o600` for keys/receipts/meta, `0o644` for public certs).

#### Constants & Option E X.509 Profiles

```text
CA_STATE_VERSION = 1
CA_PROFILE = "E"
ALGO_PROFILE = "ECDSA_P384_SHA384"   # Single switch point for future "ML_DSA_87" (OID 2.16.840.1.101.3.4.3.19)
ALGO_PROFILES = {
  "ECDSA_P384_SHA384": {
    "keygen_argv": ("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"),
    "sign_digest_argv": ("-sha384",),
    "sig_oid": "1.2.840.10045.4.3.3",        # ecdsa-with-SHA384
    "spki_oid": "1.2.840.10045.2.1",         # id-ecPublicKey
    "spki_param_oid": "1.3.132.0.34",        # secp384r1 (P-384)
  },
  # Future CNSA 2.0 pure-PQ profile once sandbox client runtimes verify ML-DSA X.509 chains:
  # "ML_DSA_87": {
  #   "keygen_argv": ("genpkey", "-algorithm", "ML-DSA-87"),
  #   "sign_digest_argv": (),
  #   "sig_oid": "2.16.840.1.101.3.4.3.19",  # id-ml-dsa-87
  #   "spki_oid": "2.16.840.1.101.3.4.3.19", # id-ml-dsa-87
  #   "spki_param_oid": None,
  # },
}
TLS_MIN_PROTOCOL = "TLSv1.3"
TLS13_CIPHERSUITE = "TLS_AES_256_GCM_SHA384"
TLS_PQ_GROUPS = "SecP384r1MLKEM1024:X25519MLKEM768:secp384r1"
TLS_CLASSICAL_GROUPS = "secp384r1"
DNS_SUFFIX = "oc-sandbox.internal"
CA_ORG = "oc-sandbox"
CA_CN = "oc-sandbox local CA"
CA_DAYS = 3650
LEAF_DAYS = 30
LEAF_RENEW_BEFORE_DAYS = 7
BUNDLE_MAX_BYTES = 2 * 1024 * 1024   # 2 MiB hard cap on agent base CA bundle stdin
CA_LOCK_FILE = "ca.lock"
CA_KEY_FILE = "ca.key"               # mode 0600, host-only, NEVER mounted or stored in Podman secrets
CA_CERT_FILE = "ca.pem"              # mode 0644, public CA certificate
CA_META_FILE = "ca-meta.json"        # mode 0600
NSS_RECORD_FILE = "trust-record.json"       # managed by tools/nss_trust.py (RECORD_FILENAME)
SYSTEM_TRUST_RECEIPT = "system-trust.json"  # mode 0600
SYSTEM_ANCHOR_DIR = Path("/etc/pki/ca-trust/source/anchors")
SYSTEM_ANCHOR_NAME = "oc-sandbox-ca.pem"
SYSTEM_EXTRACTED_BUNDLE = Path("/etc/pki/tls/certs/ca-bundle.crt")

OPTION_E_NAME_CONSTRAINTS = (
  "permitted;DNS:.oc-sandbox.internal,"
  "permitted;DNS:oc-sandbox.internal,"
  "excluded;IP:0.0.0.0/0.0.0.0,"
  "excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0"
)
```

Config files (`ca.cnf`, `leaf.cnf`) are rendered programmatically inside a per-operation `0700` temp directory under `$STATE/ca/` using validated literal values (never `$ENV::` interpolation from caller environment variables and never from `/tmp` or sandbox paths). Every requested hostname is checked against the canonical bijection (`oc` <-> `default` <-> `oc-sandbox.internal`, `oc-<inst>` <-> `<inst>` <-> `<inst>.oc-sandbox.internal` matching `^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$`, excluding `RESERVED_NAMES` including `"tls"` and `relay(-[0-9]+)?`) before touching OpenSSL.

#### Pure-Python DER ASN.1 X.509 Verifier & Exclusive Anchor Verification

Instead of parsing human-readable `openssl x509 -text`, `tools/oc_tls.py` parses the strict single-PEM certificate's DER bytes directly with a bounded pure-Python stdlib ASN.1 DER TLV parser (verifying canonical DER lengths and zero trailing bytes) and pairs it with pinned `openssl verify` using **explicit self-signature checking** and **exclusive anchor pinning** (`-no-CApath -no-CAstore`, so host default trust stores are never consulted):

- **CA certificate invariants (`verify_ca_der_and_pair`):**
  1. Single strict PEM block (`nss_trust.extract_strict_pem_blocks(text, require_single=True)`); SHA-256 of DER bytes is the canonical X.509 certificate fingerprint (`ca_der_fp`).
  2. Public key bytes of `ca.key` (`openssl pkey -pubout -outform DER`) == `SubjectPublicKeyInfo` DER of `ca.pem`.
  3. **Actual self-signature check with exclusive anchor:** `openssl verify -check_ss_sig -no-CApath -no-CAstore -CAfile ca.pem ca.pem` MUST succeed (OpenSSL skips self-signed root signatures unless `-check_ss_sig` is passed explicitly).
  4. `Certificate.signatureAlgorithm` DER bytes strictly equal `TBSCertificate.signature` DER bytes (RFC 5280 §4.1.1.2); signature algorithm OID == `ALGO_PROFILES[ALGO_PROFILE]["sig_oid"]` (`ecdsa-with-SHA384`, `1.2.840.10045.4.3.3`) with `AlgorithmIdentifier.parameters` **absent** (never ASN.1 `NULL`, per RFC 5758 §3.2 and future `id-ml-dsa-87`); SPKI algorithm OID == `spki_oid` (`id-ecPublicKey`, `1.2.840.10045.2.1`) with named curve `spki_param_oid` (`secp384r1`, `1.3.132.0.34`, or absent parameters when `spki_param_oid is None`).
  5. Validity: `notBefore <= now < notAfter` and `notAfter - notBefore <= (CA_DAYS + 1) * 86400`.
  6. Subject & Issuer RDNs strictly equal `{O: "oc-sandbox", CN: "oc-sandbox local CA"}` (no extra attributes).
  7. **Closed X.509v3 extension OID allowlist** (exact set `{2.5.29.19, 2.5.29.15, 2.5.29.30, 2.5.29.14}`; rendered `ca.cnf` `[v3_ca]` sets `authorityKeyIdentifier = none` explicitly so OpenSSL 3.5+ never implicitly injects AKI; any unknown or duplicate extension fails closed):
     - `basicConstraints` (`2.5.29.19`): `critical=TRUE`, `cA=TRUE`, `pathLenConstraint=0`.
     - `keyUsage` (`2.5.29.15`): `critical=TRUE`, exact bitmask `{keyCertSign, cRLSign}` (no `digitalSignature` or other bits).
     - `nameConstraints` (`2.5.29.30`): `critical=TRUE`, `permittedSubtrees` contains **exactly** `[dNSName(".oc-sandbox.internal"), dNSName("oc-sandbox.internal")]`, and `excludedSubtrees` contains **exactly** `[iPAddress(b"\x00" * 8), iPAddress(b"\x00" * 32)]` (zero other permitted or excluded subtrees).
     - `subjectKeyIdentifier` (`2.5.29.14`): `critical=FALSE`, 20-byte octet string matching SHA-1 of the CA SPKI `subjectPublicKey` bitstring.
- **Leaf certificate invariants (`verify_leaf_der_and_chain`):**
  1. Single strict PEM block; `openssl pkey -pubout -outform DER` of `key.pem` == leaf SPKI DER.
  2. **Exclusive intended anchor chain check:** `openssl verify -no-CApath -no-CAstore -CAfile ca.pem -purpose sslserver -verify_hostname <hostname> cert.pem` MUST succeed (never consulting system CA stores; enforces exact CA signature, CA name constraints, and hostname match).
  3. `Certificate.signatureAlgorithm` DER bytes strictly equal `TBSCertificate.signature` DER bytes; signature algorithm OID == `ALGO_PROFILES[ALGO_PROFILE]["sig_oid"]` (`ecdsa-with-SHA384`, `1.2.840.10045.4.3.3`) with `AlgorithmIdentifier.parameters` **absent** (never ASN.1 `NULL`); SPKI == `spki_oid` (`id-ecPublicKey`, `1.2.840.10045.2.1`) with named curve `spki_param_oid` (`secp384r1`, `1.3.132.0.34`, or absent parameters when `spki_param_oid is None`).
  4. Validity: `notBefore <= now < notAfter`, `notAfter - notBefore <= (LEAF_DAYS + 1) * 86400`, and for reuse `notAfter - now > LEAF_RENEW_BEFORE_DAYS * 86400`.
  5. Subject RDN strictly equals `{CN: hostname}` (no extra attributes, never an IP); Issuer RDN strictly equals CA Subject RDN.
  6. **Closed X.509v3 extension OID allowlist** (exact set `{2.5.29.19, 2.5.29.15, 2.5.29.37, 2.5.29.17, 2.5.29.14, 2.5.29.35}`; any unknown or duplicate extension fails closed):
     - `basicConstraints` (`2.5.29.19`): `critical=TRUE`, `cA=FALSE` (no `pathLenConstraint`).
     - `keyUsage` (`2.5.29.15`): `critical=TRUE`, exact bitmask `{digitalSignature}` only.
     - `extKeyUsage` (`2.5.29.37`): `critical=FALSE`, exact OID sequence `[id-kp-serverAuth (1.3.6.1.5.5.7.3.1)]` only.
     - `subjectAltName` (`2.5.29.17`): `critical=FALSE`, exact single entry `[dNSName(hostname)]` (zero IP SANs, zero extra DNS SANs, zero wildcards).
     - `subjectKeyIdentifier` (`2.5.29.14`): `critical=FALSE`, 20-byte octet string matching SHA-1 of the leaf SPKI `subjectPublicKey` bitstring.
     - `authorityKeyIdentifier` (`2.5.29.35`): `critical=FALSE`, `keyIdentifier` field equals the CA's 20-byte SKI (no `authorityCertIssuer` / `authorityCertSerialNumber`).

#### 1. `ensure-ca <ca_dir> <sb_home>`

```text
ensure_ca(ca_dir, sb_home, base_env):
  sb_roots = host_tools.sandbox_roots(sb_home, base_env)
  trusted_ca_dir = host_tools.validate_private_dir(ca_dir, sb_roots, create=True)
  with host_tools.persistent_flock(trusted_ca_dir / CA_LOCK_FILE):
    entries = (CA_KEY_FILE, CA_CERT_FILE, CA_META_FILE)
    if any(os.path.lexists(trusted_ca_dir / name) for name in entries):
      # Fail closed on partial, symlinked, or tampered state — never silently overwrite an existing CA
      return verify_existing_ca(trusted_ca_dir, sb_roots, runner)

    profile = ALGO_PROFILES[ALGO_PROFILE]
    with umask_guard(0o077), private_tempdir(trusted_ca_dir, prefix=".ca-init.") as tmp:
      # Capture key PEM from stdout in memory; write via O_CREAT|O_EXCL|O_NOFOLLOW 0600
      key_pem = run_openssl([*profile["keygen_argv"]])  # EC P-384 (secp384r1)
      tmp_key = write_new_exclusive(tmp, CA_KEY_FILE, key_pem, mode=0o600)
      tmp_cnf = write_new_exclusive(tmp, "ca.cnf", render_option_e_ca_cnf(), mode=0o600)
      cert_pem = run_openssl(["req", "-x509", "-new", "-key", str(tmp_key), "-config", str(tmp_cnf),
                              "-extensions", "v3_ca", "-days", str(CA_DAYS),
                              *profile["sign_digest_argv"]])  # -sha384
      tmp_cert = write_new_exclusive(tmp, CA_CERT_FILE, cert_pem, mode=0o644)
      ca_der_fp = verify_ca_der_and_pair(tmp_key, tmp_cert, runner)
      ca_pem_sha = hashlib.sha256(cert_pem).hexdigest()
      atomic_write_private(trusted_ca_dir / CA_KEY_FILE, key_pem, mode=0o600)
      atomic_write_private(trusted_ca_dir / CA_CERT_FILE, cert_pem, mode=0o644)
      atomic_write_private(trusted_ca_dir / CA_META_FILE, canonical_json({
        "version": CA_STATE_VERSION,
        "profile": CA_PROFILE,
        "algo_profile": ALGO_PROFILE,
        "suffix": DNS_SUFFIX,
        "der_fingerprint": ca_der_fp,
        "pem_sha256": ca_pem_sha,
      }), mode=0o600)
      return CaInfo(cert_path=trusted_ca_dir / CA_CERT_FILE,
                    der_fingerprint=ca_der_fp, pem_sha256=ca_pem_sha)

verify_existing_ca(trusted_ca_dir, sb_roots, runner):
  # Open trusted_ca_dir with O_DIRECTORY|O_NOFOLLOW; validate ca.key (0600, nlink=1, uid=euid),
  # ca.pem (0644, nlink=1, uid=euid), ca-meta.json (0600, nlink=1, uid=euid) via dir_fd + O_NOFOLLOW;
  # verify ca-meta.json schema + profile == "E" + algo_profile == ALGO_PROFILE (on algo_profile
  # mismatch, fail closed with actionable guidance: run `oc-sandbox -d -a` to cleanly remove the
  # prior CA and host trust before regenerating under the active ALGO_PROFILE); verify
  # verify_ca_der_and_pair(ca.key, ca.pem) + der_fingerprint and pem_sha256 match.
```

#### 2. `ensure-leaf <ca_dir> <pod> <inst> <sb_home>` & Read-Only `inspect-tls`

```text
ensure_leaf(ca_dir, pod_name, instance_label, sb_home, base_env) -> LeafInfo:
  hostname = validate_pod_and_hostname(pod_name, instance_label)
  sb_roots = host_tools.sandbox_roots(sb_home, base_env)
  trusted_ca_dir = host_tools.validate_private_dir(ca_dir, sb_roots, create=False)
  with host_tools.persistent_flock(trusted_ca_dir / CA_LOCK_FILE):
    ca = verify_existing_ca(trusted_ca_dir, sb_roots, runner)
    leaves_root = host_tools.validate_private_dir(trusted_ca_dir / "leaves", sb_roots, create=True)
    leaf_dir = host_tools.validate_private_dir(leaves_root / pod_name, sb_roots, create=True)

    # Reuse only if leaf-meta.json has valid schema, algo_profile == ALGO_PROFILE, matching
    # pod/instance/hostname/ca_der_fingerprint/digests, and verify_leaf_der_and_chain(..., check_renew=True) passes.
    reused = try_verify_reusable_leaf(leaf_dir, ca, hostname, runner)
    if reused is not None:
      return reused

    profile = ALGO_PROFILES[ALGO_PROFILE]
    with umask_guard(0o077), private_tempdir(leaf_dir, prefix=".leaf-gen.") as tmp:
      key_pem = run_openssl([*profile["keygen_argv"]])  # EC P-384 (secp384r1)
      tmp_key = write_new_exclusive(tmp, "key.pem", key_pem, mode=0o600)
      tmp_cnf = write_new_exclusive(tmp, "leaf.cnf", render_option_e_leaf_cnf(hostname), mode=0o600)
      csr_pem = run_openssl(["req", "-new", "-key", str(tmp_key), "-subj", f"/CN={hostname}",
                             *profile["sign_digest_argv"]])  # -sha384
      tmp_csr = write_new_exclusive(tmp, "req.pem", csr_pem, mode=0o600)
      # Pass validated private ca.key via dir_fd-checked path (verified 0600, nlink=1, O_NOFOLLOW)
      cert_pem = run_openssl(["x509", "-req", "-in", str(tmp_csr),
                              "-CA", str(ca.cert_path), "-CAkey", str(ca.key_path),
                              "-rand_serial", "-extfile", str(tmp_cnf), "-extensions", "v3_leaf",
                              "-days", str(LEAF_DAYS), *profile["sign_digest_argv"]])  # -sha384
      tmp_cert = write_new_exclusive(tmp, "cert.pem", cert_pem, mode=0o644)
      leaf_der_fp = verify_leaf_der_and_chain(tmp_key, tmp_cert, ca, hostname, runner, check_renew=False)
      cert_pem_sha = hashlib.sha256(cert_pem).hexdigest()
      key_pem_sha = hashlib.sha256(key_pem).hexdigest()
      atomic_write_private(leaf_dir / "key.pem", key_pem, mode=0o600)
      atomic_write_private(leaf_dir / "cert.pem", cert_pem, mode=0o644)
      atomic_write_private(leaf_dir / "leaf-meta.json", canonical_json({
        "version": CA_STATE_VERSION,
        "algo_profile": ALGO_PROFILE,
        "pod": pod_name,
        "instance": instance_label,
        "hostname": hostname,
        "ca_der_fingerprint": ca.der_fingerprint,
        "leaf_der_fingerprint": leaf_der_fp,
        "cert_pem_sha256": cert_pem_sha,
        "key_pem_sha256": key_pem_sha,
      }), mode=0o600)
      return LeafInfo(cert_path=leaf_dir / "cert.pem", key_path=leaf_dir / "key.pem",
                      ca_path=ca.cert_path, hostname=hostname,
                      ca_der_fp=ca.der_fingerprint, ca_pem_sha=ca.pem_sha256,
                      leaf_der_fp=leaf_der_fp, cert_pem_sha=cert_pem_sha, key_pem_sha=key_pem_sha)

inspect_tls(ca_dir, pod_name, instance_label, sb_home, base_env) -> LeafInfo:
  # Read-only verifier used by `oc-sandbox -x` attach BEFORE `running_agent_current()`:
  # validates `$STATE/ca/` with `host_tools.validate_private_dir(ca_dir, sb_roots, create=False)`
  # BEFORE acquiring `ca.lock` (so a missing CA dir on `-x` fails closed without creating `$STATE/ca/`
  # or `ca.lock`), verifies existing CA and existing leaf (without check_renew renewal or
  # any mutation/elevation), and returns exact digests (ca_der_fp, ca_pem_sha, cert_pem_sha,
  # key_pem_sha). Fails closed if CA or leaf is missing, expired, or tampered. Paired with
  # read-only `build-agent-bundle --sha256-only` (below) to independently compute and verify
  # `TLS_BUNDLE_PEM_SHA` on `-x` attach without creating or modifying any Podman secrets.
```

#### 3. `install-host-trust` & `remove-host-trust` (Write-Ahead Root System Anchor + `nss_trust.py`)

##### Exact `tools/nss_trust.py` Calls & Exhaustive Result Verification

```text
# Inside ca.lock (lock hierarchy: ca.lock -> nss_trust's trust-record.lock):
discovered = nss_trust.discover_nss_dbs(
  home, sb_home, xdg_data_home=xdg_data_home, base_env=base_env
)
# Second tuple element is pinned target writability (`pinned.writable`).
writable_targets = [db_path for db_path, writable in discovered if writable]
# Log any discovered non-writable targets clearly; pass writable targets to install_ca.
nss_results = nss_trust.install_ca(
  runner, ca.cert_path, trusted_ca_dir, writable_targets,
  home=home, xdg_data_home=xdg_data_home, extra_env=base_env,
)
# Match actual `tools/nss_trust.py` resolved install outcomes ("installed", "already_present",
# "recovered_installed"), and verify a matching owned `state == "installed"` record exists in
# `trust-record.json` for the exact expected nickname (`oc-sandbox-CA-<ca_der_fp[:12]>`,
# matching `tools/nss_trust.py` removal identity) before accepting "already_present" (since
# `install_ca` also returns "already_present" for an unowned pre-existing cert or a record
# under a different nickname).
expected_nick = f"oc-sandbox-CA-{ca.der_fingerprint[:12]}"
with host_tools.persistent_flock(trusted_ca_dir / nss_trust.LOCK_FILENAME):
  records = nss_trust.load_and_validate_records(trusted_ca_dir, sb_roots)
owned_installed_dbs = {
  r["db"] for r in records
  if (
    r["state"] == "installed"
    and r["fingerprint"] == ca.der_fingerprint
    and r["nickname"] == expected_nick
  )
}
for res in nss_results:
  if res.outcome not in ("installed", "already_present", "recovered_installed"):
    raise TlsTrustError(f"NSS trust install failed for {res.db}: {res.outcome} ({res.detail})")
  if res.outcome == "already_present" and res.db not in owned_installed_dbs:
    raise TlsTrustError(f"NSS trust target {res.db} lacks a matching owned record for {expected_nick}; refusing")

# On teardown (-d -a):
# When `$STATE/ca/` exists, validate it (`create=False`) and acquire `ca.lock` FIRST (holding
# `ca.lock` across NSS teardown, receipt check, and system-anchor removal so a concurrent install
# cannot race). When `$STATE/ca/` does not exist yet (fresh host), do not create it or `ca.lock`.
validated_ca_dir = (
  host_tools.validate_private_dir(ca_dir, sb_roots, create=False)
  if os.path.lexists(ca_dir) else None
)
with (
  host_tools.persistent_flock(validated_ca_dir / CA_LOCK_FILE)
  if validated_ca_dir is not None else contextlib.nullcontext()
):
  nss_results = nss_trust.uninstall_all(
    runner, validated_ca_dir if validated_ca_dir is not None else ca_dir,
    home=home, xdg_data_home=xdg_data_home, extra_env=base_env,
  )
  # Exhaustive result verification: every tracked target MUST resolve cleanly AND trust-record.json
  # MUST have zero remaining owned entries (tools/nss_trust.py retains entries on failed_remove).
  unresolved = [r for r in nss_results if r.outcome not in ("removed", "already_gone", "left_untouched")]
  remaining = []
  if validated_ca_dir is not None:
    with host_tools.persistent_flock(validated_ca_dir / nss_trust.LOCK_FILENAME):
      remaining = nss_trust.load_and_validate_records(validated_ca_dir, sb_roots)
  if unresolved or remaining:
    # Keep $STATE/ca/ and trust-record.json intact for retry; never report clean teardown!
    raise TlsTrustError(f"NSS trust removal incomplete: {len(unresolved)} failed, {len(remaining)} retained")
```

##### Elevated System Trust Anchor Contract & Interrupted Rollover Recovery

No shell script, no user-writable checkout script, and no unprivileged-to-root TOCTOU check is trusted across privilege boundaries:

- **Elevation invocation:** Non-shell argv invoking fixed `/usr/bin/python3 -I -c <FIXED_INLINE_ROOT_HELPER> <action> <expected_ca_der_sha256> <owned_der_sha256_csv>`:
  - Uses `pkexec` (when available and graphical/interactive polkit session is present) or `sudo --` (passing verified CA PEM bytes via stdin for `install`). Never runs `sh -c` and never passes a file path from user-writable directories to root.
- **Root-side verification (inside the fixed inline Python helper):**
  1. Walks `/` -> `etc` -> `pki` -> `ca-trust` -> `source` -> `anchors` component-by-component with `os.open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` verifying every directory is owned by `uid == 0` with `(st_mode & 0o022) == 0`.
  2. Parses `owned_set` (validated 64-hex SHA-256 tokens from `<owned_der_sha256_csv>`, non-empty and including `expected_ca_der_sha256` on `install`).
  3. For **`install`**:
     - Reads CA PEM bytes from `sys.stdin.buffer` (bounded `<= 64 KiB`), verifies single strict PEM certificate block and `sha256(der_bytes) == expected_ca_der_sha256`.
     - Inspects `oc-sandbox-ca.pem` via `os.open(..., O_RDONLY | O_NOFOLLOW, dir_fd=anchors_fd)`: if it exists, refuses unless it is a regular `root:root` `nlink == 1` file whose DER SHA-256 is in `owned_set` (never overwriting a symlink or foreign anchor).
     - Writes verified PEM via a dot-prefixed temp filename `.oc-sandbox-ca.<random>.tmp` (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, `fchmod(0o644)`, `fsync`) inside `anchors_fd`, atomically `os.replace(tmp_name, "oc-sandbox-ca.pem", src_dir_fd=anchors_fd, dst_dir_fd=anchors_fd)`, `os.fsync(anchors_fd)` — with `except BaseException: os.unlink(tmp_name, dir_fd=anchors_fd)` cleanup so failed writes leave no staging debris.
     - Executes `["/usr/bin/update-ca-trust", "extract"]` with clean env `{"PATH": "/usr/bin:/bin"}` and requires exit `0`.
  4. For **`remove`**:
     - Inspects `oc-sandbox-ca.pem` inside `anchors_fd` via `os.open(..., O_RDONLY | O_NOFOLLOW, dir_fd=anchors_fd)`: if `FileNotFoundError`, runs `/usr/bin/update-ca-trust extract` and exits `0`; otherwise requires regular `root:root` `nlink == 1` file whose DER SHA-256 is in `owned_set` (covering both current and prior owned fingerprints during interrupted rollover while strictly refusing any foreign hash or symlink!), then calls `os.unlink("oc-sandbox-ca.pem", dir_fd=anchors_fd)`, `os.fsync(anchors_fd)`, and runs `["/usr/bin/update-ca-trust", "extract"]`.
- **Two-phase write-ahead receipt (`system-trust.json`) & rollover recovery:**
  - Schema: `{"version": 1, "state": "pending" | "installed", "anchor_path": "/etc/pki/ca-trust/source/anchors/oc-sandbox-ca.pem", "ca_sha256": "<64-hex>", "owned_fingerprints": ["<64-hex>", ...]}`.
  - **Install / rollover:**
    1. If `system-trust.json` has `state="installed"`, `ca_sha256 == ca.der_fingerprint`, `owned_fingerprints == [ca.der_fingerprint]`, `anchor_matches_sha256(anchor, ca.der_fingerprint)` (`O_NOFOLLOW`), and `bundle_contains_ca_sha256(SYSTEM_EXTRACTED_BUNDLE, ca.der_fingerprint)` are all true, skip elevation (zero prompt!).
    2. Otherwise compute `owned = unique_preserve_order([*(prior_receipt.owned_fingerprints if prior_receipt else []), ca.der_fingerprint])`. Write `system-trust.json` with `state="pending"`, `ca_sha256=ca.der_fingerprint`, `owned_fingerprints=owned` **before** elevation (so if elevation crashes mid-rollover, both the old and new owned fingerprints remain recorded and removable!).
    3. Invoke elevated `install` with `ca.der_fingerprint` and `",".join(owned)`.
    4. Verify `anchor_matches_sha256(anchor, ca.der_fingerprint)` AND `bundle_contains_ca_sha256(SYSTEM_EXTRACTED_BUNDLE, ca.der_fingerprint)` AND (for any prior fingerprint != `ca.der_fingerprint`) `not bundle_contains_ca_sha256(SYSTEM_EXTRACTED_BUNDLE, prior_fp)`.
    5. Promote `system-trust.json` to `state="installed"`, `owned_fingerprints=[ca.der_fingerprint]`.
  - **Remove (`-d -a`):**
    1. **Lock acquisition & NSS removal:**
       - If `os.path.lexists(ca_dir)` is `True`: validate `validated_ca_dir = host_tools.validate_private_dir(ca_dir, sb_roots, create=False)` FIRST, then acquire `ca.lock` (`host_tools.persistent_flock(validated_ca_dir / CA_LOCK_FILE)`) and **hold `ca.lock` continuously across Steps 1–5** (strictly before `nss_trust.uninstall_all`'s `trust-record.lock`, preventing a concurrent `install` from racing between NSS removal, receipt inspection, and anchor removal).
       - If `os.path.lexists(ca_dir)` is `False`: do not create `$STATE/ca/` or acquire `ca.lock`.
       - Run `nss_trust.uninstall_all(...)` and verify exhaustive resolution (above; when `not os.path.lexists(ca_dir)`, `uninstall_all` returns `[]` and `load_and_validate_records` is skipped).
    2. **Absent CA directory or absent ownership receipt (fresh-host branch):** If `not os.path.lexists(ca_dir)` OR `not os.path.lexists(validated_ca_dir / SYSTEM_TRUST_RECEIPT)` (checked inside `ca.lock` whenever `ca_dir` exists):
       - Do **not** read fields from an absent receipt and do **not** invoke elevated `remove`.
       - Probe `SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME` via `os.lstat` (never `os.path.lexists`, which collapses `EACCES`/`ENOTDIR` to `False`): treat **only** `FileNotFoundError` as absent, raise `TlsTrustError` on any other `OSError` (fail closed), and if `os.lstat` succeeds (an unowned/untracked anchor exists at `/etc/pki/ca-trust/source/anchors/oc-sandbox-ca.pem` without an ownership receipt), **fail closed** (`TlsTrustError`, refusing to remove or silently ignore it).
       - If `os.lstat` raises `FileNotFoundError`, return cleanly (true fresh host; zero elevation prompt).
    3. **Present ownership receipt (`pending` OR `installed`, still holding `ca.lock`):** Load `receipt.owned_fingerprints` (rejecting empty/malformed receipts) and invoke elevated `remove` with `receipt.ca_sha256` and `",".join(receipt.owned_fingerprints)`.
    4. Verify **BOTH** `os.lstat(SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME)` raises `FileNotFoundError` (any other `OSError` or a present entry raises `TlsTrustError`) **AND** for every `fp` in `receipt.owned_fingerprints`, `not bundle_contains_ca_sha256(SYSTEM_EXTRACTED_BUNDLE, fp)`.
    5. Unlink `system-trust.json` ONLY if steps 1, 3, and 4 all pass. Any failure raises `TlsTrustError` and leaves `$STATE/ca/` + receipts intact for retry.

#### 4. `build-agent-bundle [--sha256-only] <ca_dir> <sb_home>`

Verified directly against the live `oc-agent` image: `/etc/ssl/certs/ca-certificates.crt` is a regular file (`-rw-r--r--`, 178,791 bytes) and `/etc/ssl/cert.pem` is a symlink pointing to `certs/ca-certificates.crt`. Therefore mounting the merged bundle secret onto `/etc/ssl/certs/ca-certificates.crt` (`mode=0444`) serves both paths seamlessly.

To build or independently verify the merged bundle safely:
- `oc-sandbox` extracts `/etc/ssl/certs/ca-certificates.crt` from `$AGENT_IMG` via a hardened throwaway container:
  `pm run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges --security-opt "seccomp=$SECCOMP" --ulimit core=0 --pids-limit=32 --memory=128m --read-only --entrypoint cat "$AGENT_IMG" /etc/ssl/certs/ca-certificates.crt`
- Pipes stdout to `tools/oc_tls.py build-agent-bundle [--sha256-only] "$CA_DIR" "$SB"`, which validates `$CA_DIR` with `host_tools.validate_private_dir(..., create=False)` BEFORE acquiring `ca.lock` (failing closed without creating `$STATE/ca/` or `ca.lock` when missing), enforces a hard `<= 2 MiB` (`BUNDLE_MAX_BYTES`) read cap, parses the base bundle with `nss_trust.extract_strict_pem_blocks` requiring `len(base_blocks) >= 1` (fail closed on empty/corrupt base bundle), verifies and appends `ca.pem` (read-only under `ca.lock`), and either emits the canonical merged PEM (for creating/reusing `oc-tls-bundle-<bundle_pem_sha12>`) or prints only its 64-hex `bundle_pem_sha256` (`--sha256-only`, used by `-x` attach for read-only drift verification without mutating secrets or state).

---

### B. Pod Delivery, Secret Namespace & Live `oc-sandbox` Seams

#### 1. Reserved Name & Consistent Content-Addressed Immutable Podman Secrets

- **Reserve `"tls"`:** Add `tls` to `RESERVED_NAMES` in both `oc-sandbox` and `tools/oc_net.py` so no named instance can ever be named `tls`, making `oc-tls-*` completely disjoint from named-instance `oc-<inst>-*` resources.
- **One consistent payload-digest identity binding:** Every TLS Podman secret is immutable, named strictly by the **12-hex prefix of the SHA-256 of its OWN exact secret payload bytes**, and carries labels `oc.sandbox=1`, `oc.instance=<scope>`, and `oc.sha256=<exact_payload_sha256>` (64-hex):

| Secret name | `oc.instance` label | Payload & digest source (`oc.sha256`) | Mounted in |
|---|---|---|---|
| `oc-tls-ca-<ca_pem_sha12>` | `shared` | `ca.pem` (`ca_pem_sha256`) | `oc-agent`, `oc-chromium` init, `oc-pg`, `oc-dind` |
| `oc-tls-bundle-<bundle_pem_sha12>` | `shared` | Merged `$AGENT_IMG` roots + `ca.pem` (`bundle_pem_sha256`) | `oc-agent` (`/run/oc-tls/ca-bundle.pem` and `/etc/ssl/certs/ca-certificates.crt`) |
| `oc-tls-pg-openssl-<conf_sha12>` | `shared` | PG 17 full OpenSSL 3.x TLS 1.3 / `TLS_AES_256_GCM_SHA384` config (`conf_sha256`) | `oc-pg` (PG 17 only: `/run/oc-tls/openssl.cnf`, `0444`) |
| `oc-tls-cert-<cert_pem_sha12>` / `oc-<inst>-tls-cert-<cert_pem_sha12>` | `default` / `<inst>` | Instance leaf `cert.pem` (`cert_pem_sha256`) | `oc-agent`, `oc-pg`, `oc-dind` |
| `oc-tls-key-<key_pem_sha12>` / `oc-<inst>-tls-key-<key_pem_sha12>` | `default` / `<inst>` | Instance leaf `key.pem` (`key_pem_sha256`) | `oc-agent` (`0400`), `oc-pg` (`uid=$pg_uid,gid=$pg_gid,mode=0600`), `oc-dind` (`uid=$dind_uid,gid=$dind_gid,mode=0400`) |

*(Note: X.509 DER fingerprints `ca_der_fp` and `leaf_der_fp` are used for certificate/trust-store verification in `ca-meta.json`, `leaf-meta.json`, `trust-record.json`, `system-trust.json`, and Chromium NSS verification; Podman secret names and `oc.sha256` reuse verification ALWAYS use each secret's own exact payload SHA-256 across all consumers.)*

- **Ownership & lifecycle rules (`secret_name_inventory`, `storage_instance`, `remove_instance_secret`, `purge_global_secrets`):**
  - `storage_instance secret <name>` maps `^oc-tls-(ca|bundle|pg-openssl)-[0-9a-f]{12}$` -> `"shared"`, `^oc-tls-(cert|key)-[0-9a-f]{12}$` -> `"default"`, and `^oc-(.+)-tls-(cert|key)-[0-9a-f]{12}$` (with `valid_instance "${BASH_REMATCH[1]}"`) -> `"${BASH_REMATCH[1]}"`.
  - Before creating a TLS secret, `ensure_tls_secret` checks `secret_name_inventory`: if a secret with that exact name already exists, it verifies `oc.sandbox=1`, matching `oc.instance`, and matching `oc.sha256=<exact_payload_sha256>` (idempotent reuse; refuses foreign or hash-mismatched secrets without overwriting).
  - When a leaf or bundle rotates, new containers mount `<name>-<new_payload_sha12>` without disturbing any running sibling container; unreferenced older owned secrets for that scope are pruned safely under `setup.lock` (ignoring secrets still referenced by a running container) and fully removed by `-d -i NAME -a` / `purge_global_secrets`.
  - **Invariant:** `ca.key` is NEVER placed in any Podman secret, NEVER copied to `$BUILD`, NEVER mounted into any container, and NEVER readable from any pod.

#### 2. Per-Container Wiring & Live `oc-sandbox` Execution Order / Drift Checks

- **TLS loading order before `running_agent_current()`:**
  - On **`-x` attach:** Run read-only `tools/oc_tls.py inspect-tls` (returning `ca_der_fp`, `ca_pem_sha`, `cert_pem_sha`, `key_pem_sha`) AND read-only `build-agent-bundle --sha256-only` (piping `/etc/ssl/certs/ca-certificates.crt` from `$AGENT_IMG` via the hardened `--network=none --read-only` extractor to independently compute and verify `TLS_BUNDLE_PEM_SHA`) **before** `running_agent_current()`, so `-x` never creates/renews certs, never modifies Podman secrets, and never triggers host-trust elevation; derive `$agent_pg_tls` from actual attached `$PGC` state (`1` if `$PGC` exists and passes `agent_pg_passfile()`, else `0`), never from CLI `-p`. When `(( ! PG ))` (both `-x` attach and plain relaunch without `-p`, where `load_pg_config` was not called and `$PG_IMAGE` is unset under `set -euo pipefail`) and `$PGC` exists, `agent_pg_passfile()` resolves `$PGC`'s actual container image ID via `pm container inspect --format '{{.Image}}' "$PGC"` (failing closed if empty) and runs the hardened read-only `--network=none` transport probe against that image ID to compute `$TLS_PG_TRANSPORT_SHA` (no `postgres.env` read, no secret mutation, never trusting the container's `oc.pg` label).
  - On **normal start:** Run `ensure-ca` + `install-host-trust` + `ensure-leaf` + `build-agent-bundle` (under host locks) **before** the pre-pod `running_agent_current()` check so any CA/bundle/leaf drift is refused cleanly before modifying pods or sidecars.
- **`oc-agent` & `running_agent_current()`:**
  - Mounts `oc-tls-ca-<ca_pem_sha12>` -> `/run/oc-tls/ca.pem` (`0444`), `oc-tls-bundle-<bundle_pem_sha12>` -> `/run/oc-tls/ca-bundle.pem` (`0444`) AND `/etc/ssl/certs/ca-certificates.crt` (`0444`), `${POD}-tls-cert-<cert_pem_sha12>` -> `/run/oc-tls/cert.pem` (`0444`), `${POD}-tls-key-<key_pem_sha12>` -> `/run/oc-tls/key.pem` (`0400`).
  - Env vars: `OC_TLS_CERT=/run/oc-tls/cert.pem`, `OC_TLS_KEY=/run/oc-tls/key.pem`, `OC_TLS_CA=/run/oc-tls/ca.pem`, `NODE_EXTRA_CA_CERTS=/run/oc-tls/ca.pem`, `SSL_CERT_FILE=/run/oc-tls/ca-bundle.pem`, `REQUESTS_CA_BUNDLE=/run/oc-tls/ca-bundle.pem`, `CURL_CA_BUNDLE=/run/oc-tls/ca-bundle.pem` (plus `PGSSLMODE=verify-full` and `PGSSLROOTCERT=/run/oc-tls/ca.pem` when Postgres is attached).
  - **Drift check in `running_agent_current()`:** Record `oc.tls="$TLS_CA_PEM_SHA:$TLS_BUNDLE_PEM_SHA:$TLS_CERT_PEM_SHA:$TLS_KEY_PEM_SHA:$agent_pg_tls"` on `$AGENT`. `running_agent_current()` refuses reuse / `-x` attach if a running `$AGENT` lacks `oc.tls` or its CA/bundle/cert/key digests or Postgres TLS attachment state have drifted (instructing the user to restart the agent).
- **`oc-chromium` (hardened fail-closed NSS init):**
  - `Containerfile.chromium` installs `nss-tools` alongside `chromium curl`.
  - Before starting `oc-chromium`, a hardened `--network=none` init container runs **without `|| true`**:
    ```text
    pm run --rm --network=none --cap-drop=ALL --cap-add=DAC_OVERRIDE \
      --security-opt=no-new-privileges --security-opt "seccomp=$SECCOMP" --ulimit core=0 \
      --pids-limit=64 --memory=256m --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m \
      -v "$CHROMEVOL":/profile:Z \
      --secret "$TLS_CA_SECRET",type=mount,target=/run/oc-tls/ca.pem,mode=0444 \
      --entrypoint sh "$CHROME_IMG" -eu -c '<init both /profile/.pki/nssdb and /profile/.local/share/pki/nssdb, remove stale "oc-sandbox local CA" nick, certutil -A -t "C,," -i /run/oc-tls/ca.pem, then export & verify exact DER SHA-256 fingerprint == "$TLS_CA_DER_FP" in both DBs>'
    ```
  - Any failure aborts Chromium startup cleanly (fail closed). `oc-chromium` runs with `-e HOME=/profile`, and `$TLS_CA_DER_FP` is included in `oc.cfg` hash so CA rotation recreates `oc-chromium`.
- **`oc-dind` & `dind_attachable()`:**
  - Probes `id -u podman` / `id -g podman` from `$DIND_IMG` under `--network=none` (strict decimal `1..65534`), mounts `oc-tls-ca-<ca_pem_sha12>` (`0444`), `${POD}-tls-cert-<cert_pem_sha12>` (`0444`), and `${POD}-tls-key-<key_pem_sha12>` (`uid=$dind_uid,gid=$dind_gid,mode=0400`) at `/run/oc-tls/`.
  - Updates `oc.dind` versioned label in BOTH `ensure_dind()` AND `dind_attachable()` to `v3:$DIND_IMG:$TLS_CA_PEM_SHA:$TLS_CERT_PEM_SHA:$TLS_KEY_PEM_SHA:$HARDENING` so leaf/CA rotation recreates `oc-dind` cleanly and `dind_attachable()` never attaches a stale sidecar.
  - **Nested-container key ownership note:** Inside `oc-dind` (rootless Podman as `--user podman`), `uid=$dind_uid,mode=0400` on `/run/oc-tls/key.pem` maps to UID 0 (`root`, `0400`) inside nested containers run with `docker run --network host -v /run/oc-tls:/run/oc-tls:ro ...`. Nested apps running as UID 0 read `/run/oc-tls/key.pem` directly; non-root nested database images (e.g. `postgres:17` UID 999) copy `/run/oc-tls/key.pem` into a container-private `0600` file owned by `postgres` at startup (documented in `docs/services.md` examples).
- **`oc-pg` & Pre-Publication Legacy Postgres Transition Guard (PR-E3 — Postgres TLS by Default):**
  - **Transition guard across ALL entry paths (creation, existing-port reuse, restart, `-x` attach):**
    1. **Pre-pod quiescence (before pod creation, recreation, or port reuse):** Upgrade the pre-pod guard (currently `!= running:v3:scram:*`) to **`!= running:v4:scram-tls:*`** and run it whenever `(( PG ))` **OR** an existing pod already carries a published `5432` port binding. Any running legacy (`v3:scram:*` or older) Postgres container is stopped BEFORE pod creation, recreation, or port reuse can expose it on any host port; if stopping fails, fail closed immediately.
    2. **Existing-port reuse & `validate_existing_ports`:** Reusing a pod with published port `5432` requires `agent_pg_passfile()` to confirm a running `v4:scram-tls:*:$TLS_CERT_PEM_SHA:$TLS_KEY_PEM_SHA:$TLS_PG_TRANSPORT_SHA:$HARDENING` container (refusing any legacy `v3:scram:*` or drifted container). When `(( ! PG ))` (both `-x` attach and plain relaunch without `-p`, where `$PG_IMAGE` is unset under `set -euo pipefail`), `agent_pg_passfile()` resolves `$PGC`'s actual container image ID via `pm container inspect --format '{{.Image}}' "$PGC"` (failing closed if empty) and runs the hardened read-only `--network=none` transport probe below against that image ID to compute `$TLS_PG_TRANSPORT_SHA` without reading `postgres.env`, mutating secrets, or trusting `$PGC`'s `oc.pg` label.
    3. **Restart (`ensure_postgres`):** Container label bumped from `v3:scram:...` to `v4:scram-tls:$sig:$PG_IMAGE:$TLS_CERT_PEM_SHA:$TLS_KEY_PEM_SHA:$TLS_PG_TRANSPORT_SHA:$HARDENING` (where `$TLS_PG_TRANSPORT_SHA` is the 64-hex SHA-256 of the host-selected TLS 1.3 transport spec — PG 18+ GUC mode + fixed host group constant, or PG 17 fixed host-rendered `openssl.cnf` bytes — computed read-only without mutating secrets), automatically recreating any legacy `v3:scram:*` or cert/transport-drifted container before startup.
    4. **`-x` attach:** `agent_pg_passfile()` resolves `$PGC`'s image ID when `(( ! PG ))`, computes `$TLS_PG_TRANSPORT_SHA` read-only, and checks `v4:scram-tls:*:$TLS_CERT_PEM_SHA:$TLS_KEY_PEM_SHA:$TLS_PG_TRANSPORT_SHA:$HARDENING`; if an attached pod has published port `5432` with a legacy or drifted Postgres container, `-x` stops the pod and refuses to attach.
  - **Postgres secrets & TLS configuration:**
    - `PGHBASECRET`:
      ```text
      local all all trust
      hostssl all all 0.0.0.0/0 scram-sha-256
      hostssl all all ::/0 scram-sha-256
      hostnossl all all all reject
      ```
    - `PGPASSSECRET`: `${INST_HOST}:5432:<db>:<user>:<pass>`.
    - **Hardened image capability probe (`probe_pg_image <target_image>`):** Runs a hardened throwaway container:
      `pm run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges --security-opt "seccomp=$SECCOMP" --ulimit core=0 --pids-limit=32 --memory=128m --read-only --entrypoint sh "$target_image" -eu -c '<emit id -u postgres, id -g postgres, strict integer pg_major parsed from postgres --version, boolean has_pg17_gucs (from postgres --describe-config checking ssl_min_protocol_version and ssl_ecdh_curve), boolean has_pg18_gucs (checking ssl_min_protocol_version, ssl_groups, and ssl_tls13_ciphers), boolean has_openssl_cli, and boolean has_pq_groups (only when has_openssl_cli=1: openssl list -tls-groups contains both SecP384r1MLKEM1024 and X25519MLKEM768)>'`
      - Host validates `pg_uid` / `pg_gid` (strict decimal `1..65534`), strict decimal `pg_major`, and boolean flags (`0|1`), failing closed if `id`, `postgres --version`, or `postgres --describe-config` fails or produces unparseable output.
      - **Explicit supported-major dispatch (refuse unsupported builds):**
        - `pg_major < 17`: **refuse / fail closed immediately** (do not fall through to the PG 17 path for PG 16 or earlier builds).
        - `pg_major == 17`: require `has_pg17_gucs=1` (fail closed if missing) and select the PG 17 transport path below.
        - `pg_major >= 18`: require `has_pg18_gucs=1` (fail closed if a custom/broken PG 18+ build omits `ssl_groups` or `ssl_tls13_ciphers`) and select the PG 18+ transport path below.
      - **Strict fixed-constant selection:** Container stdout is NEVER interpolated into `-c ssl_groups=` or `openssl.cnf`. If `$target_image` lacks the `openssl` CLI binary (`has_openssl_cli=0`), `has_pq_groups` cleanly defaults to `0` (safe classical `TLS_CLASSICAL_GROUPS = "secp384r1"` fallback on PG 18+; PG 17 does not depend on `$target_image`'s `openssl` CLI; startup enforcement below uses `$AGENT_IMG` independently and never skips checks).
      - Mounts `${POD}-tls-cert-<cert_pem_sha12>` (`0444`), `${POD}-tls-key-<key_pem_sha12>` (`uid=$pg_uid,gid=$pg_gid,mode=0600`), and `oc-tls-ca-<ca_pem_sha12>` (`0444`) at `/run/oc-tls/`.
    - Starts Postgres with **one pod-side loopback listener** (`-c listen_addresses=127.0.0.1`) plus `-c hba_file=/run/secrets/oc-pg-hba -c password_encryption=scram-sha-256 -c ssl=on -c ssl_cert_file=/run/oc-tls/cert.pem -c ssl_key_file=/run/oc-tls/key.pem -c ssl_min_protocol_version=TLSv1.3`:
      - **PG 18+ (`pg_major >= 18`, `has_pg18_gucs=1`):** Passes `-c ssl_tls13_ciphers=TLS_AES_256_GCM_SHA384` and `-c ssl_groups=<fixed_host_constant>` (`TLS_PQ_GROUPS = "SecP384r1MLKEM1024:X25519MLKEM768:secp384r1"` when `has_pq_groups=1`, else `TLS_CLASSICAL_GROUPS = "secp384r1"`).
      - **PG 17 (`pg_major == 17`, `has_pg17_gucs=1`):** PG 17's `initialize_ecdh()` runs *after* `SSL_CTX_new()` loads `OPENSSL_CONF` and unconditionally replaces the server curve list with `ssl_ecdh_curve`, so hybrid ML-KEM on managed Postgres requires PG 18+ (`ssl_groups` GUC + OpenSSL 3.5+); on PG 17, key exchange is classical `secp384r1` via `-c ssl_ecdh_curve=secp384r1` (no dead `Groups` directive in `openssl.cnf`). To enforce `TLS_AES_256_GCM_SHA384` on PG 17, mounts a read-only content-addressed `oc-tls-pg-openssl-<conf_sha12>` Podman secret at `/run/oc-tls/openssl.cnf` (`0444`, `OPENSSL_CONF=/run/oc-tls/openssl.cnf`) containing the complete host-rendered OpenSSL 3.x config chain (with `config_diagnostics = 1` so malformed directives fail loudly):
        ```ini
        config_diagnostics = 1
        openssl_conf = openssl_init

        [openssl_init]
        providers = provider_sect
        ssl_conf = ssl_sect

        [provider_sect]
        default = default_sect

        [default_sect]
        activate = 1

        [ssl_sect]
        system_default = system_default_sect

        [system_default_sect]
        MinProtocol = TLSv1.3
        Ciphersuites = TLS_AES_256_GCM_SHA384
        ```
  - **Unconditional readiness & negative server-enforcement proof inside `ensure_postgres` (and PR-E3 `tests/parallel.sh`):**
    - `Containerfile.agent` installs `openssl` (Alpine OpenSSL 3.5.x) alongside `postgresql17-client`, so `ensure_postgres` runs an **unconditional, independent pod-local enforcement probe on EVERY startup** using a hardened throwaway `$AGENT_IMG` container (`pm run --rm --pod "$POD" --cap-drop=ALL --security-opt=no-new-privileges --security-opt "seccomp=$SECCOMP" --ulimit core=0 --pids-limit=32 --memory=128m --read-only --secret "$TLS_CA_SECRET",type=mount,target=/run/oc-tls/ca.pem,mode=0444 -e OPENSSL_CONF=/dev/null --entrypoint openssl "$AGENT_IMG" s_client -starttls postgres -connect 127.0.0.1:5432 -servername "$INST_HOST" ...`) — with zero reliance on `$PG_IMAGE` shipping an `openssl` CLI binary. Every client probe sets `OPENSSL_CONF=/dev/null` so client-side OpenSSL defaults cannot mask a silently ignored server config; if any check cannot run or fails, `ensure_postgres` stops `$PGC` and fails closed immediately:
    1. Verified TLS 1.3 + AES-256-GCM login MUST succeed:
       `OPENSSL_CONF=/dev/null PGSSLMODE=verify-full PGSSLROOTCERT=/run/oc-tls/ca.pem PGPASSFILE=/run/secrets/oc-pgpass psql -w -X -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB" -Atqc "SELECT version || ':' || cipher FROM pg_stat_ssl WHERE pid = pg_backend_pid()"` MUST return `TLSv1.3:TLS_AES_256_GCM_SHA384`.
    2. Plain TCP downgrade MUST fail:
       `OPENSSL_CONF=/dev/null PGSSLMODE=disable PGPASSFILE=/run/secrets/oc-pgpass psql -w -X -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB" -Atqc 'SELECT 1'` (if it succeeds, stop `$PGC` and fail closed!).
    3. Unconditional `$AGENT_IMG` `openssl s_client -starttls postgres` negative & positive enforcement checks (run on EVERY start, regardless of whether `$PG_IMAGE` contains an `openssl` CLI):
       - TLS 1.2 MUST be rejected (`PGSSLMAXPROTOCOLVERSION=TLSv1.2` via `psql`, and `$AGENT_IMG` `openssl s_client -starttls postgres -tls1_2`).
       - Weak/non-CNSA TLS 1.3 cipher `TLS_AES_128_GCM_SHA256` MUST be rejected (`-tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256`).
       - Classical P-256 group `prime256v1` MUST be rejected (`-tls1_3 -groups prime256v1`).
       - Verified `TLS_AES_256_GCM_SHA384` handshake MUST succeed (`-tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -verify_return_error -CAfile /run/oc-tls/ca.pem -verify_hostname "$INST_HOST"`), and when the PG 18+ hybrid PQ path (`has_pq_groups=1`) is active, `-tls1_3 -groups SecP384r1MLKEM1024:X25519MLKEM768` MUST additionally negotiate hybrid ML-KEM.
       - PR-E3 `tests/security.sh` & `tests/parallel.sh` also test (a) a `$PG_IMAGE` **without** the `openssl` CLI binary (confirming unconditional `$AGENT_IMG` startup enforcement runs and fails closed if any downgrade is accepted) and (b) unsupported PostgreSQL major versions (`< 17` or unparseable `postgres --version`, confirming fail-closed refusal).
  - **Pod-side listener vs host-side published addresses (`-P <hp>:5432`):**
    - Inside the pod, Postgres listens on **one** pod-local loopback socket (`127.0.0.1:5432`, reached via `--add-host ${INST_HOST}:127.0.0.1`). Port `5432` remains in `MANDATORY_EXCLUDED_PORTS` so `pasta auto` never exposes it automatically.
    - When the user explicitly passes `-P <hp>:5432`, pod creation publishes **two host-side loopback bindings** (`-p 127.0.0.1:<hp>:5432` and `-p ${INST_ADDR}:<hp>:5432`), both forwarding to the pod's single `127.0.0.1:5432` listener (with `validate_existing_ports` and `oc_net.verify_pasta_proc` expecting that exact pair for `cp == 5432`).
    - In-pod connection strings: `psql -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB"` and `DATABASE_URL=postgresql://<user>@${INST_HOST}:5432/<db>?sslmode=verify-full&sslrootcert=/run/oc-tls/ca.pem`.
    - Host connection string (when `-P <hp>:5432` is published):
      `Host: postgresql://<user>@<INST_HOST>:<hp>/<db>?sslmode=verify-full&sslrootcert=<CA_PEM>`
      (Reaches `${INST_ADDR}:<hp>` directly via host split-DNS, or works without host DNS by appending `&hostaddr=127.0.0.1`.)

#### 3. Teardown Ordering (`-d -i NAME -a` vs `-d -a`)

- **`-d -i NAME -a` (single instance full cleanup):** Enumerates all owned secrets matching `^${POD}-tls-(cert|key)-[0-9a-f]{12}$` from `secret_name_inventory` (covering any rotated generations) and removes each via `remove_instance_secret "$secret_name" "$ILABEL"`, then deletes `$STATE/ca/leaves/<POD>/` via `tools/oc_tls.py remove-leaf`. Preserves the shared CA, host trust stores, and other instances' leaves.
- **`-d -a` (full teardown, strictly ordered under `setup.lock`):**
  1. Stop and remove pods/containers/volumes.
  2. Under `setup.lock`, run `tools/oc_tls.py remove-host-trust` **BEFORE** `purge_global_secrets` and **BEFORE** wiping `$STATE`.
     - If `remove-host-trust` fails (any unresolved NSS target, non-empty `trust-record.json`, elevated system-anchor failure, or residual fingerprint in `/etc/pki/tls/certs/ca-bundle.crt`), retain `$STATE/ca/` (including `ca.lock`, `ca-meta.json`, `trust-record.json`, and `system-trust.json`), skip deleting `$STATE`, and exit non-zero so the user can retry cleanly without leaving orphaned host trust anchors.
  3. Only after `remove-host-trust` succeeds cleanly: run `purge_global_secrets` (removing all owned `oc-tls-*` and `<POD>-tls-*` secrets verified via `oc.sandbox=1` + `oc.instance`) and remove `$STATE/ca/` as part of `$STATE` teardown.

---

## Threat Model & Adversarial Verification Plan

| Threat / Failure Mode | Mitigation | Verification |
|---|---|---|
| Sandbox escapes into `$STATE/ca/` via symlink or `XDG_DATA_HOME` | `host_tools.sandbox_roots` + `validate_private_dir` + `trusted_walk` + `dir_fd` `O_NOFOLLOW` + `lexists` | Stubbed `tests/test_oc_tls.py` & `tests/security.sh` symlink/dangling-symlink/escape tests |
| Private key world/group-readable creation window | `os.umask(0o077)` restored in `finally`; `openssl genpkey` captured from stdout in memory; `O_CREAT \| O_EXCL \| O_NOFOLLOW` `0600` | `tests/test_oc_tls.py` verifies `0600` mode under permissive `umask(0o000)` and rejects symlinked/hardlinked key files |
| `ca.key` leaked into pod, Podman secrets, or `$BUILD` | `ca.key` stays `0600` in `$STATE/ca/`; only `ca.pem` / leaf files enter secrets | `tests/security.sh` & `tests/parallel.sh` inspect container mounts, `/run/oc-tls`, and `podman secret ls` |
| Forged/corrupted CA self-signature, ambient system-CA fallback, weak curve/hash, ASN.1 `NULL` param smuggling, or weakened extensions | Pure-Python DER ASN.1 verifier + `openssl verify -check_ss_sig -no-CApath -no-CAstore -CAfile ca.pem ca.pem` enforce actual self-sig, exclusive anchor, `Certificate.signatureAlgorithm == TBSCertificate.signature`, `ALGO_PROFILES[ALGO_PROFILE]` (EC P-384 `secp384r1` + `ecdsa-with-SHA384` with absent `AlgorithmIdentifier.parameters` today; single-profile switch to `ML-DSA-87` later; `algo_profile` verified in `ca-meta.json` and `leaf-meta.json` with actionable `-d -a` guidance on CA mismatch), closed extension OID allowlist (with SKI/AKI binding), exact Option E critical `Name Constraints`, `CA:TRUE, pathlen:0`, validity bounds, and pubkey match | `tests/test_oc_tls.py` rejects tampered CA self-signature, leaf signed by different CA anchor, P-256 or SHA-256 cert, mismatched outer/TBS signatureAlgorithm, ASN.1 `NULL` signature params, `algo_profile` mismatch, missing IP exclusions, non-critical NC, extra extension OID, wrong `pathlen`, expired CA, or pubkey mismatch |
| Out-of-constraint leaf or CN/SAN injection (`evil.example.com`, `127.0.0.1`, `localhost`, `8.8.8.8`, `2001:db8::1`) | Strict canonical hostname allowlist + no `$ENV` config injection + DER ASN.1 closed-profile check + `openssl verify -no-CApath -no-CAstore -CAfile ca.pem -purpose sslserver -verify_hostname` | `tests/test_oc_tls.py` runs full Option E spike matrix assertions (accepts `oc-sandbox.internal` & `feat-a.oc-sandbox.internal`; rejects `evil.example.com`, `8.8.8.8`, `2001:db8::1`, `127.0.0.1` CN & SAN, `localhost`, CA-twin chain, unconstrained intermediate) |
| Privilege escalation / TOCTOU / staging debris in elevated system trust anchor install or interrupted rollover | Non-shell `/usr/bin/python3 -I -c <fixed_inline>` over stdin PEM; root-side `O_DIRECTORY \| O_NOFOLLOW` ancestor walk + `root:root` + dot-prefixed temp file cleanup + `owned_fingerprints` DER SHA-256 checks before write/unlink + `/usr/bin/update-ca-trust extract`; post-removal `os.lstat` (`FileNotFoundError` only) + absence of every owned fingerprint from `/etc/pki/tls/certs/ca-bundle.crt` | `tests/test_oc_tls.py` + `tests/security.sh` root-helper unit tests (symlink, foreign anchor, hash mismatch, interrupted rollover removing either old or new owned anchor, temp cleanup on error, post-removal bundle purge check) |
| Partial host NSS removal, install/remove race, `EACCES` anchor masking, or unowned / mismatched-nickname repeat-install cert | `install_host_trust` accepts `"installed"`, `"already_present"` (only with a matching `state == "installed"`, `fingerprint == ca.der_fingerprint`, and `nickname == f"oc-sandbox-CA-{ca.der_fingerprint[:12]}"` ownership record in `trust-record.json`), and `"recovered_installed"`; `remove_host_trust` validates `$STATE/ca/` (`create=False`) and holds `ca.lock` continuously across Steps 1–5 whenever `$STATE/ca/` exists, checks every `TargetResult` returned by `nss_trust.uninstall_all`, requires `load_and_validate_records == []` under `trust-record.lock`, and probes `/etc/pki/ca-trust/source/anchors/oc-sandbox-ca.pem` via `os.lstat` treating only `FileNotFoundError` as absent and raising `TlsTrustError` on any other `OSError` or on a receiptless anchor | `tests/test_oc_tls.py` tests idempotent `"already_present"` (matching owned nickname passes; unowned cert and mismatched-nickname record both fail closed), `"recovered_installed"`, fresh-host absent `$STATE/ca/` teardown (absent anchor succeeds cleanly; receiptless anchor and `EACCES` `os.lstat` both fail closed), `ca.lock` acquisition before receipt inspection, read-only `-x` missing-CA-dir non-creation, and mixed-success NSS removal (one DB removed, one `failed_remove` -> fails closed, keeps receipt and retry path) |
| Foreign Podman secret overwritten/deleted or mismatched key/cert secret identity | `tls` reserved in `RESERVED_NAMES`; every secret named strictly by its own exact payload SHA-256 (`*-<payload_sha12>`) verified by `oc.sandbox=1` + `oc.instance` + `oc.sha256`; dynamic prefix enumeration on `-d -i NAME -a` | `tests/security.sh` foreign-secret refusal, rotation-while-running, dynamic `-d -i NAME -a` cleanup, and `storage_instance` namespace tests |
| Unhardened init container or broken public HTTPS inside `oc-agent` | Hardened `--network=none --read-only --pids-limit --memory --cap-drop=ALL` init/extractor containers; `<= 2 MiB` cap + `len(base_blocks) >= 1` on `build-agent-bundle`; fail-closed Chromium NSS SHA-256 check | `tests/test_oc_tls.py` + `tests/security.sh` + `tests/parallel.sh` (`curl`, Python, Node, Chromium) |
| Legacy non-TLS Postgres reachable via reused/published ports, unsupported PG build, silent `OPENSSL_CONF` fail-open, protocol/cipher/group downgrade, or plain-TCP (`sslmode=disable`) | Pre-pod quiescence of `!= running:v4:scram-tls:*` across creation/reuse/restart/`-x` attach; `hostnossl all all all reject`; hardened `--network=none --read-only --cap-drop=ALL` probe validating explicit supported PostgreSQL major (`>= 17`, refusing `< 17` or unknown builds) and mapping capabilities strictly to fixed host constants (never interpolating stdout; inspecting `$PGC` image ID when `(( ! PG ))` so `-x` / non-`-p` relaunch work under `set -u`); `ssl_min_protocol_version=TLSv1.3` + `TLS_AES_256_GCM_SHA384` (PG 18+ via `ssl_tls13_ciphers` + `ssl_groups` hybrid PQ `SecP384r1MLKEM1024:X25519MLKEM768:secp384r1` or `secp384r1` fallback; PG 17 via full OpenSSL 3.x `OPENSSL_CONF` with `config_diagnostics = 1` + classical `-c ssl_ecdh_curve=secp384r1`); `running_agent_current()` / `dind_attachable()` / `agent_pg_passfile()` drift checks; read-only `inspect-tls` on `-x`; unconditional independent `$AGENT_IMG` (`openssl` in `Containerfile.agent`, `OPENSSL_CONF=/dev/null`) startup proofs on every start verifying `TLSv1.3:TLS_AES_256_GCM_SHA384` and server rejection of plain TCP, TLS 1.2, `TLS_AES_128_GCM_SHA256`, and `prime256v1` | `tests/security.sh` + `tests/parallel.sh` (legacy `v3:scram` stopped before port exposure/reuse, unsupported PG major `< 17` refused, `$PG_IMAGE` without `openssl` CLI still runs unconditional `$AGENT_IMG` negative probes and fails closed on downgrade, `-x` and non-`-p` relaunch under `set -u`, agent + host `verify-full` negotiates TLS 1.3 + `TLS_AES_256_GCM_SHA384`, server rejects plain TCP / TLS 1.2 / `TLS_AES_128_GCM_SHA256` / `prime256v1` with client `OPENSSL_CONF=/dev/null`, plus hybrid ML-KEM verification on PG 18+ + OpenSSL 3.5+) |
| Code quality & coverage regressions | `tools/oc_tls.py` 100.0% statement & branch coverage (`coverage==7.11.0`), CogC `<= 15`, params `<= 7`, 0 S1192, 0 pragmas, 0 asserts; `tools/ci/toolchain.py` ShellCheck 0.9.0 | Enforced locally and in CI/SonarCloud before merge |
