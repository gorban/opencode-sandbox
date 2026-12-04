# PRD E Gate 1 Implementation Walkthrough — Local HTTPS / TLS per Instance

Parent PRD: [prd_e.md](../../prd_e.md) · Children: [prd_e1.md](../../prd_e1.md) (CA and trust), [prd_e2.md](../../prd_e2.md) (per-instance leaf certificates), [prd_e3.md](../../prd_e3.md) (Postgres TLS) · Related: [prd_f.md](../../prd_f.md) (pinned host tools & NSS trust), [prd_d.md](../../prd_d.md) (per-instance loopback & DNS), [prd_l1a.md](../../prd_l1a.md) (brokered data-source CA boundary)

## Goal & Scope

Give every `oc-sandbox` instance a host-issued, short-lived TLS leaf certificate valid solely for its instance hostname (`oc-sandbox.internal` for `default`, `<instance>.oc-sandbox.internal` for named instances), signed by a dedicated, name-constrained local CA (**Option E**), trusted automatically by host browsers/tools, in-pod agent runtimes (OpenSSL/`curl`/Python/Node/Go/`libpq`), and pod Chromium, with Postgres requiring TLS (`ssl=on`, `hostssl`, `hostnossl reject`, `sslmode=verify-full`) by default.

### Recorded Decisions Governing This Design

1. **Direct pinned tools — no `mkcert` (`prd_f.md`, Option A, 2026-12-02):** Pinned `openssl` (3.5.9) and `nss` `certutil` (3.123) via `tools/host_tools.py` + `tools/nss_trust.py` handle CA creation, leaf issuance/verification, and host browser NSS trust installation/removal. `mkcert` is dropped.
2. **CA name-constraint profile — Option E (`prd_e1.md`, 2026-12-04):** Permitted strictly for `*.oc-sandbox.internal` and bare `oc-sandbox.internal`; all IPv4 (`0.0.0.0/0.0.0.0`) and IPv6 (`0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0`) SANs are explicitly excluded. Leaf certificates carry `SAN=DNS:<instance-hostname>` only (no `localhost`, `127.0.0.1`, `::1`, IP literals, or wildcards).
3. **Strict two-CA boundary — Decision 15 Option 1 (`prd_e.md` / `prd_l1a.md`, 2026-12-04):**
   - **Host-trusted Option E CA (`$STATE/ca/`):** Serves user-facing instance leaves (`<instance>.oc-sandbox.internal`) for in-pod web apps, managed Postgres, and opt-in Docker-in-Docker (`-D`) services whose ports are opened from the workstation.
   - **Sandbox-only per-instance CA (future `prd_l1a`):** Brokered *external* data-source certificates chain to a completely separate per-instance CA constrained to that instance's subtree and trusted **only** inside that sandbox pod — never installed in host system or host browser trust stores. Out of scope for PRD E PRs; PRD E keeps `$STATE/ca/` and host trust completely separate so `prd_l1a` never touches the host-trusted CA.
4. **Postgres TLS required (`prd_e3.md`, 2026-11-15):** Plain TCP connections to managed Postgres are unconditionally rejected (`hostnossl all all all reject`); TCP clients use `hostssl … scram-sha-256` with `sslmode=verify-full` against `<instance-hostname>`.

### Clean PR Sequence (Zero Sonar Coverage Exclusions, K1-A Compliant)

1. **PR-E0 (this branch `prd-e-gate1`, docs-only Gate 1 walkthrough):** Add `docs/prds/spikes/e/GATE1_WALKTHROUGH.md`, link it from `docs/prds/prd_e.md`, and record Option E + Decision 15 Option 1 across `docs/prds/prd_e.md`, `prd_e1.md`, `prd_e2.md`, and `prd_e3.md`. Leaves `docs/prds/prd_l1a.md` untouched (checked in the coordinated PRD L1a decisions doc PR to avoid cross-lane conflicts).
2. **PR-E1 (K1-A coverage pre-registration):** Register minimal passing placeholder suite `tests/test_oc_tls.py` in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py` (same K1-A pattern as PR-F0 and PR-D1; wait for post-merge `main` SonarCloud green before opening PR-E2).
3. **PR-E2 (`tools/oc_tls.py` + CA, host trust, leaf lifecycle, pod/Chromium/DinD delivery — PRD E1 + E2 + PRD F wiring):**
   - `tools/oc_tls.py`: pure-Python stdlib helper invoking pinned `openssl` via `tools/host_tools.py` and host browser NSS trust via `tools/nss_trust.py` (100.0% statement & branch coverage, CogC `<= 15`, params `<= 7`, 0 S1192, 0 pragmas, 0 asserts).
   - `oc-sandbox`: host-invoked CA creation/verification, system trust anchor install/uninstall + `nss_trust` wiring, per-instance leaf issuance/renewal, Podman secrets delivery to `oc-agent` (including merged `ca-bundle.pem`), `oc-chromium` (`nss-tools` + NSS DB trust), and `oc-dind` (`/run/oc-tls` read-only for nested DinD services), `-d -i NAME -a` leaf cleanup, and fail-closed `-d -a` full CA + trust teardown.
   - `tests/test_oc_tls.py` (including all E1 spike matrix assertions), `tests/security.sh`, `tests/parallel.sh`, `docs/services.md` & `README.md` (Vite, Next, Node, Python, Caddy, and DinD examples).
4. **PR-E3 (Postgres TLS by default — PRD E3):**
   - `oc-sandbox`: upgrade `ensure_postgres` to `v4:scram-tls`, `hostssl` + `hostnossl reject`, `postgres`-owned `0600` leaf key Podman secret, `verify-full` readiness + plain-TCP refusal check, `PGSSLMODE=verify-full` + `PGSSLROOTCERT=/run/oc-tls/ca.pem` in `oc-agent`, dual loopback bind (`127.0.0.1` + `${INST_ADDR}`) for explicit `-P <hp>:5432` with matching `validate_existing_ports` / `oc_net` verification so `postgresql://<user>@<INST_HOST>:<hp>/<db>?sslmode=verify-full&sslrootcert=<CA_PEM>` works directly over host DNS.
   - Full regression tests in `tests/security.sh`, `tests/test_oc_net.py`, and `tests/parallel.sh`.
5. **Interactive Host-Browser Verification (PRD F + PRD E acceptance):** Operator-observed trust check in real Flatpak Firefox and Flatpak Chrome on the workstation (accepts valid instance leaf; rejects out-of-constraint DNS and IP leaves).

### Seam Coordination

- **PRD F (`tools/host_tools.py`, `tools/nss_trust.py`):** Already merged on `main`. PRD E is the production caller that wires `HostToolsRunner`, `nss_trust.install_ca`, and `nss_trust.uninstall_all` into `oc-sandbox` without altering `tools/ci/mise.{toml,lock}` or `tools/dashboard/**`.
- **PRD D (`tools/oc_net.py`, `tools/oc_dns.py`):** PRD E depends on PRD D's canonical pod/instance hostname mapping (`oc` <-> `default` <-> `oc-sandbox.internal`; `oc-<inst>` <-> `<inst>` <-> `<inst>.oc-sandbox.internal`), `--add-host <INST_HOST>:127.0.0.1`, and host split-DNS routing. PR-E2 begins after PRD D lands on `main`.
- **Managed-mode seam (`oc_openai/`, `oc_providers/`):** PR-E2 and PR-E3 do not modify `oc_openai/` or `oc_providers/`. Direct/standard `oc-sandbox` launches receive full TLS secret mounts and env vars immediately; managed-mode `session_spec` TLS secret forwarding will be coordinated separately with the managed-mode owner.

---

## Core Design & Pseudocode

### A. `tools/oc_tls.py` — Option E CA, Leaf Lifecycle, and System Trust Anchor

All `tools/oc_tls.py` commands execute on the host (`"${H[@]}" /usr/bin/python3 -I "$TLS_HELPER" ...`) and reuse `tools/host_tools.py` path-trust primitives (`sandbox_roots`, `validate_private_dir`, `validate_private_regular`, `persistent_flock`, `read_dir_bounded_regular`, `has_control_chars`, `unique_json_object`, `trusted_walk`) plus `tools/nss_trust.py` (`extract_strict_pem_blocks`, `install_ca`, `uninstall_all`). Host CA state lives in `$STATE/ca/` (`0700`, never resolving through lexical or resolved `~/opencode-sandbox`).

#### Constants & Option E X.509 Profiles

```text
CA_STATE_VERSION = 1
CA_PROFILE = "E"
DNS_SUFFIX = "oc-sandbox.internal"
CA_ORG = "oc-sandbox"
CA_CN = "oc-sandbox local CA"
CA_DAYS = 3650
LEAF_DAYS = 30
LEAF_RENEW_BEFORE_DAYS = 7
CA_LOCK_FILE = "ca.lock"
CA_KEY_FILE = "ca.key"          # mode 0600, host-only, NEVER mounted or stored in Podman secrets
CA_CERT_FILE = "ca.pem"         # mode 0644, public CA certificate
CA_META_FILE = "ca-meta.json"   # mode 0600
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

Config files (`ca.cnf`, `leaf.cnf`) are rendered programmatically inside a per-operation `0700` temp directory under `$STATE/ca/` using validated literal values (never `$ENV::` interpolation from caller environment variables and never from `/tmp` or sandbox paths). Every requested hostname is checked against the canonical bijection (`oc` <-> `default` <-> `oc-sandbox.internal`, `oc-<inst>` <-> `<inst>` <-> `<inst>.oc-sandbox.internal` matching `^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$`, excluding reserved names and `relay(-[0-9]+)?`) before touching OpenSSL.

#### 1. `ensure-ca <ca_dir> <sb_home>`

```text
ensure_ca(ca_dir, sb_home, base_env):
  sb_roots = host_tools.sandbox_roots(sb_home, base_env)
  trusted_ca_dir = host_tools.validate_private_dir(ca_dir, sb_roots, create=True)
  with host_tools.persistent_flock(trusted_ca_dir / CA_LOCK_FILE):
    key_path = trusted_ca_dir / CA_KEY_FILE
    cert_path = trusted_ca_dir / CA_CERT_FILE
    meta_path = trusted_ca_dir / CA_META_FILE
    if key_path.exists() or cert_path.exists() or meta_path.exists():
      # Fail closed on partial/tampered state — never silently overwrite an existing CA
      return verify_existing_ca(trusted_ca_dir, sb_roots, runner)

    with private_tempdir(trusted_ca_dir, prefix=".ca-init.") as tmp:
      tmp_key = tmp / CA_KEY_FILE
      tmp_cert = tmp / CA_CERT_FILE
      tmp_cnf = tmp / "ca.cnf"
      write_private(tmp_cnf, render_option_e_ca_cnf(), mode=0o600)
      # Pinned OpenSSL via HostToolsRunner
      run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                   "-out", str(tmp_key)])
      os.chmod(tmp_key, 0o600)
      run_openssl(["req", "-x509", "-new", "-key", str(tmp_key), "-config", str(tmp_cnf),
                   "-extensions", "v3_ca", "-days", str(CA_DAYS), "-sha256",
                   "-out", str(tmp_cert)])
      cert_pem = verify_ca_pair_and_profile(tmp_key, tmp_cert, runner)
      fp = sha256_der_fingerprint(cert_pem, runner)
      # Atomic promotion: key (0600), cert (0644), meta (0600) + dir fsync
      atomic_write_private(key_path, tmp_key.read_bytes(), mode=0o600)
      atomic_write_private(cert_path, cert_pem, mode=0o644)
      atomic_write_private(meta_path, canonical_json({
        "version": CA_STATE_VERSION,
        "profile": CA_PROFILE,
        "suffix": DNS_SUFFIX,
        "fingerprint": fp,
      }), mode=0o600)
      return CaInfo(cert_path=cert_path, fingerprint=fp)

verify_ca_pair_and_profile(key_path, cert_path, runner) -> bytes:
  # 1. Strict single PEM certificate block (nss_trust.extract_strict_pem_blocks(require_single=True))
  # 2. Public key of key_path (`openssl pkey -pubout`) == public key of cert_path (`openssl x509 -pubkey -noout`)
  # 3. `openssl x509 -noout -text -certopt no_sigdump` confirms:
  #    - Basic Constraints: critical, CA:TRUE, pathlen:0
  #    - Key Usage: critical, Certificate Sign, CRL Sign
  #    - Name Constraints: critical
  #      - Permitted: DNS:.oc-sandbox.internal AND DNS:oc-sandbox.internal (no other DNS/IP entries)
  #      - Excluded: IP:0.0.0.0/0.0.0.0 AND IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0 (exact all-IPv4/all-IPv6 masks)
  # 4. `openssl x509 -checkend 0` (CA is currently valid and not expired)
  # Raise TlsVerifyError on any mismatch.
```

#### 2. `ensure-leaf <ca_dir> <pod> <inst> <sb_home>`

```text
ensure_leaf(ca_dir, pod_name, instance_label, sb_home, base_env) -> LeafInfo:
  hostname = validate_pod_and_hostname(pod_name, instance_label)
  sb_roots = host_tools.sandbox_roots(sb_home, base_env)
  trusted_ca_dir = host_tools.validate_private_dir(ca_dir, sb_roots, create=False)
  with host_tools.persistent_flock(trusted_ca_dir / CA_LOCK_FILE):
    ca = verify_existing_ca(trusted_ca_dir, sb_roots, runner)
    leaves_root = host_tools.validate_private_dir(trusted_ca_dir / "leaves", sb_roots, create=True)
    leaf_dir = host_tools.validate_private_dir(leaves_root / pod_name, sb_roots, create=True)
    key_path = leaf_dir / "key.pem"
    cert_path = leaf_dir / "cert.pem"

    if can_reuse_leaf(key_path, cert_path, ca.cert_path, hostname, runner):
      return LeafInfo(cert_path=cert_path, key_path=key_path, ca_path=ca.cert_path,
                      hostname=hostname, fingerprint=leaf_fp)

    with private_tempdir(leaf_dir, prefix=".leaf-gen.") as tmp:
      tmp_key = tmp / "key.pem"
      tmp_csr = tmp / "req.pem"
      tmp_cert = tmp / "cert.pem"
      tmp_cnf = tmp / "leaf.cnf"
      write_private(tmp_cnf, render_option_e_leaf_cnf(hostname), mode=0o600)
      run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                   "-out", str(tmp_key)])
      os.chmod(tmp_key, 0o600)
      run_openssl(["req", "-new", "-key", str(tmp_key), "-subj", f"/CN={hostname}",
                   "-out", str(tmp_csr)])
      # Random 128-bit serial via -rand_serial (no mutable shared serial file corruption)
      run_openssl(["x509", "-req", "-in", str(tmp_csr),
                   "-CA", str(ca.cert_path), "-CAkey", str(trusted_ca_dir / CA_KEY_FILE),
                   "-rand_serial", "-extfile", str(tmp_cnf), "-extensions", "v3_leaf",
                   "-days", str(LEAF_DAYS), "-sha256", "-out", str(tmp_cert)])
      # Mandatory post-issuance verification BEFORE atomic promotion
      leaf_pem, leaf_fp = verify_leaf_against_ca(tmp_key, tmp_cert, ca.cert_path, hostname, runner)
      atomic_write_private(key_path, tmp_key.read_bytes(), mode=0o600)
      atomic_write_private(cert_path, leaf_pem, mode=0o644)
      atomic_write_private(leaf_dir / "leaf-meta.json", canonical_json({
        "version": CA_STATE_VERSION,
        "pod": pod_name,
        "instance": instance_label,
        "hostname": hostname,
        "ca_fingerprint": ca.fingerprint,
        "leaf_fingerprint": leaf_fp,
      }), mode=0o600)
      return LeafInfo(cert_path=cert_path, key_path=key_path, ca_path=ca.cert_path,
                      hostname=hostname, fingerprint=leaf_fp)

verify_leaf_against_ca(key_path, cert_path, ca_cert_path, hostname, runner):
  # 1. Strict single PEM certificate block
  # 2. Key/cert pubkey equality
  # 3. `openssl verify -CAfile <ca_cert_path> -purpose sslserver -verify_hostname <hostname> <cert_path>`
  # 4. Exact SAN list == [f"DNS:{hostname}"] (zero IP SANs, zero extra DNS SANs, zero wildcards)
  # 5. Basic Constraints: critical, CA:FALSE; Key Usage: critical, Digital Signature; EKU: TLS Web Server Authentication
  # 6. `openssl x509 -checkend <LEAF_RENEW_BEFORE_DAYS * 86400>` (for reuse check; `-checkend 0` on fresh issue)
```

#### 3. `install-host-trust` & `remove-host-trust` (Write-Ahead System Anchor + `nss_trust.py`)

```text
install_host_trust(ca_dir, sb_home, base_env):
  # Under ca.lock:
  ca = verify_existing_ca(trusted_ca_dir, sb_roots, runner)
  # Step 1: Host browser NSS DBs (Firefox, Flatpak Firefox, Chrome, Flatpak Chrome)
  nss_trust.install_ca(ca.cert_path, trusted_ca_dir, runner, sb_roots=sb_roots, ...)

  # Step 2: Host system trust anchor (/etc/pki/ca-trust/source/anchors/oc-sandbox-ca.pem)
  receipt = load_system_trust_receipt(trusted_ca_dir)
  if receipt is installed and receipt.ca_sha256 == ca.fingerprint \
     and anchor_file_matches(SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME, ca.fingerprint) \
     and verify_in_system_bundle(ca.cert_path, SYSTEM_EXTRACTED_BUNDLE, runner):
    return  # Already installed; zero elevation prompt!

  # Refuse to overwrite an unrelated/foreign pre-existing anchor file
  if anchor_exists_with_foreign_hash(SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME, receipt):
    raise TlsTrustError("refusing to overwrite foreign anchor at /etc/pki/ca-trust/source/anchors/oc-sandbox-ca.pem")

  # Phase 1 (write-ahead): durably persist state="pending" BEFORE elevation
  write_system_trust_receipt(trusted_ca_dir, {
    "version": 1, "state": "pending",
    "anchor_path": str(SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME),
    "ca_sha256": ca.fingerprint,
  })
  # Phase 2: elevate once (pkexec / sudo) to install the exact SHA-256 verified PEM (O_NOFOLLOW, root:root, 0644)
  # and run `update-ca-trust extract`. Never passes a sandbox or world-writable path to root; streams verified
  # PEM bytes over stdin to the root helper/script and checks SHA-256 before writing.
  elevated_install_system_anchor(ca.cert_pem, ca.fingerprint)
  # Phase 3: verify anchor file hash + extracted system bundle trust before promoting receipt to state="installed"
  require anchor_file_matches(SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME, ca.fingerprint)
  require verify_in_system_bundle(ca.cert_path, SYSTEM_EXTRACTED_BUNDLE, runner)
  write_system_trust_receipt(trusted_ca_dir, {
    "version": 1, "state": "installed",
    "anchor_path": str(SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME),
    "ca_sha256": ca.fingerprint,
  })

remove_host_trust(ca_dir, sb_home, base_env):
  # Under ca.lock (called by `oc-sandbox -d -a` BEFORE removing `$STATE/ca/`):
  errors = []
  # 1. Remove CA from all recorded host NSS DBs
  nss_result = nss_trust.uninstall_all(trusted_ca_dir, runner, sb_roots=sb_roots, ...)
  if nss_result has failures: errors.append(...)
  # 2. If system-trust.json exists (state="pending" OR "installed"):
  if receipt exists:
    anchor = SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME
    if anchor exists:
      if anchor_file_matches(anchor, receipt.ca_sha256):
        elevated_remove_system_anchor(receipt.ca_sha256)  # verifies O_NOFOLLOW + SHA-256 before unlink + update-ca-trust extract
        require not anchor.exists()
      else:
        errors.append("system anchor hash mismatch; refusing to remove foreign file")
    if not errors:
      unlink(trusted_ca_dir / SYSTEM_TRUST_RECEIPT)
  if errors:
    raise TlsTrustError(...)  # Fail closed: caller retains `$STATE/ca/` so teardown can be retried!
```

#### 4. `build-agent-bundle <ca_dir> <base_bundle_stdin> <sb_home>`

To avoid replacing public root CAs inside `oc-agent` when setting `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE`, `oc-sandbox` extracts `/etc/ssl/certs/ca-certificates.crt` from `$AGENT_IMG` via a throwaway `--network=none` container (`--cap-drop=ALL --security-opt=no-new-privileges --security-opt "seccomp=$SECCOMP" --ulimit core=0 --entrypoint cat "$AGENT_IMG" /etc/ssl/certs/ca-certificates.crt`) and pipes it to `tools/oc_tls.py build-agent-bundle`. `oc_tls.py` validates every certificate block via `nss_trust.extract_strict_pem_blocks` (rejecting non-PEM garbage or oversized input), appends `ca.pem`, and writes the merged bundle atomically to stdout (piped directly into Podman secret `oc-tls-bundle` — never touching `/sandbox`).

---

### B. Pod Delivery & Container Wiring (`oc-sandbox`)

#### 1. Podman Secrets (Zero Host-Path Exposure & Zero SELinux `:Z` Collisions)

All TLS materials delivered into containers use owned Podman secrets (preflighted via `secret_name_inventory` + `oc.sandbox=1` / `oc.instance` ownership checks so `oc-sandbox` never overwrites foreign user secrets):

| Secret name | Owner label | Contents | Mounted in |
|---|---|---|---|
| `oc-tls-ca` | `oc.instance=shared` | Public `ca.pem` | `oc-agent`, `oc-chromium` init, `oc-pg`, `oc-dind` |
| `oc-tls-bundle` | `oc.instance=shared` | Merged `$AGENT_IMG` roots + `ca.pem` | `oc-agent` (`/run/oc-tls/ca-bundle.pem` and `/etc/ssl/certs/ca-certificates.crt`) |
| `<POD>-tls-cert` | `oc.instance=<ILABEL>` | Instance leaf `cert.pem` | `oc-agent`, `oc-pg`, `oc-dind` |
| `<POD>-tls-key` | `oc.instance=<ILABEL>` | Instance leaf `key.pem` | `oc-agent` (`0400`), `oc-pg` (`uid=$pg_uid,gid=$pg_gid,mode=0600`), `oc-dind` (`uid=$dind_uid,gid=$dind_gid,mode=0400`) |

**Invariant:** `ca.key` is NEVER placed in any Podman secret, NEVER copied to `$BUILD`, NEVER mounted into any container, and NEVER readable from any pod.

#### 2. Per-Container Wiring

- **`oc-agent`:**
  - Mounts:
    - `--secret oc-tls-ca,type=mount,target=/run/oc-tls/ca.pem,mode=0444`
    - `--secret oc-tls-bundle,type=mount,target=/run/oc-tls/ca-bundle.pem,mode=0444`
    - `--secret oc-tls-bundle,type=mount,target=/etc/ssl/certs/ca-certificates.crt,mode=0444`
    - `--secret ${POD}-tls-cert,type=mount,target=/run/oc-tls/cert.pem,mode=0444`
    - `--secret ${POD}-tls-key,type=mount,target=/run/oc-tls/key.pem,mode=0400`
  - Env vars:
    - `OC_TLS_CERT=/run/oc-tls/cert.pem`
    - `OC_TLS_KEY=/run/oc-tls/key.pem`
    - `OC_TLS_CA=/run/oc-tls/ca.pem`
    - `NODE_EXTRA_CA_CERTS=/run/oc-tls/ca.pem`
    - `SSL_CERT_FILE=/run/oc-tls/ca-bundle.pem`
    - `REQUESTS_CA_BUNDLE=/run/oc-tls/ca-bundle.pem`
    - `CURL_CA_BUNDLE=/run/oc-tls/ca-bundle.pem`
    - When Postgres is attached: `PGSSLMODE=verify-full`, `PGSSLROOTCERT=/run/oc-tls/ca.pem` (pinning `libpq` strictly to our local CA, never trusting unrelated public CAs for local Postgres).
- **`oc-chromium`:**
  - `Containerfile.chromium` installs `nss-tools` alongside `chromium curl`.
  - Before starting `oc-chromium`, a `--network=none` init run with `-v "$CHROMEVOL":/profile:Z --secret oc-tls-ca,type=mount,target=/run/oc-tls/ca.pem,mode=0444` initializes `/profile/.pki/nssdb` and `/profile/.local/share/pki/nssdb`, removes any stale `"oc-sandbox local CA"` entry whose fingerprint differs, and imports `/run/oc-tls/ca.pem` with `certutil -A -n "oc-sandbox local CA" -t "C,,"`.
  - `oc-chromium` runs with `-e HOME=/profile`; `$TLS_CA_FP` is included in `oc.cfg` hash so CA rotation recreates `oc-chromium` cleanly.
- **`oc-dind` (when `-D` is enabled):**
  - Probes `id -u podman` / `id -g podman` from `$DIND_IMG` under `--network=none` and mounts `oc-tls-ca` (`0444`), `${POD}-tls-cert` (`0444`), and `${POD}-tls-key` (`uid=$dind_uid,gid=$dind_gid,mode=0400`) at `/run/oc-tls/`.
  - Includes `$TLS_LEAF_FP` in `oc.dind` versioned label (`v3:$DIND_IMG:$TLS_LEAF_FP:$HARDENING`) so leaf renewal refreshes DinD cleanly. Nested containers (`docker run --network host -v /run/oc-tls:/run/oc-tls:ro ...`) can serve host-trusted TLS on `<INST_HOST>:<port>`.
- **`oc-pg` (PR-E3 — Postgres TLS by Default):**
  - `PGHBASECRET`:
    ```text
    local all all trust
    hostssl all all 0.0.0.0/0 scram-sha-256
    hostssl all all ::/0 scram-sha-256
    hostnossl all all all reject
    ```
  - `PGPASSSECRET`: `${INST_HOST}:5432:<db>:<user>:<pass>`.
  - Probes `id -u postgres` / `id -g postgres` from `$PG_IMAGE` under `--network=none` (strict decimal `1..65534`), and mounts `${POD}-tls-cert` (`0444`), `${POD}-tls-key` (`uid=$pg_uid,gid=$pg_gid,mode=0600`), and `oc-tls-ca` (`0444`) at `/run/oc-tls/`.
  - Starts Postgres with `-c listen_addresses=127.0.0.1 -c hba_file=/run/secrets/oc-pg-hba -c password_encryption=scram-sha-256 -c ssl=on -c ssl_cert_file=/run/oc-tls/cert.pem -c ssl_key_file=/run/oc-tls/key.pem -c ssl_min_protocol_version=TLSv1.2`.
  - Container label bumped from `v3:scram:...` to `v4:scram-tls:$sig:$PG_IMAGE:$TLS_LEAF_FP:$HARDENING` (auto-recreating legacy non-TLS `v3:scram:*` containers on `-p`, and refreshing on leaf renewal; `agent_pg_passfile` requires `v4:scram-tls:*`).
  - Readiness proof inside `ensure_postgres`:
    1. Verified TLS login MUST succeed:
       `PGSSLMODE=verify-full PGSSLROOTCERT=/run/oc-tls/ca.pem PGPASSFILE=/run/secrets/oc-pgpass psql -w -X -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB" -Atqc 'SELECT 1'`
    2. Plain TCP downgrade MUST fail:
       `PGSSLMODE=disable PGPASSFILE=/run/secrets/oc-pgpass psql -w -X -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB" -Atqc 'SELECT 1'` (if it succeeds, stop `$PGC` and fail closed!).
  - Host connection string & `-P <hp>:5432` routing:
    - Port `5432` remains in `MANDATORY_EXCLUDED_PORTS` (never auto-forwarded by `pasta`).
    - When the user explicitly passes `-P <hp>:5432`, pod creation binds BOTH `-p 127.0.0.1:<hp>:5432` (preserving `127.0.0.1:<hp>` compatibility) AND `-p ${INST_ADDR}:<hp>:5432`, with `validate_existing_ports` and `oc_net.verify_pasta_proc` expecting that exact pair for `cp == 5432`.
    - Printed connection string:
      `Host: postgresql://<user>@<INST_HOST>:<hp>/<db>?sslmode=verify-full&sslrootcert=<CA_PEM>`
      (Works directly via host split-DNS on `${INST_ADDR}:<hp>`, and works without host DNS by appending `&hostaddr=127.0.0.1`.)

#### 3. Teardown Discipline (`-d -i NAME -a` vs `-d -a`)

- **`-d -i NAME -a` (single instance full cleanup):** Removes `${POD}-tls-cert` and `${POD}-tls-key` Podman secrets and deletes `$STATE/ca/leaves/<POD>/` via `tools/oc_tls.py remove-leaf`. Preserves the shared CA, host trust stores, and other instances' leaves.
- **`-d -a` (full teardown):** After stopping/removing pods, runs `tools/oc_tls.py remove-host-trust` (which uninstalls host NSS DB entries via `nss_trust.uninstall_all` and removes the fingerprint-verified system trust anchor + runs `update-ca-trust extract`). ONLY if host trust removal succeeds cleanly does `-d -a` remove TLS Podman secrets (`oc-tls-ca`, `oc-tls-bundle`, `*-tls-cert`, `*-tls-key`) and wipe `$STATE/ca/`. If host trust removal fails, `-d -a` keeps `$STATE/ca/` and receipts intact and exits non-zero so the user can retry cleanly without leaving orphaned trust anchors.

---

## Threat Model & Adversarial Verification Plan

| Threat / Failure Mode | Mitigation | Verification |
|---|---|---|
| Sandbox escapes into `$STATE/ca/` via symlink or `XDG_DATA_HOME` | `host_tools.sandbox_roots` + `validate_private_dir` + `trusted_walk` on every call; host-side execution | Stubbed `tests/test_oc_tls.py` & `tests/security.sh` symlink/escape tests |
| `ca.key` leaked into pod, Podman secrets, or `$BUILD` | `ca.key` stays `0600` in `$STATE/ca/`; only `ca.pem` / leaf files enter secrets | `tests/security.sh` & `tests/parallel.sh` inspect container mounts, `/run/oc-tls`, and `podman secret ls` |
| Tampered/weakened CA reused silently (e.g., missing critical `Name Constraints` or IP exclusions) | `verify_ca_pair_and_profile` parses exact Option E constraints + key match on every reuse; fails closed | `tests/test_oc_tls.py` rejects CA without IP exclusions, non-critical NC, wrong `pathlen`, or pubkey mismatch |
| Out-of-constraint leaf or CN/SAN injection (`evil.example.com`, `127.0.0.1`, `localhost`, `8.8.8.8`, `2001:db8::1`) | Strict canonical hostname allowlist + no `$ENV` config injection + mandatory post-issuance `openssl verify -verify_hostname` + exact single-DNS SAN check | `tests/test_oc_tls.py` runs full Option E spike matrix assertions (accepts `oc-sandbox.internal` & `feat-a.oc-sandbox.internal`; rejects `evil.example.com`, `8.8.8.8`, `2001:db8::1`, `127.0.0.1` CN & SAN, `localhost`, CA-twin chain, unconstrained intermediate) |
| Foreign Podman secret or foreign `/etc/pki/ca-trust/source/anchors/oc-sandbox-ca.pem` overwritten/deleted | Ownership label preflight on secrets; exact SHA-256 + `O_NOFOLLOW` verification before install/unlink on system anchor | `tests/test_oc_tls.py` + `tests/security.sh` foreign-secret and foreign-anchor refusal tests |
| Interrupted install or failed `-d -a` leaves orphaned host trust anchor | Write-ahead `system-trust.json` (`pending` -> `installed`); `-d -a` retains `$STATE/ca/` and exits non-zero if uninstall fails | `tests/test_oc_tls.py` simulated crash/partial-install recovery and uninstall-failure retention tests |
| Setting `SSL_CERT_FILE` breaks public HTTPS (`github.com`, `npm`, `pip`) inside `oc-agent` | Merged `oc-tls-bundle` combines validated `$AGENT_IMG` root bundle + `ca.pem`; `NODE_EXTRA_CA_CERTS` appends `ca.pem` | `tests/test_oc_tls.py` verifies merged bundle preserves base roots + appends CA; `tests/parallel.sh` checks in-pod `curl`, Python, Node, and Chromium |
| Postgres plain-TCP downgrade (`sslmode=disable`) or legacy `v3:scram` container reuse | `hostnossl all all all reject`, `v4:scram-tls` label auto-upgrade, startup `verify-full` + `sslmode=disable` rejection probe | `tests/security.sh` + `tests/parallel.sh` (agent + host `verify-full` passes; `sslmode=disable` rejected) |
| Code quality & coverage regressions | `tools/oc_tls.py` 100.0% statement & branch coverage (`coverage==7.11.0`), CogC `<= 15`, params `<= 7`, 0 S1192, 0 pragmas, 0 asserts; `tools/ci/toolchain.py` ShellCheck 0.9.0 | Enforced locally and in CI/SonarCloud before merge |
