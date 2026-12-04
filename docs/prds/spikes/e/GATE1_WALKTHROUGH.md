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

1. **PR-E0 (this branch `prd-e-gate1`, docs-only Gate 1 walkthrough):** Add `docs/prds/spikes/e/GATE1_WALKTHROUGH.md`, link it from `docs/prds/prd_e.md`, and record Option E + Decision 15 Option 1 in `docs/prds/prd_e.md`, `docs/prds/prd_e1.md`, and `docs/prds/prd_e2.md`. Leaves `docs/prds/prd_e3.md` (whose TLS-required decision is already recorded) and `docs/prds/prd_l1a.md` (mirrored in the coordinated PRD L1a decisions doc PR) untouched.
2. **PR-E1 (K1-A coverage pre-registration):** Register minimal passing placeholder suite `tests/test_oc_tls.py` in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py` (same K1-A pattern as PR-F0 and PR-D1; wait for post-merge `main` SonarCloud green before opening PR-E2).
3. **PR-E2 (`tools/oc_tls.py` + CA, host trust, leaf lifecycle, pod/Chromium/DinD delivery — PRD E1 + E2 + PRD F wiring):**
   - `tools/oc_tls.py`: pure-Python stdlib helper invoking pinned `openssl` via `tools/host_tools.py` and host browser NSS trust via `tools/nss_trust.py`, with pure-Python DER ASN.1 X.509 profile verification (100.0% statement & branch coverage, CogC `<= 15`, params `<= 7`, 0 S1192, 0 pragmas, 0 asserts).
   - `oc-sandbox` & `tools/oc_net.py`: reserve `tls` in `RESERVED_NAMES`, wire host-invoked CA creation/verification, elevated system trust anchor install/uninstall + `nss_trust` wiring, per-instance leaf issuance/renewal, content-addressed Podman secrets delivery to `oc-agent` (including merged `ca-bundle.pem`), `oc-chromium` (`nss-tools` + hardened fail-closed NSS init), and `oc-dind` (`/run/oc-tls` read-only for nested DinD services), `running_agent_current()` / `dind_attachable()` drift checks, `-d -i NAME -a` leaf cleanup, and fail-closed `-d -a` full CA + trust teardown.
   - `tests/test_oc_tls.py` (including all E1 spike matrix assertions), `tests/security.sh`, `tests/parallel.sh`, `docs/services.md` & `README.md` (Vite, Next, Node, Python, Caddy, and DinD examples).
4. **PR-E3 (Postgres TLS by default — PRD E3):**
   - `oc-sandbox` & `tools/oc_net.py`: upgrade `ensure_postgres` to `v4:scram-tls`, `hostssl` + `hostnossl reject`, `postgres`-owned `0600` leaf key Podman secret, `verify-full` readiness + plain-TCP refusal check, `PGSSLMODE=verify-full` + `PGSSLROOTCERT=/run/oc-tls/ca.pem` in `oc-agent`, updated in-pod `DATABASE_URL` (`postgresql://<user>@${INST_HOST}:5432/<db>?sslmode=verify-full&sslrootcert=/run/oc-tls/ca.pem`), dual loopback bind (`127.0.0.1` + `${INST_ADDR}`) for explicit `-P <hp>:5432` with matching `validate_existing_ports` / `oc_net.verify_pasta_proc` rules so host `psql` connects directly over host DNS.
   - Full regression tests in `tests/security.sh`, `tests/test_oc_net.py`, and `tests/parallel.sh`.
5. **Interactive Host-Browser Verification (PRD F + PRD E acceptance):** Operator-observed trust check in real Flatpak Firefox and Flatpak Chrome on the workstation (accepts valid instance leaf; rejects out-of-constraint DNS and IP leaves).

### Seam Coordination

- **PRD F (`tools/host_tools.py`, `tools/nss_trust.py`):** Already merged on `main`. PRD E is the production caller that wires `HostToolsRunner`, `nss_trust.discover_nss_dbs`, `nss_trust.install_ca`, and `nss_trust.uninstall_all` into `oc-sandbox` without altering `tools/ci/mise.{toml,lock}` or `tools/dashboard/**`.
- **PRD D (`tools/oc_net.py`, `tools/oc_dns.py`):** PRD E depends on PRD D's canonical pod/instance hostname mapping (`oc` <-> `default` <-> `oc-sandbox.internal`; `oc-<inst>` <-> `<inst>` <-> `<inst>.oc-sandbox.internal`), `--add-host <INST_HOST>:127.0.0.1`, and host split-DNS routing. PR-E2 begins after PRD D lands on `main`.
- **Managed-mode seam (`oc_openai/`, `oc_providers/`):** PR-E2 and PR-E3 do not modify `oc_openai/` or `oc_providers/`. Direct/standard `oc-sandbox` launches receive full TLS secret mounts and env vars immediately; managed-mode `session_spec` TLS secret forwarding will be coordinated separately with the managed-mode owner.

---

## Core Design & Pseudocode

### A. `tools/oc_tls.py` — Option E CA, Leaf Lifecycle, and System Trust Anchor

All `tools/oc_tls.py` commands execute on the host (`"${H[@]}" /usr/bin/python3 -I "$TLS_HELPER" ...`) and reuse `tools/host_tools.py` path-trust primitives (`sandbox_roots`, `validate_private_dir`, `validate_private_regular`, `persistent_flock`, `read_dir_bounded_regular`, `has_control_chars`, `unique_json_object`, `trusted_walk`) plus `tools/nss_trust.py` (`extract_strict_pem_blocks`, `discover_nss_dbs`, `install_ca`, `uninstall_all`). Host CA state lives in `$STATE/ca/` (`0700`, never resolving through lexical or resolved `~/opencode-sandbox`).

#### Lock Ordering & Private-File Creation Discipline

- **Lock ordering:** `CA_LOCK_FILE = "ca.lock"` (distinct from `nss_trust.LOCK_FILENAME = "trust-record.lock"`). Whenever both locks are needed, `ca.lock` is ALWAYS acquired before calling `nss_trust.install_ca` / `nss_trust.uninstall_all` (which internally acquire `trust-record.lock`), guaranteeing a strict deadlock-free hierarchy.
- **Zero-window private key creation:** Every key-generation block runs under `old_umask = os.umask(0o077)` restored in `finally`. `openssl genpkey` emits PEM to **stdout** (captured in memory — never creating an ambient-umask file before `chmod`); whenever OpenSSL must read a key by path, `oc_tls.py` writes it through an `os.open(..., os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)` descriptor inside a `0700` per-operation temp directory.
- **No symlink-following `.exists()` checks:** Every presence/identity check uses `os.path.lexists` / `os.lstat` and descriptor-relative `O_DIRECTORY | O_NOFOLLOW` opens (`dir_fd`), requiring regular files (`S_ISREG`), `st_uid == os.geteuid()`, `st_nlink == 1`, and exact mode (`0o600` for keys/receipts/meta, `0o644` for public certs).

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
BUNDLE_MAX_BYTES = 2 * 1024 * 1024   # 2 MiB hard cap on agent base CA bundle stdin
CA_LOCK_FILE = "ca.lock"
CA_KEY_FILE = "ca.key"               # mode 0600, host-only, NEVER mounted or stored in Podman secrets
CA_CERT_FILE = "ca.pem"              # mode 0644, public CA certificate
CA_META_FILE = "ca-meta.json"        # mode 0600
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

#### Pure-Python DER ASN.1 X.509 Verifier

Instead of parsing human-readable `openssl x509 -text`, `tools/oc_tls.py` parses the strict single-PEM certificate's DER bytes directly with a bounded pure-Python stdlib ASN.1 DER TLV parser (verifying canonical DER lengths and zero trailing bytes) and pairs it with pinned `openssl verify`:

- **CA certificate invariants (`verify_ca_der_and_pair`):**
  1. Single strict PEM block (`nss_trust.extract_strict_pem_blocks(text, require_single=True)`); SHA-256 of DER bytes is the canonical fingerprint.
  2. Public key bytes of `ca.key` (`openssl pkey -pubout -outform DER`) == `SubjectPublicKeyInfo` DER of `ca.pem`, AND `openssl verify -CAfile ca.pem ca.pem` succeeds (valid self-signature).
  3. Signature algorithm OID == `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`); SPKI algorithm OID == `id-ecPublicKey` (`1.2.840.10045.2.1`) with named curve `prime256v1` (`1.2.840.10045.3.1.7`).
  4. Validity: `notBefore <= now < notAfter` and `notAfter - notBefore <= (CA_DAYS + 1) * 86400`.
  5. Subject & Issuer RDNs strictly equal `{O: "oc-sandbox", CN: "oc-sandbox local CA"}` (no extra attributes).
  6. Closed X.509v3 extensions:
     - `basicConstraints` (`2.5.29.19`): `critical=TRUE`, `cA=TRUE`, `pathLenConstraint=0`.
     - `keyUsage` (`2.5.29.15`): `critical=TRUE`, exact bitmask `{keyCertSign, cRLSign}` (no `digitalSignature` or other bits).
     - `nameConstraints` (`2.5.29.30`): `critical=TRUE`, `permittedSubtrees` contains **exactly** `[dNSName(".oc-sandbox.internal"), dNSName("oc-sandbox.internal")]`, and `excludedSubtrees` contains **exactly** `[iPAddress(b"\x00" * 8), iPAddress(b"\x00" * 32)]` (zero other permitted or excluded subtrees).
- **Leaf certificate invariants (`verify_leaf_der_and_chain`):**
  1. Single strict PEM block; `openssl pkey -pubout -outform DER` of `key.pem` == leaf SPKI DER.
  2. `openssl verify -CAfile ca.pem -purpose sslserver -verify_hostname <hostname> cert.pem` succeeds (enforces chain signature, CA constraints, and hostname match).
  3. Signature algorithm OID == `ecdsa-with-SHA256`; SPKI == EC `prime256v1`.
  4. Validity: `notBefore <= now < notAfter`, `notAfter - notBefore <= (LEAF_DAYS + 1) * 86400`, and for reuse `notAfter - now > LEAF_RENEW_BEFORE_DAYS * 86400`.
  5. Subject RDN strictly equals `{CN: hostname}` (no extra attributes, never an IP).
  6. Closed X.509v3 extensions:
     - `basicConstraints` (`2.5.29.19`): `critical=TRUE`, `cA=FALSE` (no `pathLenConstraint`).
     - `keyUsage` (`2.5.29.15`): `critical=TRUE`, exact bitmask `{digitalSignature}` only.
     - `extKeyUsage` (`2.5.29.37`): exact OID sequence `[id-kp-serverAuth (1.3.6.1.5.5.7.3.1)]` only.
     - `subjectAltName` (`2.5.29.17`): exact single entry `[dNSName(hostname)]` (zero IP SANs, zero extra DNS SANs, zero wildcards).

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

    with umask_guard(0o077), private_tempdir(trusted_ca_dir, prefix=".ca-init.") as tmp:
      # Capture key PEM from stdout in memory; write via O_CREAT|O_EXCL|O_NOFOLLOW 0600
      key_pem = run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
      tmp_key = write_new_exclusive(tmp, CA_KEY_FILE, key_pem, mode=0o600)
      tmp_cnf = write_new_exclusive(tmp, "ca.cnf", render_option_e_ca_cnf(), mode=0o600)
      cert_pem = run_openssl(["req", "-x509", "-new", "-key", str(tmp_key), "-config", str(tmp_cnf),
                              "-extensions", "v3_ca", "-days", str(CA_DAYS), "-sha256"])
      tmp_cert = write_new_exclusive(tmp, CA_CERT_FILE, cert_pem, mode=0o644)
      fp = verify_ca_der_and_pair(tmp_key, tmp_cert, runner)
      atomic_write_private(trusted_ca_dir / CA_KEY_FILE, key_pem, mode=0o600)
      atomic_write_private(trusted_ca_dir / CA_CERT_FILE, cert_pem, mode=0o644)
      atomic_write_private(trusted_ca_dir / CA_META_FILE, canonical_json({
        "version": CA_STATE_VERSION,
        "profile": CA_PROFILE,
        "suffix": DNS_SUFFIX,
        "fingerprint": fp,
      }), mode=0o600)
      return CaInfo(cert_path=trusted_ca_dir / CA_CERT_FILE, fingerprint=fp)

verify_existing_ca(trusted_ca_dir, sb_roots, runner):
  # Open trusted_ca_dir with O_DIRECTORY|O_NOFOLLOW; validate ca.key (0600, nlink=1, uid=euid),
  # ca.pem (0644, nlink=1, uid=euid), ca-meta.json (0600, nlink=1, uid=euid) via dir_fd + O_NOFOLLOW;
  # verify_ca_der_and_pair(ca.key, ca.pem); verify ca-meta.json schema + profile == "E" + fingerprint match.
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

    reused = try_verify_reusable_leaf(leaf_dir, ca.cert_path, ca.fingerprint, hostname, runner)
    if reused is not None:
      return reused

    with umask_guard(0o077), private_tempdir(leaf_dir, prefix=".leaf-gen.") as tmp:
      key_pem = run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
      tmp_key = write_new_exclusive(tmp, "key.pem", key_pem, mode=0o600)
      tmp_cnf = write_new_exclusive(tmp, "leaf.cnf", render_option_e_leaf_cnf(hostname), mode=0o600)
      csr_pem = run_openssl(["req", "-new", "-key", str(tmp_key), "-subj", f"/CN={hostname}"])
      tmp_csr = write_new_exclusive(tmp, "req.pem", csr_pem, mode=0o600)
      # Pass validated private ca.key via dir_fd-checked path (verified 0600, nlink=1, O_NOFOLLOW)
      cert_pem = run_openssl(["x509", "-req", "-in", str(tmp_csr),
                              "-CA", str(ca.cert_path), "-CAkey", str(ca.key_path),
                              "-rand_serial", "-extfile", str(tmp_cnf), "-extensions", "v3_leaf",
                              "-days", str(LEAF_DAYS), "-sha256"])
      tmp_cert = write_new_exclusive(tmp, "cert.pem", cert_pem, mode=0o644)
      leaf_fp = verify_leaf_der_and_chain(tmp_key, tmp_cert, ca.cert_path, hostname, runner, check_renew=False)
      atomic_write_private(leaf_dir / "key.pem", key_pem, mode=0o600)
      atomic_write_private(leaf_dir / "cert.pem", cert_pem, mode=0o644)
      atomic_write_private(leaf_dir / "leaf-meta.json", canonical_json({
        "version": CA_STATE_VERSION,
        "pod": pod_name,
        "instance": instance_label,
        "hostname": hostname,
        "ca_fingerprint": ca.fingerprint,
        "leaf_fingerprint": leaf_fp,
      }), mode=0o600)
      return LeafInfo(cert_path=leaf_dir / "cert.pem", key_path=leaf_dir / "key.pem",
                      ca_path=ca.cert_path, hostname=hostname, fingerprint=leaf_fp)
```

#### 3. `install-host-trust` & `remove-host-trust` (Write-Ahead Root System Anchor + `nss_trust.py`)

##### Exact `tools/nss_trust.py` Calls

```text
# Inside ca.lock (lock hierarchy: ca.lock -> nss_trust's trust-record.lock):
discovered = nss_trust.discover_nss_dbs(
  home, sb_home, xdg_data_home=xdg_data_home, base_env=base_env
)
targets = [db_path for db_path, _exists in discovered]
nss_results = nss_trust.install_ca(
  runner, ca.cert_path, trusted_ca_dir, targets,
  home=home, xdg_data_home=xdg_data_home, extra_env=base_env,
)
# On teardown (-d -a):
nss_results = nss_trust.uninstall_all(
  runner, trusted_ca_dir,
  home=home, xdg_data_home=xdg_data_home, extra_env=base_env,
)
```

##### Elevated System Trust Anchor Contract

No shell script, no user-writable checkout script, and no unprivileged-to-root TOCTOU check is trusted across privilege boundaries:

- **Elevation invocation:** Non-shell argv invoking fixed `/usr/bin/python3 -I -c <FIXED_INLINE_ROOT_HELPER> <action> <expected_ca_sha256> <prior_sha256_or_none>`:
  - Uses `pkexec` (when available and `DISPLAY`/`WAYLAND_DISPLAY` or interactive polkit agent is present) or `sudo --` (with stdin passed cleanly via `pkexec` / `sudo` standard input; `pkexec` forwards stdin to the child process, verified in unit/integration tests). Never runs `sh -c` and never passes a file path from user-writable directories to root.
- **Root-side verification (inside the fixed inline Python helper):**
  1. Walks `/` -> `etc` -> `pki` -> `ca-trust` -> `source` -> `anchors` component-by-component with `os.open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` verifying every directory is owned by `uid == 0` with `(st_mode & 0o022) == 0`.
  2. For **`install`**:
     - Reads CA PEM bytes from `sys.stdin.buffer` (bounded `<= 64 KiB`), verifies single strict PEM certificate block and `sha256(der_bytes) == expected_ca_sha256` (exact DER fingerprint match).
     - Inspects `oc-sandbox-ca.pem` via `os.lstat` / `os.open(..., O_RDONLY | O_NOFOLLOW, dir_fd=anchors_fd)`: if it exists, refuses unless it is a regular `root:root` `nlink == 1` file whose DER SHA-256 matches either `expected_ca_sha256` or `prior_sha256` (never overwriting a symlink or foreign anchor!).
     - Writes verified PEM via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` temp file inside `anchors_fd` (`fchmod(0o644)`, `fsync`), atomically `os.replace(..., src_dir_fd=anchors_fd, dst_dir_fd=anchors_fd)`, `os.fsync(anchors_fd)`.
     - Executes `["/usr/bin/update-ca-trust", "extract"]` with clean env `{"PATH": "/usr/bin:/bin"}` and requires exit `0`.
  3. For **`remove`**:
     - Inspects `oc-sandbox-ca.pem` inside `anchors_fd` via `os.open(..., O_RDONLY | O_NOFOLLOW, dir_fd=anchors_fd)`: if `FileNotFoundError`, runs `/usr/bin/update-ca-trust extract` and exits `0`; otherwise requires regular `root:root` `nlink == 1` file whose DER SHA-256 equals `expected_ca_sha256` (refusing symlinks or foreign files), then calls `os.unlink("oc-sandbox-ca.pem", dir_fd=anchors_fd)`, `os.fsync(anchors_fd)`, and runs `["/usr/bin/update-ca-trust", "extract"]`.
- **Two-phase write-ahead receipt & post-checks (unprivileged caller under `ca.lock`):**
  1. **Install:** If `system-trust.json` is `state="installed"` with matching `ca_sha256`, `anchor_matches_sha256(anchor, ca_sha256)` (using `O_NOFOLLOW`), and `bundle_contains_ca_sha256(SYSTEM_EXTRACTED_BUNDLE, ca_sha256)` are all true, skip elevation (zero prompt!). Otherwise write `system-trust.json` (`state="pending"`, `anchor_path`, `ca_sha256`, `prior_sha256`), invoke elevated `install`, verify `anchor_matches_sha256` AND `bundle_contains_ca_sha256(SYSTEM_EXTRACTED_BUNDLE, ca_sha256)` (plus `openssl verify -CAfile SYSTEM_EXTRACTED_BUNDLE` on a test/self check), then atomically promote `system-trust.json` to `state="installed"`.
  2. **Remove (`-d -a`):** Run `nss_trust.uninstall_all(...)`; if `os.path.lexists(trusted_ca_dir / SYSTEM_TRUST_RECEIPT)` (`pending` OR `installed`), invoke elevated `remove` with `receipt.ca_sha256`, then verify **BOTH** `not os.path.lexists(SYSTEM_ANCHOR_DIR / SYSTEM_ANCHOR_NAME)` **AND** `not bundle_contains_ca_sha256(SYSTEM_EXTRACTED_BUNDLE, receipt.ca_sha256)` before unlinking `system-trust.json`. Any failure raises `TlsTrustError` and leaves `$STATE/ca/` + receipts intact.

#### 4. `build-agent-bundle <ca_dir> <sb_home>`

Verified directly against the live `oc-agent` image: `/etc/ssl/certs/ca-certificates.crt` is a regular file (`-rw-r--r--`, 178,791 bytes) and `/etc/ssl/cert.pem` is a symlink pointing to `certs/ca-certificates.crt`. Therefore mounting the merged bundle secret onto `/etc/ssl/certs/ca-certificates.crt` (`mode=0444`) serves both paths seamlessly.

To build the merged bundle safely:
- `oc-sandbox` extracts `/etc/ssl/certs/ca-certificates.crt` from `$AGENT_IMG` via a hardened throwaway container:
  `pm run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges --security-opt "seccomp=$SECCOMP" --ulimit core=0 --pids-limit=32 --memory=128m --read-only --entrypoint cat "$AGENT_IMG" /etc/ssl/certs/ca-certificates.crt`
- Pipes stdout to `tools/oc_tls.py build-agent-bundle "$CA_DIR" "$SB"`, which enforces a hard `<= 2 MiB` (`BUNDLE_MAX_BYTES`) read cap, parses the base bundle with `nss_trust.extract_strict_pem_blocks` requiring `len(base_blocks) >= 1` (fail closed on empty/corrupt base bundle), appends verified `ca.pem`, and emits the canonical merged PEM + its SHA-256 fingerprint (stored as content-addressed secret `oc-tls-bundle-<fp12>`).

---

### B. Pod Delivery, Secret Namespace & Live `oc-sandbox` Seams

#### 1. Reserved Name & Content-Addressed Immutable Podman Secrets

- **Reserve `"tls"`:** Add `tls` to `RESERVED_NAMES` in both `oc-sandbox` and `tools/oc_net.py` so no named instance can ever be named `tls`, making `oc-tls-*` completely disjoint from named-instance `oc-<inst>-*` resources.
- **Content-addressed secret naming (safe rotation across running instances):** Because Podman secrets cannot be replaced in place while another running container mounts them, all TLS secrets are immutable and keyed by their 12-hex SHA-256 prefix (`fp12`), carrying labels `oc.sandbox=1`, `oc.instance=<scope>`, and `oc.sha256=<full64>`:

| Secret name | `oc.instance` label | Contents | Mounted in |
|---|---|---|---|
| `oc-tls-ca-<fp12>` | `shared` | Public `ca.pem` | `oc-agent`, `oc-chromium` init, `oc-pg`, `oc-dind` |
| `oc-tls-bundle-<fp12>` | `shared` | Merged `$AGENT_IMG` roots + `ca.pem` | `oc-agent` (`/run/oc-tls/ca-bundle.pem` and `/etc/ssl/certs/ca-certificates.crt`) |
| `oc-tls-cert-<fp12>` / `oc-<inst>-tls-cert-<fp12>` | `default` / `<inst>` | Instance leaf `cert.pem` | `oc-agent`, `oc-pg`, `oc-dind` |
| `oc-tls-key-<fp12>` / `oc-<inst>-tls-key-<fp12>` | `default` / `<inst>` | Instance leaf `key.pem` | `oc-agent` (`0400`), `oc-pg` (`uid=$pg_uid,gid=$pg_gid,mode=0600`), `oc-dind` (`uid=$dind_uid,gid=$dind_gid,mode=0400`) |

- **Ownership & lifecycle rules (`secret_name_inventory`, `storage_instance`, `remove_instance_secret`, `purge_global_secrets`):**
  - `storage_instance secret <name>` maps `^oc-tls-(ca|bundle)-[0-9a-f]{12}$` -> `"shared"`, `^oc-tls-(cert|key)-[0-9a-f]{12}$` -> `"default"`, and `^oc-(.+)-tls-(cert|key)-[0-9a-f]{12}$` (with `valid_instance "${BASH_REMATCH[1]}"`) -> `"${BASH_REMATCH[1]}"`.
  - Before creating a TLS secret, `ensure_tls_secret` checks `secret_name_inventory`: if a secret with that exact name already exists, it verifies `oc.sandbox=1`, matching `oc.instance`, and matching `oc.sha256=<full64>` (idempotent reuse; refuses foreign or hash-mismatched secrets without overwriting!).
  - When a leaf or bundle rotates, new containers mount `<name>-<new_fp12>` without disturbing any running sibling container; unreferenced older owned secrets for that scope are pruned safely under `setup.lock` (ignoring secrets still referenced by a running container) and fully removed by `-d -i NAME -a` / `purge_global_secrets`.
  - **Invariant:** `ca.key` is NEVER placed in any Podman secret, NEVER copied to `$BUILD`, NEVER mounted into any container, and NEVER readable from any pod.

#### 2. Per-Container Wiring & Live `oc-sandbox` Drift Checks

- **`oc-agent` & `running_agent_current()`:**
  - Mounts `oc-tls-ca-<ca_fp12>` -> `/run/oc-tls/ca.pem` (`0444`), `oc-tls-bundle-<bundle_fp12>` -> `/run/oc-tls/ca-bundle.pem` (`0444`) AND `/etc/ssl/certs/ca-certificates.crt` (`0444`), `${POD}-tls-cert-<leaf_fp12>` -> `/run/oc-tls/cert.pem` (`0444`), `${POD}-tls-key-<leaf_fp12>` -> `/run/oc-tls/key.pem` (`0400`).
  - Env vars: `OC_TLS_CERT=/run/oc-tls/cert.pem`, `OC_TLS_KEY=/run/oc-tls/key.pem`, `OC_TLS_CA=/run/oc-tls/ca.pem`, `NODE_EXTRA_CA_CERTS=/run/oc-tls/ca.pem`, `SSL_CERT_FILE=/run/oc-tls/ca-bundle.pem`, `REQUESTS_CA_BUNDLE=/run/oc-tls/ca-bundle.pem`, `CURL_CA_BUNDLE=/run/oc-tls/ca-bundle.pem` (plus `PGSSLMODE=verify-full` and `PGSSLROOTCERT=/run/oc-tls/ca.pem` when Postgres is attached).
  - **Drift check in `running_agent_current()`:** Record `oc.tls="$TLS_CA_FP:$TLS_BUNDLE_FP:$TLS_LEAF_FP:$agent_pg_tls"` on `$AGENT` (where `$agent_pg_tls` is `1` when Postgres TLS env vars are present, `0` otherwise). `running_agent_current()` refuses reuse / `-x` attach if a running `$AGENT` lacks `oc.tls` or its CA/bundle/leaf fingerprints or Postgres TLS state have drifted (instructing the user to restart the agent).
- **`oc-chromium` (hardened fail-closed NSS init):**
  - `Containerfile.chromium` installs `nss-tools` alongside `chromium curl`.
  - Before starting `oc-chromium`, a hardened `--network=none` init container runs **without `|| true`**:
    ```text
    pm run --rm --network=none --cap-drop=ALL --cap-add=DAC_OVERRIDE \
      --security-opt=no-new-privileges --security-opt "seccomp=$SECCOMP" --ulimit core=0 \
      --pids-limit=64 --memory=256m --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m \
      -v "$CHROMEVOL":/profile:Z \
      --secret "$TLS_CA_SECRET",type=mount,target=/run/oc-tls/ca.pem,mode=0444 \
      --entrypoint sh "$CHROME_IMG" -eu -c '<init both /profile/.pki/nssdb and /profile/.local/share/pki/nssdb, remove stale "oc-sandbox local CA" nick, certutil -A -t "C,," -i /run/oc-tls/ca.pem, then export & verify exact SHA-256 fingerprint == "$TLS_CA_FP" in both DBs>'
    ```
  - Any failure aborts Chromium startup cleanly (fail closed). `oc-chromium` runs with `-e HOME=/profile`, and `$TLS_CA_FP` is included in `oc.cfg` hash so CA rotation recreates `oc-chromium`.
- **`oc-dind` & `dind_attachable()`:**
  - Probes `id -u podman` / `id -g podman` from `$DIND_IMG` under `--network=none` (strict decimal `1..65534`), mounts `oc-tls-ca-<ca_fp12>` (`0444`), `${POD}-tls-cert-<leaf_fp12>` (`0444`), and `${POD}-tls-key-<leaf_fp12>` (`uid=$dind_uid,gid=$dind_gid,mode=0400`) at `/run/oc-tls/`.
  - Updates `oc.dind` versioned label in BOTH `ensure_dind()` AND `dind_attachable()` to `v3:$DIND_IMG:$TLS_CA_FP:$TLS_LEAF_FP:$HARDENING` so leaf/CA rotation recreates `oc-dind` cleanly and `dind_attachable()` never attaches a stale sidecar.
  - **Nested-container key ownership note:** Inside `oc-dind` (rootless Podman as `--user podman`), `uid=$dind_uid,mode=0400` on `/run/oc-tls/key.pem` maps to UID 0 (`root`, `0400`) inside nested containers run with `docker run --network host -v /run/oc-tls:/run/oc-tls:ro ...`. Nested apps running as UID 0 read `/run/oc-tls/key.pem` directly; non-root nested database images (e.g. `postgres:17` UID 999) copy `/run/oc-tls/key.pem` into a container-private `0600` file owned by `postgres` at startup (documented in `docs/services.md` examples).
- **`oc-pg` & `agent_pg_passfile()` (PR-E3 — Postgres TLS by Default):**
  - `PGHBASECRET`:
    ```text
    local all all trust
    hostssl all all 0.0.0.0/0 scram-sha-256
    hostssl all all ::/0 scram-sha-256
    hostnossl all all all reject
    ```
  - `PGPASSSECRET`: `${INST_HOST}:5432:<db>:<user>:<pass>`.
  - Probes `id -u postgres` / `id -g postgres` from `$PG_IMAGE` under `--network=none` (strict decimal `1..65534`), and mounts `${POD}-tls-cert-<leaf_fp12>` (`0444`), `${POD}-tls-key-<leaf_fp12>` (`uid=$pg_uid,gid=$pg_gid,mode=0600`), and `oc-tls-ca-<ca_fp12>` (`0444`) at `/run/oc-tls/`.
  - Starts Postgres with `-c listen_addresses=127.0.0.1 -c hba_file=/run/secrets/oc-pg-hba -c password_encryption=scram-sha-256 -c ssl=on -c ssl_cert_file=/run/oc-tls/cert.pem -c ssl_key_file=/run/oc-tls/key.pem -c ssl_min_protocol_version=TLSv1.2`.
  - Container label bumped from `v3:scram:...` to `v4:scram-tls:$sig:$PG_IMAGE:$TLS_LEAF_FP:$HARDENING` (auto-recreating legacy non-TLS `v3:scram:*` containers on `-p`, and refreshing on leaf renewal; `agent_pg_passfile()` requires `v4:scram-tls:*:$TLS_LEAF_FP:$HARDENING`).
  - Readiness proof inside `ensure_postgres`:
    1. Verified TLS login MUST succeed:
       `PGSSLMODE=verify-full PGSSLROOTCERT=/run/oc-tls/ca.pem PGPASSFILE=/run/secrets/oc-pgpass psql -w -X -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB" -Atqc 'SELECT 1'`
    2. Plain TCP downgrade MUST fail:
       `PGSSLMODE=disable PGPASSFILE=/run/secrets/oc-pgpass psql -w -X -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB" -Atqc 'SELECT 1'` (if it succeeds, stop `$PGC` and fail closed!).
  - Updated in-pod and host connection strings:
    - In-pod: `psql -h "$INST_HOST" -U "$PG_USER" -d "$PG_DB"` and `DATABASE_URL=postgresql://<user>@${INST_HOST}:5432/<db>?sslmode=verify-full&sslrootcert=/run/oc-tls/ca.pem` (since `PGSSLMODE=verify-full` and `PGSSLROOTCERT=/run/oc-tls/ca.pem` are set in `oc-agent`).
    - Host (when explicit `-P <hp>:5432` is passed): pod creation binds BOTH `-p 127.0.0.1:<hp>:5432` and `-p ${INST_ADDR}:<hp>:5432` (with `validate_existing_ports` and `oc_net.verify_pasta_proc` expecting that exact pair for `cp == 5432`, while `5432` remains in `MANDATORY_EXCLUDED_PORTS` so `pasta auto` never exposes it), and prints:
      `Host: postgresql://<user>@<INST_HOST>:<hp>/<db>?sslmode=verify-full&sslrootcert=<CA_PEM>`
      (Works directly via host split-DNS on `${INST_ADDR}:<hp>`, or without host DNS by appending `&hostaddr=127.0.0.1`.)

#### 3. Teardown Ordering (`-d -i NAME -a` vs `-d -a`)

- **`-d -i NAME -a` (single instance full cleanup):** Removes owned `${POD}-tls-cert-*` and `${POD}-tls-key-*` Podman secrets via `remove_instance_secret` and deletes `$STATE/ca/leaves/<POD>/` via `tools/oc_tls.py remove-leaf`. Preserves the shared CA, host trust stores, and other instances' leaves.
- **`-d -a` (full teardown, strictly ordered under `setup.lock`):**
  1. Stop and remove pods/containers/volumes.
  2. Under `setup.lock`, run `tools/oc_tls.py remove-host-trust` **BEFORE** `purge_global_secrets` and **BEFORE** wiping `$STATE`.
     - If `remove-host-trust` fails, retain `$STATE/ca/` (including `ca.lock`, `ca-meta.json`, `nss-installed.json`, and `system-trust.json`), skip deleting `$STATE`, and exit non-zero so the user can retry cleanly without leaving orphaned host trust anchors.
  3. Only after `remove-host-trust` succeeds cleanly: run `purge_global_secrets` (removing all owned `oc-tls-*` and `<POD>-tls-*` secrets verified via `oc.sandbox=1` + `oc.instance`) and remove `$STATE/ca/` as part of `$STATE` teardown.

---

## Threat Model & Adversarial Verification Plan

| Threat / Failure Mode | Mitigation | Verification |
|---|---|---|
| Sandbox escapes into `$STATE/ca/` via symlink or `XDG_DATA_HOME` | `host_tools.sandbox_roots` + `validate_private_dir` + `trusted_walk` + `dir_fd` `O_NOFOLLOW` + `lexists` | Stubbed `tests/test_oc_tls.py` & `tests/security.sh` symlink/dangling-symlink/escape tests |
| Private key world/group-readable creation window | `os.umask(0o077)` restored in `finally`; `openssl genpkey` captured from stdout in memory; `O_CREAT \| O_EXCL \| O_NOFOLLOW` `0600` | `tests/test_oc_tls.py` verifies `0600` mode under permissive `umask(0o000)` and rejects symlinked/hardlinked key files |
| `ca.key` leaked into pod, Podman secrets, or `$BUILD` | `ca.key` stays `0600` in `$STATE/ca/`; only `ca.pem` / leaf files enter secrets | `tests/security.sh` & `tests/parallel.sh` inspect container mounts, `/run/oc-tls`, and `podman secret ls` |
| Tampered/weakened CA reused silently | Pure-Python DER ASN.1 verifier + `openssl verify -CAfile ca.pem ca.pem` enforce self-sig, EC P-256, `ecdsa-with-SHA256`, exact Option E critical `Name Constraints`, `CA:TRUE, pathlen:0`, exact `Key Usage`, validity bounds, and pubkey match on every reuse | `tests/test_oc_tls.py` rejects CA missing IP exclusions, non-critical NC, wrong `pathlen`, wrong curve/hash, expired CA, or pubkey mismatch |
| Out-of-constraint leaf or CN/SAN injection (`evil.example.com`, `127.0.0.1`, `localhost`, `8.8.8.8`, `2001:db8::1`) | Strict canonical hostname allowlist + no `$ENV` config injection + DER ASN.1 closed-profile check + `openssl verify -purpose sslserver -verify_hostname` | `tests/test_oc_tls.py` runs full Option E spike matrix assertions (accepts `oc-sandbox.internal` & `feat-a.oc-sandbox.internal`; rejects `evil.example.com`, `8.8.8.8`, `2001:db8::1`, `127.0.0.1` CN & SAN, `localhost`, CA-twin chain, unconstrained intermediate) |
| Privilege escalation / TOCTOU in elevated system trust anchor install/remove | Non-shell `/usr/bin/python3 -I -c <fixed_inline>` over stdin PEM; root-side `O_DIRECTORY \| O_NOFOLLOW` ancestor walk + `root:root` + exact DER SHA-256 checks before write/unlink + `/usr/bin/update-ca-trust extract`; post-removal `not lexists` + absence from `/etc/pki/tls/certs/ca-bundle.crt` | `tests/test_oc_tls.py` + `tests/security.sh` root-helper unit tests (symlink, foreign anchor, hash mismatch, post-removal bundle purge verification) |
| Foreign Podman secret overwritten/deleted or broken rotation across running pods | `tls` reserved in `RESERVED_NAMES`; content-addressed immutable secrets (`*-<fp12>`) verified by `oc.sandbox=1` + `oc.instance` + `oc.sha256`; unreferenced pruning under `setup.lock` | `tests/security.sh` foreign-secret refusal, rotation-while-running, and `storage_instance` namespace tests |
| Interrupted install or failed `-d -a` leaves orphaned host trust anchor | Write-ahead `system-trust.json` (`pending` -> `installed`); `-d -a` runs `remove-host-trust` under `setup.lock` before `purge_global_secrets` and retains `$STATE/ca/` on failure | `tests/test_oc_tls.py` & `tests/security.sh` crash/partial-install recovery and uninstall-failure retention tests |
| Unhardened init container or broken public HTTPS inside `oc-agent` | Hardened `--network=none --read-only --pids-limit --memory --cap-drop=ALL` init/extractor containers; `<= 2 MiB` cap + `len(base_blocks) >= 1` on `build-agent-bundle`; fail-closed Chromium NSS SHA-256 check | `tests/test_oc_tls.py` + `tests/security.sh` + `tests/parallel.sh` (`curl`, Python, Node, Chromium) |
| Postgres plain-TCP downgrade (`sslmode=disable`) or stale container reuse | `hostnossl all all all reject`, `v4:scram-tls` label + `running_agent_current()` / `dind_attachable()` / `agent_pg_passfile()` drift checks, startup `verify-full` + `sslmode=disable` rejection probe | `tests/security.sh` + `tests/parallel.sh` (agent + host `verify-full` passes; `sslmode=disable` rejected) |
| Code quality & coverage regressions | `tools/oc_tls.py` 100.0% statement & branch coverage (`coverage==7.11.0`), CogC `<= 15`, params `<= 7`, 0 S1192, 0 pragmas, 0 asserts; `tools/ci/toolchain.py` ShellCheck 0.9.0 | Enforced locally and in CI/SonarCloud before merge |
