# PRD O Phase O-A Item 2 (Option 2A) — Public GHCR Mirror for Digest-Pinned CI Images Gate 1 Walkthrough

Parent: [prd_o.md](../../prd_o.md) · [prd_o3.md](../../prd_o3.md) · [Implementation review gates](../../README.md#implementation-review-gates)
Owner decision: **Option 2A — Public GHCR mirror (`ghcr.io/gorban/opencode-sandbox/ci-mirror`)**, approved 2026-12-04 (keeping **100% of test suites and 100% coverage gates intact**).
Baseline reviewed: `origin/main` at `8147623a` (through PR `#351` dashboard README/test refresh and PRs `#352`/`#354` R5 native Sonar coverage pin staging).

---

## 1. Goal, Motivation & Non-Goals

### Motivation
Every PR on `gorban/opencode-sandbox` currently performs **5 unauthenticated Docker Hub image pulls** inside fresh private rootless VFS Podman stores (`tools/ci/sonar_sandbox.py`):
- `oc-sandbox baselines / Python coverage baseline` (`tools/ci/coverage_check.py`): pulls `PYTHON` (`python:3.12-bookworm`) + `PYTHON_OWN` (`python:3.14.9-bookworm`).
- `oc-sandbox sonar analysis / Measure coverage`: pulls `PYTHON` + `PYTHON_OWN`.
- `oc-sandbox sonar analysis / Publish coverage to SonarQube Cloud`: pulls `SCANNER` (`sonarsource/sonar-scanner-cli`).

This exposes every PR burst to Docker Hub's anonymous pull rate limits (`100 pulls / 6h` per shared runner IP) and slower external registry pulls.

### Goal (Option 2A)
Mirror the exact upstream digest-pinned OCI images from Docker Hub into **one public GHCR repository** (`ghcr.io/gorban/opencode-sandbox/ci-mirror`) using **`skopeo copy --all --preserve-digests`**, preserving every upstream `sha256:` manifest/index digest **bit-for-bit**, and then switch `tools/ci/sonar_sandbox.py` to pull those exact same preserved `@sha256:` digests from `ghcr.io/gorban/opencode-sandbox/ci-mirror`.

Why one single public GHCR package (`ghcr.io/gorban/opencode-sandbox/ci-mirror`):
- **Free unlimited OSS bandwidth and storage** on public GHCR packages (zero `10 GB` GitHub Actions cache quota pressure and zero 7-day idle eviction).
- **One-time owner visibility flip:** Newly created GHCR packages default to Private even on public repositories. Storing all mirrored CI images under unique digest-bound tags inside one package (`ci-mirror`) means the owner clicks **Change visibility -> Public** **once ever**; any future mirrored images (such as `golang`/`node` in `tests/go-tls-coverage/prove.py` and `tests/js-generator-coverage/prove.py`, or `ubuntu` in `tools/dashboard/images.lock`) land in the already-public package automatically with zero further manual steps.
- **Bit-for-bit upstream cryptographic equivalence:** `skopeo copy --all --preserve-digests` refuses to push if the manifest/index digest changes by even 1 bit, so consumers verify the exact same upstream `@sha256:` digest on every pull.
- **Zero PR write surface & zero auth on pulls:** Only `main` holds `packages: write`; PRs (including forks) pull anonymously from public `ghcr.io` by immutable `@sha256:` digest with no token and zero cache-poisoning surface.

### Non-Goals & Untouched Boundaries
- Does **not** remove any test suite or weaken any coverage or SonarCloud gate.
- Does **not** alter `tools/ci/sonar_ci.py`, `tools/ci/sonar_cloud.py`, `.github/workflows/sonar-coverage.yml`, or `.github/workflows/sonar-analysis.yml` trust boundaries.
- Does **not** modify `tools/ci/sonar_sandbox.py` until **after** `ghcr.io/gorban/opencode-sandbox/ci-mirror` is published on `main` and verified publicly pullable without authentication (`verify --public`).
- Does **not** add `actions/cache` OCI tarballs (Option 2B/2C deferred), custom container builds, or silent runtime fallback to Docker Hub.

---

## 2. Empirical Baseline & Tooling Verification

Verified empirically on 2026-12-04:

1. **Preinstalled `ubuntu-24.04` GitHub Actions runner tools:** Both `/usr/bin/skopeo` (`1.13.3`) and `/usr/bin/podman` (`4.9.3`) are preinstalled on `ubuntu-24.04` runners (`actions/runner-images` `Ubuntu2404-Readme.md`), requiring zero third-party tool installation or GitHub Action marketplace downloads in the mirror workflow. The mirror workflow also logs `/usr/bin/skopeo --version` explicitly so any future runner-image removal fails immediately with a clear diagnostic.
2. **Upstream manifest formats & exact `sha256:` verification (`skopeo inspect --raw`):**
   - `PYTHON`: `docker.io/library/python@sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6` (`3.12-bookworm`) -> `application/vnd.oci.image.index.v1+json` (10 manifests), `sha256(raw) == 5f0cc9bc...`.
   - `PYTHON_OWN`: `docker.io/library/python@sha256:7742c7daca5b166a5a81795531dee9701c032bc0ea00027740e5e9eabfed17c6` (`3.14.9-bookworm`) -> `application/vnd.oci.image.index.v1+json` (10 manifests), `sha256(raw) == 7742c7da...`.
   - `SCANNER`: `docker.io/sonarsource/sonar-scanner-cli@sha256:6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51` -> `application/vnd.docker.distribution.manifest.v2+json` (single-arch), `sha256(raw) == 6e6eca4d...`.
   - **Verified `skopeo` parsing rule:** `skopeo` rejects Docker references combining both `:tag` and `@sha256:...` (`Docker references with both a tag and digest are currently not supported`), and accepts `--` before positional refs (`skopeo inspect --raw --tls-verify=true --retry-times=1 -- docker://<repo>@sha256:<hex>`). Therefore the mirror manifest stores tagless `upstream_repo` separately from informational `upstream_tag` and passes strictly `docker://<upstream_repo>@sha256:<hex>` to `skopeo`.
3. **Follow-up images already on `origin/main` (`8147623a`):** `tests/go-tls-coverage/prove.py:21` (`golang:1.27.4@sha256:e65b9442d27a8cbb2fde9128832d75154664528d8ab6b5b6e951800d613cc12a`), `tests/js-generator-coverage/prove.py:58` (`node:24.22.3-alpine@sha256:d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c`), and `tools/dashboard/images.lock:5` (`ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b`, highlighted by a live `snapshot.ubuntu.com` `502` outage on 2026-12-04) are clean follow-up candidates for the same public `ci-mirror` package once Stage 2A-1/2A-2 land.
4. **Live GHCR OCI Distribution v2 wire format (verified empirically on 2026-12-06):**
   - Anonymous `GET https://ghcr.io/v2/gorban/opencode-sandbox/ci-mirror/manifests/<ref>` challenges with `401` `WWW-Authenticate: Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:gorban/opencode-sandbox/ci-mirror:pull"`.
   - Anonymous `GET https://ghcr.io/token?service=ghcr.io&scope=repository:<repo>:pull` returns `403` for a missing/private package and `200 {"token": "..."}` for a public package.
   - `GET https://ghcr.io/v2/<repo>/manifests/<ref>` with `Authorization: Bearer <token>` and OCI/Docker manifest `Accept` headers returns `200` with the exact raw manifest bytes (`sha256(body) == digest`) when present, and `404` `Content-Type: application/json` `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}` when absent. Inspecting GHCR directly via Python stdlib `http.client.HTTPSConnection('ghcr.io', 443)` eliminates unstructured `skopeo` stderr parsing entirely.
5. **Live `tools/dashboard/gate.py` & `tools/dashboard/tests/` invariants (`8147623a`):**
   - `oc-sandbox dashboard-trusted / required` (`pull_request_target`) evaluates every PR against **`main`'s `tools/dashboard/gate.py`**:
     - `WORKFLOWS_ALLOWED` (`gate.py:169`) is a closed tuple of allowed `.github/workflows/*.yml` filenames. `tools/dashboard/tests/test_workflows.py:1766-1774` asserts `docs/prds/prd_k1.md` lists all entries of `WORKFLOWS_ALLOWED` in exact order, and `test_workflows.py:1759` asserts the `tools/dashboard/README.md` table entry for pinned workflow templates.
     - `JOB_WRITE_ALLOWED` (`gate.py:5193`) is a closed tuple of `(workflow_path, job_id, permission)` triples permitted to hold `write`. `tools/dashboard/tests/test_gate_round25.py:366-377` asserts exact equality against `.github/workflows/*.yml` on disk, and `tools/dashboard/tests/test_gate_round28.py:58` asserts `gate.JOB_WRITE_ALLOWED[-1] == (ANALYSIS_PATH, 'retry', 'actions')`.
     - `PINNED_WORKFLOWS` (`gate.py:5245`) is a tuple of `(workflow_path, template_path)` 2-tuples unpacked at `gate.py:5252, 5328, 5428` and asserted by `tools/dashboard/tests/test_gate_round17.py:83, 166`, with `_check_pinned_copy` (`gate.py:5297`) currently hardcoding `sonar_analysis_problems(doc)` and `check_name_spoofing` (`gate.py:5840, 5860`) passing a single `sonar_templates` test seam.
     - `SONAR_CODE_PINS` (`gate.py:5447`) pins exact `(sha256, mode)` pairs of `tools/ci/core_coverage.py` (`next` is `None` on `8147623a`) and `tools/ci/sonar_sandbox.py` (`next` currently staged by PRs `#352`/`#354` for native Sonar coverage; Stage 2A-2a stages `sonar_sandbox.py` after R5 promotion).
     - **Privileged mirror code/manifest pinning (`MIRROR_CODE_PINS`):** Because `.github/workflows/ci-images-mirror.yml` executes `tools/ci_image_mirror.py` and reads `tools/ci_images.json` under `packages: write`, leaving either file unpinned would create a single-PR bypass of the workflow byte-pin. Therefore `tools/dashboard/gate.py` pins **both** `tools/ci_image_mirror.py` and `tools/ci_images.json` in a new `MIRROR_CODE_PINS` table using the exact same two-PR `(current, next)` `(sha256, mode)` mechanism and `SA-CHANGED` advisory reporting as `SONAR_CODE_PINS`, while requiring `tools/ci_image_mirror.py` to import stdlib modules only (zero local repo imports, enforced by dashboard tests).
     - `SONAR_CI_LISTING` (`gate.py:5480`) stays untouched because `tools/ci_image_mirror.py` and `tools/ci_images.json` live under `tools/` (outside `tools/ci/`), while `tools/ci/run.py:validate_scope()` (`L1051`) scans `tools/*.py` and `tools/ci/core_coverage.py:PACKAGES['tools']` measures `tools/ci_image_mirror.py` to 100.0% statement and branch coverage.
     - `_other_chars_refused` (`gate.py:5873`) requires every `.github/` file to be printable ASCII + LF (`WF-OTHER-CHARS`).

---

## 3. Staged Rollout Sequence (Zero Broken Intermediate PRs)

Because `dashboard-trusted` judges PRs using **`main`'s** `gate.py`, introducing the GHCR mirror workflow and switching `sonar_sandbox.py` follows the repository's reviewed two-PR staging discipline:

| Stage | Scope | Files Changed | Gate Invariants Preserved |
|---|---|---|---|
| **Stage 2A-0 (this branch)** | Record Option 2A decision + Gate 1 walkthrough | `docs/prds/prd_o.md`, `docs/prds/prd_o3.md`, `docs/prds/spikes/o/PHASE_OA2_GHCR_MIRROR_GATE1_WALKTHROUGH.md` | Docs-only; zero code or workflow edits |
| **Stage 2A-1a (Gate admission & pin staging)** | 1. Add `'ci-images-mirror.yml'` to `gate.py:WORKFLOWS_ALLOWED` and `('.github/workflows/ci-images-mirror.yml', 'mirror', 'packages')` to `JOB_WRITE_ALLOWED` (placed before `(SONAR_ANALYSIS_PATH, SONAR_RETRY_JOB, 'actions')` or updating `test_gate_round28.py:58` to membership check).<br>2. Keep `PINNED_WORKFLOWS` as 2-tuples (preserving `gate.py:5252,5328,5428`) and add `PINNED_WORKFLOW_VALIDATORS` mapping each pinned path to its shape judge (`sonar_analysis_problems` / `ci_images_mirror_problems`) used in `_check_pinned_copy` (`L5297`) and `_spoof_workflow` (`L5885`, keeping `sonar_shape = (e.path == SONAR_ANALYSIS_PATH)` at `L5899` separate so `ci-images-mirror.yml` never inherits the `workflow_run` exemption at `_spoof_triggers` `L5906` or skips `scope_problems`); support per-path templates in `check_name_spoofing` (`L5840, 5860`); commit `tools/dashboard/ci-images-mirror.yml.template`.<br>3. Add `MIRROR_CODE_PINS` in `gate.py` staging `next` `(sha256, '100644')` pins for `tools/ci_image_mirror.py` and `tools/ci_images.json` (plus `SA-CHANGED` reporting and stdlib-only import closure test).<br>4. Stage `next` SHA-256 of `tools/ci/core_coverage.py` in `SONAR_CODE_PINS` (for adding `'test_ci_image_mirror.py'` to `PACKAGES['tools']`).<br>5. Update `tools/dashboard/README.md`, `docs/prds/prd_k1.md`, `tools/dashboard/tests/test_gate_round17.py:83,166`, `test_gate_round25.py:366-377` (recognizing staged template writes cleanly during 2A-1a until 2A-1b adds the live workflow), `test_gate_round28.py:58`, and `test_workflows.py:1759-1780`. | `tools/dashboard/gate.py`, `tools/dashboard/ci-images-mirror.yml.template`, `tools/dashboard/README.md`, `tools/dashboard/tests/*`, `docs/prds/prd_k1.md` | `main`'s `gate.py` admits the new workflow, its `packages: write` job, its pinned template, `MIRROR_CODE_PINS`, and `core_coverage.py`'s `next` hash before any of them land; all dashboard tests stay green |
| **Stage 2A-1b (Mirror tool, manifest, tests & workflow)** | Add `tools/ci_images.json`, `tools/ci_image_mirror.py`, `tests/test_ci_image_mirror.py`, and `.github/workflows/ci-images-mirror.yml` (byte-identical to `tools/dashboard/ci-images-mirror.yml.template`); register `tools/ci_image_mirror.py` and `tests/test_ci_image_mirror.py` in `tools/ci/run.py:PYTHON_FILES` + `SUITES`, and `'test_ci_image_mirror.py'` in `tools/ci/core_coverage.py:PACKAGES['tools']`; promote `core_coverage.py` in `SONAR_CODE_PINS` and `ci_image_mirror.py`/`ci_images.json` in `MIRROR_CODE_PINS`, and tighten `test_gate_round25.py:377` back to exact live-workflow equality. | `tools/ci_images.json`, `tools/ci_image_mirror.py`, `tests/test_ci_image_mirror.py`, `.github/workflows/ci-images-mirror.yml`, `tools/ci/run.py`, `tools/ci/core_coverage.py`, `tools/dashboard/gate.py`, `tools/dashboard/tests/test_gate_round25.py` | 100.0% statement & branch coverage on `tools/ci_image_mirror.py`; zero edits to `tools/ci/sonar_sandbox.py` |
| **One-time Owner Action** | After Stage 2A-1b merges to `main`, `ci-images-mirror.yml` runs on `main` and publishes all 3 images to `ghcr.io/gorban/opencode-sandbox/ci-mirror`. Owner flips `ci-mirror` visibility to **Public** once in GitHub Packages UI and links it to `gorban/opencode-sandbox`. Run `python3 -IB tools/ci_image_mirror.py verify --public` (manifest + full credential-free `linux/amd64` child-manifest/layer pull of all 3 images) AND verify a credential-free `/usr/bin/podman pull` of all 3 pinned digests in a fresh private store (`{"auths":{}}`). | GitHub Packages UI (one-time) | Full unauthenticated pull of top-level index/manifest, `linux/amd64` child manifest, config, and every image layer verified for all 3 pinned images before any consumer switches away from Docker Hub |
| **Stage 2A-2a & 2A-2b (Consumer cutover — strictly after `ci-mirror` verified public)** | **2A-2a:** Stage `next` SHA-256 of `tools/ci/sonar_sandbox.py` in `gate.py:SONAR_CODE_PINS`. **2A-2b:** Switch `PYTHON`, `PYTHON_OWN`, `SCANNER` in `tools/ci/sonar_sandbox.py` (`L22, 32-33`) to `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:<exact-upstream-digest>`, update `tests/test_sonar_publisher.py:1047,1049,1122-1123` (plus explicit `SCANNER` pin-format assertion), and promote `SONAR_CODE_PINS`. | `tools/dashboard/gate.py`, `tools/ci/sonar_sandbox.py`, `tests/test_sonar_publisher.py` | Preserves exact upstream digests, private VFS Podman store, and zero-auth PR pulls; Sonar `main` baseline updates cleanly on merge |

---

## 4. Exact Design & Pseudocode

### 4.1 Canonical Mirror Manifest: `tools/ci_images.json`

Every `mirror_tag` is **digest-bound** (suffix `'-' + digest_hex[:12]`) so future upstream digest rotations create a new immutable tag instead of overwriting an existing tag and leaving prior digests untagged:

```json
{
  "schema": 1,
  "mirror_repo": "ghcr.io/gorban/opencode-sandbox/ci-mirror",
  "images": [
    {
      "name": "python",
      "upstream_repo": "docker.io/library/python",
      "upstream_tag": "3.12-bookworm",
      "mirror_tag": "python-3.12-bookworm-5f0cc9bc924d",
      "digest": "sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6"
    },
    {
      "name": "python_own",
      "upstream_repo": "docker.io/library/python",
      "upstream_tag": "3.14.9-bookworm",
      "mirror_tag": "python-3.14.9-bookworm-7742c7daca5b",
      "digest": "sha256:7742c7daca5b166a5a81795531dee9701c032bc0ea00027740e5e9eabfed17c6"
    },
    {
      "name": "scanner",
      "upstream_repo": "docker.io/sonarsource/sonar-scanner-cli",
      "upstream_tag": "latest",
      "mirror_tag": "sonar-scanner-cli-6e6eca4d5526",
      "digest": "sha256:6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51"
    }
  ]
}
```

Validation rules enforced by `load_manifest(path)`:
- Open `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verify regular file (`stat.S_ISREG`) and size `<= 65_536` bytes (`MANIFEST_LIMIT`), decode strict UTF-8, parse JSON with `object_pairs_hook=_reject_duplicate_keys` (refusing duplicate keys at any level) and closed key sets (no unknown top-level or entry keys).
- `type(doc.get('schema')) is int and doc['schema'] == 1` (rejecting `True == 1`).
- `mirror_repo == 'ghcr.io/gorban/opencode-sandbox/ci-mirror'` (strict constant equality — cannot be redirected to an arbitrary registry or account).
- `images`: non-empty list (`<= 32` entries). Each entry has:
  - `name`: `^[a-z][a-z0-9_]{0,31}$`, unique across manifest.
  - `upstream_repo`: `^docker\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*){1,2}$` (allowlisted `docker.io/` registry only; no tag, no digest, no query/fragment/port/whitespace).
  - `upstream_tag`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (informational/audit label only; never passed to `skopeo`).
  - `digest`: `^sha256:[0-9a-f]{64}$`, unique across manifest.
  - `mirror_tag`: `^[a-z0-9][a-z0-9._-]{0,63}$`, unique across manifest, AND **must end with `'-' + digest_hex[:12]`** (enforcing digest-bound immutability).

### 4.2 Mirror CLI: `tools/ci_image_mirror.py` (Stdlib-Only)

Imports Python standard library modules only (zero local repo imports, verified by dashboard tests so `MIRROR_CODE_PINS` is a complete import closure).

Subcommands:
- `python3 -IB tools/ci_image_mirror.py check`:
  - Validates `tools/ci_images.json` via `load_manifest`.
  - Performs **side-effect-free AST literal extraction** (`ast.parse` on `tools/ci/sonar_sandbox.py`, opened with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and regular-file/size check — never importing `sonar_sandbox.py`) to read top-level string constants `PYTHON`, `PYTHON_OWN`, and `SCANNER`.
  - Accepts both pre-cutover format (`^docker\.io/[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:([0-9a-f]{64})$`, Stage 2A-1b) and post-cutover format (`^ghcr\.io/gorban/opencode-sandbox/ci-mirror@sha256:([0-9a-f]{64})$`, Stage 2A-2b), and fails closed if any of the 3 constants is missing, malformed, or absent from `tools/ci_images.json` with the exact same `sha256:` digest.
- `python3 -IB tools/ci_image_mirror.py verify [--public]`:
  - Performs direct TLS-verified OCI Distribution v2 HTTPS manifest inspection against `https://ghcr.io/v2/gorban/opencode-sandbox/ci-mirror/manifests/<digest>` and `.../manifests/<mirror_tag>` (zero redirects, bounded `<= 4 MiB` read, verified OCI/Docker manifest `Content-Type` and optional `Docker-Content-Digest` agreement), asserting `hashlib.sha256(raw).hexdigest() == expected_hex`.
  - With `--public`, sends **zero** credentials on the GHCR token exchange (never reads `~/.docker/config.json`, `REGISTRY_AUTH_FILE`, or `GHCR_TOKEN`) AND performs a **full credential-free pull** of all 3 pinned images (`linux/amd64` target child manifest, image config, and every layer blob) via `/usr/bin/skopeo --override-os=linux --override-arch=amd64 copy --quiet --src-no-creds --src-tls-verify=true --retry-times=3 -- docker://<mirror_repo>@<digest> dir:<ephemeral-scratch>` (removing `<ephemeral-scratch>` in `finally:` after each image), proving anonymous access to child manifests and image layers — not just top-level manifest metadata.
- `python3 -IB tools/ci_image_mirror.py mirror`:
  - Requires `GHCR_TOKEN` (non-empty single-line token without control characters) in environment, mirrors any missing entries (confirmed absent ONLY by a direct `https://ghcr.io` `HTTP 404` JSON response whose `errors` are all `MANIFEST_UNKNOWN`/`NAME_UNKNOWN`), refuses to overwrite any tag pointing to a different digest, and verifies every entry's post-push raw manifest digest.

Exact GHCR OCI v2 inspection, credential, and subprocess handling (pseudocode):

```python
SKOPEO = '/usr/bin/skopeo'
GHCR_HOST = 'ghcr.io'
MIRROR_REPO_PATH = 'gorban/opencode-sandbox/ci-mirror'
MIRROR_REPO = f'{GHCR_HOST}/{MIRROR_REPO_PATH}'
INSPECT_TIMEOUT = 60
COPY_TIMEOUT = 600
STOP_GRACE = 2.0
PIPE_CHUNK = 65536
INITIAL_WIRE_LIMIT = 64 * 1024       # initial raw wire limit during getresponse() (+1 sentinel byte max on overflow)
TOKEN_LIMIT = 64 * 1024              # decoded /token 200 body limit (raw wire limit 128 KiB; +1 sentinel byte max on overflow)
RAW_MANIFEST_LIMIT = 4 * 1024 * 1024 # decoded manifest 200 body limit (raw wire limit 4 MiB + 64 KiB; +1 sentinel byte max)
ERROR_BODY_LIMIT = 16 * 1024         # decoded 404 error body limit (raw wire limit 80 KiB; +1 sentinel byte max on overflow)
STDERR_LIMIT = 16 * 1024
REF_TOKEN_RE = re.compile(r'^(?:sha256:[0-9a-f]{64}|[a-z0-9][a-z0-9._-]{0,63})$')
MANIFEST_MEDIA_TYPES = frozenset({
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
})
ERROR_MEDIA_TYPES = frozenset({'application/json', 'application/vnd.oci.error.v1+json'})
MANIFEST_ACCEPT = ', '.join(sorted(MANIFEST_MEDIA_TYPES))


def _validate_token(token):
    if not isinstance(token, str) or not token or any(ord(c) <= 32 or ord(c) >= 127 for c in token):
        raise MirrorError('Token is empty or contains non-printable/whitespace characters')


def _stop_process_group(proc):
    if proc.returncode is not None:
        return
    pgid = proc.pid
    with suppress(ProcessLookupError):
        os.killpg(pgid, signal.SIGTERM)
    deadline = time.monotonic() + STOP_GRACE
    while time.monotonic() < deadline:
        # Poll without reaping so proc.pid / pgid stays reserved until after SIGKILL.
        if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
            break
        time.sleep(0.025)
    with suppress(ProcessLookupError):
        os.killpg(pgid, signal.SIGKILL)
    proc.wait()


def run_bounded(cmd, env, timeout, *, stdout_limit=STDERR_LIMIT, stderr_limit=STDERR_LIMIT):
    # Live non-blocking pipe enforcement for `skopeo copy` (never post-exit temp-file size checks):
    # spawns `subprocess.Popen(..., stdin=DEVNULL, stdout=PIPE, stderr=PIPE, start_new_session=True)`,
    # sets both read FDs non-blocking, and drains them via `select.poll()` up to `deadline`.
    # Before every `poll()` call, checks `remaining = deadline - time.monotonic()`; if `remaining <= 0`,
    # aborts immediately (never passes a negative timeout to `poll()`). When `POLLIN` or `POLLHUP`
    # fires, drains non-blocking reads in chunks capped at `min(PIPE_CHUNK, limit + 1 - len(buf))`
    # until `b''` EOF or `BlockingIOError` so buffered bytes are never lost on `POLLHUP`.
    # The instant stdout reaches `stdout_limit + 1` bytes, stderr reaches `stderr_limit + 1` bytes,
    # or `remaining <= 0`:
    #   1. close both pipe read FDs immediately (discarding unread kernel pipe bytes and halting
    #      further writes via EPIPE/SIGPIPE),
    #   2. call `_stop_process_group(proc)` (`SIGTERM` to PGID, non-reaping wait up to 2s, `SIGKILL`
    #      to PGID before final `proc.wait()`),
    #   3. raise `MirrorError` fail-closed without echoing tokens or authfile contents.
    # Once both pipes hit EOF, `proc.wait(timeout=max(0.0, deadline - time.monotonic()))` waits for
    # exit under the same deadline (killing the process group on `TimeoutExpired`), and `finally:`
    # guarantees both FDs are closed and no live child process group is ever leaked. Decomposed into
    # small helpers to stay well within SonarCloud S3776 (<= 15 cognitive complexity).
    ...


class _StrictHTTPResponse(http.client.HTTPResponse):
    def _read_status(self):
        version, status, reason = super()._read_status()
        # Reject ALL interim 1xx status lines (100 Continue, 103 Early Hints, etc.)
        # directly before http.client.HTTPResponse.begin() can skip 100 responses.
        if 100 <= status < 200:
            raise MirrorError(f'Unexpected interim HTTP status {status}')
        return version, status, reason


class _BoundedDeadlineSocket:
    # Wraps a connected SSLSocket so EVERY underlying send/sendall/recv/recv_into call
    # made by http.client (including status line, headers, BufferedReader read-ahead prefetch,
    # chunk headers, trailers, and body reads through makefile('rb') -> SocketIO -> recv_into) enforces:
    #   1. one post-DNS monotonic wall-clock `deadline`, and
    #   2. a raw-wire-byte limit `wire_limit` across headers, prefetch, framing, trailers, and body
    #      (consuming at most `wire_limit + 1` raw bytes — one sentinel byte to detect overflow —
    #      before immediately failing closed with `MirrorError`).
    # Maintains `_io_refs` refcounting matching socket.socket so `Connection: close`
    # (`conn.close()` during `getresponse()`) never closes the FD while `resp.fp` is reading,
    # and always closes the underlying FD once `resp.close()` + `wrapper.close()` complete.
    def __init__(self, sock, deadline, wire_limit):
        self._sock = sock
        self._deadline = deadline
        self._wire_limit = wire_limit
        self._wire_bytes = 0
        self._io_refs = 0
        self._closed = False

    def set_wire_limit(self, new_limit):
        if self._wire_bytes > new_limit:
            raise MirrorError(f'GHCR raw wire response exceeded {new_limit} bytes')
        self._wire_limit = new_limit

    def _arm(self):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('GHCR request exceeded wall-clock deadline')
        self._sock.settimeout(remaining)

    def _account(self, n):
        self._wire_bytes += n
        if self._wire_bytes > self._wire_limit:
            raise MirrorError(f'GHCR raw wire response exceeded {self._wire_limit} bytes')
        return n

    def recv_into(self, buf, nbytes=0, flags=0):
        self._arm()
        cap = self._wire_limit + 1 - self._wire_bytes
        if cap <= 0:
            raise MirrorError(f'GHCR raw wire response exceeded {self._wire_limit} bytes')
        req = len(buf) if nbytes == 0 else nbytes
        view = memoryview(buf)[:min(req, cap)]
        return self._account(self._sock.recv_into(view, len(view), flags))

    def recv(self, bufsize, flags=0):
        self._arm()
        cap = self._wire_limit + 1 - self._wire_bytes
        if cap <= 0:
            raise MirrorError(f'GHCR raw wire response exceeded {self._wire_limit} bytes')
        data = self._sock.recv(min(bufsize, cap), flags)
        self._account(len(data))
        return data

    def sendall(self, data, flags=0):
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            self._arm()
            n = self._sock.send(view[sent:], flags)
            if n == 0:
                raise OSError('Socket closed during send')
            sent += n

    def send(self, data, flags=0):
        self._arm()
        return self._sock.send(data, flags)

    def makefile(self, mode='r', buffering=None, *args, **kwargs):
        self._io_refs += 1
        return io.BufferedReader(
            socket.SocketIO(self, 'r'), buffer_size=buffering or io.DEFAULT_BUFFER_SIZE,
        )

    def _decref_socketios(self):
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._sock.close()

    def close(self):
        self._closed = True
        if self._io_refs <= 0:
            self._sock.close()


def _handshake_with_deadline(tls, deadline):
    # Non-blocking select-driven TLS handshake so even multi-record TLS trickle
    # is bounded by the same post-DNS monotonic `deadline`.
    tls.setblocking(False)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('GHCR TLS handshake exceeded wall-clock deadline')
            try:
                tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                if not select.select([tls], [], [], remaining)[0]:
                    raise TimeoutError('GHCR TLS handshake timed out') from None
            except ssl.SSLWantWriteError:
                if not select.select([], [tls], [], remaining)[1]:
                    raise TimeoutError('GHCR TLS handshake timed out') from None
    finally:
        tls.setblocking(True)


def _open_ghcr_tls(addrs, deadline):
    # TCP connect + TLS handshake across resolved candidate addresses sharing one
    # post-DNS wall-clock `deadline`.
    ctx = ssl.create_default_context()
    last_err = None
    for family, socktype, proto, _, sa in addrs:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('GHCR connect exceeded wall-clock deadline')
        raw = socket.socket(family, socktype, proto)
        tls = None
        try:
            raw.settimeout(remaining)
            raw.connect(sa)
            tls = ctx.wrap_socket(raw, server_hostname=GHCR_HOST, do_handshake_on_connect=False)
            _handshake_with_deadline(tls, deadline)
            return tls
        except TimeoutError:
            with suppress(OSError):
                (tls or raw).close()
            raise
        except OSError as exc:
            last_err = exc
            with suppress(OSError):
                (tls or raw).close()
        except BaseException:
            with suppress(OSError):
                (tls or raw).close()
            raise
    raise last_err or OSError('Unable to connect to ghcr.io:443')


def _read_framed_body(resp, limit, path):
    encoding = (resp.getheader('Content-Encoding') or '').strip().lower()
    if encoding not in ('', 'identity'):
        raise MirrorError(f'Unexpected Content-Encoding for {path}: {encoding!r}')
    if not resp.chunked and resp.length is None:
        raise MirrorError(f'Unframed GHCR response for {path}')
    if resp.length is not None and resp.length > limit:
        raise MirrorError(f'GHCR response Content-Length exceeded {limit} bytes for {path}')
    chunks, total = [], 0
    while True:
        chunk = resp.read1(min(PIPE_CHUNK, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise MirrorError(f'GHCR response exceeded {limit} bytes for {path}')
        chunks.append(chunk)
    if resp.length not in (None, 0):
        raise MirrorError(f'Truncated GHCR response for {path} ({resp.length} bytes missing)')
    return b''.join(chunks)


def _ghcr_get(path, headers, status_limits):
    # Direct TLS-verified HTTPS connection to ghcr.io:443 with ZERO redirects and ZERO ambient
    # credentials/proxy config. Exact deadline and wire-cap contract:
    #   - DNS resolution (`socket.getaddrinfo`) is a blocking OS libc call bounded by the host
    #     resolver and the workflow's `timeout-minutes: 30` job cap (failing closed on OSError).
    #   - Post-DNS wall-clock `deadline = time.monotonic() + INSPECT_TIMEOUT` starts immediately
    #     after DNS resolution and bounds TCP connect, select-driven TLS handshake, request send,
    #     status/headers, chunk framing/trailers, and body reads.
    #   - Raw wire byte cap: `INITIAL_WIRE_LIMIT` (`64 KiB`) during `getresponse()` (covering
    #     status line, response headers, and any `BufferedReader` read-ahead prefetch into the body;
    #     rejected statuses skip `_read_framed_body` and consume at most `INITIAL_WIRE_LIMIT` bytes
    #     when accepted or `INITIAL_WIRE_LIMIT + 1` bytes on overflow fail-closed); expanded to
    #     `INITIAL_WIRE_LIMIT + limit` on admitted statuses across headers, prefetch, chunk framing,
    #     trailers, and body combined (consuming at most `wire_limit + 1` bytes on overflow).
    #   - Decoded body cap (`limit`), direct rejection of all 1xx interim statuses, non-identity
    #     `Content-Encoding`, unframed close-delimited bodies, truncated `Content-Length`, and
    #     deterministic `resp.close()` + `conn.close()` + `wrapper.close()` FD cleanup in `finally:`.
    wrapper = conn = resp = None
    try:
        addrs = socket.getaddrinfo(GHCR_HOST, 443, type=socket.SOCK_STREAM)
        deadline = time.monotonic() + INSPECT_TIMEOUT
        tls = _open_ghcr_tls(addrs, deadline)
        wrapper = _BoundedDeadlineSocket(tls, deadline, INITIAL_WIRE_LIMIT)
        conn = http.client.HTTPSConnection(GHCR_HOST, 443, timeout=INSPECT_TIMEOUT)
        conn.response_class = _StrictHTTPResponse
        conn.sock = wrapper
        conn.request('GET', path, headers={'Accept-Encoding': 'identity', **headers})
        resp = conn.getresponse()
        limit = status_limits.get(resp.status)
        if limit is None:
            return resp.status, '', None, b''
        wrapper.set_wire_limit(INITIAL_WIRE_LIMIT + limit)
        body = _read_framed_body(resp, limit, path)
        return resp.status, resp.getheader('Content-Type') or '', resp.getheader('Docker-Content-Digest'), body
    except (OSError, http.client.HTTPException) as exc:
        raise MirrorError(f'GHCR HTTPS request failed for {path}: {type(exc).__name__}') from None
    finally:
        for obj in (resp, conn, wrapper):
            if obj is not None:
                with suppress(OSError, http.client.HTTPException):
                    obj.close()


def _fetch_ghcr_token(token):
    headers = {'Accept': 'application/json'}
    if token is not None:
        _validate_token(token)
        encoded = base64.b64encode(f'x-access-token:{token}'.encode('utf-8')).decode('ascii')
        headers['Authorization'] = f'Basic {encoded}'
    path = f'/token?service={GHCR_HOST}&scope=repository:{MIRROR_REPO_PATH}:pull'
    status, content_type, _, body = _ghcr_get(path, headers, {200: TOKEN_LIMIT})
    if status != 200 or content_type.split(';', 1)[0].strip().lower() != 'application/json':
        raise MirrorError(f'GHCR token exchange failed (HTTP {status})')
    doc = _parse_json_strict(body)  # strict UTF-8 + object_pairs_hook=_reject_duplicate_keys
    bearer = doc.get('token') if isinstance(doc, dict) else None
    _validate_token(bearer)
    return bearer


def _is_structured_manifest_not_found(content_type, body):
    # Called ONLY on exact integer HTTP 404 from `https://ghcr.io/v2/<repo>/manifests/<exact_ref>`.
    if len(body) > ERROR_BODY_LIMIT:
        return False
    if content_type.split(';', 1)[0].strip().lower() not in ERROR_MEDIA_TYPES:
        return False
    try:
        doc = _parse_json_strict(body)
    except MirrorError:
        return False
    errors = doc.get('errors') if isinstance(doc, dict) else None
    if not isinstance(errors, list) or not errors:
        return False
    return all(isinstance(err, dict) and err.get('code') in ('MANIFEST_UNKNOWN', 'NAME_UNKNOWN') for err in errors)


def inspect_digest(ref_token, token):
    # Single canonical HTTPS request to `https://ghcr.io/v2/gorban/opencode-sandbox/ci-mirror/manifests/<ref_token>`.
    # Exact integer status dispatch: 200 -> verified raw SHA-256; 404 + strict OCI JSON errors -> None;
    # EVERY other status (1xx, 2xx != 200, 3xx, 400, 401, 403, 429, 500, 501, 502, 503, 504, ...) fails closed.
    if not REF_TOKEN_RE.fullmatch(ref_token):
        raise MirrorError(f'Invalid manifest reference token: {ref_token!r}')
    bearer = _fetch_ghcr_token(token)
    path = f'/v2/{MIRROR_REPO_PATH}/manifests/{ref_token}'
    status, content_type, header_digest, body = _ghcr_get(
        path,
        {'Authorization': f'Bearer {bearer}', 'Accept': MANIFEST_ACCEPT},
        {200: RAW_MANIFEST_LIMIT, 404: ERROR_BODY_LIMIT},
    )
    if status == 200:
        if content_type.split(';', 1)[0].strip().lower() not in MANIFEST_MEDIA_TYPES:
            raise MirrorError(f'Unexpected manifest Content-Type for {ref_token}: {content_type!r}')
        digest_hex = hashlib.sha256(body).hexdigest()
        if header_digest is not None and header_digest.strip() != f'sha256:{digest_hex}':
            raise MirrorError(f'Header/body digest mismatch for {ref_token}')
        if ref_token.startswith('sha256:') and ref_token != f'sha256:{digest_hex}':
            raise MirrorError(f'Requested digest mismatch for {ref_token}')
        return digest_hex
    if status == 404 and _is_structured_manifest_not_found(content_type, body):
        return None
    raise MirrorError(f'GHCR manifest inspect failed for {ref_token} (HTTP {status})')


def _wipe_authfile(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode) and info.st_size > 0:
            with os.fdopen(fd, 'wb') as handle:
                fd = None
                handle.write(b'\x00' * info.st_size)
                handle.flush()
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def mirror_scratch(token):
    root = Path(tempfile.mkdtemp(prefix='oc-mirror-'))
    authfile = None
    try:
        for name in ('home', 'tmp', 'run'):
            (root / name).mkdir(mode=0o700)
        # Fresh 5-key env: GHCR_TOKEN, GITHUB_TOKEN, and REGISTRY_AUTH_FILE are strictly absent.
        env = {
            'PATH': '/usr/bin:/bin',
            'LC_ALL': 'C.UTF-8',
            'HOME': str(root / 'home'),
            'TMPDIR': str(root / 'tmp'),
            'XDG_RUNTIME_DIR': str(root / 'run'),
        }
        if token is not None:
            _validate_token(token)
            authfile = root / 'auth.json'
            encoded = base64.b64encode(f'x-access-token:{token}'.encode('utf-8')).decode('ascii')
            payload = json.dumps({'auths': {'ghcr.io': {'auth': encoded}}}).encode('ascii')
            fd = os.open(authfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(payload)
        yield env, authfile
    finally:
        if authfile is not None:
            with suppress(OSError):
                _wipe_authfile(authfile)
        shutil.rmtree(root, ignore_errors=False)


def mirror_entry(entry, mirror_repo, env, authfile, token):
    expected_hex = entry.digest.removeprefix('sha256:')
    tag_ref = f'{mirror_repo}:{entry.mirror_tag}'

    tag_digest = inspect_digest(entry.mirror_tag, token)
    if tag_digest is not None and tag_digest != expected_hex:
        raise MirrorError(f'Refusing to overwrite existing tag {tag_ref} (points to sha256:{tag_digest})')
    if tag_digest == expected_hex and inspect_digest(entry.digest, token) == expected_hex:
        print(f'OK already mirrored {entry.name} ({entry.mirror_tag} -> {entry.digest})', flush=True)
        return

    src_ref = f'docker://{entry.upstream_repo}@{entry.digest}'
    dst_ref = f'docker://{tag_ref}'
    cmd = [
        SKOPEO, 'copy', '--quiet', '--all', '--preserve-digests',
        '--src-tls-verify=true', '--dest-tls-verify=true',
        '--src-no-creds', '--retry-times=3',
        f'--dest-authfile={authfile}',
        '--', src_ref, dst_ref,
    ]
    rc, _, _ = run_bounded(cmd, env, COPY_TIMEOUT)
    if rc != 0:
        raise MirrorError(f'skopeo copy failed for {entry.name} (exit {rc})')

    # Mandatory post-push cryptographic readback on BOTH @digest and :mirror_tag.
    if inspect_digest(entry.digest, token) != expected_hex:
        raise MirrorError(f'Post-push digest verification failed for {mirror_repo}@{entry.digest}')
    if inspect_digest(entry.mirror_tag, token) != expected_hex:
        raise MirrorError(f'Post-push tag verification failed for {tag_ref}')
    print(f'MIRRORED {entry.name} ({entry.mirror_tag} -> {entry.digest})', flush=True)


def verify_public_pull(entry, mirror_repo, env):
    # Full credential-free pull of the CI runner target (linux/amd64) child manifest, image config,
    # and all layer blobs into a fresh ephemeral scratch dir (discarded immediately after each image).
    with tempfile.TemporaryDirectory(prefix='oc-verify-pull-', dir=env['TMPDIR']) as dest:
        cmd = [
            SKOPEO, '--override-os=linux', '--override-arch=amd64',
            'copy', '--quiet', '--src-no-creds', '--src-tls-verify=true',
            '--retry-times=3', '--', f'docker://{mirror_repo}@{entry.digest}', f'dir:{dest}',
        ]
        rc, _, _ = run_bounded(cmd, env, COPY_TIMEOUT)
        if rc != 0:
            raise MirrorError(f'Public credential-free pull failed for {entry.name} (exit {rc})')
```

Note on live bounded capture & secret redaction:
- `run_bounded` enforces stdout/stderr caps **live while `skopeo` runs** via non-blocking `os.pipe()` + `select.poll()` (`stdin=subprocess.DEVNULL`, `shell=False`, `start_new_session=True`), immediately closing both pipe read ends and terminating `skopeo`'s process group (`SIGTERM` -> `2s` grace -> `SIGKILL` + `wait()`) if stdout exceeds `stdout_limit`, stderr exceeds `stderr_limit`, or `timeout` expires — never relying on post-exit temp-file size checks and never echoing `token` or `auth.json` contents.
- Every function stays within SonarCloud's default complexity and parameter limits (`<= 15` cognitive complexity, `<= 7` parameters for `python:S107`).

### 4.3 Mirror Workflow: `.github/workflows/ci-images-mirror.yml` (and Pinned Template)

Printable ASCII + LF only (`WF-OTHER-CHARS`), byte-pinned to `tools/dashboard/ci-images-mirror.yml.template` in `tools/dashboard/gate.py`:

```yaml
name: oc-sandbox ci-images-mirror

on:
  push:
    branches: [main]
    paths:
      - tools/ci_images.json
      - tools/ci_image_mirror.py
      - .github/workflows/ci-images-mirror.yml
  workflow_dispatch: {}

permissions: {}

concurrency:
  group: ci-images-mirror-main
  cancel-in-progress: false

jobs:
  mirror:
    name: Mirror pinned CI images to GHCR
    if: ${{ github.ref == 'refs/heads/main' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      contents: read
      packages: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
      - name: Verify checked-out revision matches GITHUB_SHA
        run: test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
      - name: Verify skopeo and mirror pinned CI images to GHCR
        env:
          GHCR_TOKEN: ${{ github.token }}
        run: |
          /usr/bin/skopeo --version
          python3 -IB tools/ci_image_mirror.py check
          exec python3 -IB tools/ci_image_mirror.py mirror
```

### 4.4 `tools/dashboard/gate.py` Shape Validator & Privileged Code Pinning

1. **Keep `PINNED_WORKFLOWS` as 2-tuples** `((SONAR_ANALYSIS_PATH, SONAR_ANALYSIS_TEMPLATE_PATH), (CI_IMAGES_MIRROR_PATH, CI_IMAGES_MIRROR_TEMPLATE_PATH))` so existing unpack sites (`gate.py:5252, 5328, 5428`) stay unchanged, and add `PINNED_WORKFLOW_VALIDATORS = {SONAR_ANALYSIS_PATH: sonar_analysis_problems, CI_IMAGES_MIRROR_PATH: ci_images_mirror_problems}` dispatched in `_check_pinned_copy` (`gate.py:5297`) and `_spoof_workflow` (`gate.py:5885`). Keep `sonar_shape = (e.path == SONAR_ANALYSIS_PATH)` (`gate.py:5899`) strictly separate from the validator dispatch so `ci-images-mirror.yml` never inherits `sonar-analysis.yml`'s `workflow_run` exemption at `_spoof_triggers` (`gate.py:5906`) or skips `scope_problems`, and support per-path templates cleanly in `check_name_spoofing` (`gate.py:5840, 5860`).
2. **`ci_images_mirror_problems(doc)`** enforces:
   - `on` contains ONLY `push` (`branches: ['main']`, `paths` restricted to mirror files) and `workflow_dispatch` (`{}` with zero inputs); rejects `pull_request`, `pull_request_target`, `workflow_run`, or `schedule`.
   - Top-level `permissions == {}`.
   - Single job `mirror` with `permissions == {'contents': 'read', 'packages': 'write'}`, `if == "${{ github.ref == 'refs/heads/main' }}"`, non-cancelling `concurrency`, zero `secrets.` references, zero `environment`, full-SHA pinned `actions/checkout`, and zero `${{` inside `run:`.
3. **`MIRROR_CODE_PINS`** in `tools/dashboard/gate.py` pins `tools/ci_image_mirror.py` and `tools/ci_images.json` with `(current, next)` `(sha256, '100644')` entries checked alongside `SONAR_CODE_PINS` and reported via `SA-CHANGED` (with a dashboard unit test asserting `tools/ci_image_mirror.py` imports stdlib only).

### 4.5 Consumer Cutover & Rollback Policy (Stage 2A-2a & 2A-2b — After Verified Public `ci-mirror`)

In `tools/ci/sonar_sandbox.py`:
- Update `PYTHON`, `PYTHON_OWN`, and `SCANNER` (`L22, 32-33`) to reference `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:<exact-same-upstream-digest>`, keeping the upstream source/cooldown documentation comments intact.
- Preserve every existing `sonar_sandbox.py` invariant: private rootless VFS Podman store, `--pull=never` on `store.run`, `PULL_TIMEOUT = 600`, zero registry credentials in `podman_environment` (`auth.json` stays `{"auths":{}}`), and exact `identity` tracking in `sonar_ci.py` / `sonar_publish.py`.
- Update **all** consumer pin assertions in `tests/test_sonar_publisher.py`: lines `1047, 1049` (`test_the_images_are_pinned_by_digest_and_the_own_one_can_measure_branches_by_monitoring`), lines `1122-1123` (`test_measurement_image_is_a_pinned_debian_python`), AND add an explicit regex check for `sandbox.SCANNER` (`^ghcr\.io/gorban/opencode-sandbox/ci-mirror@sha256:[0-9a-f]{64}$`).
- **Explicit two-PR rollback policy on GHCR outage:** `tools/ci/sonar_sandbox.py` intentionally performs **zero** runtime fallback to Docker Hub (preserving deterministic image identity and preventing silent registry downgrade). If GHCR experiences a prolonged outage, rollback is executed cleanly via the reviewed two-PR `SONAR_CODE_PINS` transition reverting `PYTHON`, `PYTHON_OWN`, and `SCANNER` to the exact same `@sha256:` digests on `docker.io`.

---

## 5. Threat Model & Failure Modes

| Threat / Failure Mode | Mitigation |
|---|---|
| **PR hijacks `packages: write` via workflow OR mirror script/manifest edits** | Workflow has no `pull_request` / `pull_request_target` / `workflow_run` trigger, enforces `if: ${{ github.ref == 'refs/heads/main' }}`, and **all three** privileged files (`.github/workflows/ci-images-mirror.yml`, `tools/ci_image_mirror.py`, `tools/ci_images.json`) are byte-/SHA-256-pinned in `gate.py` (`PINNED_WORKFLOWS` + `MIRROR_CODE_PINS` + `JOB_WRITE_ALLOWED` + stdlib-only import closure). |
| **Token leak via argv, child env, symlink wipe, or error logs** | `GHCR_TOKEN` is read only by Python in the `mirror` step, stripped from `skopeo`'s child env (alongside `GITHUB_TOKEN` and `REGISTRY_AUTH_FILE`), written completely via `os.fdopen` to a `0600` `O_NOFOLLOW|O_EXCL` `auth.json` inside a `0700` temp dir, wiped via `O_WRONLY|O_NOFOLLOW|O_CLOEXEC` + `fstat` and removed in `finally:`, and never printed. |
| **Ambient credential leakage in `verify --public` or upstream pull** | `inspect_digest` uses direct `http.client.HTTPSConnection('ghcr.io', 443)` with zero `Authorization` header when `token is None` (never reading `~/.docker/config.json`, `REGISTRY_AUTH_FILE`, or proxy env vars); `skopeo copy` passes `--src-no-creds` for Docker Hub and public pulls; `REGISTRY_AUTH_FILE` is excluded from the fresh 5-key subprocess `env`. |
| **Mutable tag overwrite or untagged dangling digest on rotation** | `load_manifest` requires `mirror_tag` to end with `'-' + digest_hex[:12]`; `mirror_entry` fails closed if `tag_ref` already exists with a different digest. |
| **Upstream or mirror digest tampering / silent re-encoding** | Source pull is digest-only (`docker://<upstream_repo>@sha256:<hex>`), copy uses `--all --preserve-digests --src-tls-verify=true --dest-tls-verify=true`, and post-push direct HTTPS `inspect_digest` validates manifest `Content-Type`, recomputes `sha256(raw_manifest)` locally on both `@digest` and `:mirror_tag`, and checks `Docker-Content-Digest` agreement when present, failing closed on any mismatch. |
| **Manifest injection / duplicate JSON keys / boolean `schema` / SSRF** | `tools/ci_images.json` is opened with `O_NOFOLLOW` + `64 KiB` cap, parsed with duplicate-key refusal and `type(schema) is int`, enforces closed schema, hardcoded `mirror_repo`, strict `docker.io/` upstream regex, strict tag/digest regexes (`REF_TOKEN_RE`), direct `ghcr.io:443` HTTPS with zero redirects, and `--` before positional `skopeo` arguments. |
| **Unbounded `skopeo` stdout/stderr OOM, disk bloat, or hang** | Live non-blocking pipe enforcement (`os.pipe()` + `select.poll()`) caps stdout and stderr (`16 KiB` with `--quiet`) while `skopeo copy` runs; hitting either cap or timeout immediately closes pipes, kills `skopeo`'s process group (non-reaping `waitid` + `SIGTERM` -> `2s` -> `SIGKILL` -> `wait()`), and raises `MirrorError`. For direct HTTPS requests, blocking OS DNS resolution (`socket.getaddrinfo`) is governed by the host resolver and the workflow's `timeout-minutes: 30` job cap (failing closed on `OSError`), after which `_open_ghcr_tls` and `_BoundedDeadlineSocket` enforce one strict post-DNS wall-clock `INSPECT_TIMEOUT` across TCP connect, select-driven TLS handshake, request send, status/headers, chunk framing/trailers, and body reads, plus a two-layer byte cap (each layer reading at most one sentinel byte past its limit to detect overflow before failing closed): raw wire limit `INITIAL_WIRE_LIMIT` (`64 KiB`, `<= 64 KiB + 1` raw bytes on overflow) during `getresponse()` (covering status line, response headers, and any `BufferedReader` read-ahead prefetch, and bounding total wire reads on rejected statuses where `_read_framed_body` is skipped) and `INITIAL_WIRE_LIMIT + body_limit` (`+1` sentinel byte max on overflow) across headers + prefetch + chunk framing + trailers + body combined, alongside decoded body limits (`64 KiB` `/token` `200`, `4 MiB` manifest `200`, `16 KiB` `404`), `_io_refs`-safe socket cleanup, non-identity `Content-Encoding` rejection, and truncated `Content-Length`/unframed body rejection. |
| **Unrelated HTTP 404 or non-404 status triggers unintended copy or masks outage** | Eliminated at the root: `inspect_digest` performs a single direct TLS-verified `GET https://ghcr.io/v2/gorban/opencode-sandbox/ci-mirror/manifests/<exact_ref>` (zero redirects, zero stderr regex parsing) using `_StrictHTTPResponse` (which rejects every `1xx` interim status line directly before `http.client` can skip `100 Continue`) and classifies a manifest as absent **only** on exact integer `status == 404` with valid `<= 16 KiB` JSON `errors` all in `{'MANIFEST_UNKNOWN', 'NAME_UNKNOWN'}`. Every non-200/non-404 status (`1xx`/`2xx != 200`/`3xx`/`400`/`401`/`403`/`429`/`500`/`501`/`502`/`503`/`504`/etc.) and every malformed/non-OCI `404` raises `MirrorError` fail-closed. |
| **Consumer switched before package is Public or layers are accessible** | Stage 2A-2 is gated on `verify --public` (anonymous direct HTTPS `inspect_digest` + full credential-free `linux/amd64` child-manifest/layer `skopeo --override-os=linux --override-arch=amd64 copy --quiet --src-no-creds` of all 3 images) AND a live credential-free `/usr/bin/podman pull` of all 3 pinned digests in a throwaway store (`{"auths":{}}`). |
| **Drift between `tools/ci_images.json` and `tools/ci/sonar_sandbox.py`** | Side-effect-free AST `check` subcommand and `tests/test_ci_image_mirror.py` fail CI if any digest in `sonar_sandbox.py` is absent from `tools/ci_images.json`. |

---

## 6. Verification Plan (Gate 2)

1. **Stage 2A-1a (`gate.py` admission & pin staging):**
   - Full `tools/dashboard/tests/` suite green (100% statement and branch coverage on `tools/dashboard/gate.py`), including updated `test_gate_round17.py:83,166`, `test_gate_round25.py:366-377`, `test_gate_round28.py:58`, `test_workflows.py:1759-1780` (`tools/dashboard/README.md` + `docs/prds/prd_k1.md`), `MIRROR_CODE_PINS` two-PR staging & `SA-CHANGED` tests, and negative tests verifying `ci_images_mirror_problems` rejects `pull_request` / `pull_request_target`, extra write permissions, missing `main` branch guard, `secrets.` references, and unpinned actions.
2. **Stage 2A-1b (Mirror tool, manifest & workflow):**
   - `tests/test_ci_image_mirror.py`: manifest schema validation (valid, unknown keys, duplicate JSON keys, `schema: true`, wrong `mirror_repo`, non-`docker.io` upstream, tag/digest regex failures, missing digest-suffix in `mirror_tag`, duplicate tags/digests, symlink/oversized file rejection), `auth.json` `0600` creation + `O_NOFOLLOW` wipe + cleanup + control-char token rejection + token/`REGISTRY_AUTH_FILE` absent from `skopeo` argv & env, `--src-no-creds` on copy + public pull, direct GHCR OCI v2 HTTPS `inspect_digest` + `_BoundedDeadlineSocket` + `_StrictHTTPResponse` offline socket contract tests (valid `200` with matching `sha256` & optional `Docker-Content-Digest` returns hex; `200` wrong `Content-Type`, non-identity `Content-Encoding`, oversized decoded body `> 4 MiB`, **paired instrumented raw-wire boundary tests** measuring the exact bytes returned by the underlying socket for: (a) the initial `INITIAL_WIRE_LIMIT` (`64 KiB`) window — exact `INITIAL_WIRE_LIMIT` raw bytes during `getresponse()` succeeds (`actual == INITIAL_WIRE_LIMIT`) while the same framing plus one extra byte fails closed with `MirrorError` (`actual == INITIAL_WIRE_LIMIT + 1`), (b) an admitted body's expanded `INITIAL_WIRE_LIMIT + limit` window — exact `INITIAL_WIRE_LIMIT + limit` raw bytes across headers + chunk framing + trailers + body succeeds (`actual == INITIAL_WIRE_LIMIT + limit`) while the same framing plus one extra byte (including a chunk-extension/trailer wire bomb and an `80 KiB + 1` `404` response) fails closed with `MirrorError` (`actual == INITIAL_WIRE_LIMIT + limit + 1`), and (c) the rejected-status path — a `500` streaming a `200 KiB` body whose headers + `BufferedReader` prefetch fit in the window fails closed with observed socket bytes `<= INITIAL_WIRE_LIMIT` (skipping `_read_framed_body`), paired with near-boundary `500` headers/prefetch at exact `INITIAL_WIRE_LIMIT` (reaching status rejection with `actual == INITIAL_WIRE_LIMIT`) vs `INITIAL_WIRE_LIMIT + 1` (aborting on sentinel overflow with `MirrorError` and `actual == INITIAL_WIRE_LIMIT + 1`); truncated `Content-Length` EOF, truncated chunked EOF, unframed close-delimited body, post-DNS slow-trickle wall-clock timeout across TCP connect/TLS handshake/headers/chunk framing/body reads on loopback sockets and `getaddrinfo` `OSError` fail-closed handling, `Connection: close` `_io_refs` cleanup asserting underlying socket `fileno() == -1` on normal and abort exits, header/body digest mismatch, or requested-digest mismatch raise `MirrorError`; `404` with JSON `errors` all in `{'MANIFEST_UNKNOWN', 'NAME_UNKNOWN'}` returns `None`; `404` with non-JSON body, oversized `> 16 KiB` decoded body, empty `errors`, or unexpected error code raises `MirrorError`; every non-200/non-404 status including interim `100 Continue` and `103 Early Hints` rejected directly by `_StrictHTTPResponse._read_status()`, plus `204`, `302`, `400`, `401`, `403`, `429`, `500`, `501`, `502`, `503` raises `MirrorError`; `/token` non-200, missing/control-char token, or invalid `ref_token` raises `MirrorError`; anonymous `--public` sends zero `Authorization` header), idempotent skip on matching `@digest` + `:mirror_tag`, fail-closed refusal when existing tag points to a different digest, copy + post-push readback verification (pass, digest mismatch fail-closed, tag mismatch fail-closed), live non-blocking pipe-cap termination tests (real subprocess exceeding stdout or stderr limit is terminated via non-reaping process-group `SIGTERM`/`SIGKILL` without writing unbounded data), timeout termination, `verify --public` full credential-free pull path, and side-effect-free AST `sonar_sandbox.py` parity check across both pre-cutover `docker.io` and post-cutover `ghcr.io` formats.
   - `tools/ci_image_mirror.py` and `tests/test_ci_image_mirror.py` registered in `tools/ci/run.py:PYTHON_FILES` + `SUITES` and `tools/ci/core_coverage.py:PACKAGES['tools']`; exact **100.0% statement and 100.0% branch coverage** on `tools/ci_image_mirror.py` (`coverage_check.py`), SonarCloud Quality Gate `OK` (`0` violations, `<= 15` cognitive complexity, `<= 7` parameters for `python:S107`), `toolchain.py` quality green, `dashboard-trusted` green, real Podman `bash tests/security.sh` green.
3. **One-time Owner Public Flip & Live Verification:**
   - Observe `oc-sandbox ci-images-mirror` succeed on `main` (logging `/usr/bin/skopeo --version` and mirroring all 3 images).
   - Owner flips `ghcr.io/gorban/opencode-sandbox/ci-mirror` to **Public** once in GitHub Packages UI.
   - Run `python3 -IB tools/ci_image_mirror.py verify --public` locally (anonymous direct HTTPS `inspect_digest` + full credential-free `linux/amd64` child-manifest/layer `skopeo --override-os=linux --override-arch=amd64 copy --quiet --src-no-creds` of all 3 images) AND execute a credential-free `/usr/bin/podman pull` of all 3 pinned `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:...` digests in a fresh private rootless store (`{"auths":{}}`), proving anonymous end-to-end access to top-level index/manifest, `linux/amd64` child manifest, config, and every image layer before opening Stage 2A-2a.
4. **Stage 2A-2a & 2A-2b (Consumer cutover — after verified public `ci-mirror`):**
   - Verify `tests/test_sonar_publisher.py` (`L1047, 1049, 1122-1123` + `SCANNER`), `Python coverage baseline`, and `oc-sandbox sonar analysis` (`Measure coverage` + `Publish coverage to SonarQube Cloud`) pull all 3 images cleanly from `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:...` with zero Docker Hub requests and record before/after pull timings.
