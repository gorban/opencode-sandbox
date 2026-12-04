# PRD O Phase O-A Item 2 (Option 2A) — Public GHCR Mirror for Digest-Pinned CI Images Gate 1 Walkthrough

Parent: [prd_o.md](../../prd_o.md) · [prd_o3.md](../../prd_o3.md) · [Implementation review gates](../../README.md#implementation-review-gates)
Owner decision: **Option 2A — Public GHCR mirror (`ghcr.io/gorban/opencode-sandbox/ci-mirror`)**, approved 2026-12-04 (keeping **100% of test suites and 100% coverage gates intact**).
Baseline reviewed: `origin/main` at `cd97d7d3`.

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
- **One-time owner visibility flip:** Newly created GHCR packages default to Private even on public repositories. Storing all mirrored CI images under distinct descriptive tags inside one package (`ci-mirror`) means the owner clicks **Change visibility -> Public** **once ever**; any future mirrored images (e.g., `golang` and `node` from open PR `#334`) land in the already-public package automatically with zero further manual steps.
- **Bit-for-bit upstream cryptographic equivalence:** `skopeo copy --all --preserve-digests` refuses to push if the manifest/index digest changes by even 1 bit, so consumers verify the exact same upstream `@sha256:` digest on every pull.
- **Zero PR write surface & zero auth on pulls:** Only `main` holds `packages: write`; PRs (including forks) pull anonymously from public `ghcr.io` by immutable `@sha256:` digest with no token and zero cache-poisoning surface.

### Non-Goals & Untouched Boundaries
- Does **not** remove any test suite or weaken any coverage or SonarCloud gate.
- Does **not** alter `tools/ci/sonar_ci.py`, `tools/ci/sonar_cloud.py`, `.github/workflows/sonar-coverage.yml`, or `.github/workflows/sonar-analysis.yml` trust boundaries.
- Does **not** modify `tools/ci/sonar_sandbox.py` until **after** open PR `#334` merges and `ghcr.io/gorban/opencode-sandbox/ci-mirror` is verified publicly pullable without authentication.
- Does **not** add `actions/cache` OCI tarballs (Option 2B/2C deferred) or build custom container images from scratch.

---

## 2. Empirical Baseline & Tooling Verification

Verified empirically on 2026-12-04:

1. **Preinstalled `ubuntu-24.04` GitHub Actions runner tools:** Both `/usr/bin/skopeo` (`1.13.3`) and `/usr/bin/podman` (`4.9.3`) are preinstalled on `ubuntu-24.04` runners (`actions/runner-images` `Ubuntu2404-Readme.md`), requiring zero third-party tool installation or GitHub Action marketplace downloads in the mirror workflow.
2. **Upstream manifest formats & exact `sha256:` verification (`skopeo inspect --raw`):**
   - `PYTHON`: `docker.io/library/python@sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6` (`3.12-bookworm`) -> `application/vnd.oci.image.index.v1+json` (10 manifests), `sha256(raw) == 5f0cc9bc...`.
   - `PYTHON_OWN`: `docker.io/library/python@sha256:7742c7daca5b166a5a81795531dee9701c032bc0ea00027740e5e9eabfed17c6` (`3.14.9-bookworm`) -> `application/vnd.oci.image.index.v1+json` (10 manifests), `sha256(raw) == 7742c7da...`.
   - `SCANNER`: `docker.io/sonarsource/sonar-scanner-cli@sha256:6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51` -> `application/vnd.docker.distribution.manifest.v2+json` (single-arch), `sha256(raw) == 6e6eca4d...`.
   - **Verified `skopeo` parsing rule:** `skopeo` rejects Docker references combining both `:tag` and `@sha256:...` (`Docker references with both a tag and digest are currently not supported`), and accepts `--` before positional refs (`skopeo inspect --raw --tls-verify=true --retry-times=1 -- docker://<repo>@sha256:<hex>`). Therefore the mirror manifest stores tagless `upstream_repo` separately from informational `upstream_tag` and passes strictly `docker://<upstream_repo>@sha256:<hex>` to `skopeo`.
3. **Future images in open PR `#334`:** PR `#334` adds `docker.io/library/golang:1.27.4@sha256:e65b9442d27a8cbb2fde9128832d75154664528d8ab6b5b6e951800d613cc12a` and `docker.io/library/node:24.22.3-alpine@sha256:d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c` in `tests/go-tls-coverage/prove.py` and `tests/js-generator-coverage/prove.py` (no new images in `sonar_sandbox.py`). Those can be added to `tools/ci_images.json` in a follow-up entry once PR `#334` lands.
4. **Live `tools/dashboard/gate.py` invariants (`cd97d7d3`):**
   - `oc-sandbox dashboard-trusted / required` (`pull_request_target`) evaluates every PR against **`main`'s `tools/dashboard/gate.py`**:
     - `WORKFLOWS_ALLOWED` (`gate.py:169`) is a closed tuple of allowed `.github/workflows/*.yml` filenames (`docs/prds/prd_k1.md` is asserted to list them in order by `tools/dashboard/tests/test_workflows.py:1857`).
     - `JOB_WRITE_ALLOWED` (`gate.py:5193`) is a closed tuple of `(workflow_path, job_id, permission)` triples permitted to hold `write` (`tools/dashboard/tests/test_gate_round25.py:366-377`).
     - `PINNED_WORKFLOWS` (`gate.py:5245`) holds byte-pinned workflows (currently `sonar-analysis.yml`) to committed templates under `tools/dashboard/`, evaluated via per-workflow shape checks.
     - `SONAR_CODE_PINS` (`gate.py:5446`) pins exact SHA-256 hashes of `tools/ci/core_coverage.py` and `tools/ci/sonar_sandbox.py` (requiring a two-PR `(current, next)` transition).
     - `SONAR_CI_LISTING` (`gate.py:5476`) is a closed listing of every file under `tools/ci/`. Placing the mirror helper and manifest at `tools/ci_image_mirror.py` and `tools/ci_images.json` (outside `tools/ci/`) keeps `SONAR_CI_LISTING` completely untouched while still keeping `tools/ci_image_mirror.py` under `PACKAGES['tools']` 100.0% statement and branch coverage.
     - `_other_chars_refused` (`gate.py:5825`) requires every `.github/` file to be printable ASCII + LF (`WF-OTHER-CHARS`).

---

## 3. Staged Rollout Sequence (Zero Broken Intermediate PRs)

Because `dashboard-trusted` judges PRs using **`main`'s** `gate.py`, introducing the GHCR mirror workflow and switching `sonar_sandbox.py` follows the repository's reviewed two-PR staging discipline:

| Stage | Scope | Files Changed | Gate Invariants Preserved |
|---|---|---|---|
| **Stage 2A-0 (this PR)** | Record Option 2A decision + Gate 1 walkthrough | `docs/prds/prd_o.md`, `docs/prds/prd_o3.md`, `docs/prds/spikes/o/PHASE_OA2_GHCR_MIRROR_GATE1_WALKTHROUGH.md` | Docs-only; zero code or workflow edits |
| **Stage 2A-1a (Gate admission & pin staging)** | Admit `ci-images-mirror.yml` in `gate.py` (closed list, single `packages: write` job, byte-pinned template `tools/dashboard/ci-images-mirror.yml.template` with shape validator `ci_images_mirror_problems(doc)`), stage `next` SHA-256 of `tools/ci/core_coverage.py` in `SONAR_CODE_PINS`, update `docs/prds/prd_k1.md` and `tools/dashboard/tests/` | `tools/dashboard/gate.py`, `tools/dashboard/ci-images-mirror.yml.template`, `tools/dashboard/README.md`, `tools/dashboard/tests/*`, `docs/prds/prd_k1.md` | `main`'s `gate.py` admits the new workflow and `core_coverage.py` hash before either lands; `test_gate_round25.py` handles the staged template cleanly until Stage 2A-1b adds the workflow |
| **Stage 2A-1b (Mirror tool, manifest, tests & workflow)** | Add `tools/ci_images.json`, `tools/ci_image_mirror.py`, `tests/test_ci_image_mirror.py`, `.github/workflows/ci-images-mirror.yml` (byte-identical to pinned template), register suite in `tools/ci/run.py` + `tools/ci/core_coverage.py` (matching staged `next` pin), promote `core_coverage.py` pin in `gate.py` | `tools/ci_images.json`, `tools/ci_image_mirror.py`, `tests/test_ci_image_mirror.py`, `.github/workflows/ci-images-mirror.yml`, `tools/ci/run.py`, `tools/ci/core_coverage.py`, `tools/dashboard/gate.py`, `tools/dashboard/tests/*` | 100.0% statement & branch coverage on `tools/ci_image_mirror.py`; zero edits to `tools/ci/sonar_sandbox.py` (zero conflict with PR `#334`) |
| **One-time Owner Action** | After Stage 2A-1b merges to `main`, `ci-images-mirror.yml` runs on `main` and publishes all 3 images to `ghcr.io/gorban/opencode-sandbox/ci-mirror`. Owner flips `ci-mirror` visibility to **Public** once in GitHub Packages UI and links it to `gorban/opencode-sandbox`. Verify unauthenticated `skopeo inspect --raw` on all 3 digests matches upstream SHA-256 bit-for-bit | GitHub Packages UI (one-time) | Unauthenticated pull verified before any consumer switches away from Docker Hub |
| **Stage 2A-2a & 2A-2b (Consumer cutover — strictly after PR `#334` merges & `ci-mirror` verified public)** | **2A-2a:** Stage `next` SHA-256 of `tools/ci/sonar_sandbox.py` in `gate.py:SONAR_CODE_PINS`. **2A-2b:** Switch `PYTHON`, `PYTHON_OWN`, `SCANNER` in `tools/ci/sonar_sandbox.py` to `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:<exact-upstream-digest>`, update `tests/test_sonar_publisher.py`, promote `SONAR_CODE_PINS` | `tools/dashboard/gate.py`, `tools/ci/sonar_sandbox.py`, `tests/test_sonar_publisher.py` | Preserves exact upstream digests, private VFS Podman store, and zero-auth PR pulls; Sonar `main` baseline updates cleanly on merge |

---

## 4. Exact Design & Pseudocode

### 4.1 Canonical Mirror Manifest: `tools/ci_images.json`

```json
{
  "schema": 1,
  "mirror_repo": "ghcr.io/gorban/opencode-sandbox/ci-mirror",
  "images": [
    {
      "name": "python",
      "upstream_repo": "docker.io/library/python",
      "upstream_tag": "3.12-bookworm",
      "mirror_tag": "python-3.12-bookworm",
      "digest": "sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6"
    },
    {
      "name": "python_own",
      "upstream_repo": "docker.io/library/python",
      "upstream_tag": "3.14.9-bookworm",
      "mirror_tag": "python-3.14.9-bookworm",
      "digest": "sha256:7742c7daca5b166a5a81795531dee9701c032bc0ea00027740e5e9eabfed17c6"
    },
    {
      "name": "scanner",
      "upstream_repo": "docker.io/sonarsource/sonar-scanner-cli",
      "upstream_tag": "latest",
      "mirror_tag": "sonar-scanner-cli",
      "digest": "sha256:6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51"
    }
  ]
}
```

Validation rules enforced by `load_manifest(path)`:
- Open `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verify regular file (`stat.S_ISREG`) and size `<= 65_536` bytes (`MANIFEST_LIMIT`), decode strict UTF-8, parse JSON with no unknown top-level or entry keys.
- `schema == 1`.
- `mirror_repo == 'ghcr.io/gorban/opencode-sandbox/ci-mirror'` (strict constant equality — cannot be redirected to an arbitrary registry or account).
- `images`: non-empty list (`<= 32` entries). Each entry has:
  - `name`: `^[a-z][a-z0-9_]{0,31}$`, unique across manifest.
  - `upstream_repo`: `^docker\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*){1,2}$` (allowlisted `docker.io/` registry only; no tag, no digest, no query/fragment/port/whitespace).
  - `upstream_tag`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (informational/audit label only; never passed to `skopeo`).
  - `mirror_tag`: `^[a-z0-9][a-z0-9._-]{0,63}$`, unique across manifest.
  - `digest`: `^sha256:[0-9a-f]{64}$`, unique across manifest.

### 4.2 Mirror CLI: `tools/ci_image_mirror.py`

Subcommands:
- `python3 -IB tools/ci_image_mirror.py check`: offline manifest validation + consistency check asserting every digest in `tools/ci/sonar_sandbox.py` (`PYTHON`, `PYTHON_OWN`, `SCANNER`) is present in `tools/ci_images.json` with the exact same `sha256:` digest.
- `python3 -IB tools/ci_image_mirror.py verify [--public]`: runs `/usr/bin/skopeo inspect --raw --tls-verify=true --retry-times=3` against `ghcr.io/gorban/opencode-sandbox/ci-mirror@<digest>` (and `:<mirror_tag>`) for every manifest entry (without auth when `--public`, proving unauthenticated pullability), and asserts `hashlib.sha256(raw).hexdigest() == expected_hex` and `len(raw) <= MANIFEST_RAW_LIMIT` (`4 MiB`).
- `python3 -IB tools/ci_image_mirror.py mirror`: requires `GHCR_TOKEN` (non-empty single-line token without control characters) in environment, mirrors any missing or tag-drifted entries, and verifies every entry's post-push raw manifest digest.

Exact credential & subprocess handling (pseudocode):

```python
SKOPEO = '/usr/bin/skopeo'
MIRROR_REPO = 'ghcr.io/gorban/opencode-sandbox/ci-mirror'
INSPECT_TIMEOUT = 60
COPY_TIMEOUT = 600
RAW_MANIFEST_LIMIT = 4 * 1024 * 1024  # 4 MiB cap on raw OCI index/manifest bytes
STDERR_LIMIT = 16 * 1024


@contextmanager
def mirror_scratch(token):
    root = Path(tempfile.mkdtemp(prefix='oc-mirror-'))
    authfile = None
    try:
        for name in ('home', 'tmp', 'run'):
            (root / name).mkdir(mode=0o700)
        env = {
            'PATH': '/usr/bin:/bin',
            'LC_ALL': 'C.UTF-8',
            'HOME': str(root / 'home'),
            'TMPDIR': str(root / 'tmp'),
            'XDG_RUNTIME_DIR': str(root / 'run'),
        }
        if token is not None:
            if not token or any(ord(c) < 32 or ord(c) == 127 for c in token):
                raise MirrorError('GHCR_TOKEN is empty or contains control characters')
            authfile = root / 'auth.json'
            encoded = base64.b64encode(f'x-access-token:{token}'.encode('utf-8')).decode('ascii')
            payload = json.dumps({'auths': {'ghcr.io': {'auth': encoded}}}).encode('ascii')
            fd = os.open(authfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
        yield env, authfile
    finally:
        if authfile is not None and authfile.exists():
            with suppress(OSError):
                authfile.write_bytes(b'\x00' * authfile.stat().st_size)
        shutil.rmtree(root, ignore_errors=False)


def inspect_digest(ref, env, authfile):
    cmd = [SKOPEO, 'inspect', '--raw', '--tls-verify=true', '--retry-times=3']
    if authfile is not None:
        cmd.append(f'--authfile={authfile}')
    cmd.extend(['--', f'docker://{ref}'])
    # Bounded stdout/stderr capture (`RAW_MANIFEST_LIMIT + 1` / `STDERR_LIMIT + 1`) via temp files
    # or bounded subprocess capture; returns (returncode, sha256_hex_or_None).
    ...


def mirror_entry(entry, mirror_repo, env, authfile):
    expected_hex = entry.digest.removeprefix('sha256:')
    digest_ref = f'{mirror_repo}@{entry.digest}'
    tag_ref = f'{mirror_repo}:{entry.mirror_tag}'

    # Fast idempotent skip: both @digest and :mirror_tag already resolve to the exact digest.
    if inspect_digest(digest_ref, env, authfile) == expected_hex and inspect_digest(tag_ref, env, authfile) == expected_hex:
        print(f'OK already mirrored {entry.name} ({entry.mirror_tag} -> {entry.digest})', flush=True)
        return

    src_ref = f'docker://{entry.upstream_repo}@{entry.digest}'
    dst_ref = f'docker://{tag_ref}'
    cmd = [
        SKOPEO, 'copy', '--all', '--preserve-digests',
        '--src-tls-verify=true', '--dest-tls-verify=true',
        '--retry-times=3', f'--dest-authfile={authfile}',
        '--', src_ref, dst_ref,
    ]
    run_bounded(cmd, env=env, timeout=COPY_TIMEOUT)

    # Mandatory post-push cryptographic readback on BOTH @digest and :mirror_tag.
    if inspect_digest(digest_ref, env, authfile) != expected_hex:
        raise MirrorError(f'Post-push digest verification failed for {digest_ref}')
    if inspect_digest(tag_ref, env, authfile) != expected_hex:
        raise MirrorError(f'Post-push tag verification failed for {tag_ref}')
    print(f'MIRRORED {entry.name} ({entry.mirror_tag} -> {entry.digest})', flush=True)
```

Note on bounded capture & secret redaction:
- `run_bounded` uses `stdin=subprocess.DEVNULL`, `shell=False`, explicit `timeout`, and reads stdout/stderr up to `RAW_MANIFEST_LIMIT + 1` / `STDERR_LIMIT + 1` (never unbounded `capture_output=True`), raising `MirrorError` on overflow, timeout, or non-zero exit without echoing `token` or `auth.json` contents.
- When `token` is read from `os.environ.get('GHCR_TOKEN')`, `mirror_scratch` constructs a fresh minimal 5-key `env` dict so `GHCR_TOKEN` / `GITHUB_TOKEN` is **never** passed to `skopeo` in its environment or argv.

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
      - name: Validate image manifest and mirror to GHCR
        env:
          GHCR_TOKEN: ${{ github.token }}
        run: |
          python3 -IB tools/ci_image_mirror.py check
          exec python3 -IB tools/ci_image_mirror.py mirror
```

### 4.4 `tools/dashboard/gate.py` Shape Validator (`ci_images_mirror_problems(doc)`)

Generalize `PINNED_WORKFLOWS` in `gate.py` from 2-tuples `(path, template_path)` to 3-tuples `(path, template_path, shape_fn)` (or map path -> validator), enforcing for `ci-images-mirror.yml`:
- `on` contains ONLY `push` (`branches: ['main']`, `paths` restricted to mirror files) and `workflow_dispatch` (`{}` with zero inputs); rejects `pull_request`, `pull_request_target`, `workflow_run`, or `schedule`.
- Top-level `permissions == {}`.
- Single job `mirror` with `permissions == {'contents': 'read', 'packages': 'write'}`, `if == "${{ github.ref == 'refs/heads/main' }}"`, non-cancelling `concurrency`, zero `secrets.` references, zero `environment`, full-SHA pinned `actions/checkout`, and zero `${{` inside `run:`.

### 4.5 Consumer Cutover (Stage 2A-2b — After PR `#334` + Verified Public `ci-mirror`)

In `tools/ci/sonar_sandbox.py`:
- Update `PYTHON`, `PYTHON_OWN`, and `SCANNER` to reference `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:<exact-same-upstream-digest>`, keeping the upstream source/cooldown documentation comments intact.
- Preserve every existing `sonar_sandbox.py` invariant: private rootless VFS Podman store, `--pull=never` on `store.run`, `PULL_TIMEOUT = 600`, zero registry credentials in `podman_environment` (`auth.json` stays `{"auths":{}}`), and exact `identity` tracking in `sonar_ci.py:284` / `sonar_publish.py:198`.
- Update `tests/test_sonar_publisher.py:828` regex to validate the exact `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:[0-9a-f]{64}` pin format (and keep `tests/test_ci_image_mirror.py` asserting exact digest parity between `tools/ci_images.json` and `tools/ci/sonar_sandbox.py`).

---

## 5. Threat Model & Failure Modes

| Threat / Failure Mode | Mitigation |
|---|---|
| **PR hijacks `packages: write` to push malicious image to GHCR** | Workflow has no `pull_request` / `pull_request_target` / `workflow_run` trigger, enforces `if: ${{ github.ref == 'refs/heads/main' }}`, and is byte-pinned in `gate.py` `PINNED_WORKFLOWS` + `JOB_WRITE_ALLOWED` (`dashboard-trusted` runs from `main`). |
| **Token leak via argv, child env, or error logs** | `GHCR_TOKEN` is read only by Python in the `mirror` step, stripped from `skopeo`'s child env, written to a `0600` `O_NOFOLLOW|O_EXCL` `auth.json` inside a `0700` temp dir, wiped and deleted in `finally:`, and never printed. |
| **Upstream or mirror digest tampering / silent re-encoding** | Source pull is digest-only (`docker://<upstream_repo>@sha256:<hex>`), copy uses `--all --preserve-digests --src-tls-verify=true --dest-tls-verify=true`, and post-push `skopeo inspect --raw` recomputes `sha256(raw_manifest)` locally on both `@digest` and `:mirror_tag`, failing closed on any mismatch. |
| **Manifest injection / SSRF / arbitrary destination repo** | `tools/ci_images.json` is opened with `O_NOFOLLOW` + `64 KiB` cap, enforces closed JSON schema, hardcoded `mirror_repo == 'ghcr.io/gorban/opencode-sandbox/ci-mirror'`, strict `docker.io/` upstream regex, strict tag/digest regexes, and `--` before positional `skopeo` arguments. |
| **Unbounded `skopeo` stdout/stderr OOM or hang** | Bounded read caps (`4 MiB` raw manifest / `16 KiB` stderr) and explicit subprocess timeouts (`60s` inspect, `600s` copy). |
| **Consumer switched before package is Public (breaks fork/PR pulls)** | Stage 2A-2 is explicitly gated on verifying unauthenticated `python3 -IB tools/ci_image_mirror.py verify --public` succeeds for all 3 digests after the owner flips `ci-mirror` to Public. |
| **Drift between `tools/ci_images.json` and `tools/ci/sonar_sandbox.py`** | Offline `check` subcommand and `tests/test_ci_image_mirror.py` fail CI if any digest in `sonar_sandbox.py` is absent from `tools/ci_images.json`. |

---

## 6. Verification Plan (Gate 2)

1. **Stage 2A-1a (`gate.py` admission & pin staging):**
   - Full `tools/dashboard/tests/` suite green (100% statement and branch coverage on `tools/dashboard/gate.py`), `docs/prds/prd_k1.md` closed-list test green, negative tests verifying `ci_images_mirror_problems` rejects `pull_request` / `pull_request_target`, extra write permissions, missing `main` branch guard, `secrets.` references, and unpinned actions.
2. **Stage 2A-1b (Mirror tool, manifest & workflow):**
   - `tests/test_ci_image_mirror.py`: manifest schema validation (valid, unknown keys, wrong `mirror_repo`, non-`docker.io` upstream, tag/digest regex failures, duplicate tags/digests, symlink/oversized file rejection), `auth.json` `0600` creation + cleanup + control-char token rejection + token absent from `skopeo` argv & env, idempotent skip on matching `@digest` + `:mirror_tag`, copy + post-push readback verification (pass, digest mismatch fail-closed, tag mismatch fail-closed, bounded output overflow, timeout), `verify --public` without authfile, and `sonar_sandbox.py` digest-parity check.
   - Exact **100.0% statement and 100.0% branch coverage** on `tools/ci_image_mirror.py` (measured in `PACKAGES['tools']` via `coverage_check.py`), SonarCloud Quality Gate `OK` (`0` violations, `<= 15` cognitive complexity, `<= 13` params), `toolchain.py` quality green, `dashboard-trusted` green, real Podman `bash tests/security.sh` green.
3. **One-time Owner Public Flip & Live Verification:**
   - Observe `oc-sandbox ci-images-mirror` succeed on `main`.
   - Owner flips `ghcr.io/gorban/opencode-sandbox/ci-mirror` to **Public** once in GitHub Packages UI.
   - Run `python3 -IB tools/ci_image_mirror.py verify --public` locally without any GHCR credentials and confirm `3/3` digests match upstream SHA-256 bit-for-bit.
4. **Stage 2A-2a & 2A-2b (Consumer cutover — post-PR `#334`):**
   - Verify `Python coverage baseline` and `oc-sandbox sonar analysis` (`Measure coverage` + `Publish coverage to SonarQube Cloud`) pull all 3 images cleanly from `ghcr.io/gorban/opencode-sandbox/ci-mirror@sha256:...` with zero Docker Hub requests and record before/after pull timings.
