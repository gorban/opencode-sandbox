# PRD F Gate 1 Design Walkthrough: Host Tool Dependencies (`mise`, `lockcmp.py`, `certutil` NSS Trust)

Parent: [prd_f](../../prd_f.md) · Index: [docs/prds/README.md](../../README.md)

## Scope & Seam

Implement [prd_f](../../prd_f.md) as a standalone host-side module under `tools/` without editing `oc-sandbox`, `tools/ci/mise.toml`, `tools/dashboard/`, or `.github/renovate.json`:

- `tools/mise.toml` + `tools/mise.lock` — pinned, checksummed host tools under the 2026-12-02 **Option A** decision: exact pins `"conda:nss" = "3.118"` (`certutil`, `pk12util`) and `"conda:openssl" = "3.5.9"` (`openssl`), for `lockfile_platforms = ["linux-x64", "linux-arm64"]`, `min_version = "2026.10.21"`, `[tool_config] locked = true`, `[settings] lockfile = true`, and a generator-version comment (`# mise.lock generated with mise 2026.10.21 ...`). `mkcert` is dropped. No `lazy = true`.
- `tools/lockcmp.py` — content-based lockfile comparator (promoted from [`spikes/f/lockcmp.py`](lockcmp.py), hardened with bounded `O_NOFOLLOW` regular-file reads and strict CLI/shape validation).
- `tools/host_tools.py` — trusted-path/ancestor validator, exact-pin `mise.toml`/`mise.lock` schema and checksum validator, full `MISE_`/`LD_`/`OPENSSL_`/`NSS_` environment scrubbing, fixed private `0o700` `TMPDIR`/`MISE_TMP_DIR`, validated forwarded `HOME`/`XDG_*_HOME` host paths, persistent `install.lock`, verified `config ls --json` + `mise which` + once-per-command `mise install --locked`, and allowlisted `exec_tool` (`certutil`, `openssl`).
- `tools/nss_trust.py` — direct pinned-`certutil` NSS trust install/uninstall with allowlist enforcement at discovery AND mutation/removal time (no blind `~/.var/app/*`, no `/etc/pki`, no `sudo`), open-`dir_fd` (`/proc/<pid>/fd/<dir_fd>`) directory-identity binding across `certutil` calls with before/after `(st_dev, st_ino)` checks, persistent exclusive `trust-record.lock`, write-ahead durable `"pending"` -> `"installed"` JSON ownership record (`trust-record.json`, `version: 1`) with verified rollback and defined recovery outcomes, strict `nick_fps` / `has_ca_trust_flag`, collision refusal, pre-existing unowned cert non-claiming, swapped-cert `left_untouched`, deduplicated re-install after manual deletion, and per-target error isolation.
- `tests/test_lockcmp.py`, `tests/test_host_tools.py`, `tests/test_nss_trust.py` — offline unit suites reaching **100.0% statement and branch coverage** across all three Python modules under `tools/` (SonarCloud Cognitive Complexity `<= 15`, `<= 13` non-self parameters).
- `tests/host-tools-mise.sh` — scratch-`HOME` + scratch-`XDG_*_HOME` live `mise`/`openssl`/`certutil` integration test reusing `scratch_base_ok` and `remove_run_dir` (without mutating `.git/info/exclude`), registered in `tools/ci/run.py` `SHELL_FILES` and `tests/test_ci.py`, asserting unchanged before/after SHA-256 fingerprints across all real `mise` and host NSS locations.
- `README.md` (`mise` prerequisite + `mise lock` regeneration procedure) and `docs/prds/prd_f.md` (checkbox updates).

`oc-sandbox` wiring is deferred to PRD E when local HTTPS commands consume `tools/host_tools.py` and `tools/nss_trust.py`.

## Open Implementation Choices & Security Rationale

1. **Exact tool pins (Option A):** `tools/host_tools.py` defines `PINNED_TOOLS = {"conda:nss": "3.118", "conda:openssl": "3.5.9"}` and requires exact `manifest["tools"] == PINNED_TOOLS` plus exact matching `version` and `backend` in `tools/mise.lock` (not merely non-empty strings). Dropping `aqua:FiloSottile/mkcert` removes an unsigned third-party binary and removes GitHub API rate-limit dependency during `mise lock`. `tools/mise.toml` and `tools/mise.lock` remain manual-only outside `.github/renovate.json` (`includePaths` stays unchanged per `tests/test_ci.py:1561`).
2. **Fixed private `TMPDIR` & validated forwarded `HOME`/`XDG_*_HOME` paths:** Strip every inherited variable starting with `MISE_`, `LD_`, `OPENSSL_`, or `NSS_`. Pin all nine `MISE_*_DIR` directories (each validated/created `0o700` via `validate_private_dir`) plus a private `0o700` `$STATE/mise/tmp` directory as BOTH `MISE_TMP_DIR` and `TMPDIR` unconditionally — **`TMPDIR` is NOT in `ALLOWED_EXTRA_ENV` and cannot be overridden**. Allowlist `extra_env` strictly to `{"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"}`. Validate `HOME` with `validate_forwarded_host_dir(..., allow_missing_tail=False)` (rejecting empty or missing `HOME`), and validate every non-empty `XDG_*_HOME` value (both in `extra_env` and inherited `base_env`) with `validate_forwarded_host_dir(..., allow_missing_tail=True)` (absolute, no NUL/control bytes, no `..`, `trusted_walk(..., follow_final=False, allow_missing_tail=True)` outside all sandbox roots and `/etc/pki`, checking all cumulative tail paths and opening `walk.existing_dir` or `walk.leaf` via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` requiring `S_ISDIR` and `uid == geteuid()`, omitting only unset/empty ambient `XDG_*_HOME`). Fold `extra_env["HOME"]` and explicit `home` arguments (`extra_homes`) into `sandbox_roots()` (lexical + resolved) before validating any paths. Pin `empty.toml` (`0o600`, `max_bytes=0`) for `MISE_GLOBAL_CONFIG_FILE` and `MISE_SYSTEM_CONFIG_FILE`, `MISE_CEILING_PATHS = str(tools_dir.parent)`, `MISE_OVERRIDE_CONFIG_FILENAMES="mise.toml"`, `MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES=".oc-disabled-tool-versions"`, `MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS=""`, `MISE_NO_ENV="1"`, `MISE_NO_HOOKS="1"`, `MISE_AUTO_INSTALL="0"`, `MISE_PARANOID="1"`, `MISE_LOCKED="1"`. Pass `--cd str(tools_dir)` AND `cwd=str(tools_dir)` on every `mise` invocation (`trust`, `config ls --json`, `install --locked`, `which`, `exec`) with `stdin=DEVNULL` and explicit timeouts.
3. **Allowlist enforcement at mutation/removal & open-FD directory-identity binding:** Define one canonical `is_allowlisted_nss_db(physical_db, home_real, xdg_data_real)` predicate matching ONLY:
   - `home_real / ".pki/nssdb"`,
   - `(xdg_data_real or home_real / ".local/share") / "pki/nssdb"`,
   - `home_real / ".var/app" / app_id / "data/pki/nssdb"` for `app_id in ALLOWED_FLATPAK_CHROMIUM_IDS`,
   - an immediate single-segment child directory under `home_real / ".var/app/org.mozilla.firefox/config/mozilla/firefox"`, `home_real / ".var/app/org.mozilla.firefox/.mozilla/firefox"`, `home_real / ".mozilla/firefox"`, or `home_real / ".config/mozilla/firefox"`.
   Enforce `is_allowlisted_nss_db(...)` in `discover_nss_dbs`, at mutation time in `install_ca` (even when callers pass explicit `targets`), AND at removal time in `uninstall_all` (refusing and retaining non-allowlisted entries). Bind the validated directory identity to every `certutil` invocation by holding `dir_fd = os.open(physical.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=parent_fd)` open across the entire per-target lifecycle and passing `-d f"sql:/proc/{os.getpid()}/fd/{dir_fd}"` (and similarly pinning `ca_fd` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and passing `-i f"/proc/{os.getpid()}/fd/{ca_fd}"` for `certutil -A`). Call `verify_pinned_db_unchanged(...)` (re-checking `fstat(dir_fd)` `(st_dev, st_ino)`, `dir_fd`-anchored `cert9.db`/`key4.db`/`pkcs11.txt`, AND that the live allowlisted path still resolves to the exact same `(st_dev, st_ino)`) **immediately before AND immediately after** every ordinary trust mutation (`certutil -A` in `install_ca` and `certutil -D` in `uninstall_all`). If the live path moves or becomes non-allowlisted **before** `certutil -A`, abort without calling `-A` (removing the just-written `"pending"` entry -> `failed_pre_mutation_moved` if `dir_fd` files are intact and `nick_fps == []`, or retaining `"pending"` -> `failed_pending_recovery` if `dir_fd` files were tampered/unverifiable). If the live path moves **before** `certutil -D`, abort without calling `-D`, retain the entry in `kept`, and report `failed_remove`. **Residual interval between pre-check and mutation:** because `certutil` runs as a separate subprocess, a concurrent rename/swap can still occur between the pre-mutation `verify_pinned_db_unchanged(...)` check and `certutil` execution. The pinned `dir_fd` guarantees `certutil` cannot be redirected to a replacement directory — any mutation still applies strictly to the original pinned directory inode. For `certutil -A`, the post-mutation `verify_pinned_db_unchanged(...)` catches the move and runs `verified_rollback` on `pinned.dir_fd` (`failed_rolled_back` if verified clean, else `failed_pending_recovery`). For ordinary deletion (`certutil -D`), the move is detected only *after* `certutil -D` removes our fingerprint-matched CA from the original pinned inode: the post-deletion `verify_pinned_db_unchanged(...)` fails, `uninstall_all` leaves the replacement directory untouched, **retains the entry in `kept` (`trust-record.json`)**, and reports **`failed_remove`** so the path drift is surfaced for operator inspection/retry (any subsequent `uninstall_all` still validates allowlist + fingerprint before touching a DB, never deleting a foreign cert).
4. **Write-ahead durable `"pending"` ownership, verified rollback, and defined recovery (`$STATE/ca/trust-record.json`):** Store `{"version": 1, "entries": [{"db": "<abs>", "nickname": "<nick>", "fingerprint": "<64-lower-hex>", "state": "pending" | "installed"}]}` (`0o600`, bounded `O_NOFOLLOW` regular-file read `<= 1 MiB`, duplicate-key rejection via `object_pairs_hook`, strict schema/field validation, rejecting duplicate `(db, nickname)` entries). Corrupt records fail closed and are preserved byte-for-byte for manual recovery.
   - **Write-ahead before `-A`:** Before calling `certutil -A` on a clean target, atomically persist an entry with `"state": "pending"` (`mkstemp` `0o600` -> write -> `flush` + `fsync` -> `os.replace` -> `fsync` parent dir). If persisting `"pending"` fails, abort immediately with zero NSS mutation.
   - **Verified rollback on mutation/verification failure:** If `certutil -A`, post-add verification (`nick_fps == [want_fp]`, `has_ca_trust_flag == True`, DB identity unchanged), or `"pending"` -> `"installed"` promotion fails, attempt verified rollback on the same pinned `dir_fd` (if `nick_fps` returns `[want_fp]`, run `certutil -D` and re-verify `nick_fps == []`).
     - If rollback is verified clean (`nick_fps == []`): atomically remove `"pending"` from `trust-record.json` -> defined outcome `failed_rolled_back` (if removing `"pending"` fails, keep `"pending"` on disk and propagate `HostStateError`).
     - If rollback fails or cannot be verified, OR `"pending"` -> `"installed"` promotion failed: **keep the durable `"pending"` entry** on disk -> defined outcome `failed_pending_recovery` (for host-state promotion failure, propagate `HostStateError` after the rollback attempt so later targets do not mutate against a broken state dir).
   - **Recovery on re-run:** If `install_ca` sees an existing `"pending"` entry with matching `want_fp`:
     - `nick_fps == [want_fp]` and `has_ca_trust_flag == True` -> atomically promote `"pending"` -> `"installed"` -> outcome `recovered_installed`.
     - `nick_fps == []` -> proceed through `certutil -A` -> verify -> promote `"pending"` -> `"installed"` -> outcome `installed`.
     - `nick_fps == [want_fp]` with wrong trust flags -> run verified rollback (`-D` + verify absent); if cleaned, remove `"pending"` -> `failed_rolled_back`, else keep `"pending"` -> `failed_pending_recovery`.
   - **Uninstall covers both `"installed"` and `"pending"`:** `uninstall_all` processes both states identically (fingerprint-pinned before `-D`), eliminating any crash or failure window that could leave an unrecorded trusted CA behind.
5. **Pre-existing identical cert policy:** If a target DB has NO ownership record for `(db, nick)` and already contains a single cert under `nick` with matching SHA-256 DER fingerprint:
   - If trust flags equal `C,,`, leave the DB unchanged and do NOT add an ownership entry (never claim an unowned pre-existing cert) -> outcome `already_present`.
   - If trust flags do not equal `C,,`, refuse without modifying or claiming -> outcome `trust_mismatch`.
   If an `"installed"` ownership record already exists for `(db, nick)` with matching `want_fp` and the cert was manually deleted from the DB (`nick_fps == []`), transition the existing record to `"pending"`, re-install, verify, and promote back to `"installed"` (keeping a single deduplicated entry).
6. **Swapped foreign cert & uninstall resilience:** If a recorded DB's cert under `nick` now has a different fingerprint (or multiple certs), refuse to delete (`left_untouched`) and drop the stale ownership claim from `trust-record.json`. On `certutil -D` failure, timeout, query error, or non-allowlisted/unsafe/inaccessible DB (`EACCES`, `ELOOP`, `ENOTDIR`), retain the entry in `kept` and always persist `kept` after the loop. Only genuine `ENOENT` on a non-symlink allowlisted leaf under validated ancestors maps to `already_gone`.
7. **Deadlock-free K1-A two-PR landing sequence:** On `main`, `oc-sandbox sonar analysis` runs `main`'s `tools/ci/core_coverage.py`, which measures every `.py` file under `tools/` using `main`'s `PACKAGES['tools']`.
   - **PR-F0 (Preparatory Registration PR — zero new `tools/*.py` files):** Adds minimal passing placeholder suites `tests/test_lockcmp.py`, `tests/test_host_tools.py`, and `tests/test_nss_trust.py` (each containing a passing `unittest.TestCase` method, clean under normal and `-I -B` Python) and registers them in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py` (`SUITES` + `PYTHON_FILES`), and `tests/test_ci.py` (incorporating any merged `main` inventory updates cleanly). Merges to `main` and confirms post-merge `main` SonarCloud `OK`.
   - **PR-F1 (PRD F Implementation PR — based on post-PR-F0 `main`):** Lands `tools/mise.toml`, `tools/mise.lock`, `tools/lockcmp.py`, `tools/host_tools.py`, `tools/nss_trust.py` (`PYTHON_FILES`), `tests/host-tools-mise.sh` (`SHELL_FILES` + `tests/test_ci.py`), full 100.0% statement+branch test suites in `tests/test_{lockcmp,host_tools,nss_trust}.py`, `README.md`, and `docs/prds/prd_f.md`. Because `main`'s `PACKAGES['tools']` already runs all three suites, SonarCloud measures all three new `tools/*.py` files on PR-F1 with zero `FILES_MISMATCH` deadlock and no `.sonarcloud.properties` / `sonar-project.properties` changes.

## Pseudocode Walkthrough

### A. `tools/lockcmp.py`

```text
read_bounded_regular(path, limit=1 MiB):
  fd = os.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
  try:
    st = os.fstat(fd)
    if not S_ISREG(st.st_mode) or st.st_size > limit:
      raise ValueError("expected bounded regular file")
    with os.fdopen(fd, "rb", closefd=False) as f:
      data = f.read(limit + 1)
    if len(data) > limit:
      raise ValueError("file exceeds size limit")
    return data
  finally:
    os.close(fd)

parse_args(argv):
  strict = False; files = []; end_opts = False
  for arg in argv[1:]:
    if not end_opts and arg == "--": end_opts = True; continue
    if not end_opts and arg == "--strict": strict = True; continue
    if not end_opts and arg.startswith("-"): raise UsageError(arg)
    files.append(arg)
  if len(files) != 2: raise UsageError("expected 2 lockfile paths")
  return strict, files[0], files[1]

flatten(doc):
  require isinstance(doc, dict)
  top-level keys outside ("lockfile_version", "tools", "conda-packages") -> extra
  tools = doc.get("tools", {}); require isinstance(tools, dict)
  for tool_name, raw_entries in tools.items():
    entries = raw_entries if isinstance(raw_entries, list) else [raw_entries]
    for idx, entry in enumerate(entries):
      require isinstance(entry, dict)
      for k, v in entry.items():
        if k.startswith("platforms."):
          require isinstance(v, dict)
          for field, val in v.items():
            (out if field in CORE else extra)[(tool_name, idx, k, field)] = val
        elif k == "options":
          require isinstance(v, dict)
          for field, val in v.items():
            out[(tool_name, idx, "options", field)] = val
        else:
          (out if k in ("version", "backend") else extra)[(tool_name, idx, k)] = v
  conda_pkgs = doc.get("conda-packages", {}); require isinstance(conda_pkgs, dict)
  for plat, pkgs in conda_pkgs.items():
    require isinstance(pkgs, dict)
    for fn, spec in pkgs.items():
      require isinstance(spec, dict)
      for f, val in spec.items():
        out[("conda-package", plat, fn, f)] = val
  return out, extra

main(argv):
  parse_args(argv)  # UsageError -> stderr + return 2
  da = tomllib.loads(read_bounded_regular(file_a).decode("utf-8"))
  db = tomllib.loads(read_bounded_regular(file_b).decode("utf-8"))
  (a, ea), (b, eb) = flatten(da), flatten(db)  # OSError/ValueError/TOMLDecodeError -> return 2
  if strict:
    a.update({("extra", *k): v for k, v in ea.items()})
    b.update({("extra", *k): v for k, v in eb.items()})
  diff = [k for k in sorted(set(a) | set(b), key=str) if a.get(k, MISSING) != b.get(k, MISSING)]
  for k in diff:
    print(f"DIFF {k}: {a.get(k)!r} != {b.get(k)!r}")
  if strict and not diff:
    da_cmp = {k: v for k, v in da.items() if k != "lockfile_version"}
    db_cmp = {k: v for k, v in db.items() if k != "lockfile_version"}
    if da_cmp != db_cmp:
      print("DIFF complete lock structures differ")
      return 1
  if not strict and (set(ea) ^ set(eb)):
    print(f"note: {len(set(ea) ^ set(eb))} non-artifact field(s) present in only one file (ignored)")
  print(f"{len(a)} comparable fields in first, {len(b)} in second, {len(diff)} differ")
  return 1 if diff else 0
```

### B. `tools/host_tools.py`

```text
PINNED_TOOLS = {
  "conda:nss": "3.118",
  "conda:openssl": "3.5.9",
}
PINNED_PLATFORMS = ["linux-x64", "linux-arm64"]
SCRUB_ENV_PREFIXES = ("MISE_", "LD_", "OPENSSL_", "NSS_")
FORWARDED_XDG_DIR_KEYS = ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME")
FORWARDED_HOST_DIR_KEYS = ("HOME", *FORWARDED_XDG_DIR_KEYS)
ALLOWED_EXTRA_ENV = frozenset(FORWARDED_HOST_DIR_KEYS)  # TMPDIR is NEVER overridable

sandbox_roots(sandbox_home, base_env, extra_env=None, *, extra_homes=()):
  candidates = [Path(sandbox_home)]
  pw_home = pwd.getpwuid(os.geteuid()).pw_dir
  if pw_home.startswith("/"): candidates.append(Path(pw_home) / "opencode-sandbox")
  for mapping in (base_env, extra_env or {}):
    env_home = mapping.get("HOME", "")
    if env_home.startswith("/"): candidates.append(Path(env_home) / "opencode-sandbox")
  for h in extra_homes:
    if h is not None and str(h).startswith("/"):
      candidates.append(Path(h) / "opencode-sandbox")
  roots = []
  for c in candidates:
    require no NUL/control bytes
    roots.append(Path(os.path.abspath(str(c))))
    roots.append(Path(os.path.realpath(str(c))))
  return deduplicated tuple of Path

trusted_walk(path, forbidden_roots, *, follow_final=False, allow_missing_tail=False, check_ancestor_modes=True):
  require isinstance(path, Path) and path.is_absolute() and len(path.parts) >= 2
  require no NUL/control bytes and ".." not in path.parts
  # Walk components from "/" (all components if follow_final else parent components only):
  #   at every step `next`, refuse if `next` equals or lies inside any forbidden_root
  #   if lstat(next) raises FileNotFoundError:
  #     if allow_missing_tail: stop and record remaining tail components
  #     else: raise
  #   if lstat(next) raises NotADirectoryError / PermissionError / other OSError: propagate
  #   if S_ISLNK(st.st_mode):
  #     increment hops (cap 40); readlink target; reject NUL/control bytes; expand into todo queue
  #     (re-checking forbidden_roots on every step)
  # If allow_missing_tail and missing_tail is non-empty:
  #   check every cumulative tail path existing_parent.joinpath(*missing_tail[:i]) against forbidden_roots
  # If not follow_final and missing_tail is empty:
  #   leaf = existing_parent / path.name
  #   refuse if leaf equals or lies inside any forbidden_root
  #   try lst = os.lstat(leaf):
  #     if S_ISLNK(lst.st_mode): raise UnsafePathError("leaf symlink refused")  # catches dangling symlinks too
  #   except FileNotFoundError:
  #     if allow_missing_tail: missing_tail = (path.name,)
  #     else: raise
  # If check_ancestor_modes:
  #   walk existing physical directories from "/" down to existing_parent:
  #     track private_owner_ancestor (uid == geteuid() and mode & 0o077 == 0)
  #     allow /tmp iff uid in (0, 65534) and (mode & S_ISVTX) != 0
  #     else require uid in (0, geteuid()) and (private_owner_ancestor or (mode & 0o022) == 0)
  return WalkResult(existing_dir=existing_parent, leaf=leaf_or_resolved, missing_tail=missing_tail)

validate_forwarded_host_dir(raw_path, sb_roots, *, allow_missing_tail=False):
  require isinstance(raw_path, str) and raw_path.startswith("/") and no NUL/control bytes
  forbidden = (*sb_roots, Path("/etc/pki"))
  walk = trusted_walk(Path(raw_path), forbidden, follow_final=False, allow_missing_tail=allow_missing_tail, check_ancestor_modes=False)
  anchor = walk.existing_dir if walk.missing_tail else walk.leaf
  if anchor == Path("/"): raise UnsafePathError("forwarded host dir cannot anchor at /")
  parent_fd = os.open(anchor.parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
  try:
    fd = os.open(anchor.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=parent_fd)
    try:
      st = os.fstat(fd)
      require S_ISDIR(st.st_mode) and st.st_uid == geteuid()
    finally: os.close(fd)
  finally: os.close(parent_fd)
  return walk.existing_dir.joinpath(*walk.missing_tail) if walk.missing_tail else walk.leaf

validate_private_dir(path, sb_roots, *, create=False):
  walk = trusted_walk(path, sb_roots, follow_final=False, allow_missing_tail=create, check_ancestor_modes=True)
  target = walk.existing_dir.joinpath(*walk.missing_tail) if walk.missing_tail else walk.leaf
  refuse if any(sb == target or sb.is_relative_to(target) for sb in sb_roots)
  if walk.missing_tail:
    cur_fd = os.open(walk.existing_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    try:
      for part in walk.missing_tail:
        try: os.mkdir(part, 0o700, dir_fd=cur_fd)
        except FileExistsError: pass
        next_fd = os.open(part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=cur_fd)
        os.close(cur_fd); cur_fd = next_fd
        st = os.fstat(cur_fd)
        require S_ISDIR(st.st_mode) and st.st_uid == geteuid() and (st.st_mode & 0o077) == 0
    finally:
      os.close(cur_fd)
    return target
  parent_fd = os.open(target.parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
  try:
    fd = os.open(target.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=parent_fd)
    try:
      st = os.fstat(fd)
      require S_ISDIR(st.st_mode) and st.st_uid == geteuid() and (st.st_mode & 0o077) == 0
    finally: os.close(fd)
  finally: os.close(parent_fd)
  return target

validate_private_regular(path, *, create_empty=False, max_bytes=None):
  parent_fd = os.open(path.parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
  try:
    flags = (O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC) if create_empty else (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    fd = os.open(path.name, flags, 0o600, dir_fd=parent_fd) if create_empty else os.open(path.name, flags, dir_fd=parent_fd)
    try:
      st = os.fstat(fd)
      require S_ISREG(st.st_mode) and st.st_uid == geteuid() and (st.st_mode & 0o077) == 0
      if max_bytes is not None: require st.st_size <= max_bytes
    finally: os.close(fd)
  finally: os.close(parent_fd)

validate_tools_dir(tools_dir, sb_roots):
  walk = trusted_walk(tools_dir, sb_roots, follow_final=False, allow_missing_tail=False, check_ancestor_modes=True)
  physical = walk.leaf
  dir_fd = os.open(physical, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
  try:
    st = os.fstat(dir_fd)
    require S_ISDIR(st.st_mode) and st.st_uid in (0, geteuid()) and (st.st_mode & 0o022) == 0
    for fname in ("mise.toml", "mise.lock"):
      read via dir_fd O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, fstat BEFORE fdopen(closefd=False):
        require S_ISREG, uid in (0, geteuid()), (mode & 0o022) == 0, st_size <= 1 MiB
  finally: os.close(dir_fd)
  validate exact mise.toml schema:
    set(manifest) == {"min_version", "tool_config", "settings", "tools"}
    re.fullmatch(r"\d+\.\d+\.\d+", manifest["min_version"])
    manifest["tool_config"] == {"locked": True} and manifest["tool_config"]["locked"] is True
    manifest["settings"] == {"lockfile": True, "lockfile_platforms": PINNED_PLATFORMS}
      and manifest["settings"]["lockfile"] is True
    manifest["tools"] == PINNED_TOOLS and all(type(v) is str for v in manifest["tools"].values())
  validate exact mise.lock schema:
    type(lock.get("lockfile_version")) is int and lock["lockfile_version"] >= 3
    set(lock.get("tools", {})) == set(PINNED_TOOLS)
    for tool_name, expected_ver in PINNED_TOOLS.items():
      entries = lock["tools"][tool_name] (list of length 1)
      require entry["version"] == expected_ver and entry["backend"] == tool_name
      for plat in PINNED_PLATFORMS:
        verify platforms.<plat> has https:// url and ^sha256:[0-9a-f]{64}$ checksum
        verify every conda_deps item exists in lock["conda-packages"][plat] with https:// url & ^sha256:[0-9a-f]{64}$
  return physical

validate_mise_bin(base_env, sb_roots):
  found = shutil.which("mise", path=base_env.get("PATH"))
  if not found:
    raise MiseMissingError("oc-sandbox: mise is required for local HTTPS (https://mise.jdx.dev); it is not installed automatically")
  walk = trusted_walk(Path(found), sb_roots, follow_final=True, allow_missing_tail=False, check_ancestor_modes=True)
  fd = os.open(walk.leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
  try:
    st = os.fstat(fd)
    require S_ISREG(st.st_mode) and st.st_uid in (0, geteuid()) and (st.st_mode & 0o022) == 0
  finally: os.close(fd)
  require os.access(walk.leaf, os.X_OK)
  return walk.leaf

build_mise_env(mise_root, tools_dir, base_env, sb_roots, extra_env=None):
  if extra_env:
    unknown = set(extra_env) - ALLOWED_EXTRA_ENV
    if unknown: raise ValueError(f"disallowed extra_env keys: {sorted(unknown)}")
  effective_sb = sandbox_roots(sb_roots[0], base_env, extra_env)
  env = {k: v for k, v in base_env.items() if not k.startswith(SCRUB_ENV_PREFIXES) and k != "TMPDIR"}
  # Validate HOME strictly (must exist, never silently dropped when empty) and XDG_*_HOME (allow missing tail; omit empty ambient):
  if extra_env and "HOME" in extra_env:
    env["HOME"] = str(validate_forwarded_host_dir(extra_env["HOME"], effective_sb, allow_missing_tail=False))
  elif "HOME" in env:
    env["HOME"] = str(validate_forwarded_host_dir(env["HOME"], effective_sb, allow_missing_tail=False))
  for key in FORWARDED_XDG_DIR_KEYS:
    if extra_env and key in extra_env:
      env[key] = str(validate_forwarded_host_dir(extra_env[key], effective_sb, allow_missing_tail=True))
    elif key in env:
      if env[key] == "":
        del env[key]
      else:
        env[key] = str(validate_forwarded_host_dir(env[key], effective_sb, allow_missing_tail=True))
  # Validate/create all 9 MISE_*_DIR subdirs + private 0o700 tmp_dir under mise_root (0o700, O_NOFOLLOW) + empty.toml (0o600, max_bytes=0):
  mise_dirs = {var: str(validate_private_dir(mise_root / sub, effective_sb, create=True)) for var, sub in MISE_DIR_SUBS.items()}
  tmp_dir = validate_private_dir(mise_root / "tmp", effective_sb, create=True)
  validate_private_regular(mise_root / "empty.toml", create_empty=True, max_bytes=0)
  env["TMPDIR"] = str(tmp_dir)
  env.update(mise_dirs)
  set MISE_TMP_DIR=str(tmp_dir),
      MISE_GLOBAL_CONFIG_FILE=str(mise_root / "empty.toml"),
      MISE_SYSTEM_CONFIG_FILE=str(mise_root / "empty.toml"),
      MISE_OVERRIDE_CONFIG_FILENAMES="mise.toml",
      MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES=".oc-disabled-tool-versions",
      MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS="",
      MISE_CEILING_PATHS=str(tools_dir.parent),
      MISE_NO_ENV="1", MISE_NO_HOOKS="1", MISE_AUTO_INSTALL="0", MISE_PARANOID="1", MISE_LOCKED="1"
  return env

_run_mise(mise_bin, tools_dir, args, env, *, timeout=30, stdin_bytes=None):
  return subprocess.run(
    [str(mise_bin), "--cd", str(tools_dir), *args],
    cwd=str(tools_dir), env=env, capture_output=True,
    input=stdin_bytes, stdin=(DEVNULL if stdin_bytes is None else None), timeout=timeout,
  )

ensure_installed(runner):
  if runner.installed: return
  sb_roots = sandbox_roots(runner.sandbox_home, runner.base_env)
  mise_bin = validate_mise_bin(runner.base_env, sb_roots)
  mise_root = validate_private_dir(runner.mise_root, sb_roots, create=True)
  tools_dir = validate_tools_dir(runner.tools_dir, sb_roots)
  env = build_mise_env(mise_root, tools_dir, runner.base_env, sb_roots)
  with persistent_flock(mise_root / "install.lock"):   # O_RDWR|O_CREAT|O_NOFOLLOW 0o600, fstat S_ISREG+uid+0o077==0, never unlinked
    res = _run_mise(mise_bin, tools_dir, ["trust", str(tools_dir / "mise.toml")], env, timeout=30)
    require res.returncode == 0
    verify_effective_config(mise_bin, tools_dir, mise_root / "empty.toml", env)
    print("installing pinned tools (nss, openssl) from the checksummed lock; about 80 MB", file=sys.stderr)
    res = _run_mise(mise_bin, tools_dir, ["install", "--locked"], env, timeout=300)
    if res.returncode != 0:
      combined = decode(res.stdout) + "\n" + decode(res.stderr)
      if "checksum mismatch" in combined.lower():
        raise ChecksumMismatchError(last_lines(combined))   # fatal, NEVER retried unlocked
      raise MiseInstallError(last_lines(combined) + "\ncheck network access to conda.anaconda.org")
    for tool in ("openssl", "certutil"):
      verify_pinned_tool_path(mise_bin, tools_dir, mise_root / "installs", tool, env)
  runner.installed = True

exec_tool(runner, tool, args, *, extra_env=None, stdin_bytes=None, timeout=30):
  require tool in ("certutil", "openssl")
  ensure_installed(runner)
  env = build_mise_env(runner.mise_root_real, runner.tools_dir_real, runner.base_env, runner.sb_roots, extra_env=extra_env)
  verify_pinned_tool_path(runner.mise_bin, runner.tools_dir_real, runner.mise_root_real / "installs", tool, env)
  return _run_mise(runner.mise_bin, runner.tools_dir_real, ["exec", "--", tool, *args], env, timeout=timeout, stdin_bytes=stdin_bytes)
```

### C. `tools/nss_trust.py`

```text
ALLOWED_FLATPAK_CHROMIUM_IDS = (
  "com.google.Chrome", "com.google.ChromeDev", "org.chromium.Chromium",
  "io.github.ungoogled_software.ungoogled_chromium", "com.microsoft.Edge",
)
CERT_NOT_FOUND_RE = re.compile(r"could not find cert|sec_error_unknown_cert", re.IGNORECASE)
TRUST_ROW_RE = re.compile(r"^(.*\S)\s{2,}(\S+)$")
VALID_RECORD_STATES = frozenset({"pending", "installed"})

is_allowlisted_nss_db(physical_db, home_real, xdg_data_real):
  exact_targets = {
    home_real / ".pki/nssdb",
    (xdg_data_real or (home_real / ".local/share")) / "pki/nssdb",
    *(home_real / ".var/app" / app_id / "data/pki/nssdb" for app_id in ALLOWED_FLATPAK_CHROMIUM_IDS),
  }
  if physical_db in exact_targets:
    return True
  firefox_roots = (
    home_real / ".var/app/org.mozilla.firefox/config/mozilla/firefox",
    home_real / ".var/app/org.mozilla.firefox/.mozilla/firefox",
    home_real / ".mozilla/firefox",
    home_real / ".config/mozilla/firefox",
  )
  return physical_db.parent in firefox_roots and bool(physical_db.name) and physical_db.name not in (".", "..")

@contextmanager
open_pinned_ca_pem(ca_pem, sb_roots):
  walk = trusted_walk(ca_pem, sb_roots, follow_final=False, allow_missing_tail=False, check_ancestor_modes=True)
  fd = os.open(walk.leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
  try:
    st = os.fstat(fd)
    require S_ISREG(st.st_mode) and st.st_size <= 1 MiB
    with os.fdopen(fd, "rb", closefd=False) as f:
      data = f.read(1 MiB + 1)
    require len(data) <= 1 MiB
    extract_strict_pem_blocks(data.decode("utf-8"), require_single=True)
    yield PinnedPem(path=walk.leaf, proc_path=f"/proc/{os.getpid()}/fd/{fd}", data=data)
  finally:
    os.close(fd)

@contextmanager
open_pinned_nss_db(raw_db, sb_roots, home_real, xdg_data_real, *, allow_absent=False):
  require raw_db is absolute and no NUL/control bytes
  forbidden = (*sb_roots, Path("/etc/pki"))
  walk = trusted_walk(raw_db, forbidden, follow_final=False, allow_missing_tail=allow_absent, check_ancestor_modes=False)
  if walk.missing_tail:
    candidate = walk.existing_dir.joinpath(*walk.missing_tail)
    if not is_allowlisted_nss_db(candidate, home_real, xdg_data_real):
      raise UnsafeDbError(f"non-allowlisted NSS DB target: {candidate}")
    yield PinnedDb(status="absent", path=candidate)
    return
  physical = walk.leaf
  if not is_allowlisted_nss_db(physical, home_real, xdg_data_real):
    raise UnsafeDbError(f"non-allowlisted NSS DB target: {physical}")
  parent_fd = os.open(physical.parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
  try:
    try:
      dir_fd = os.open(physical.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=parent_fd)
    except FileNotFoundError:
      if allow_absent: yield PinnedDb(status="absent", path=physical); return
      raise
  finally:
    os.close(parent_fd)
  try:
    st = os.fstat(dir_fd)
    require S_ISDIR(st.st_mode) and st.st_uid == geteuid()
    dev_ino = (st.st_dev, st.st_ino)
    verify_db_files_in_dir_fd(dir_fd, allow_absent=allow_absent)  # cert9.db O_NOFOLLOW S_ISREG+uid; key4.db/pkcs11.txt lstat S_ISREG+uid
    if cert9_absent:
      yield PinnedDb(status="absent", path=physical); return
    writable = os.access(".", os.W_OK, dir_fd=dir_fd) and os.access("cert9.db", os.W_OK, dir_fd=dir_fd)
    yield PinnedDb(status="present", path=physical, dir_fd=dir_fd,
                   sql_spec=f"sql:/proc/{os.getpid()}/fd/{dir_fd}", dev_ino=dev_ino, writable=writable)
  finally:
    os.close(dir_fd)

verify_pinned_db_unchanged(pinned, raw_db, sb_roots, home_real, xdg_data_real):
  st = os.fstat(pinned.dir_fd)
  require (st.st_dev, st.st_ino) == pinned.dev_ino
  verify_db_files_in_dir_fd(pinned.dir_fd, allow_absent=False)
  # Re-check live allowlisted path still points to the same (st_dev, st_ino)
  with open_pinned_nss_db(raw_db, sb_roots, home_real, xdg_data_real, allow_absent=False) as live:
    require live.dev_ino == pinned.dev_ino

verified_rollback(runner, pinned, nick, want_fp, *, extra_env=None):
  try:
    # Always re-verify pinned dir_fd DB files before invoking certutil (never touch tampered/symlinked DB files)
    verify_db_files_in_dir_fd(pinned.dir_fd, allow_absent=False)
    cur = nick_fps(runner, pinned.sql_spec, nick, extra_env=extra_env)
    if cur == []:
      verify_db_files_in_dir_fd(pinned.dir_fd, allow_absent=False)
      return True
    if cur != [want_fp]:
      return False  # foreign cert or unexpected state; never delete
    res = exec_tool(runner, "certutil", ["-D", "-d", pinned.sql_spec, "-n", nick], extra_env=extra_env)
    if res.returncode != 0:
      return False
    verify_db_files_in_dir_fd(pinned.dir_fd, allow_absent=False)
    return nick_fps(runner, pinned.sql_spec, nick, extra_env=extra_env) == []
  except (UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
    return False

install_ca(runner, ca_pem, ca_state_dir, targets, sandbox_home, *, home, xdg_data_home=None, extra_env=None):
  sb_roots = sandbox_roots(sandbox_home, runner.base_env, extra_env, extra_homes=(home,))
  home_real = validate_forwarded_host_dir(str(home), sb_roots, allow_missing_tail=False)
  xdg_data_real = validate_forwarded_host_dir(str(xdg_data_home), sb_roots, allow_missing_tail=True) if xdg_data_home else None
  ca_dir = validate_private_dir(ca_state_dir, sb_roots, create=True)
  with open_pinned_ca_pem(ca_pem, sb_roots) as pinned_ca, persistent_flock(ca_dir / "trust-record.lock"):
    records = load_and_validate_records(ca_dir / "trust-record.json", sb_roots)
    want_fp = fp_of_pem_bytes(runner, pinned_ca.data, extra_env=extra_env)
    nick = f"oc-sandbox-CA-{want_fp[:12]}"
    for raw_db in targets:
      try:
        with open_pinned_nss_db(raw_db, sb_roots, home_real, xdg_data_real, allow_absent=True) as pinned:
          if pinned.status == "absent": report skipped_missing; continue
          if not pinned.writable: report skipped_unwritable; continue
          existing = find_record(records, str(pinned.path), nick)
          if existing and existing["fingerprint"] != want_fp:
            report record_conflict; continue
          fps = nick_fps(runner, pinned.sql_spec, nick, extra_env=extra_env)
          if fps:
            if fps == [want_fp]:
              if has_ca_trust_flag(runner, pinned.sql_spec, nick, extra_env=extra_env):
                if existing and existing["state"] == "pending":
                  records = commit_record_state(ca_dir, records, str(pinned.path), nick, want_fp, "installed")
                  report recovered_installed
                else:
                  report already_present  # preserve records; never claim unowned pre-existing cert
              else:
                if existing and existing["state"] == "pending":
                  try:
                    verify_pinned_db_unchanged(pinned, raw_db, sb_roots, home_real, xdg_data_real)
                  except (UnsafePathError, UnsafeDbError, OSError):
                    report failed_pending_recovery; continue
                  if verified_rollback(runner, pinned, nick, want_fp, extra_env=extra_env):
                    records = remove_record(ca_dir, records, str(pinned.path), nick)
                    report failed_rolled_back
                  else:
                    report failed_pending_recovery
                else:
                  report trust_mismatch
            else:
              report collision
            continue
          # Step 1: write-ahead durable "pending" record BEFORE certutil -A (raises HostStateError on write failure)
          records = commit_record_state(ca_dir, records, str(pinned.path), nick, want_fp, "pending")
          # Step 2a: re-verify live allowlisted path == pinned target IMMEDIATELY BEFORE certutil -A
          try:
            verify_pinned_db_unchanged(pinned, raw_db, sb_roots, home_real, xdg_data_real)
          except (UnsafePathError, UnsafeDbError, OSError):
            # Zero -A executed; clean up "pending" only if dir_fd files are intact and cert is still absent
            can_clear = False
            try:
              verify_db_files_in_dir_fd(pinned.dir_fd, allow_absent=False)
              can_clear = nick_fps(runner, pinned.sql_spec, nick, extra_env=extra_env) == []
            except (UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
              can_clear = False
            if can_clear:
              records = remove_record(ca_dir, records, str(pinned.path), nick)  # raises HostStateError on write failure
              report failed_pre_mutation_moved
            else:
              report failed_pending_recovery
            continue
          # Step 2b + 3: mutate on pinned dir_fd + pinned ca_fd, then verify cert, trust flag, and post-mutation live path
          mutated_ok = False
          try:
            res = exec_tool(runner, "certutil", ["-A", "-d", pinned.sql_spec, "-t", "C,,", "-n", nick, "-i", pinned_ca.proc_path], extra_env=extra_env)
            if (res.returncode == 0
                and nick_fps(runner, pinned.sql_spec, nick, extra_env=extra_env) == [want_fp]
                and has_ca_trust_flag(runner, pinned.sql_spec, nick, extra_env=extra_env)):
              verify_pinned_db_unchanged(pinned, raw_db, sb_roots, home_real, xdg_data_real)
              mutated_ok = True
          except (UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
            mutated_ok = False
          if not mutated_ok:
            if verified_rollback(runner, pinned, nick, want_fp, extra_env=extra_env):
              records = remove_record(ca_dir, records, str(pinned.path), nick)  # raises HostStateError on write failure
              report failed_rolled_back
            else:
              report failed_pending_recovery
            continue
          # Step 4: promote "pending" -> "installed" (on HostStateError, rollback while durable "pending" remains on disk!)
          try:
            records = commit_record_state(ca_dir, records, str(pinned.path), nick, want_fp, "installed")
          except HostStateError:
            verified_rollback(runner, pinned, nick, want_fp, extra_env=extra_env)
            raise  # durable "pending" remains on disk for recovery / uninstall_all
          report installed
      except (UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
        report failed_target  # HostStateError is NOT an OSError subclass and propagates cleanly

uninstall_all(runner, ca_state_dir, sandbox_home, *, home, xdg_data_home=None, extra_env=None):
  sb_roots = sandbox_roots(sandbox_home, runner.base_env, extra_env, extra_homes=(home,))
  home_real = validate_forwarded_host_dir(str(home), sb_roots, allow_missing_tail=False)
  xdg_data_real = validate_forwarded_host_dir(str(xdg_data_home), sb_roots, allow_missing_tail=True) if xdg_data_home else None
  walk = trusted_walk(ca_state_dir, sb_roots, follow_final=False, allow_missing_tail=True, check_ancestor_modes=True)
  if walk.missing_tail: return []  # genuine ENOENT under validated ancestors outside sandbox
  ca_dir = validate_private_dir(ca_state_dir, sb_roots, create=False)
  with persistent_flock(ca_dir / "trust-record.lock"):
    records = load_and_validate_records(ca_dir / "trust-record.json", sb_roots)
    kept = []
    for entry in records:  # handles BOTH "installed" and "pending" entries identically
      db, nick, fp = Path(entry["db"]), entry["nickname"], entry["fingerprint"]
      try:
        with open_pinned_nss_db(db, sb_roots, home_real, xdg_data_real, allow_absent=True) as pinned:
          if pinned.status == "absent": report already_gone; continue
          fps = nick_fps(runner, pinned.sql_spec, nick, extra_env=extra_env)
          if not fps: report already_gone; continue
          if fps == [fp]:
            # Re-verify live allowlisted path == pinned target IMMEDIATELY BEFORE certutil -D
            verify_pinned_db_unchanged(pinned, db, sb_roots, home_real, xdg_data_real)
            res = exec_tool(runner, "certutil", ["-D", "-d", pinned.sql_spec, "-n", nick], extra_env=extra_env)
            if res.returncode == 0 and nick_fps(runner, pinned.sql_spec, nick, extra_env=extra_env) == []:
              verify_pinned_db_unchanged(pinned, db, sb_roots, home_real, xdg_data_real)
              report removed
            else:
              kept.append(entry); report failed_remove
          else:
            report left_untouched  # foreign cert swapped in: never delete; drop stale ownership claim
      except (UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, PermissionError, NotADirectoryError, OSError):
        kept.append(entry); report failed_remove
    atomic_write_records(ca_dir / "trust-record.json", kept)
```

## Trust Boundaries, Failure & Recovery Paths

- **Host-trusted vs sandbox-hostile:** `$STATE/mise`, `$STATE/ca`, `tools/`, `mise_bin`, `ca_pem`, forwarded `HOME`/`XDG_*_HOME` dirs, and all NSS DBs must never resolve through any lexical or resolved sandbox path (caller `sandbox_home`, system account `pw_dir/opencode-sandbox`, `base_env["HOME"]/opencode-sandbox`, or forwarded `extra_env["HOME"]/opencode-sandbox`). Leaf symlinks (including dangling symlinks) are rejected by `trusted_walk(..., follow_final=False)` and `dir_fd` + `O_NOFOLLOW`.
- **Allowlist + open-FD binding, no `sudo`, no `/etc/pki`, no blind `~/.var/app/*` glob:** Only existing, user-owned, allowlisted Flatpak Chromium-family app IDs, Flatpak Firefox profiles, and non-Flatpak NSS DBs pass `is_allowlisted_nss_db(...)` at discovery, install, AND uninstall time; `/etc/pki` and `us.zoom.Zoom` are excluded; `dir_fd` (`sql:/proc/<pid>/fd/<dir_fd>`) and `ca_fd` (`/proc/<pid>/fd/<ca_fd>`) bind validated inodes across `certutil` calls with before/after `(st_dev, st_ino)` checks (in the residual interval between pre-check and `certutil`, `dir_fd` prevents redirection to a replacement directory, while a post-`-D` detected path move retains the entry in `kept` and reports `failed_remove`); unwritable DBs are skipped without `sudo`.
- **Tamper & missing-tool failure modes:** Missing `mise` prints exact guidance and never auto-installs; `validate_tools_dir` enforces exact `PINNED_TOOLS` versions (`conda:nss = 3.118`, `conda:openssl = 3.5.9`); checksum mismatch is fatal and never retried unlocked; `mise config ls --json` and `mise which` prevent silent fallback to ambient host binaries.
- **Two-phase durable ownership, concurrency & crash recovery:** Persistent `install.lock` and `trust-record.lock` (never unlinked); lock-open/acquire failure aborts before any NSS read/write or record mutation; corrupt `trust-record.json` is refused and preserved byte-for-byte; write-ahead `"pending"` record written before `certutil -A` + verified rollback on mutation/verification/promotion failure ensures no failure or crash leaves an unrecorded trusted CA (`uninstall_all` cleans both `"pending"` and `"installed"` entries; re-run recovers `"pending"` entries cleanly).
- **Attended browser verification:** Real Flatpak Firefox and Chrome acceptance (verifying the Flatpak sandbox honours a host-added CA in its own NSS DB) remains explicitly tracked as an interactive verification step; automated tests never touch real host NSS DBs.

## Test & Verification Plan

1. **PR-F0 (Preparatory Registration PR):** Minimal passing placeholder suites `tests/test_{lockcmp,host_tools,nss_trust}.py` registered in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py`; verified under normal Python, `python3 -I -B`, `tests/test_ci.py`, real-Podman `tests/security.sh`, hosted CI + SonarCloud `OK`, and post-merge `main` SonarCloud `OK`.
2. **PR-F1 (Implementation PR):**
   - **Offline unit suites (`tests/test_lockcmp.py`, `tests/test_host_tools.py`, `tests/test_nss_trust.py`) — 100.0% statement & branch coverage in pinned Python 3.12 (`tools/ci/core_coverage.py`):**
     - `test_lockcmp.py`: identical v3/v4 locks, multi-version checksum diff, `--strict` extra top-level/nested/empty-table diffs, unknown `--flag` refusal (exit 2), `--` end-of-options, non-dict TOML shapes (exit 2), symlink/directory `O_NOFOLLOW` + pre-`fdopen` refusal, size-limit refusal, offline validation of committed `tools/mise.toml` + `tools/mise.lock`.
     - `test_host_tools.py`: exact `PINNED_TOOLS` version enforcement (rejecting drifted versions like `"3.119"` or `"3.5.10"` in `mise.toml` or `mise.lock`), `MISE_CEILING_PATHS == str(tools_dir.parent)`, `--cd` + `cwd` on `mise trust` and all subcommands, `--locked`, fixed private `0o700` `TMPDIR` & `MISE_TMP_DIR` (`TMPDIR` rejected in `extra_env` and scrubbed from `base_env`), validated forwarded `HOME`/`XDG_*_HOME` (rejecting relative, symlinked, sandbox-rooted, `/etc/pki`, or non-owner dirs in both `extra_env` and `base_env`), `mise config ls --json` exact-set & duplicate-key verification, `mise which` inside `MISE_INSTALLS_DIR`, `mise_bin` outside sandbox + `O_NONBLOCK` + owner/mode checks, `trusted_walk` root refusal (`/`), `follow_final=False` leaf/dangling symlink refusal, cumulative missing-tail sandbox check, missing-tail `0o700` creation via `dir_fd`, dual lexical+resolved sandbox roots (including forwarded `HOME`), existing & created `0o077 == 0` enforcement, `empty.toml` `max_bytes=0`, `MISE_`/`LD_`/`OPENSSL_`/`NSS_` prefix scrubbing, timeouts, `stderr` install notice, checksum mismatch fatal without retry, lock failure refusal.
     - `test_nss_trust.py`: allowlist enforced in discovery, `install_ca` (explicit non-allowlisted target refused), AND `uninstall_all` (non-allowlisted recorded entry refused and retained in `kept`); `us.zoom.Zoom` excluded; `dir_fd` (`sql:/proc/<pid>/fd/<dir_fd>`) and `ca_fd` (`/proc/<pid>/fd/<ca_fd>`) binding + pre-mutation AND post-mutation `(st_dev, st_ino)` identity-drift detection: (a) live path moved/swapped immediately **before** `install_ca` `certutil -A` aborts without calling `-A` (`failed_pre_mutation_moved` removing `"pending"` when `dir_fd` intact and absent, or `failed_pending_recovery` retaining `"pending"` when `dir_fd` files tampered), (b) live path moved/swapped immediately **before** `uninstall_all` `certutil -D` aborts without calling `-D` and retains the entry in `kept` (`failed_remove`), (c) live path moved/swapped during the residual interval between pre-check and `certutil -A` (detected post-`-A`) triggers `verified_rollback` on the pinned `dir_fd` without touching the replacement dir, and (d) live path moved/swapped during the residual interval between pre-check and `certutil -D` (detected post-`-D`) operates strictly on the pinned `dir_fd` inode, leaves the replacement dir untouched, retains the entry in `kept` (`trust-record.json`), and reports `failed_remove`; write-ahead `"pending"` persisted before `certutil -A`; mutation/verification failure with verified rollback -> `failed_rolled_back` (removes `"pending"`); rollback failure -> `failed_pending_recovery` (retains `"pending"`); `"pending"` -> `"installed"` promotion failure attempts rollback and propagates while retaining durable `"pending"`; recovery on re-run (`recovered_installed` and `failed_rolled_back`); `uninstall_all` cleans both `"pending"` and `"installed"` records; single-cert PEM validation (multi-cert bundle refused); fresh install + verified `C,,` exact row parsing + idempotent re-install; re-install after manual cert deletion deduplicates `(db, nickname)`; conflicting-fingerprint record refused; pre-existing identical cert not claimed; pre-existing trust-flag mismatch refused; foreign-cert `collision` refused; `certutil` error / timeout in `nick_fps` fails closed; `NotADirectoryError`/`PermissionError`/`ELOOP` retains record on uninstall; `certutil -D` timeout / post-delete `nick_fps` error retains record and persists `kept`; swapped foreign cert `left_untouched`; corrupt/duplicate-key/invalid-state/symlink/oversized `trust-record.json` refused and preserved byte-for-byte before any NSS call; concurrent install vs uninstall serialization (`flock`); lock-open/acquire failure prevents NSS access.
   - **Live scratch-HOME integration test (`tests/host-tools-mise.sh`):** Registered in `tools/ci/run.py` `SHELL_FILES` and `tests/test_ci.py`, passes `shellcheck --norc --severity=error`, uses `scratch_base_ok` + `remove_run_dir` (no `.git/info/exclude` mutation), `set -u -o pipefail`, `exec </dev/null`, scratch `HOME` + scratch `XDG_*_HOME`, real `mise` install + `lockcmp.py --strict` regeneration check, tamper/unlocked-version failures, CA name-constraint checks (`192.0.2.7` and `example.com` rejected in OpenSSL and NSS), full `nss_trust.py` round trip on scratch SQL NSS DBs (verifying real `certutil` works end-to-end with `sql:/proc/<pid>/fd/<dir_fd>` and `-i /proc/<pid>/fd/<ca_fd>` and that existing `pkcs11.txt` is not rewritten to a `/proc/...` path), and unchanged before/after SHA-256 fingerprint across all real `mise` and host NSS locations.
   - **Merge gates:** `bash -n`, `shellcheck --norc --severity=error`, `git diff --check`, 100.0% statement+branch coverage (`tools/ci/core_coverage.py`), real-Podman `tests/security.sh`, `tests/host-tools-mise.sh`, hosted CI + CodeQL + SonarCloud `OK` (0 violations, CogC `<= 15`, `<= 13` non-self params), and reciprocal Security + General CLEAR on exact HEAD + Tree SHA.
