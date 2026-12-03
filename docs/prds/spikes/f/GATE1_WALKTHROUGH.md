# PRD F Gate 1 Design Walkthrough: Host Tool Dependencies (`mise`, `lockcmp.py`, `certutil` NSS Trust)

Parent: [prd_f](../../prd_f.md) · Index: [docs/prds/README.md](../../README.md)

## Scope & Seam

Implement [prd_f](../../prd_f.md) as a standalone host-side module under `tools/` without editing `oc-sandbox`, `tools/ci/mise.toml`, `tools/dashboard/`, or `.github/renovate.json`:

- `tools/mise.toml` + `tools/mise.lock` — pinned, checksummed host tools under the 2026-12-02 **Option A** decision: `"conda:nss" = "3.118"` (`certutil`, `pk12util`) and `"conda:openssl" = "3.5.9"` (`openssl`), for `lockfile_platforms = ["linux-x64", "linux-arm64"]`, `min_version = "2026.10.21"`, `[tool_config] locked = true`, `[settings] lockfile = true`, and a generator-version comment (`# mise.lock generated with mise 2026.10.21 ...`). `mkcert` is dropped. No `lazy = true`.
- `tools/lockcmp.py` — content-based lockfile comparator (promoted from [`spikes/f/lockcmp.py`](lockcmp.py), hardened with bounded `O_NOFOLLOW` regular-file reads and strict CLI/shape validation).
- `tools/host_tools.py` — trusted-path/ancestor validator, strict `mise.toml`/`mise.lock` schema and checksum validator, full `MISE_`/`LD_`/`OPENSSL_`/`NSS_` environment scrubbing, isolated directory execution, persistent `install.lock`, verified `config ls --json` + `mise which` + once-per-command `mise install --locked`, and allowlisted `exec_tool` (`certutil`, `openssl`).
- `tools/nss_trust.py` — direct pinned-`certutil` NSS trust install/uninstall with allowlisted existing-DB discovery (no blind `~/.var/app/*`, no `/etc/pki`, no `sudo`), persistent exclusive `trust-record.lock`, atomic JSON ownership record (`trust-record.json`, `version: 1`), strict `nick_fps` / `has_ca_trust_flag`, collision refusal, pre-existing unowned cert non-claiming, swapped-cert `LEFT UNTOUCHED`, deduplicated re-install after manual deletion, and per-target error isolation.
- `tests/test_lockcmp.py`, `tests/test_host_tools.py`, `tests/test_nss_trust.py` — offline unit suites reaching **100.0% statement and branch coverage** across all three Python modules under `tools/` (SonarCloud Cognitive Complexity `<= 15`, `<= 13` non-self parameters).
- `tests/host-tools-mise.sh` — scratch-`HOME` + scratch-`XDG_*_HOME` live `mise`/`openssl`/`certutil` integration test reusing `scratch_base_ok` and `remove_run_dir` (without mutating `.git/info/exclude`), registered in `tools/ci/run.py` `SHELL_FILES` and `tests/test_ci.py`, asserting unchanged before/after SHA-256 fingerprints across all real `mise` and host NSS locations.
- `README.md` (`mise` prerequisite + `mise lock` regeneration procedure) and `docs/prds/prd_f.md` (checkbox updates).

`oc-sandbox` wiring is deferred to PRD E when local HTTPS commands consume `tools/host_tools.py` and `tools/nss_trust.py`.

## Open Implementation Choices & Security Rationale

1. **Tool pins (Option A):** `tools/mise.toml` pins only `conda:nss` (`3.118`) and `conda:openssl` (`3.5.9`), dropping `aqua:FiloSottile/mkcert` (removes an unsigned third-party binary and removes GitHub API rate-limit dependency during `mise lock`). `tools/mise.toml` and `tools/mise.lock` remain manual-only outside `.github/renovate.json` (`includePaths` stays unchanged per `tests/test_ci.py:1561`).
2. **Full `MISE_*` + loader/TLS environment isolation:** Strip every inherited variable starting with `MISE_`, `LD_`, `OPENSSL_`, or `NSS_`. Pin all nine `MISE_*_DIR` directories plus a private `0o700` `MISE_TMP_DIR` (`$STATE/mise/tmp`, also used as default `TMPDIR`) and an empty `0o600` regular file `empty.toml` (`max_bytes=0`) for `MISE_GLOBAL_CONFIG_FILE` and `MISE_SYSTEM_CONFIG_FILE`. Set `MISE_CEILING_PATHS = str(tools_dir.parent)` (because `MISE_CEILING_PATHS` is an exclusive boundary in `mise 2026.10.21`: setting `str(tools_dir)` hides `tools/mise.toml`, whereas `str(tools_dir.parent)` loads only `tools/mise.toml` + `empty.toml`), `MISE_OVERRIDE_CONFIG_FILENAMES="mise.toml"`, `MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES=".oc-disabled-tool-versions"`, `MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS=""`, `MISE_NO_ENV="1"`, `MISE_NO_HOOKS="1"`, `MISE_AUTO_INSTALL="0"`, `MISE_PARANOID="1"`, `MISE_LOCKED="1"`. Pass `--cd str(tools_dir)` AND `cwd=str(tools_dir)` on every `mise` invocation (`trust`, `config ls --json`, `install --locked`, `which`, `exec`) with `stdin=DEVNULL` and explicit timeouts.
3. **Unambiguous JSON ownership record (`$STATE/ca/trust-record.json`):** Per [prd_f](../../prd_f.md), store `{"version": 1, "entries": [{"db": "<abs>", "nickname": "<nick>", "fingerprint": "<64-lower-hex>"}]}` (`0o600`, bounded `O_NOFOLLOW` regular-file read `<= 1 MiB`, duplicate-key rejection via `object_pairs_hook`, rejecting NUL/control bytes, rejecting non-absolute or `/etc/pki`-rooted or sandbox-rooted `db` paths, rejecting duplicate `(db, nickname)` entries). Corrupt records fail closed and are preserved byte-for-byte for manual recovery.
4. **Per-DB atomic ownership commit & deduplication during `install_ca`:** After each verified `certutil -A`, build `next_records` (deduplicating if `(db, nickname)` already exists with the same fingerprint after a manual cert deletion, or refusing `RECORD_CONFLICT` before `-A` if an existing record has a different fingerprint), atomically persist `next_records` (`mkstemp` `0o600` -> write -> `flush` + `fsync` -> `os.replace` -> `fsync` parent dir), and update in-memory `records` only after persistence succeeds. Host-state write errors propagate outside the per-target error handler so an unpersisted record never leaks into subsequent loop iterations.
5. **Pre-existing identical cert policy:** If a target DB already has a single cert under `nickname` with matching SHA-256 DER fingerprint:
   - If trust flags equal `C,,`, leave the DB unchanged and preserve existing ownership records without claiming an unowned pre-existing cert.
   - If trust flags do not equal `C,,`, refuse with `trust_mismatch` without modifying or claiming it.
6. **Swapped foreign cert & uninstall resilience:** If a recorded DB's cert under `nickname` now has a different fingerprint (or multiple certs), refuse to delete (`left_untouched`) and drop the stale ownership claim from `trust-record.json`. On `certutil -D` failure, timeout, query error, or unsafe/inaccessible DB (`EACCES`, `ELOOP`, `ENOTDIR`), retain the entry in `kept` and always persist `kept` after the loop. Only genuine `ENOENT` on a non-symlink leaf under validated ancestors maps to `already_gone`.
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
sandbox_roots(sandbox_home, base_env):
  candidates = [Path(sandbox_home)]
  pw_home = pwd.getpwuid(os.geteuid()).pw_dir
  if pw_home.startswith("/"): candidates.append(Path(pw_home) / "opencode-sandbox")
  env_home = base_env.get("HOME", "")
  if env_home.startswith("/"): candidates.append(Path(env_home) / "opencode-sandbox")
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
  validate exact mise.toml schema (keys == {min_version, tool_config, settings, tools},
    min_version matches ^\d+\.\d+\.\d+$, tool_config == {locked: True},
    settings == {lockfile: True, lockfile_platforms: [linux-x64, linux-arm64]},
    tools keys == {conda:nss, conda:openssl} with non-empty pinned strings, no lazy)
  validate mise.lock schema (int lockfile_version >= 3, exact tools keys, linux-x64 & linux-arm64
    https:// URLs & ^sha256:[0-9a-f]{64}$ checksums, every conda_deps entry checksummed under conda-packages)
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

SCRUB_ENV_PREFIXES = ("MISE_", "LD_", "OPENSSL_", "NSS_")
ALLOWED_EXTRA_ENV = frozenset({"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                               "XDG_CACHE_HOME", "XDG_STATE_HOME", "TMPDIR"})

build_mise_env(mise_root, tools_dir, base_env, sb_roots, extra_env=None):
  env = {k: v for k, v in base_env.items() if not k.startswith(SCRUB_ENV_PREFIXES)}
  # validate/create 9 subdirs + tmp dir under mise_root (0o700, O_NOFOLLOW) + empty.toml (0o600, max_bytes=0)
  tmp_dir = validate_private_dir(mise_root / "tmp", sb_roots, create=True)
  validate_private_regular(mise_root / "empty.toml", create_empty=True, max_bytes=0)
  env["TMPDIR"] = str(tmp_dir)
  if extra_env:
    unknown = set(extra_env) - ALLOWED_EXTRA_ENV
    if unknown: raise ValueError(f"disallowed extra_env keys: {sorted(unknown)}")
    env.update(extra_env)
  set all 9 MISE_*_DIR vars, MISE_TMP_DIR=str(tmp_dir),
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

validate_ca_pem(ca_pem, sb_roots):
  walk = trusted_walk(ca_pem, sb_roots, follow_final=False, allow_missing_tail=False, check_ancestor_modes=True)
  data = read_bounded_regular(walk.leaf, limit=1 MiB)  # O_NOFOLLOW, fstat S_ISREG before fdopen(closefd=False)
  extract_strict_pem_blocks(data.decode("utf-8"), require_single=True)  # exact count == 1, no trailing garbage
  return walk.leaf

validate_nss_db(db_path, sb_roots, *, allow_absent=False):
  require db_path is absolute and no NUL/control bytes
  forbidden = (*sb_roots, Path("/etc/pki"))
  try:
    walk = trusted_walk(db_path, forbidden, follow_final=False, allow_missing_tail=allow_absent, check_ancestor_modes=False)
  except FileNotFoundError:
    if allow_absent: return DbCheck(status="absent", path=db_path)
    raise
  if walk.missing_tail:
    return DbCheck(status="absent", path=db_path)
  physical = walk.leaf
  parent_fd = os.open(physical.parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
  try:
    try:
      dir_fd = os.open(physical.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=parent_fd)
    except FileNotFoundError:
      if allow_absent: return DbCheck(status="absent", path=physical)
      raise
  finally:
    os.close(parent_fd)
  try:
    st = os.fstat(dir_fd)
    require S_ISDIR(st.st_mode) and st.st_uid == geteuid()
    try:
      cert_fd = os.open("cert9.db", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError:
      if allow_absent: return DbCheck(status="absent", path=physical)
      raise
    try:
      cst = os.fstat(cert_fd)
      require S_ISREG(cst.st_mode) and cst.st_uid == geteuid()
    finally: os.close(cert_fd)
    for companion in ("key4.db", "pkcs11.txt"):
      try: mst = os.lstat(companion, dir_fd=dir_fd)
      except FileNotFoundError: continue
      require S_ISREG(mst.st_mode) and mst.st_uid == geteuid()
    writable = os.access(physical, os.W_OK) and os.access(physical / "cert9.db", os.W_OK)
    return DbCheck(status="present", path=physical, dev_ino=(st.st_dev, st.st_ino), writable=writable)
  finally:
    os.close(dir_fd)

install_ca(runner, ca_pem, ca_state_dir, targets, sandbox_home, *, extra_env=None):
  sb_roots = sandbox_roots(sandbox_home, runner.base_env)
  ca_pem_real = validate_ca_pem(ca_pem, sb_roots)
  ca_dir = validate_private_dir(ca_state_dir, sb_roots, create=True)
  with persistent_flock(ca_dir / "trust-record.lock"):
    records = load_and_validate_records(ca_dir / "trust-record.json", sb_roots)
    want_fp = fp_of_pem_file(runner, ca_pem_real, extra_env=extra_env)
    nick = f"oc-sandbox-CA-{want_fp[:12]}"
    for raw_db in targets:
      try:
        check = validate_nss_db(raw_db, sb_roots, allow_absent=True)
        if check.status == "absent": report skipped_missing; continue
        if not check.writable: report skipped_unwritable; continue
        existing_rec = find_record(records, str(check.path), nick)
        if existing_rec and existing_rec["fingerprint"] != want_fp:
          report record_conflict; continue
        fps = nick_fps(runner, check.path, nick, extra_env=extra_env)
        if fps:
          if fps == [want_fp]:
            if has_ca_trust_flag(runner, check.path, nick, extra_env=extra_env):
              report already_present  # preserve existing records; never claim unowned pre-existing cert
            else:
              report trust_mismatch
          else:
            report collision
          continue
        res = exec_tool(runner, "certutil", ["-A", "-d", f"sql:{check.path}", "-t", "C,,", "-n", nick, "-i", str(ca_pem_real)], extra_env=extra_env)
        if res.returncode != 0 or nick_fps(runner, check.path, nick, extra_env=extra_env) != [want_fp] or not has_ca_trust_flag(runner, check.path, nick, extra_env=extra_env):
          report failed_install; continue
      except (UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
        report failed_target
        continue
      next_records = records if existing_rec else [*records, {"db": str(check.path), "nickname": nick, "fingerprint": want_fp}]
      atomic_write_records(ca_dir / "trust-record.json", next_records)  # host-state write error propagates cleanly
      records = next_records
      report installed

uninstall_all(runner, ca_state_dir, sandbox_home, *, extra_env=None):
  sb_roots = sandbox_roots(sandbox_home, runner.base_env)
  walk = trusted_walk(ca_state_dir, sb_roots, follow_final=False, allow_missing_tail=True, check_ancestor_modes=True)
  if walk.missing_tail: return []  # genuine ENOENT under validated ancestors outside sandbox
  ca_dir = validate_private_dir(ca_state_dir, sb_roots, create=False)
  with persistent_flock(ca_dir / "trust-record.lock"):
    records = load_and_validate_records(ca_dir / "trust-record.json", sb_roots)
    kept = []
    for entry in records:
      db, nick, fp = Path(entry["db"]), entry["nickname"], entry["fingerprint"]
      try:
        check = validate_nss_db(db, sb_roots, allow_absent=True)
      except (UnsafePathError, UnsafeDbError, PermissionError, NotADirectoryError, OSError):
        kept.append(entry); report failed_unsafe; continue
      if check.status == "absent": report already_gone; continue
      try:
        fps = nick_fps(runner, check.path, nick, extra_env=extra_env)
        if not fps: report already_gone; continue
        if fps == [fp]:
          res = exec_tool(runner, "certutil", ["-D", "-d", f"sql:{check.path}", "-n", nick], extra_env=extra_env)
          if res.returncode == 0 and nick_fps(runner, check.path, nick, extra_env=extra_env) == []:
            report removed
          else:
            kept.append(entry); report failed_remove
        else:
          report left_untouched  # foreign cert swapped in: never delete; drop stale ownership claim
      except (NssQueryError, subprocess.TimeoutExpired, OSError):
        kept.append(entry); report failed_remove
    atomic_write_records(ca_dir / "trust-record.json", kept)
```

## Trust Boundaries, Failure & Recovery Paths

- **Host-trusted vs sandbox-hostile:** `$STATE/mise`, `$STATE/ca`, `tools/`, `mise_bin`, `ca_pem`, and all NSS DBs must never resolve through any lexical or resolved sandbox path (caller `sandbox_home`, system account `pw_dir/opencode-sandbox`, or `base_env["HOME"]/opencode-sandbox`). Leaf symlinks (including dangling symlinks) are rejected by `trusted_walk(..., follow_final=False)` and `dir_fd` + `O_NOFOLLOW`.
- **No `sudo`, no `/etc/pki`, no blind `~/.var/app/*` glob:** Only existing, user-owned, allowlisted Flatpak Chromium-family app IDs, Flatpak Firefox profiles, and non-Flatpak NSS DBs are touched; `/etc/pki` and `us.zoom.Zoom` are excluded; unwritable DBs are skipped with a diagnostic message.
- **Tamper & missing-tool failure modes:** Missing `mise` prints exact guidance and never auto-installs; checksum mismatch is fatal and never retried unlocked; `mise config ls --json` and `mise which` prevent silent fallback to ambient host binaries.
- **Concurrency & crash recovery:** Persistent `install.lock` and `trust-record.lock` (never unlinked); lock-open/acquire failure aborts before any NSS read/write or record mutation; corrupt `trust-record.json` is refused and preserved byte-for-byte; a crash between `certutil -A` and `atomic_write_records` leaves an unrecorded cert that uninstall leaves untouched and surfaces for manual recovery.
- **Attended browser verification:** Real Flatpak Firefox and Chrome acceptance (verifying the Flatpak sandbox honours a host-added CA in its own NSS DB) remains explicitly tracked as an interactive verification step; automated tests never touch real host NSS DBs.

## Test & Verification Plan

1. **PR-F0 (Preparatory Registration PR):** Minimal passing placeholder suites `tests/test_{lockcmp,host_tools,nss_trust}.py` registered in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py`; verified under normal Python, `python3 -I -B`, `tests/test_ci.py`, real-Podman `tests/security.sh`, hosted CI + SonarCloud `OK`, and post-merge `main` SonarCloud `OK`.
2. **PR-F1 (Implementation PR):**
   - **Offline unit suites (`tests/test_lockcmp.py`, `tests/test_host_tools.py`, `tests/test_nss_trust.py`) — 100.0% statement & branch coverage in pinned Python 3.12 (`tools/ci/core_coverage.py`):**
     - `test_lockcmp.py`: identical v3/v4 locks, multi-version checksum diff, `--strict` extra top-level/nested/empty-table diffs, unknown `--flag` refusal (exit 2), `--` end-of-options, non-dict TOML shapes (exit 2), symlink/directory `O_NOFOLLOW` + pre-`fdopen` refusal, size-limit refusal, offline validation of committed `tools/mise.toml` + `tools/mise.lock`.
     - `test_host_tools.py`: `MISE_CEILING_PATHS == str(tools_dir.parent)`, `--cd` + `cwd` on `mise trust` and all subcommands, `--locked`, `MISE_TMP_DIR` + `TMPDIR` default, `mise config ls --json` exact-set & duplicate-key verification, `mise which` inside `MISE_INSTALLS_DIR`, `mise_bin` outside sandbox + `O_NONBLOCK` + owner/mode checks, `trusted_walk` root refusal (`/`), `follow_final=False` leaf/dangling symlink refusal, cumulative missing-tail sandbox check, missing-tail `0o700` creation via `dir_fd`, dual lexical+resolved sandbox roots, existing & created `0o077 == 0` enforcement, `empty.toml` `max_bytes=0`, strict `mise.toml`/`mise.lock` validation, `extra_env` allowlist + `MISE_`/`LD_`/`OPENSSL_`/`NSS_` prefix scrubbing, timeouts, `stderr` install notice, checksum mismatch fatal without retry, lock failure refusal.
     - `test_nss_trust.py`: allowlisted Flatpak discovery (`us.zoom.Zoom` excluded, intermediate symlink traversal refused, `/etc/pki` and sandbox paths refused, `cert9.db`/`key4.db`/`pkcs11.txt` symlink refusal, dev:ino dedup, unwritable DB skipped), single-cert PEM validation (multi-cert bundle refused), fresh install + verified `C,,` exact row parsing + idempotent re-install, re-install after manual cert deletion deduplicates `(db, nickname)`, conflicting-fingerprint record refused, pre-existing identical cert not claimed, pre-existing trust-flag mismatch refused, foreign-cert `COLLISION` refused, `certutil` error / timeout in `nick_fps` fails closed, `NotADirectoryError`/`PermissionError`/`ELOOP` retains record on uninstall, `certutil -D` timeout / post-delete `nick_fps` error retains record and persists `kept`, per-target error isolation in `install_ca` with host-state write errors propagating cleanly without mutating in-memory `records`, swapped foreign cert `left_untouched`, corrupt/duplicate-key/symlink/oversized `trust-record.json` refused and preserved byte-for-byte before any NSS call, concurrent install vs uninstall serialization (`flock`), lock-open/acquire failure prevents NSS access.
   - **Live scratch-HOME integration test (`tests/host-tools-mise.sh`):** Registered in `tools/ci/run.py` `SHELL_FILES` and `tests/test_ci.py`, passes `shellcheck --norc --severity=error`, uses `scratch_base_ok` + `remove_run_dir` (no `.git/info/exclude` mutation), `set -u -o pipefail`, `exec </dev/null`, scratch `HOME` + scratch `XDG_*_HOME`, real `mise` install + `lockcmp.py --strict` regeneration check, tamper/unlocked-version failures, CA name-constraint checks (`192.0.2.7` and `example.com` rejected in OpenSSL and NSS), full `nss_trust.py` round trip on scratch SQL NSS DBs, and unchanged before/after SHA-256 fingerprint across all real `mise` and host NSS locations.
   - **Merge gates:** `bash -n`, `shellcheck --norc --severity=error`, `git diff --check`, 100.0% statement+branch coverage (`tools/ci/core_coverage.py`), real-Podman `tests/security.sh`, `tests/host-tools-mise.sh`, hosted CI + CodeQL + SonarCloud `OK` (0 violations, CogC `<= 15`, `<= 13` non-self params), and reciprocal Security + General CLEAR on exact HEAD + Tree SHA.
