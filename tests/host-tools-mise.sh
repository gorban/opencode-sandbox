#!/usr/bin/env bash
# Live scratch-HOME integration test for PRD F (pinned mise host tools + direct certutil NSS trust).
#
# Exercises real `mise` + `tools/mise.toml` + `tools/mise.lock` via `tools/host_tools.py`,
# `tools/lockcmp.py`, and `tools/nss_trust.py` against scratch SQL NSS databases.
# Never touches real host mise directories, real NSS DBs, /etc/pki/nssdb, or .git/info/exclude.
set -u -o pipefail
exec </dev/null

EXPECTED_CHECKS=35

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
SELF=$HERE/$(basename "${BASH_SOURCE[0]}")
REPO=$(git -C "$HERE" rev-parse --show-toplevel) || exit 2
REPO=$(realpath -e -- "$REPO") || exit 2
GITCOMMON=$(realpath -e -- "$(git -C "$REPO" rev-parse --git-common-dir)") || exit 2

# --- scratch path validation (reused from docs/prds/spikes/f/probe.sh, without mutating .git/info/exclude) ---
scratch_base_ok() { # $1 candidate; returns 0 only for a clean absolute path inside <worktree>/.scratch
  local cand=$1 rel comp cur
  [[ -n "$cand" ]] || return 1
  case $cand in /*) ;; *) return 1 ;; esac
  if [[ $cand == *$'\n'* ]]; then return 1; fi
  if [[ $cand/ == */../* || $cand/ == */./* || $cand/ == *//* ]]; then return 1; fi
  case $cand in "$REPO/.scratch"|"$REPO/.scratch/"*) ;; *) return 1 ;; esac
  rel=${cand#"$REPO"/}
  cur=$REPO
  local -a parts
  IFS=/ read -ra parts <<<"$rel"
  for comp in "${parts[@]}"; do
    cur=$cur/$comp
    [[ -L "$cur" ]] && return 1
    if [[ -e "$cur" ]] && [[ ! -d "$cur" ]]; then return 1; fi
  done
  [[ "$(realpath -m -- "$cand")" = "$cand" ]] || return 1
  return 0
}

remove_run_dir() { # $1 dir $2 expected dev:inode $3 expected parent
  local d=$1 id=$2 parent=$3
  [[ -n "$d" ]] && [[ -n "$id" ]] && [[ -n "$parent" ]] || { echo "remove_run_dir: missing argument" >&2; return 1; }
  if [[ -d "$d" ]] && [[ ! -L "$d" ]] && [[ "$(stat -c %d:%i -- "$d")" = "$id" ]] &&
     [[ "$(realpath -e -- "$d")" = "$d" ]] && [[ "$(dirname -- "$d")" = "$parent" ]]; then
    rm -rf --one-file-system -- "$d"
  else
    echo "refusing to delete $d: it is not the directory this run created" >&2
    return 1
  fi
}

BASE_IN=${HOST_TOOLS_SCRATCH-$REPO/.scratch}
if ! scratch_base_ok "$BASE_IN"; then
  echo "refused: HOST_TOOLS_SCRATCH='$BASE_IN' is not a clean absolute path inside $REPO/.scratch" >&2
  exit 2
fi
BASE=$BASE_IN
CREATED_BASE=0
if [[ -e "$BASE" ]]; then
  [[ -d "$BASE" ]] && [[ ! -L "$BASE" ]] && [[ -O "$BASE" ]] || { echo "refused: $BASE is not a real directory owned by you" >&2; exit 2; }
else
  mkdir -p -m 0700 -- "$BASE" || exit 2
  CREATED_BASE=1
  scratch_base_ok "$BASE" && [[ -d "$BASE" ]] && [[ ! -L "$BASE" ]] || { echo "refused: $BASE changed while creating it" >&2; exit 2; }
fi
SCRATCH=$(mktemp -d "$BASE/host-tools-mise.XXXXXX") || exit 2
chmod 0700 "$SCRATCH" || exit 2
RUN_ID=$(stat -c %d:%i -- "$SCRATCH")
[[ "$(realpath -e -- "$SCRATCH")" = "$SCRATCH" ]] && [[ "$(dirname -- "$SCRATCH")" = "$BASE" ]] || { echo "unexpected run dir $SCRATCH" >&2; exit 2; }
cleanup() {
  if [[ "${KEEP:-0}" != 1 ]]; then
    remove_run_dir "$SCRATCH" "$RUN_ID" "$BASE" || true
    if [[ "$CREATED_BASE" = 1 ]]; then
      rmdir "$BASE" 2>/dev/null || true
    fi
  fi
}
trap cleanup EXIT

REAL_HOME=$HOME
GIT_EXCLUDE_BEFORE=$(sha256sum "$GITCOMMON/info/exclude" 2>/dev/null | cut -d' ' -f1 || echo "absent")

# --- check framework ---
CHECKS=0
FAILS=0
UNEXPECTED=0
pass() { CHECKS=$((CHECKS + 1)); echo "PASS  $*"; }
fail() { CHECKS=$((CHECKS + 1)); FAILS=$((FAILS + 1)); echo "FAIL  $*"; }
unexpected() { UNEXPECTED=$((UNEXPECTED + 1)); echo "UNEXPECTED  $*"; }
section() { printf '\n### %s\n' "$*"; }
tail2() { local output=$1; printf '%s' "$output" | tail -2 | tr '\n' ' ' | cut -c1-240; }
run() { OUT=$("$@" 2>&1); RC=$?; }

# --- read-only fingerprint of real host mise + NSS locations ---
fingerprint() {
  {
    local d
    for d in "$REAL_HOME/.local/share/mise" "$REAL_HOME/.config/mise" "$REAL_HOME/.cache/mise" "$REAL_HOME/.local/state/mise" \
             "$REAL_HOME/.pki" "$REAL_HOME/.local/share/pki" "$REAL_HOME/.local/share/mkcert" /etc/pki/nssdb; do
      echo "## $d"
      find "$d" -printf '%p %T@ %s\n' 2>/dev/null | sort
    done
    for d in "$REAL_HOME/.mozilla" "$REAL_HOME/.config/mozilla" "$REAL_HOME/snap/firefox" "$REAL_HOME/.var/app"; do
      echo "## $d (NSS files)"
      find "$d" -maxdepth 8 \( -name cert9.db -o -name cert8.db -o -name key4.db -o -name pkcs11.txt \) -printf '%p %T@ %s\n' 2>/dev/null | sort
    done
    find "$REAL_HOME/.pki" "$REAL_HOME/.local/share/pki" "$REAL_HOME/.local/share/mkcert" /etc/pki/nssdb \
         "$REAL_HOME/.mozilla" "$REAL_HOME/.config/mozilla" "$REAL_HOME/.var/app" \
         -maxdepth 8 \( -name cert9.db -o -name key4.db -o -name 'rootCA*.pem' \) -exec sha256sum {} + 2>/dev/null | sort
  } | sha256sum | cut -d' ' -f1
}
BEFORE=$(fingerprint)

# -------------------------------------------------------------------------------------------------
section "0. scratch safety self-tests"
ST=$SCRATCH/selftest
mkdir -m 0700 "$ST" "$ST/real"
ln -s "$ST/real" "$ST/link"
ESC="zz-host-tools-escape-$$"
SNAP_BEFORE=$({ ls -A "$REPO"; find "$REPO/.scratch" -maxdepth 1 | sort; } | sha256sum)
hostile=(
  "$REPO/.scratch/../.git"
  "$REPO/.scratch/x/../../../$ESC"
  "$REPO/.git"
  "$REPO"
  "$GITCOMMON"
  "/"
  "$REAL_HOME"
  "relative/dir"
  ""
  "$ST/link"
  "$ST/link/sub"
  "$REPO/.scratch/./x"
  "$REPO/.scratch//x"
  "$REPO/.scratch-evil"
)
for h in "${hostile[@]}"; do
  run env HOST_TOOLS_SCRATCH="$h" bash "$SELF"
  if [[ "$RC" -eq 2 ]] && grep -q '^refused' <<<"$OUT"; then
    pass "hostile HOST_TOOLS_SCRATCH refused (rc 2): '${h/#$REPO/<repo>}'"
  else
    fail "hostile HOST_TOOLS_SCRATCH not refused: '$h' (rc=$RC: $(tail2 "$OUT"))"
  fi
done
SNAP_AFTER=$({ ls -A "$REPO"; find "$REPO/.scratch" -maxdepth 1 | sort; } | sha256sum)
if [[ "$SNAP_BEFORE" = "$SNAP_AFTER" ]] && [[ ! -e "$REPO/$ESC" ]] && [[ ! -e "$REPO/.scratch/x" ]]; then
  pass "refused runs wrote nothing"
else
  fail "a refused run modified repo root or .scratch"
fi

mkdir -m 0700 "$ST/victim"
VID=$(stat -c %d:%i "$ST/victim")
rmdir "$ST/victim"
ln -s "$ST/real" "$ST/victim"
touch "$ST/real/keep"
run remove_run_dir "$ST/victim" "$VID" "$ST"
if [[ "$RC" -ne 0 ]] && [[ -e "$ST/real/keep" ]]; then
  pass "delete guard refuses symlinked run dir"
else
  fail "delete guard followed symlink"
fi
rm -f "$ST/victim"
mkdir -m 0700 "$ST/victim2"
run remove_run_dir "$ST/victim2" "1:1" "$ST"
if [[ "$RC" -ne 0 ]] && [[ -d "$ST/victim2" ]]; then
  pass "delete guard refuses dev:ino mismatch"
else
  fail "delete guard deleted dev:ino mismatch"
fi
mkdir -m 0700 "$ST/victim3"
V3=$(stat -c %d:%i "$ST/victim3")
run remove_run_dir "$ST/victim3" "$V3" "$ST/elsewhere"
if [[ "$RC" -ne 0 ]] && [[ -d "$ST/victim3" ]]; then
  pass "delete guard refuses parent mismatch"
else
  fail "delete guard ignored parent check"
fi
run remove_run_dir "$ST/victim3" "$V3" "$ST"
if [[ "$RC" -eq 0 ]] && [[ ! -e "$ST/victim3" ]]; then
  pass "delete guard removes verified run dir"
else
  fail "delete guard refused legitimate delete"
fi

# -------------------------------------------------------------------------------------------------
section "1. pinned mise install & binary verification via tools/host_tools.py"
if ! command -v mise >/dev/null 2>&1; then
  echo "oc-sandbox: mise is required for local HTTPS (https://mise.jdx.dev); it is not installed automatically" >&2
  exit 2
fi

mkdir -p -m 0700 "$SCRATCH/home" "$SCRATCH/home/opencode-sandbox" \
  "$SCRATCH/home/.local/share" "$SCRATCH/home/.config" "$SCRATCH/home/.cache" "$SCRATCH/home/.local/state" \
  "$SCRATCH/state/mise" "$SCRATCH/state/ca" "$SCRATCH/stub" "$SCRATCH/work" "$SCRATCH/certs"

# Shadow sudo with an always-failing stub.
cat >"$SCRATCH/stub/sudo" <<'EOF'
#!/usr/bin/env bash
echo "sudo is forbidden in host-tools-mise.sh" >&2
exit 99
EOF
chmod 0700 "$SCRATCH/stub/sudo"

SCRATCH_HOME=$SCRATCH/home
SCRATCH_SANDBOX=$SCRATCH/home/opencode-sandbox
SCRATCH_MISE=$SCRATCH/state/mise
SCRATCH_CA_STATE=$SCRATCH/state/ca
SCRATCH_PATH="$SCRATCH/stub:$PATH"

run env -i \
  PATH="$SCRATCH_PATH" \
  HOME="$SCRATCH_HOME" \
  XDG_DATA_HOME="$SCRATCH_HOME/.local/share" \
  XDG_CONFIG_HOME="$SCRATCH_HOME/.config" \
  XDG_CACHE_HOME="$SCRATCH_HOME/.cache" \
  XDG_STATE_HOME="$SCRATCH_HOME/.local/state" \
  MISE_GLOBAL_CONFIG_FILE="$SCRATCH/should-be-scrubbed.toml" \
  LD_PRELOAD="/nonexistent/should-be-scrubbed.so" \
  OPENSSL_CONF="/nonexistent/should-be-scrubbed.cnf" \
  NSS_DEFAULT_DB_TYPE="dbm" \
  python3 -B - "$REPO" "$SCRATCH_MISE" "$SCRATCH_SANDBOX" <<'PY'
import os, subprocess, sys
from pathlib import Path
repo, mise_root, sandbox_home = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
sys.path.insert(0, str(repo))
from tools import host_tools as ht

runner = ht.HostToolsRunner(
    tools_dir=repo / "tools",
    mise_root=mise_root,
    sandbox_home=sandbox_home,
    base_env=dict(os.environ),
)
runner.ensure_installed()

ov = runner.exec_tool("openssl", ["version"])
assert ov.returncode == 0, ov.stderr
ov_txt = ov.stdout.decode("utf-8", errors="replace").strip()
assert "OpenSSL 3.5.9" in ov_txt, ov_txt

ch = runner.exec_tool("certutil", ["-H"])
ch_txt = (ch.stdout + ch.stderr).decode("utf-8", errors="replace")
assert "Usage:" in ch_txt or "certutil" in ch_txt, ch_txt

# Check ldd on both pinned ELF binaries has zero missing shared libraries.
env = ht.build_mise_env(runner.mise_root_real, runner.tools_dir_real, runner.base_env, runner.sb_roots)
for tool in ("openssl", "certutil"):
    bin_path = ht.verify_pinned_tool_path(runner.mise_bin, runner.tools_dir_real, runner.mise_root_real / "installs", tool, env)
    elf_path = bin_path.parent.parent / "bin" / tool if bin_path.parent.name == ".mise-bins" else bin_path
    ldd = subprocess.run(["ldd", str(elf_path)], capture_output=True, text=True, check=True)
    assert "not found" not in ldd.stdout, f"missing lib for {tool}: {ldd.stdout}"
    print(f"BIN {tool}={bin_path} ELF={elf_path}")
print(f"OPENSSL={ov_txt}")
PY
if [[ "$RC" -eq 0 ]] && grep -q 'OPENSSL=OpenSSL 3.5.9' <<<"$OUT" && grep -q 'BIN certutil=' <<<"$OUT"; then
  pass "HostToolsRunner installs pinned OpenSSL 3.5.9 + certutil 3.118 with clean ldd"
else
  fail "HostToolsRunner install/verify failed (rc=$RC: $(tail2 "$OUT"))"
fi

# Verify installed mise_root and subdirs are private 0700 and empty.toml is 0600 0 bytes.
run python3 -B - "$SCRATCH_MISE" <<'PY'
import os, stat, sys
from pathlib import Path
root = Path(sys.argv[1])
assert (stat.S_IMODE(os.lstat(root).st_mode) & 0o077) == 0
for sub in ("config", "data", "cache", "state", "system-config", "system-data", "system-installs", "installs", "shared-installs", "tmp"):
    st = os.lstat(root / sub)
    assert stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o077) == 0, sub
st_e = os.lstat(root / "empty.toml")
assert stat.S_ISREG(st_e.st_mode) and (stat.S_IMODE(st_e.st_mode) & 0o077) == 0 and st_e.st_size == 0
PY
if [[ "$RC" -eq 0 ]]; then
  pass "mise_root subdirs are private 0700 and empty.toml is 0600 (0 bytes)"
else
  fail "mise_root mode/size check failed (rc=$RC: $(tail2 "$OUT"))"
fi

# -------------------------------------------------------------------------------------------------
section "2. lockcmp.py --strict, lock regeneration, tampered checksum & unlocked version"
run python3 -I "$REPO/tools/lockcmp.py" --strict "$REPO/tools/mise.lock" "$REPO/tools/mise.lock"
if [[ "$RC" -eq 0 ]]; then
  pass "lockcmp.py --strict committed mise.lock against itself"
else
  fail "lockcmp.py --strict self-compare failed (rc=$RC: $(tail2 "$OUT"))"
fi

# Regenerate mise.lock into an isolated scratch project copy and compare strictly.
REGEN_DIR=$SCRATCH/work/regen
mkdir -p -m 0700 "$REGEN_DIR"
cp "$REPO/tools/mise.toml" "$REGEN_DIR/mise.toml"
run env -i \
  PATH="$SCRATCH_PATH" \
  HOME="$SCRATCH_HOME" \
  TMPDIR="$SCRATCH_MISE/tmp" \
  MISE_DATA_DIR="$SCRATCH_MISE/data" \
  MISE_CACHE_DIR="$SCRATCH_MISE/cache" \
  MISE_CONFIG_DIR="$SCRATCH_MISE/config" \
  MISE_STATE_DIR="$SCRATCH_MISE/state" \
  MISE_INSTALLS_DIR="$SCRATCH_MISE/installs" \
  MISE_SHIMS_DIR="$SCRATCH_MISE/shims" \
  MISE_PLUGINS_DIR="$SCRATCH_MISE/plugins" \
  MISE_DOWNLOADS_DIR="$SCRATCH_MISE/downloads" \
  MISE_TMP_DIR="$SCRATCH_MISE/tmp" \
  MISE_GLOBAL_CONFIG_FILE="$SCRATCH_MISE/empty.toml" \
  MISE_SYSTEM_CONFIG_FILE="$SCRATCH_MISE/empty.toml" \
  MISE_OVERRIDE_CONFIG_FILENAMES="mise.toml" \
  MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES=".oc-disabled-tool-versions" \
  MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS="" \
  MISE_CEILING_PATHS="$SCRATCH/work" \
  MISE_NO_ENV=1 \
  MISE_NO_HOOKS=1 \
  MISE_PARANOID=1 \
  bash -c 'mise --cd "$1" trust "$1/mise.toml" && mise --cd "$1" lock' _ "$REGEN_DIR"
if [[ "$RC" -eq 0 ]] && [[ -f "$REGEN_DIR/mise.lock" ]]; then
  pass "mise lock regenerates lockfile in isolated scratch"
else
  fail "mise lock regeneration failed (rc=$RC: $(tail2 "$OUT"))"
fi

run python3 -I "$REPO/tools/lockcmp.py" --strict "$REPO/tools/mise.lock" "$REGEN_DIR/mise.lock"
if [[ "$RC" -eq 0 ]]; then
  pass "lockcmp.py --strict confirms regenerated lock matches committed tools/mise.lock"
else
  fail "regenerated lock diverged from committed tools/mise.lock (rc=$RC: $(tail2 "$OUT"))"
fi

# Tampered checksum must raise ChecksumMismatchError (fatal, never retried unlocked).
TAMPER_DIR=$SCRATCH/work/tamper
TAMPER_MISE=$SCRATCH/work/tamper-mise
mkdir -p -m 0700 "$TAMPER_DIR" "$TAMPER_MISE"
cp "$REPO/tools/mise.toml" "$TAMPER_DIR/mise.toml"
sed 's/sha256:[0-9a-f]\{64\}/sha256:0000000000000000000000000000000000000000000000000000000000000000/' \
  "$REPO/tools/mise.lock" >"$TAMPER_DIR/mise.lock"
chmod 0600 "$TAMPER_DIR/mise.toml" "$TAMPER_DIR/mise.lock"
run env -i PATH="$SCRATCH_PATH" HOME="$SCRATCH_HOME" \
  python3 -B - "$REPO" "$TAMPER_DIR" "$TAMPER_MISE" "$SCRATCH_SANDBOX" <<'PY'
import os, sys
from pathlib import Path
repo, tools_dir, mise_root, sandbox_home = map(Path, sys.argv[1:5])
sys.path.insert(0, str(repo))
from tools import host_tools as ht
runner = ht.HostToolsRunner(tools_dir=tools_dir, mise_root=mise_root, sandbox_home=sandbox_home, base_env=dict(os.environ))
try:
    runner.ensure_installed()
except ht.ChecksumMismatchError:
    print("CAUGHT_CHECKSUM_MISMATCH")
    sys.exit(0)
print("UNEXPECTED_SUCCESS")
sys.exit(1)
PY
if [[ "$RC" -eq 0 ]] && grep -q 'CAUGHT_CHECKSUM_MISMATCH' <<<"$OUT"; then
  pass "tampered lock checksum fails closed with ChecksumMismatchError"
else
  fail "tampered lock checksum did not fail with ChecksumMismatchError (rc=$RC: $(tail2 "$OUT"))"
fi

# Drifted/unlocked version in mise.toml must fail closed via MiseConfigError.
DRIFT_DIR=$SCRATCH/work/drift
mkdir -p -m 0700 "$DRIFT_DIR"
sed 's/"3.5.9"/"3.5.10"/' "$REPO/tools/mise.toml" >"$DRIFT_DIR/mise.toml"
cp "$REPO/tools/mise.lock" "$DRIFT_DIR/mise.lock"
chmod 0600 "$DRIFT_DIR/mise.toml" "$DRIFT_DIR/mise.lock"
run env -i PATH="$SCRATCH_PATH" HOME="$SCRATCH_HOME" \
  python3 -B - "$REPO" "$DRIFT_DIR" "$SCRATCH_MISE" "$SCRATCH_SANDBOX" <<'PY'
import os, sys
from pathlib import Path
repo, tools_dir, mise_root, sandbox_home = map(Path, sys.argv[1:5])
sys.path.insert(0, str(repo))
from tools import host_tools as ht
runner = ht.HostToolsRunner(tools_dir=tools_dir, mise_root=mise_root, sandbox_home=sandbox_home, base_env=dict(os.environ))
try:
    runner.ensure_installed()
except ht.MiseConfigError:
    print("CAUGHT_DRIFT")
    sys.exit(0)
sys.exit(1)
PY
if [[ "$RC" -eq 0 ]] && grep -q 'CAUGHT_DRIFT' <<<"$OUT"; then
  pass "drifted tool version in mise.toml fails closed with MiseConfigError"
else
  fail "drifted tool version not rejected (rc=$RC: $(tail2 "$OUT"))"
fi

# -------------------------------------------------------------------------------------------------
section "3. CA name constraints (Variant E and Variant L) in OpenSSL and NSS"
run env -i \
  PATH="$SCRATCH_PATH" \
  HOME="$SCRATCH_HOME" \
  XDG_DATA_HOME="$SCRATCH_HOME/.local/share" \
  XDG_CONFIG_HOME="$SCRATCH_HOME/.config" \
  XDG_CACHE_HOME="$SCRATCH_HOME/.cache" \
  XDG_STATE_HOME="$SCRATCH_HOME/.local/state" \
  python3 -B - "$REPO" "$SCRATCH_MISE" "$SCRATCH_SANDBOX" "$SCRATCH/certs" <<'PY'
import os, stat, sys
from pathlib import Path

repo, mise_root, sandbox_home, cert_dir = map(Path, sys.argv[1:5])
sys.path.insert(0, str(repo))
from tools import host_tools as ht

os.umask(0o077)
runner = ht.HostToolsRunner(
    tools_dir=repo / "tools",
    mise_root=mise_root,
    sandbox_home=sandbox_home,
    base_env=dict(os.environ),
)

def must_ssl(*args):
    res = runner.exec_tool("openssl", list(args))
    assert res.returncode == 0, f"openssl {args}: {res.stderr.decode(errors='replace')}"
    return res

def verify_ssl(ca_pem: Path, leaf_pem: Path) -> bool:
    res = runner.exec_tool("openssl", ["verify", "-CAfile", str(ca_pem), str(leaf_pem)])
    return res.returncode == 0

def verify_nss(db_dir: Path, leaf_pem: Path, leaf_nick: str) -> bool:
    add = runner.exec_tool("certutil", ["-A", "-d", f"sql:{db_dir}", "-t", ",,", "-n", leaf_nick, "-i", str(leaf_pem)])
    assert add.returncode == 0, add.stderr
    res = runner.exec_tool("certutil", ["-V", "-u", "V", "-d", f"sql:{db_dir}", "-n", leaf_nick])
    return res.returncode == 0 and b"certificate is valid" in res.stdout

def make_ca(prefix: str, nc_line: str) -> tuple[Path, Path]:
    key = cert_dir / f"{prefix}-ca.key"
    pem = cert_dir / f"{prefix}-ca.pem"
    cnf = cert_dir / f"{prefix}-ca.cnf"
    cnf.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ca\n"
        "prompt = no\n"
        "[dn]\n"
        f"CN = oc-sandbox-test-{prefix}\n"
        "[v3_ca]\n"
        "basicConstraints = critical,CA:TRUE,pathlen:0\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        f"nameConstraints = {nc_line}\n",
        encoding="ascii",
    )
    must_ssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key))
    assert (stat.S_IMODE(os.lstat(key).st_mode) & 0o077) == 0
    must_ssl("req", "-new", "-x509", "-sha256", "-days", "30", "-key", str(key), "-config", str(cnf), "-out", str(pem))
    return key, pem

def issue_leaf(ca_key: Path, ca_pem: Path, serial: Path, name: str, san: str) -> Path:
    key = cert_dir / f"{name}.key"
    csr = cert_dir / f"{name}.csr"
    crt = cert_dir / f"{name}.pem"
    ext = cert_dir / f"{name}.ext"
    ext.write_text(
        "basicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        f"subjectAltName = {san}\n",
        encoding="ascii",
    )
    must_ssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key))
    must_ssl("req", "-new", "-key", str(key), "-subj", f"/CN={name}", "-out", str(csr))
    must_ssl(
        "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
        "-CAcreateserial", "-CAserial", str(serial), "-days", "30", "-sha256",
        "-extfile", str(ext), "-out", str(crt),
    )
    return crt

# Variant E (recommended): DNS .oc-sandbox.internal + bare oc-sandbox.internal; all IPv4/IPv6 excluded.
e_key, e_pem = make_ca(
    "varE",
    "critical,permitted;DNS:.oc-sandbox.internal,permitted;DNS:oc-sandbox.internal,"
    "excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0",
)
e_ser = cert_dir / "varE.srl"
e_sub = issue_leaf(e_key, e_pem, e_ser, "e-sub", "DNS:app.oc-sandbox.internal")
e_bare = issue_leaf(e_key, e_pem, e_ser, "e-bare", "DNS:oc-sandbox.internal")
e_ex = issue_leaf(e_key, e_pem, e_ser, "e-example", "DNS:example.com")
e_ip = issue_leaf(e_key, e_pem, e_ser, "e-ip", "IP:192.0.2.7")
e_lo = issue_leaf(e_key, e_pem, e_ser, "e-loop", "IP:127.0.0.1")

assert verify_ssl(e_pem, e_sub), "E sub OpenSSL failed"
assert verify_ssl(e_pem, e_bare), "E bare OpenSSL failed"
assert not verify_ssl(e_pem, e_ex), "E example.com OpenSSL unexpectedly passed"
assert not verify_ssl(e_pem, e_ip), "E 192.0.2.7 OpenSSL unexpectedly passed"
assert not verify_ssl(e_pem, e_lo), "E 127.0.0.1 OpenSSL unexpectedly passed"

db_e = cert_dir / "nss-e"
db_e.mkdir(mode=0o700)
assert runner.exec_tool("certutil", ["-N", "-d", f"sql:{db_e}", "--empty-password"]).returncode == 0
assert runner.exec_tool("certutil", ["-A", "-d", f"sql:{db_e}", "-t", "C,,", "-n", "varE-CA", "-i", str(e_pem)]).returncode == 0
assert verify_nss(db_e, e_sub, "app.oc-sandbox.internal"), "E sub NSS failed"
assert verify_nss(db_e, e_bare, "oc-sandbox.internal"), "E bare NSS failed"
assert not verify_nss(db_e, e_ex, "example.com"), "E example.com NSS unexpectedly passed"
assert not verify_nss(db_e, e_ip, "192.0.2.7"), "E 192.0.2.7 NSS unexpectedly passed"
assert not verify_nss(db_e, e_lo, "127.0.0.1"), "E 127.0.0.1 NSS unexpectedly passed"
print("VAR_E_OK")

# Variant L / prd_e1 C: DNS + loopback IPs only.
l_key, l_pem = make_ca(
    "varL",
    "critical,permitted;DNS:.oc-sandbox.internal,permitted;DNS:oc-sandbox.internal,"
    "permitted;IP:127.0.0.0/255.0.0.0,permitted;IP:0:0:0:0:0:0:0:1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
)
l_ser = cert_dir / "varL.srl"
l_sub = issue_leaf(l_key, l_pem, l_ser, "l-sub", "DNS:app.oc-sandbox.internal,IP:127.0.1.1")
l_ex = issue_leaf(l_key, l_pem, l_ser, "l-example", "DNS:example.com")
l_ip = issue_leaf(l_key, l_pem, l_ser, "l-ip", "IP:192.0.2.7")

assert verify_ssl(l_pem, l_sub), "L sub+loopback OpenSSL failed"
assert not verify_ssl(l_pem, l_ex), "L example.com OpenSSL unexpectedly passed"
assert not verify_ssl(l_pem, l_ip), "L 192.0.2.7 OpenSSL unexpectedly passed"

db_l = cert_dir / "nss-l"
db_l.mkdir(mode=0o700)
assert runner.exec_tool("certutil", ["-N", "-d", f"sql:{db_l}", "--empty-password"]).returncode == 0
assert runner.exec_tool("certutil", ["-A", "-d", f"sql:{db_l}", "-t", "C,,", "-n", "varL-CA", "-i", str(l_pem)]).returncode == 0
assert verify_nss(db_l, l_sub, "app.oc-sandbox.internal"), "L sub NSS failed"
assert not verify_nss(db_l, l_ex, "example.com"), "L example.com NSS unexpectedly passed"
assert not verify_nss(db_l, l_ip, "192.0.2.7"), "L 192.0.2.7 NSS unexpectedly passed"
print("VAR_L_OK")
PY
if [[ "$RC" -eq 0 ]] && grep -q 'VAR_E_OK' <<<"$OUT" && grep -q 'VAR_L_OK' <<<"$OUT"; then
  pass "Variant E and Variant L CAs enforce DNS + IP name constraints (rejecting 192.0.2.7 and example.com) in OpenSSL and NSS"
else
  fail "CA name-constraint verification failed (rc=$RC: $(tail2 "$OUT"))"
fi

# -------------------------------------------------------------------------------------------------
section "4. End-to-end tools/nss_trust.py round-trip on real scratch SQL NSS DBs"
run env -i \
  PATH="$SCRATCH_PATH" \
  HOME="$SCRATCH_HOME" \
  XDG_DATA_HOME="$SCRATCH_HOME/.local/share" \
  XDG_CONFIG_HOME="$SCRATCH_HOME/.config" \
  XDG_CACHE_HOME="$SCRATCH_HOME/.cache" \
  XDG_STATE_HOME="$SCRATCH_HOME/.local/state" \
  python3 -B - "$REPO" "$SCRATCH_MISE" "$SCRATCH_SANDBOX" "$SCRATCH_HOME" "$SCRATCH_CA_STATE" "$SCRATCH/certs" <<'PY'
import hashlib, json, os, stat, sys
from pathlib import Path

repo, mise_root, sandbox_home, home_dir, ca_state, cert_dir = map(Path, sys.argv[1:7])
sys.path.insert(0, str(repo))
from tools import host_tools as ht
from tools import nss_trust as nt

xdg_data = home_dir / ".local" / "share"
runner = ht.HostToolsRunner(
    tools_dir=repo / "tools",
    mise_root=mise_root,
    sandbox_home=sandbox_home,
    base_env=dict(os.environ),
)

# Create 4 allowlisted SQL NSS DBs + 1 non-allowlisted Zoom DB + 1 collision DB.
db_pki = home_dir / ".pki/nssdb"
db_xdg = xdg_data / "pki/nssdb"
db_chrome = home_dir / ".var/app/com.google.Chrome/data/pki/nssdb"
db_ff = home_dir / ".var/app/org.mozilla.firefox/config/mozilla/firefox/test.default-release"
db_edge = home_dir / ".var/app/com.microsoft.Edge/data/pki/nssdb"
db_zoom = home_dir / ".var/app/us.zoom.Zoom/data/pki/nssdb"

for db in (db_pki, db_xdg, db_chrome, db_ff, db_edge, db_zoom):
    db.mkdir(parents=True, mode=0o700, exist_ok=True)
    res = runner.exec_tool("certutil", ["-N", "-d", f"sql:{db}", "--empty-password"])
    assert res.returncode == 0, f"certutil -N {db}: {res.stderr}"

# Snapshot pkcs11.txt before install_ca so we verify libnss3 never rewrites it to /proc/...
pkcs11_before = {db: (db / "pkcs11.txt").read_bytes() for db in (db_pki, db_xdg, db_chrome, db_ff, db_edge)}

# Discovery must include the 5 allowlisted DBs and exclude us.zoom.Zoom.
found = nt.discover_nss_dbs(home_dir, sandbox_home, xdg_data_home=xdg_data, base_env=dict(os.environ))
found_paths = {p for p, _ in found}
for db in (db_pki, db_xdg, db_chrome, db_ff, db_edge):
    assert db.resolve() in found_paths, f"missing {db}"
assert db_zoom.resolve() not in found_paths, "Zoom DB must never be discovered"
print("DISCOVER_OK")

ca_e = cert_dir / "varE-ca.pem"
ca_l = cert_dir / "varL-ca.pem"
leaf_e = cert_dir / "e-sub.pem"

want_fp = nt.fp_of_pem_bytes(runner, ca_e.read_bytes())
nick = f"oc-sandbox-CA-{want_fp[:12]}"

# Pre-seed db_edge with a foreign cert (varL CA) under our target nickname -> must trigger collision.
assert runner.exec_tool("certutil", ["-A", "-d", f"sql:{db_edge}", "-t", "C,,", "-n", nick, "-i", str(ca_l)]).returncode == 0

# Install CA into discovered DBs + explicit Zoom DB (must fail_target).
targets = [db_pki, db_xdg, db_chrome, db_ff, db_edge, db_zoom]
results = nt.install_ca(runner, ca_e, ca_state, targets, home=home_dir, xdg_data_home=xdg_data)
by_db = {r.db: r.outcome for r in results}
for db in (db_pki, db_xdg, db_chrome, db_ff):
    assert by_db[str(db.resolve())] == "installed", (db, by_db)
assert by_db[str(db_edge.resolve())] == "collision", by_db
assert by_db[str(db_zoom)] == "failed_target", by_db
print("INSTALL_OK")

# Verify pkcs11.txt was NOT rewritten to /proc/... in any target DB.
for db, orig in pkcs11_before.items():
    cur = (db / "pkcs11.txt").read_bytes()
    assert b"/proc/" not in cur, f"/proc/ leaked into {db}/pkcs11.txt"
    assert cur == orig, f"pkcs11.txt unexpectedly changed in {db}"
print("PKCS11_INTACT_OK")

# Verify real certutil -V validates our leaf against each installed DB.
for db in (db_pki, db_xdg, db_chrome, db_ff):
    add_l = runner.exec_tool("certutil", ["-A", "-d", f"sql:{db}", "-t", ",,", "-n", "test-leaf", "-i", str(leaf_e)])
    assert add_l.returncode == 0, add_l.stderr
    v = runner.exec_tool("certutil", ["-V", "-u", "V", "-d", f"sql:{db}", "-n", "test-leaf"])
    assert v.returncode == 0 and b"certificate is valid" in v.stdout, f"verify failed in {db}: {v.stdout} {v.stderr}"
print("CERTUTIL_V_OK")

# Check trust-record.json mode (0600) and contents.
rec_path = ca_state / nt.RECORD_FILENAME
assert (stat.S_IMODE(os.lstat(rec_path).st_mode) & 0o077) == 0
rec_data = json.loads(rec_path.read_text(encoding="utf-8"))
assert len(rec_data["entries"]) == 4
assert all(e["state"] == "installed" and e["fingerprint"] == want_fp for e in rec_data["entries"])

# Idempotent re-install reports already_present and keeps 4 records.
r2 = nt.install_ca(runner, ca_e, ca_state, [db_pki], home=home_dir, xdg_data_home=xdg_data)
assert [r.outcome for r in r2] == ["already_present"], r2
assert len(json.loads(rec_path.read_text(encoding="utf-8"))["entries"]) == 4
print("IDEMPOTENT_OK")

# Swap foreign CA into db_chrome under our nickname -> uninstall_all must leave it untouched.
assert runner.exec_tool("certutil", ["-D", "-d", f"sql:{db_chrome}", "-n", nick]).returncode == 0
assert runner.exec_tool("certutil", ["-A", "-d", f"sql:{db_chrome}", "-t", "C,,", "-n", nick, "-i", str(ca_l)]).returncode == 0

un = nt.uninstall_all(runner, ca_state, home=home_dir, xdg_data_home=xdg_data)
un_by_db = {r.db: r.outcome for r in un}
for db in (db_pki, db_xdg, db_ff):
    assert un_by_db[str(db.resolve())] == "removed", un_by_db
    v = runner.exec_tool("certutil", ["-V", "-u", "V", "-d", f"sql:{db}", "-n", "test-leaf"])
    assert v.returncode != 0, f"leaf still verifies after uninstall in {db}"
assert un_by_db[str(db_chrome.resolve())] == "left_untouched", un_by_db
# Verify swapped cert in db_chrome and colliding cert in db_edge are still present.
fp_l = nt.fp_of_pem_bytes(runner, ca_l.read_bytes())
assert nt.nick_fps(runner, f"sql:{db_chrome}", nick) == [fp_l]
assert nt.nick_fps(runner, f"sql:{db_edge}", nick) == [fp_l]
assert json.loads(rec_path.read_text(encoding="utf-8"))["entries"] == []
print("UNINSTALL_OK")
PY
if [[ "$RC" -eq 0 ]]; then
  for marker in DISCOVER_OK INSTALL_OK PKCS11_INTACT_OK CERTUTIL_V_OK IDEMPOTENT_OK UNINSTALL_OK; do
    if grep -q "$marker" <<<"$OUT"; then
      pass "nss_trust live SQL DB check: $marker"
    else
      fail "nss_trust live SQL DB missing marker: $marker"
    fi
  done
else
  for marker in DISCOVER_OK INSTALL_OK PKCS11_INTACT_OK CERTUTIL_V_OK IDEMPOTENT_OK UNINSTALL_OK; do
    fail "nss_trust live SQL DB failed before $marker (rc=$RC: $(tail2 "$OUT"))"
  done
fi

# -------------------------------------------------------------------------------------------------
section "5. Real host state fingerprint and git-exclude integrity"
AFTER=$(fingerprint)
if [[ "$BEFORE" = "$AFTER" ]]; then
  pass "real host mise and NSS locations unchanged (sha256=$AFTER)"
else
  fail "real host mise or NSS state changed! before=$BEFORE after=$AFTER"
fi

GIT_EXCLUDE_AFTER=$(sha256sum "$GITCOMMON/info/exclude" 2>/dev/null | cut -d' ' -f1 || echo "absent")
if [[ "$GIT_EXCLUDE_BEFORE" = "$GIT_EXCLUDE_AFTER" ]]; then
  pass ".git/info/exclude untouched"
else
  fail ".git/info/exclude was modified"
fi

# -------------------------------------------------------------------------------------------------
printf '\nChecks: %d / %d expected, %d failed, %d unexpected setup failures\n' \
  "$CHECKS" "$EXPECTED_CHECKS" "$FAILS" "$UNEXPECTED"
if [[ "$FAILS" -eq 0 ]] && [[ "$UNEXPECTED" -eq 0 ]] && [[ "$CHECKS" -eq "$EXPECTED_CHECKS" ]]; then
  echo "ALL CHECKS PASSED"
  exit 0
fi
exit 1
