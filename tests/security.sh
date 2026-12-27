#!/usr/bin/env bash
# Adversarial regression tests for the host-side parts of oc-sandbox.
#   tests/security.sh            all tests (the container test needs podman and the oc-agent image)
#   OC_TEST_NO_PODMAN=1 tests/security.sh   skip the container test
# Runs entirely in a temporary directory; never touches ~/opencode-sandbox or the real bridge.
set -uo pipefail
REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
SCRIPT=$REPO/oc-sandbox BRIDGE=$REPO/oc-bridge.py
# A test-owned Python/Git image can supply the sandbox-tree fixture without
# installing or replacing the user's production oc-agent tag.
TEST_AGENT_IMG=${OC_TEST_AGENT_IMAGE:-oc-agent}
[[ $TEST_AGENT_IMG == oc-agent || $TEST_AGENT_IMG =~ ^(sha256:)?[0-9a-f]{64}$ ]] \
  || { echo "OC_TEST_AGENT_IMAGE must be a complete image ID" >&2; exit 2; }
T=$(mktemp -d "${TMPDIR:-/tmp}/oc-sec.XXXXXX") || exit 2
MANAGED_REPO=
trap 'jobs -p | xargs -r kill 2>/dev/null; rm -rf "$T"; [[ -z ${MANAGED_REPO:-} ]] || rm -rf -- "$MANAGED_REPO"' EXIT
pass=0 fail=0
ok()   { pass=$((pass + 1)); printf '  ok    %s\n' "$*"; }
bad()  { fail=$((fail + 1)); printf '  FAIL  %s\n' "$*"; }
check() {  # description, command... ; a leading '!' negates
  local d=$1 neg=0; shift
  local first_test_arg=$1
  [[ $first_test_arg == '!' ]] && { neg=1; shift; }
  if "$@"; then r=0; else r=1; fi
  if (( r == neg )); then ok "$d"; else bad "$d"; fi
}
fn()   { local requested_function=$1; sed -n "/^$requested_function() {/,/^}/p" "$SCRIPT"; }  # extract one function
# The launcher looks for provider state in the passwd home as well, which a scratch HOME does not change.
# Runs that reach that lookup use a copy that looks in HOME alone. DISPATCH also replaces the host dispatcher.
launcher_copy() {  # FILE [DISPATCH]
  local lookup='account_home = pwd.getpwuid(os.geteuid()).pw_dir'
  [[ $(grep -cF "$lookup" "$SCRIPT") == 1 ]] || { echo "the launcher finds the account home in another way now" >&2; exit 2; }
  sed -e "s|${lookup//./\\.}|account_home = sys.argv[1]|" \
    ${2:+-e "s|^readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec\$|readonly HOST_DISPATCH=$2|"} "$SCRIPT" > "$1"
  chmod +x "$1"
}
pyvar() { local name=$1; sed -n "/^$name='/,/'$/p" "$SCRIPT"; }  # extract one embedded Python block
pg_layout_functions() {
  printf 'host_python() { /usr/bin/python3 -IB "$@"; }\n'
  grep '^RESERVED_NAMES=' "$SCRIPT"
  fn valid_instance
  pyvar PG_IMAGE_LAYOUT_PY
  pyvar PG_VOL_LABELS_PY
  pyvar PG_VOL_SELINUX_PY
  pyvar PG_VOL_INSPECT_PY
  fn resolve_pg_image_layout
  fn inspect_pg_volume_state
  fn print_pg_version_mismatch
  fn verify_pg_volume_compat
  fn preflight_postgres_compat
}
host_input_functions() {
  fn in_sb
  fn trusted_path
  fn host_input
  fn inspect_pg_init
  printf 'SB=%q\nH=()\n' "$T/pg-sandbox"
}
pg_secret_functions() {
  fn secret_name_inventory
  fn secret_ownership
  fn pg_secret_replace_flag
  fn preflight_pg_secrets
  fn create_pg_secret
}
SECRET=TOP-SECRET-HOST-DATA

# ================================================================================================
echo "protected ordinary shell entry"
ordinary_entry="$REPO/tools/ordinary-entry/oc-sandbox"
if [[ -f $ordinary_entry && ! -L $ordinary_entry && $(/usr/bin/stat -c %a -- "$ordinary_entry") == 755 ]] \
        && /usr/bin/cmp -s -- "$ordinary_entry" - <<'EXPECTED_ENTRY'
#!/usr/bin/bash -p
set -euo pipefail
exec -c -- /usr/libexec/oc-sandbox/ordinary-client "$@" </dev/null >/dev/null 2>&1
EXPECTED_ENTRY
then
    ok "ordinary entry has the exact executable envelope"
else
    bad "ordinary entry has the exact executable envelope"
fi

desktop_entry="$REPO/tools/desktop-entry/oc-sandbox"
if [[ -f $desktop_entry && ! -L $desktop_entry && $(/usr/bin/stat -c %a -- "$desktop_entry") == 755 ]] \
        && /usr/bin/cmp -s -- "$desktop_entry" - <<'EXPECTED_DESKTOP_ENTRY'
#!/usr/bin/bash -p
set -euo pipefail
exec -c -- /usr/bin/python3 -I -B -S /usr/libexec/oc-sandbox/desktop/ordinary_desktop_entry.py "$@"
EXPECTED_DESKTOP_ENTRY
then
    ok "desktop entry has the exact executable envelope"
else
    bad "desktop entry has the exact executable envelope"
fi

desktop_helper="$REPO/oc_providers/ordinary_desktop_entry.py"
desktop_scratch_helper="$T/desktop-entry-helper.py"
cp -- "$desktop_helper" "$desktop_scratch_helper"
chmod 0444 "$desktop_scratch_helper"
desktop_stub_home="$T/desktop-entry-home"
mkdir -p "$desktop_stub_home"
desktop_hook="$T/desktop-entry-hook"
desktop_hook_marker="$T/desktop-entry-hook-ran"
printf '/usr/bin/touch -- %q\n' "$desktop_hook_marker" > "$desktop_hook"
desktop_out="$T/desktop-entry-out"
desktop_err="$T/desktop-entry-err"
desktop_rc=0
env -i HOME="$desktop_stub_home" PWD="$desktop_stub_home" PATH="$desktop_stub_home" \
    BASH_ENV="$desktop_hook" ENV="$desktop_hook" PYTHONSTARTUP="$desktop_hook" \
    PYTHONPATH="$desktop_stub_home" \
    /usr/bin/python3 -I -B -S "$desktop_scratch_helper" --unexpected \
    </dev/null >"$desktop_out" 2>"$desktop_err" || desktop_rc=$?
if [[ $desktop_rc -eq 64 && ! -e $desktop_hook_marker && ! -s $desktop_out && ! -s $desktop_err ]]; then
    ok "desktop entry helper rejects nonempty argv silently under isolated -I -B -S"
else
    bad "desktop entry helper rejects nonempty argv silently under isolated -I -B -S (rc=$desktop_rc)"
fi

desktop_decoys="$T/desktop-entry-decoys"
mkdir -p "$desktop_decoys"
for decoy_name in python3 oc-sandbox distrobox-host-exec podman; do
    printf '#!/usr/bin/bash\n/usr/bin/touch -- %q\n' "$desktop_hook_marker" > "$desktop_decoys/$decoy_name"
    chmod 0755 "$desktop_decoys/$decoy_name"
done
desktop_wrapper="$T/desktop-entry-wrapper"
/usr/bin/python3 -I -B - "$desktop_entry" "$desktop_wrapper" "$desktop_scratch_helper" <<'PYCODE'
import os, shlex, sys
from pathlib import Path
src, dst, helper = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
installed = "/usr/libexec/oc-sandbox/desktop/ordinary_desktop_entry.py"
text = src.read_text(encoding="ascii")
assert text.count(installed) == 1
dst.write_text(text.replace(installed, shlex.quote(helper), 1), encoding="ascii")
os.chmod(dst, 0o755)
PYCODE
desktop_wrap_out="$T/desktop-entry-wrap-out"
desktop_wrap_err="$T/desktop-entry-wrap-err"
desktop_wrap_rc=0
env -i HOME="$desktop_stub_home" PWD="$desktop_stub_home" PATH="$desktop_decoys" \
    BASH_ENV="$desktop_hook" ENV="$desktop_hook" PYTHONSTARTUP="$desktop_hook" \
    PYTHONPATH="$desktop_stub_home" \
    "$desktop_wrapper" --unexpected \
    </dev/null >"$desktop_wrap_out" 2>"$desktop_wrap_err" || desktop_wrap_rc=$?
if [[ $desktop_wrap_rc -eq 64 && ! -e $desktop_hook_marker && ! -s $desktop_wrap_out && ! -s $desktop_wrap_err ]]; then
    ok "desktop entry disposable wrapper fixture exits silent 64 and ignores PATH decoys and startup hooks"
else
    bad "desktop entry disposable wrapper fixture exits silent 64 and ignores PATH decoys and startup hooks (rc=$desktop_wrap_rc)"
fi

if [[ ${OC_TEST_NO_PODMAN:-} == 1 ]]; then
    echo "  skip  (ordinary entry namespace fixture unqualified in stub mode)"
else
    cat > "$T/ordinary-entry-probe.py" <<'PYCODE'
import errno
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import stat
import subprocess
import sys

LIBEXEC = Path("/usr/libexec")
CLIENT = LIBEXEC / "oc-sandbox/ordinary-client"
NAMESPACES = ("user", "mnt", "pid")
BASH = "/usr/bin/bash"
MOUNT = "/usr/bin/mount"
UMOUNT = "/usr/bin/umount"
PYTHON = "/usr/bin/python3"

STUB = """#!/usr/bin/python3 -I
import json
import os
from pathlib import Path
import sys

def identity(value):
    return value.st_dev, value.st_ino

assert Path("/proc/self/environ").read_bytes() == b""
null = identity(os.stat("/dev/null"))
assert all(identity(os.fstat(fd)) == null for fd in (0, 1, 2))
assert os.read(0, 32) == b""
for fd in (1, 2):
    assert os.write(fd, b"fixture output") == len(b"fixture output")
with Path({sentinel!r}).open("x", encoding="ascii") as receipt:
    json.dump([os.getpid(), os.getcwd(), [os.fsencode(arg).hex() for arg in sys.argv[1:]]], receipt)
raise SystemExit(41 if sys.argv[1:] == ["--invalid"] else 0)
"""


def identity(file):
    state = file.lstat()
    return state.st_dev, state.st_ino, state.st_mode


def outside_view():
    directory = identity(LIBEXEC)
    assert stat.S_ISDIR(directory[2])
    try:
        client = identity(CLIENT)
    except FileNotFoundError:
        client = None
    return directory, client


def namespaces():
    return tuple(os.readlink(f"/proc/self/ns/{name}") for name in NAMESPACES)


def mount_rows():
    for row in Path("/proc/self/mountinfo").read_bytes().splitlines():
        head, _ = row.split(b" - ", 1)
        yield head.split()


def require_private_mounts():
    for row in mount_rows():
        assert all(not field.startswith((b"shared:", b"master:", b"propagate_from:")) for field in row[6:])


def require_readonly_view(source):
    assert identity(source) == identity(LIBEXEC)
    assert any(row[4] == os.fsencode(LIBEXEC) and b"ro" in row[5].split(b",") for row in mount_rows())
    try:
        with (LIBEXEC / "ordinary-entry-canary").open("xb"):
            pass
    except OSError as error:
        assert error.errno == errno.EROFS
    else:
        (LIBEXEC / "ordinary-entry-canary").unlink()
        raise AssertionError("ordinary entry fixture view is writable")


def hostile_environment(case):
    marker = case / "hook-ran"
    touch = f"/usr/bin/touch -- {shlex.quote(str(marker))}"
    hook = case / "hook"
    hook.write_text(touch + "\n", encoding="ascii")
    decoys = case / "decoys"
    decoys.mkdir()
    for name in ("oc-sandbox", "ordinary-client", "podman", "systemctl"):
        decoy = decoys / name
        decoy.write_text(f"#!/usr/bin/bash\n{touch}\n", encoding="ascii")
        decoy.chmod(0o755)
    function = "() { " + touch + "; }"
    for command, variables in (
        ([BASH, "-c", ":"], {"BASH_ENV": str(hook)}),
        ([BASH, "-c", "exec"], {"BASH_FUNC_exec%%": function}),
        ([str(decoys / "ordinary-client")], {}),
    ):
        subprocess.run(command, env=variables, check=True, timeout=2)
        assert marker.is_file()
        marker.unlink()
    return marker, {
        "BASH_ENV": str(hook), "ENV": str(hook), "BASH_FUNC_exec%%": function,
        "SHELLOPTS": "xtrace:noclobber:noexec:posix", "BASHOPTS": "extdebug:expand_aliases",
        "PS4": "$(" + touch + ") ", "POSIXLY_CORRECT": "1", "IFS": "x", "CDPATH": str(decoys),
        "HOME": str(case / "absent-home"), "XDG_CONFIG_HOME": str(case / "absent-xdg"),
        "PWD": str(decoys), "PATH": str(decoys),
    }


def close_stdio():
    for descriptor in (0, 1, 2):
        os.close(descriptor)


def check_exec(case, argv, *, status, sentinel, client_present, closed=False):
    marker, environment = hostile_environment(case)
    cwd = case / "cwd"
    cwd.mkdir()
    with subprocess.Popen(
        [str(case / "oc-sandbox"), *argv], cwd=cwd, env=environment,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        preexec_fn=close_stdio if closed else None,
    ) as child:
        try:
            stdout, stderr = child.communicate(b"fixture input", timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate(timeout=2)
            raise
        assert child.returncode == status and stdout == stderr == b""
        assert not marker.exists()
        if client_present:
            expected = [child.pid, str(cwd), [os.fsencode(arg).hex() for arg in argv]]
            assert json.loads(sentinel.read_bytes()) == expected
            sentinel.unlink()
        else:
            assert not sentinel.exists()


def run_inside(case, source, outside, client_present):
    assert os.getpid() == 1
    inside = namespaces()
    assert all(outer != inner for outer, inner in zip(outside, inside, strict=True))
    assert os.readlink("/proc/1/ns/pid") == inside[2]
    assert stat.S_ISDIR(identity(LIBEXEC)[2])
    subprocess.run([MOUNT, "--make-rprivate", "/"], check=True, timeout=2)
    require_private_mounts()
    subprocess.run([MOUNT, "--bind", str(source), str(LIBEXEC)], check=True, timeout=2)
    try:
        subprocess.run([MOUNT, "-o", "remount,bind,ro", str(LIBEXEC)], check=True, timeout=2)
        require_readonly_view(source)
        if client_present:
            assert identity(CLIENT) == identity(source / CLIENT.relative_to(LIBEXEC))
            cases = (
                ([], 0, False), (["--no-mini"], 0, False),
                (["--mini"], 0, True), (["--provider", "claude/work"], 0, False),
                (["-c", "-a", "--", "", "*", "two words", "x\ny"], 0, False),
                (["--invalid"], 41, False),
            )
        else:
            assert not os.path.lexists(CLIENT)
            cases = (([], 127, False),)
        for index, (argv, status, closed) in enumerate(cases):
            run = case / f"call-{index}"
            run.mkdir()
            shutil.copy2(case / "oc-sandbox", run / "oc-sandbox")
            # Each namespace exposes exactly one fixed client. Its baked sentinel is consumed between cases.
            check_exec(run, argv, status=status, sentinel=case / "client-receipt",
                       client_present=client_present, closed=closed)
    finally:
        subprocess.run([UMOUNT, str(LIBEXEC)], check=True, timeout=2)


def run_case(scratch, entry, *, client_present):
    case = scratch / ("present" if client_present else "absent")
    case.mkdir()
    source = case / "libexec"
    source.mkdir()
    shutil.copy2(entry, case / "oc-sandbox")
    if client_present:
        client = source / CLIENT.relative_to(LIBEXEC)
        client.parent.mkdir()
        client.write_text(STUB.format(sentinel=str(case / "client-receipt")), encoding="ascii")
        client.chmod(0o755)
    pinned_view = outside_view()
    owner = subprocess.Popen([
        "/usr/bin/unshare", "--user", "--map-root-user", "--mount", "--pid", "--fork",
        "--kill-child=SIGKILL", "--mount-proc", PYTHON, "-I", __file__,
        str(case), str(source), str(int(client_present)), *namespaces(),
    ], env={"PATH": "/usr/bin:/bin"})
    try:
        with os.fdopen(os.pidfd_open(owner.pid), "rb") as handle:
            exit_poll = select.poll()
            exit_poll.register(handle, select.POLLIN)
            status = owner.wait(timeout=20)
            ((descriptor, flags),) = exit_poll.poll(0)
            assert descriptor == handle.fileno() and flags in (select.POLLIN, select.POLLIN | select.POLLHUP)
        assert status == 0
    finally:
        if owner.poll() is None:
            owner.kill()
            owner.wait(timeout=3)
        assert outside_view() == pinned_view


if len(sys.argv) == 3:
    scratch = Path(sys.argv[1]) / "ordinary-entry"
    scratch.mkdir()
    entry = Path(sys.argv[2])
    run_case(scratch, entry, client_present=True)
    run_case(scratch, entry, client_present=False)
else:
    run_inside(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[4:], sys.argv[3] == "1")
PYCODE
    check "ordinary entry isolates native exec, argv, stdio and refusal" \
        /usr/bin/python3 -I "$T/ordinary-entry-probe.py" "$T" "$ordinary_entry"
fi

# ================================================================================================
echo "host Python invocation (source audit)"
# The launcher inherits the caller's directory and PATH, and an agent can influence both. Every host
# Python call must name the system interpreter by absolute path and pass isolated mode where it is
# invoked. Container entry points use the image's interpreter and must be isolated as well. Any other
# mention of an interpreter has to be a known inert form, so a new form fails until it is classified.
# The audit reads source text only. It cannot see a helper started through its own shebang line.
cat > "$T/host-python-audit.py" <<'PYCODE'
import re, sys

INTERPRETER = "/usr/bin/python3"
# Only -IB counts as isolated without writing bytecode into the checkout.
ISOLATED = r"-IB"
DISPATCH = '"$HOST_DISPATCH"'
BINDING = "readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec"
DISPATCH_PATH = "PATH=/usr/bin:/bin"
CLIENT_TIMEOUT = "/usr/bin/timeout --kill-after=1s 14s"
MENTION = re.compile(r"python[0-9.]*(?![\w-])")
NAME = re.compile(r"python[0-9.]*")
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=\S*")
FUNCTION = re.compile(r"^(\w+)\(\) \{")
WORD_BREAK = set(" \t;|&()<>='\"`,[]")
COMMAND_START = {"", "exec", "then", "else", "do", "if", "elif", "while", "!", "{", "&&", "||", "|"}


def logical_lines(text):
    start, parts = None, []
    for number, line in enumerate(text.split("\n"), 1):
        if start is None:
            start = number
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        parts.append(line)
        yield start, " ".join(parts)
        start, parts = None, []
    if parts:
        yield start, " ".join(parts)


def command_prefix(before):
    """Return (dispatched, problem) for the words in front of a host interpreter."""
    words = before.split()
    dispatched = bool(words) and words[-1] == DISPATCH
    if dispatched:
        words.pop()
        timeout = CLIENT_TIMEOUT.split()
        if words[-len(timeout):] == timeout:
            del words[-len(timeout):]
        if not words or words[-1] != DISPATCH_PATH:
            return True, "dispatcher runs without the fixed search path"
        words.pop()
    else:
        while words and ASSIGNMENT.fullmatch(words[-1]):
            words.pop()
        if words[-2:] == ["/usr/bin/env", "-i"]:
            del words[-2:]
    head = words[-1] if words else ""
    if head in COMMAND_START or head.endswith((";", "$(", "(")):
        return dispatched, None
    return dispatched, "host interpreter runs behind a command the audit does not recognise"


def audit(text):
    findings, counts = [], {"host": 0, "container": 0, "inert": 0}
    scope, scoped = "", []
    for number, line in logical_lines(text):
        opened = FUNCTION.match(line)
        if opened:
            scope = opened.group(1)
        if not line.lstrip().startswith("#"):
            scoped.append((scope, number, line))
        if line.startswith("}"):
            scope = ""

    def report(number, line, message):
        findings.append(f"{number}: {message}: {line.strip()[:120]}")

    # The dispatcher name is trusted only when its one definition is the installed path.
    defined, used = [], []
    for scope, number, line in scoped:
        if "HOST_DISPATCH" not in line:
            continue
        rest = line.replace(DISPATCH, "")
        if "HOST_DISPATCH" in rest:
            defined.append((scope, number, line))
        if DISPATCH in line:
            used.append((scope, number, line))
    bound = len(defined) == 1 and defined[0][0] == "" and defined[0][2].strip() == BINDING
    if (defined or used) and not bound:
        number, line = (defined[0][1:] if defined else used[0][1:])
        report(number, line, "dispatcher is not bound once, read-only, to its installed path")
    approved = re.compile(re.escape(DISPATCH_PATH) + r"\s+(?:" + re.escape(CLIENT_TIMEOUT) +
                          r"\s+)?" + re.escape(DISPATCH) + r"\s+" + re.escape(INTERPRETER) +
                          r"\s+" + ISOLATED + r"(\s|$)")
    for _, number, line in used:
        if len(approved.findall(line)) != line.count(DISPATCH):
            report(number, line, "dispatcher is used for something other than an isolated host Python call")

    for scope, number, line in scoped:
        for mention in MENTION.finditer(line):
            begin = mention.start()
            while begin > 0 and line[begin - 1] not in WORD_BREAK:
                begin -= 1
            word, before, after = line[begin:mention.end()], line[:begin], line[mention.end():]
            if not NAME.fullmatch(word.rsplit("/", 1)[-1]):
                continue  # a longer name that only contains the word, such as a function
            if after[:1] in (":", "@"):
                counts["inert"] += 1  # image reference
            elif word == "python3" and after.startswith(" >= "):
                counts["inert"] += 1  # version requirement in a message
            elif word == "python3" and re.search(r"\bapk add(\s+[\w.+-]+)*\s*$", before):
                counts["inert"] += 1  # package name
            elif before.endswith('ENTRYPOINT ["'):
                if word == "python3" and re.match(r'", "' + ISOLATED + '"', after):
                    counts["container"] += 1
                else:
                    report(number, line, "container entry point is not isolated")
            elif re.search(r"--entrypoint\s+$", before):
                if word == "python3" and re.match(r'\s+"\$\w+"\s+' + ISOLATED + r"(\s|$)", after):
                    counts["container"] += 1
                else:
                    report(number, line, "container entry point is not isolated")
            elif re.search(r"\w=\([^()]*$", before):
                report(number, line, "interpreter is held in an array instead of being invoked directly")
            elif word != INTERPRETER:
                report(number, line, "interpreter is not named by its system path")
            elif not re.match(r"\s+" + ISOLATED + r"(\s|$)", after):
                report(number, line, "host interpreter is not isolated where it is invoked")
            else:
                dispatched, problem = command_prefix(before)
                if problem:
                    report(number, line, problem)
                elif dispatched and not bound:
                    pass  # already reported with the binding
                else:
                    counts["host"] += 1
    return findings, counts


def main():
    if len(sys.argv) != 2:
        print("usage: host-python-audit FILE", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as source:
            text = source.read()
    except (OSError, UnicodeError) as error:
        print(f"audit could not read its input: {error}", file=sys.stderr)
        return 2
    findings, counts = audit(text)
    if findings:
        print("\n".join(findings))
        return 1
    if not counts["host"] and not counts["container"]:
        print("audit found no interpreter invocation and cannot vouch for this file", file=sys.stderr)
        return 2
    print(" ".join(f"{kind}={count}" for kind, count in counts.items()))
    return 0


sys.exit(main())
PYCODE
audit_rc() {  # FILE -> exit status of the audit: 0 clean, 1 findings, 2 the audit itself failed
  local rc=0
  /usr/bin/python3 -I "$T/host-python-audit.py" "$1" >"$T/audit.out" 2>&1 || rc=$?
  printf '%s' "$rc"
}
rc=$(audit_rc "$SCRIPT")
check "every launcher Python call is isolated and uses the system interpreter" test "$rc" = 0
[[ $rc == 0 ]] || sed 's/^/        /' "$T/audit.out"
check "the audit recognised host calls and container entry points in the launcher" \
  grep -Eq '^host=[1-9][0-9]* container=[1-9][0-9]* ' "$T/audit.out"
# Inert fixtures: each file is source text for the audit and is never executed.
audit_fixture() {  # name, expected status; the fixture text is on stdin
  local name=$1 expected=$2 rc
  cat > "$T/fixture-$name.sh"
  rc=$(audit_rc "$T/fixture-$name.sh")
  check "audit fixture $name gives status $expected" test "$rc" = "$expected"
  [[ $rc == "$expected" ]] || sed 's/^/        /' "$T/audit.out"
}
audit_fixture accepted-forms 0 <<'EOF'
readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec
/usr/bin/python3 -IB -c 'pass'
exec /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin /usr/bin/python3 -IB "$helper" "$@"
host_python() {
  if (( ${#H[@]} )); then
    PATH=/usr/bin:/bin "$HOST_DISPATCH" /usr/bin/python3 -IB "$@"
  else
    /usr/bin/python3 -IB "$@"
  fi
}
value=$(/usr/bin/python3 -IB -c 'pass')
safe_run --entrypoint python3 "$AGENT_IMG" \
  -IB -c "$PROGRAM"
ENTRYPOINT ["python3", "-IB", "/usr/local/bin/tool"]
RUN apk add --no-cache git python3 py3-pip
FROM docker.io/library/python:3.12-alpine
EOF
audit_fixture inline-missing-no-bytecode 1 <<'EOF'
/usr/bin/python3 -I -c 'pass'
EOF
audit_fixture script-missing-no-bytecode 1 <<'EOF'
/usr/bin/python3 -I "$helper"
EOF
audit_fixture inline-through-path 1 <<'EOF'
python3 -I -c 'pass'
EOF
audit_fixture inline-not-isolated 1 <<'EOF'
/usr/bin/python3 -c 'pass'
EOF
audit_fixture option-group-not-isolating 1 <<'EOF'
/usr/bin/python3 -cI 'pass'
EOF
audit_fixture option-group-unsupported 1 <<'EOF'
/usr/bin/python3 -BI "$helper"
EOF
audit_fixture direct-script-through-path 1 <<'EOF'
python3 "$helper" "$state"
EOF
audit_fixture direct-script-not-isolated 1 <<'EOF'
/usr/bin/python3 "$helper" "$state"
EOF
audit_fixture array-through-path 1 <<'EOF'
probe() {
  local command=(python3)
  "${command[@]}" -I - "$1"
}
EOF
audit_fixture array-system-interpreter 1 <<'EOF'
probe() {
  local command=(/usr/bin/python3)
  "${command[@]}" -I - "$1"
}
EOF
audit_fixture scalar-interpreter 1 <<'EOF'
interpreter=python3
"$interpreter" -I "$helper"
EOF
audit_fixture dispatcher-from-search-path 1 <<'EOF'
"${H[@]}" /usr/bin/python3 -I - "$1"
EOF
audit_fixture dispatcher-named-inline 1 <<'EOF'
distrobox-host-exec /usr/bin/python3 -I - "$1"
EOF
audit_fixture dispatcher-unbound 1 <<'EOF'
PATH=/usr/bin:/bin "$HOST_DISPATCH" /usr/bin/python3 -I "$@"
EOF
audit_fixture dispatcher-bound-elsewhere 1 <<'EOF'
readonly HOST_DISPATCH=/opt/tools/distrobox-host-exec
PATH=/usr/bin:/bin "$HOST_DISPATCH" /usr/bin/python3 -I "$@"
EOF
audit_fixture dispatcher-rebound 1 <<'EOF'
readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec
HOST_DISPATCH=$(command -v distrobox-host-exec)
PATH=/usr/bin:/bin "$HOST_DISPATCH" /usr/bin/python3 -I "$@"
EOF
audit_fixture dispatcher-open-search-path 1 <<'EOF'
readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec
"$HOST_DISPATCH" /usr/bin/python3 -I "$@"
EOF
audit_fixture dispatcher-other-command 1 <<'EOF'
readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec
PATH=/usr/bin:/bin "$HOST_DISPATCH" /usr/bin/python3 -I "$@"
PATH=/usr/bin:/bin "$HOST_DISPATCH" podman ps
EOF
audit_fixture container-not-isolated 1 <<'EOF'
safe_run --entrypoint python3 "$AGENT_IMG" -c "$PROGRAM"
EOF
audit_fixture no-interpreter 2 <<'EOF'
printf 'nothing to audit\n'
EOF
rc=$(audit_rc "$T/fixture-missing.sh")
check "audit fails when it cannot read its input" test "$rc" = 2

# Host Python has one route to the host: host_python. In a distrobox it must run the dispatcher named
# by HOST_DISPATCH with a fixed search path, because the real dispatcher finds its transport through
# PATH. Nothing may come from the caller's PATH. The PATH stand-ins record that they ran; the stand-in
# dispatcher records the search path and arguments it was given and then runs the arguments.
mkdir "$T/probe-path"
for tool in python3 distrobox-host-exec host-spawn; do
  printf '#!/usr/bin/bash\nprintf "%s\\n" >>"$OC_TEST_CANARY"\nexit 1\n' "$tool" > "$T/probe-path/$tool"
  chmod +x "$T/probe-path/$tool"
done
printf '#!/usr/bin/bash\nprintf "%%s|%%s\\n" "$PATH" "$*" >>"$OC_TEST_DISPATCHED"\nexec "$@"\n' > "$T/probe-dispatch"
chmod +x "$T/probe-dispatch"
{
  printf 'set -u\nH=()\nif [[ $1 == distrobox ]]; then H=(distrobox-host-exec); fi\nHOST_DISPATCH=%q\n' "$T/probe-dispatch"
  printf 'STATE=%q BUILD=%q POLDIR=%q BRIDGE_STAGE=%q BIN=%q UNITS=%q INSTALL_DIR=%q\n' \
    "$T/probe-state" "$T/probe-state" "$T/probe-state" "$T/probe-state" "$T/probe-state" "$T/probe-state" "$T/probe-state"
  fn host_python
  fn validate_host_state
  # shellcheck disable=SC2016  # expanded by the generated script
  printf 'case $2 in\n  probe) host_python -c "import sys; sys.exit(sys.version_info < (3, 11))" ;;\n'
  # shellcheck disable=SC2016
  printf '  state) validate_host_state host "$3" >/dev/null ;;\nesac\n'
} > "$T/probe.sh"
mkdir -m 700 "$T/probe-state"
host_python_rc() {  # local|distrobox probe|state -> exit status under a hostile PATH
  local rc=0
  rm -f "$T/probe-canary" "$T/probe-dispatched"
  PATH="$T/probe-path:$PATH" OC_TEST_CANARY="$T/probe-canary" OC_TEST_DISPATCHED="$T/probe-dispatched" \
    bash "$T/probe.sh" "$1" "$2" "$T/probe-state" >/dev/null 2>&1 || rc=$?
  printf '%s' "$rc"
}
rc=$(host_python_rc local probe)
check "bridge probe uses the system interpreter, not PATH" \
  bash -c '[[ $1 == 0 && ! -e $2 && ! -e $3 ]]' _ "$rc" "$T/probe-canary" "$T/probe-dispatched"
rc=$(host_python_rc distrobox probe)
check "bridge probe reaches the host through HOST_DISPATCH with a fixed search path" \
  bash -c '[[ $1 == 0 && ! -e $2 && $(cat "$3" 2>/dev/null) == "/usr/bin:/bin|/usr/bin/python3 -IB -c "* ]]' \
  _ "$rc" "$T/probe-canary" "$T/probe-dispatched"
rc=$(host_python_rc local state)
check "host-state validation uses the system interpreter, not PATH" \
  bash -c '[[ $1 == 0 && ! -e $2 && ! -e $3 ]]' _ "$rc" "$T/probe-canary" "$T/probe-dispatched"
rc=$(host_python_rc distrobox state)
check "host-state validation reaches the host through HOST_DISPATCH with a fixed search path" \
  bash -c '[[ $1 == 0 && ! -e $2 && $(cat "$3" 2>/dev/null) == "/usr/bin:/bin|/usr/bin/python3 -IB - host "* ]]' \
  _ "$rc" "$T/probe-canary" "$T/probe-dispatched"
check "HOST_DISPATCH is the installed distrobox dispatcher" \
  grep -qx 'readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec' "$SCRIPT"

# ================================================================================================
echo "postgres.env parsing"
cat > "$T/pg.env" <<EOF
# comment line
OC_PG_IMAGE=docker.io/library/postgres:19   # inline comment
export OC_PG_USER = app_owner
OC_PG_PASSWORD='p@ss \$(touch $T/pwned1) \`touch $T/pwned2\` ; | & " #x'   # comment after quotes
OC_PG_DB=app#dev
NOT_OC=ignored
EOF
printf 'OC_PG_INIT_DIR="/x y"' >> "$T/pg.env"                  # final line without newline
cat > "$T/parse.sh" <<EOF
$(fn trusted_path)
in_sb() { [[ \$1/ == "\$sb_real"/* ]]; }
die() { echo "\$*" >&2; exit 2; }
$(fn host_input); $(fn inspect_pg_init)
SB=$T/pg-sandbox H=()
sb_real=$T/pg-sandbox CALLER_PHYSICAL=$T CALLER_PWD=$T
$(fn load_pg_config)
SCRIPT_DIR=. OC_PG_CONF=$T/pg.env
load_pg_config
printf '%s\n' "\$PG_IMAGE" "\$PG_USER" "\$PG_PASSWORD" "\$PG_DB" "\$PG_INIT"
env > $T/child.env
bash -c 'printf "%s" "\${OC_PG_PASSWORD:-}"' > $T/child.pw
EOF
env -i HOME="$HOME" PATH="$PATH" bash "$T/parse.sh" > "$T/parsed" 2>&1
mapfile -t got < "$T/parsed"
check "inline comment stripped"            [ "${got[0]:-}" = docker.io/library/postgres:19 ]
check "export prefix and spaces around ="  [ "${got[1]:-}" = app_owner ]
check "quoted value kept literally"        [ "${got[2]:-}" = "p@ss \$(touch $T/pwned1) \`touch $T/pwned2\` ; | & \" #x" ]
check "unquoted # without space kept"      [ "${got[3]:-}" = 'app#dev' ]
check "final line without newline"         [ "${got[4]:-}" = "/x y" ]
check "dollar command substitution in values is not evaluated" [ ! -e "$T/pwned1" ]
check "backtick command substitution in values is not evaluated" [ ! -e "$T/pwned2" ]
check "password not in child environment"  ! grep -q 'p@ss' "$T/child.env"
check "password not visible to child bash" [ ! -s "$T/child.pw" ]
# environment wins, and is un-exported as well
cat > "$T/parse2.sh" <<EOF
$(fn trusted_path)
in_sb() { [[ \$1/ == "\$sb_real"/* ]]; }
die() { echo "\$*" >&2; exit 2; }
$(fn host_input); $(fn inspect_pg_init)
SB=$T/pg-sandbox H=()
sb_real=$T/pg-sandbox CALLER_PHYSICAL=$T CALLER_PWD=$T
$(fn load_pg_config)
SCRIPT_DIR=. OC_PG_CONF=$T/pg.env
load_pg_config; echo "\$PG_PASSWORD"; env > $T/child2.env
EOF
out=$(env -i HOME="$HOME" PATH="$PATH" PG_PASSWORD=inherited OC_PG_PASSWORD=from-env-pw bash "$T/parse2.sh")
check "environment wins over the file"     [ "$out" = from-env-pw ]
check "env password un-exported"           ! grep -q from-env-pw "$T/child2.env"

# Config overrides may use host dotfile symlinks but must not traverse the sandbox.
mkdir -p "$T/pg-sandbox"
ln -s "$T/pg.env" "$T/pg-host-link"
ln -s "$T/pg.env" "$T/pg-sandbox/link"
ln -s "$T/pg-sandbox/link" "$T/pg-bad-link"
cat > "$T/parse-path.sh" <<EOF
$(fn trusted_path)
in_sb() { [[ \$1/ == "\$sb_real"/* ]]; }
die() { echo "\$*" >&2; exit 2; }
$(fn host_input); $(fn inspect_pg_init)
SB=$T/pg-sandbox H=()
sb_real=$T/pg-sandbox CALLER_PHYSICAL=$T CALLER_PWD=$T SCRIPT_DIR=.
$(fn load_pg_config)
load_pg_config
EOF
check 'host Postgres config symlink outside sandbox is accepted' env -i HOME="$HOME" PATH="$PATH" OC_PG_CONF="$T/pg-host-link" bash "$T/parse-path.sh"
check 'Postgres config path through sandbox is refused' bash -c '! env -i HOME="$1" PATH="$2" OC_PG_CONF="$3" bash "$4" >/dev/null 2>&1' _ "$HOME" "$PATH" "$T/pg-bad-link" "$T/parse-path.sh"
mkdir -p "$T/pg-init"
ln -s "$T/pg-sandbox" "$T/init-link"
sed '$a\printf "%s\\n" "$PG_INIT"' "$T/parse-path.sh" > "$T/parse-init.sh"
parse_init() { env -i HOME="$HOME" PATH="$PATH" OC_PG_CONF="$T/pg.env" OC_PG_INIT_DIR="$1" bash "$T/parse-init.sh"; }
check 'relative Postgres init directory becomes a host bind path' test "$(parse_init pg-init)" = "$T/pg-init"
check 'Postgres init directory entering sandbox is refused' ! parse_init "$T/init-link"
check 'Postgres init directory containing sandbox is refused' ! parse_init "$T"
check 'Postgres init rejects the filesystem root before inspecting it' ! parse_init /
ln -s "$T/pg.env" "$T/pg-init/01.sql"
cat > "$T/check-init-tree.sh" <<EOF
set -euo pipefail
$(host_input_functions)
$(fn preflight_postgres_compat)
$(fn ensure_postgres)
ensure_seccomp() { SECCOMP=/stub-seccomp.json HARDENING=seccomp-stub-core0; }
PG_INIT=$T/pg-init
PGHBASECRET=oc-pg-hba PGPASSSECRET=oc-pg-passfile PGSECRET=oc-pg-password
PG_IMAGE=img PGVOL=oc-pg PG_USER=app PG_DB=db
die() { echo "\$*"; exit 2; }
pg_sig() { :; }
pm() { echo unexpected-podman-call; exit 4; }
ensure_postgres
EOF
out=$(bash "$T/check-init-tree.sh" 2>&1 || true)
check 'linked Postgres init file refused before Podman' grep -qx 'Postgres init requires ordinary owner-controlled directories and files without links' <<<"$out"
check 'linked Postgres init file never reaches Podman' ! grep -q 'unexpected-podman-call' <<<"$out"
unlink "$T/pg-init/01.sql"
install -m 0666 /dev/null "$T/pg-init/01.sql"
out=$(bash "$T/check-init-tree.sh" 2>&1 || true)
check 'world-writable Postgres init file refused before Podman' grep -q 'owner-controlled' <<<"$out"

# ================================================================================================
echo "Postgres password exposure (podman stubbed)"
PW='S3cr3t-pw:@/#'
cat > "$T/pg.sh" <<EOF
set -euo pipefail
$(host_input_functions)
$(pg_secret_functions)
$(pg_layout_functions)
$(fn postgres_container_metadata)
$(fn pg_sig); $(fn urlenc); $(fn pgpass_field); $(fn create_pg_auth_secrets); $(fn ensure_postgres)
ensure_seccomp() { SECCOMP=/stub-seccomp.json HARDENING=seccomp-stub-core0; }
$(grep "^cstate()" "$SCRIPT")
log() { echo "==> \$*"; }
sleep() { :; }
pm_pod() { pm "\$@"; }
pm() {
  printf '%s\0' "\$@" >> $T/argv.log; printf '\n' >> $T/argv.log
  case "\$1 \${2:-}" in
    "image exists") return 0 ;;
    "image inspect")
      if [[ \$* == *'{{.Id}}'* ]]; then
        printf '%s\n' "2222222222222222222222222222222222222222222222222222222222222222"
      else
        printf '%s\n' '{"Env":["PG_MAJOR=19","PGDATA=/var/lib/postgresql/19/docker"],"Volumes":{"/var/lib/postgresql":{}}}'
      fi ;;
    "secret ls"|"secret inspect")
      if [[ \${FAKE_ASSERT_METADATA_STDIN:-0} == 1 ]] && { IFS= read -r unexpected || [[ -n \$unexpected ]]; }; then
        echo 'metadata received fixture input' >&2
        return 97
      fi
      if [[ \$2 == ls ]]; then printf '%s' "\${FAKE_SECRET_LIST:-}"; else printf '%s' "\${FAKE_SECRET_INSPECT:-}"; fi ;;
    "secret create")
      while [[ \$# -gt 2 ]]; do shift; done
      cat > "$T/secret.\$1" ;;
    "volume exists")
      [[ -z \${FAKE_VOLUME_EXISTS_RC:-} ]] || return "\$FAKE_VOLUME_EXISTS_RC"
      [[ -n \${FAKE_VOLUME_LABEL:-} ]] || return 1 ;;
    "volume inspect")
      [[ -z \${FAKE_VOLUME_INSPECT_FAIL:-} ]] || return 125
      if [[ \$* == *Mountpoint* ]]; then
        printf '%s\n' "/nonexistent/vol"
      else
        printf '{"oc.pgcfg":"%s","oc.pg.major":"19","oc.pg.layout":"versioned-root"}\n' "\${FAKE_VOLUME_LABEL:-}"
      fi ;;
    "run --rm")
      printf '%s\n' "versioned-root" "19" "docker" ;;
    "container exists")
      [[ -z \${FAKE_PG_EXISTS_RC:-} ]] || return "\$FAKE_PG_EXISTS_RC"
      [[ -n \${FAKE_PG_LABEL:-} ]] || return 1 ;;
    "container inspect")
      [[ -n \${FAKE_PG_LABEL:-} ]] || return 1
      if [[ \$4 == *oc.pg* && -n \${FAKE_PG_INSPECT_FAIL:-} ]]; then return 125; fi
      case "\$4" in
        *State.Status*oc.pg*) printf 'running:%s\n' "\$FAKE_PG_LABEL" ;;
        *State.Status*) printf '%s\n' running ;;
        *oc.pg*) printf '%s\n' "\$FAKE_PG_LABEL" ;;
      esac ;;
  esac
  return 0
}
STATE=$T/state POD=oc PGC=oc-postgres PGVOL=oc-pg PGSECRET=oc-pg-password PG_INIT=$T/none INST= ILABEL=default
PGHBASECRET=oc-pg-hba PGPASSSECRET=oc-pg-passfile PORTS=() AGENT_IMG=oc-agent LEVEL=s0:c7,c9
PG_IMAGE=img PG_USER=app PG_DB=db PG_PASSWORD='$PW'
ensure_postgres
EOF
bash "$T/pg.sh" > "$T/pg.out" 2>&1; rc=$?
check "ensure_postgres ran (stubbed)"      [ $rc -eq 0 ]
check "password absent from output"        ! grep -qF "$PW" "$T/pg.out"
check "password absent from every argv"    ! grep -qaF "$PW" "$T/argv.log"
check "password sent via stdin secret" [ "$(cat "$T/secret.oc-pg-password" 2>/dev/null)" = "$PW" ]
check "pgpass escapes password colon" grep -qxF '127.0.0.1:5432:db:app:S3cr3t-pw\:@/#' "$T/secret.oc-pg-passfile"
check "HBA requires SCRAM for TCP" sh -c "grep -qx 'host all all 0.0.0.0/0 scram-sha-256' '$T/secret.oc-pg-hba' && grep -qx 'host all all ::/0 scram-sha-256' '$T/secret.oc-pg-hba' && ! grep -q '^host .*trust' '$T/secret.oc-pg-hba'"
check "postgres always uses script-owned HBA" grep -qa 'hba_file=/run/secrets/oc-pg-hba' "$T/argv.log"
check "Postgres password file is private" grep -qa 'oc-pgpass,mode=0600' "$T/argv.log"
check "postgres gets POSTGRES_PASSWORD_FILE" grep -qa POSTGRES_PASSWORD_FILE "$T/argv.log"
unkeyed=$(printf '%s|%s|%s|%s' app "$PW" db "" | sha256sum | cut -c1-16)
check "volume label is not the unkeyed hash" ! grep -qa "$unkeyed" "$T/argv.log"
check "signature key is private (0600)"    [ "$(stat -c %a "$T/state/pg-sig.key" 2>/dev/null)" = 600 ]
check 'new Postgres secrets have both ownership labels' \
  grep -qF 'secret create --label oc.sandbox=1 --label oc.instance=default' <(tr '\000' ' ' < "$T/argv.log")
check 'new Postgres secrets are created without replace' ! grep -qaF -- --replace "$T/argv.log"
pg_fixture_id=aaaaaaaaaaaaaaaaaaaaaaaaa
for pg_ownership in '0 ""' '1 "other"'; do
  : > "$T/argv.log"
  FAKE_SECRET_LIST="$pg_fixture_id \"oc-pg-hba\"" \
    FAKE_SECRET_INSPECT="$pg_fixture_id \"oc-pg-hba\" $pg_ownership" bash "$T/pg.sh" > "$T/pg.out" 2>&1; rc=$?
  check "Postgres setup refuses unverified secret ($pg_ownership)" test "$rc" -ne 0
  check "unverified secret ($pg_ownership) is left intact" \
    ! grep -qE 'secret create|--replace|--showsecret' <(tr '\000' ' ' < "$T/argv.log")
done
: > "$T/argv.log"
FAKE_SECRET_LIST="$pg_fixture_id \"oc-pg-hba\"" \
  FAKE_SECRET_INSPECT="$pg_fixture_id \"oc-pg-hba\" 1 \"default\"" FAKE_ASSERT_METADATA_STDIN=1 \
  bash "$T/pg.sh" </dev/null > "$T/pg.out" 2>&1; rc=$?
check 'Postgres setup refreshes a verified same-name secret' test "$rc" -eq 0
check 'only the secret writer receives credential stdin' ! grep -q 'metadata received fixture input' "$T/pg.out"
check 'existing owned Postgres secret is replaced with labels' \
  grep -qaF -- --replace "$T/argv.log"

pg_fixture_sig=k1:$({ cat "$T/state/pg-sig.key"; printf '|app|%s|db|' "$PW"; } | sha256sum | cut -c1-16)
for pg_secret in oc-pg-hba oc-pg-passfile oc-pg-password; do
  : > "$T/argv.log"
  FAKE_VOLUME_LABEL="$pg_fixture_sig" FAKE_PG_LABEL="v4:scram:$pg_fixture_sig:previous-image:19:/var/lib/postgresql:seccomp-stub-core0" \
    FAKE_SECRET_LIST="$pg_fixture_id \"$pg_secret\"" FAKE_SECRET_INSPECT="$pg_fixture_id \"$pg_secret\" 0 \"\"" \
    bash "$T/pg.sh" > "$T/pg.out" 2>&1; rc=$?
  check "Postgres image change refuses unverified $pg_secret" test "$rc" -ne 0
  check "unverified $pg_secret preserves the running server and every secret" \
    ! grep -qE '^(rm |stop |run -d |secret create |volume create )' <(tr '\000' ' ' < "$T/argv.log")
done
: > "$T/argv.log"
FAKE_SECRET_LIST="$pg_fixture_id \"oc-pg-password\"" FAKE_SECRET_INSPECT="$pg_fixture_id \"oc-pg-password\" 0 \"\"" \
  bash "$T/pg.sh" > "$T/pg.out" 2>&1; rc=$?
check 'unverified password on first start fails before creating the data volume or secrets' \
  ! grep -qE '^(secret create |volume create )' <(tr '\000' ' ' < "$T/argv.log")
check 'unverified password on first start prevents setup' test "$rc" -ne 0
: > "$T/argv.log"
FAKE_VOLUME_LABEL="$pg_fixture_sig" FAKE_PG_LABEL="v4:scram:$pg_fixture_sig:img:19:/var/lib/postgresql:seccomp-stub-core0" \
  FAKE_SECRET_LIST="$pg_fixture_id \"oc-pg-password\"" FAKE_SECRET_INSPECT="$pg_fixture_id \"oc-pg-password\" 0 \"\"" \
  bash "$T/pg.sh" > "$T/pg.out" 2>&1; rc=$?
check 'a matching running Postgres does not preflight its unused bootstrap password' test "$rc" -eq 0
check 'a matching running Postgres keeps its unused bootstrap password and container' \
  ! grep -qE '^(rm |stop |run -d |secret create .* oc-pg-password )' <(tr '\000' ' ' < "$T/argv.log")
# A server started before this profile and core limit, or under another profile, is not reused.
for pg_hardening in h1 seccomp-ffffffffffffffffffffffffffffffff-core0; do
  : > "$T/argv.log"
  FAKE_VOLUME_LABEL="$pg_fixture_sig" FAKE_PG_LABEL="v4:scram:$pg_fixture_sig:img:19:/var/lib/postgresql:$pg_hardening" \
    bash "$T/pg.sh" </dev/null > "$T/pg.out" 2>&1; rc=$?
  check "Postgres under another profile ($pg_hardening) is set up again" test "$rc" -eq 0
  check "Postgres under another profile ($pg_hardening) is removed" \
    grep -qx 'rm -f oc-postgres ' <(tr '\000' ' ' < "$T/argv.log")
  check "Postgres under another profile ($pg_hardening) restarts with the current label" \
    grep -qF "run -d --name oc-postgres --pod oc --label oc.pg=v4:scram:$pg_fixture_sig:img:19:/var/lib/postgresql:seccomp-stub-core0 " \
    <(tr '\000' ' ' < "$T/argv.log")
done

for fault in FAKE_PG_INSPECT_FAIL=1 FAKE_PG_EXISTS_RC=125 FAKE_VOLUME_EXISTS_RC=125 FAKE_VOLUME_INSPECT_FAIL=1; do
  : > "$T/argv.log"
  env "$fault" FAKE_VOLUME_LABEL="$pg_fixture_sig" FAKE_PG_LABEL="v4:scram:$pg_fixture_sig:img:19:/var/lib/postgresql:seccomp-stub-core0" \
    bash "$T/pg.sh" </dev/null > "$T/pg.out" 2>&1; rc=$?
  check "uncertain Postgres state ($fault) refuses setup" test "$rc" -ne 0
  check "uncertain Postgres state ($fault) leaves the running server and storage intact" \
    ! grep -qE '^(rm |stop |run -d |secret create |volume create )' <(tr '\000' ' ' < "$T/argv.log")
  if [[ $fault == FAKE_VOLUME_INSPECT_FAIL=1 ]]; then
    check 'failed Postgres volume inspection reports a metadata error' \
      grep -Fqx "Could not verify Postgres volume 'oc-pg' settings." "$T/pg.out"
    check 'failed Postgres volume inspection does not suggest discarding data' \
      ! grep -qF 'discard the data' "$T/pg.out"
  fi
done

pgmsg() {  # volume-label [init-directory] -> stderr of ensure_postgres with an existing volume
  cat > "$T/pgm.sh" <<EOF
set -euo pipefail
$(host_input_functions)
$(pg_secret_functions)
$(pg_layout_functions)
$(fn postgres_container_metadata)
$(fn pg_sig); $(fn urlenc); $(fn pgpass_field); $(fn create_pg_auth_secrets); $(fn ensure_postgres)
ensure_seccomp() { SECCOMP=/stub-seccomp.json HARDENING=seccomp-stub-core0; }
$(grep "^cstate()" "$SCRIPT")
log() { :; }; sleep() { :; }
pm_pod() { pm "\$@"; }
pm() {
  case "\$1 \${2:-}" in
    "image exists") return 0 ;;
    "image inspect")
      if [[ \$* == *'{{.Id}}'* ]]; then
        echo "2222222222222222222222222222222222222222222222222222222222222222"
      else
        echo '{"Env":["PG_MAJOR=19","PGDATA=/var/lib/postgresql/19/docker"],"Volumes":{"/var/lib/postgresql":{}}}'
      fi ;;
    "volume exists") return 0 ;;
    "volume inspect")
      if [[ \$* == *Mountpoint* ]]; then
        echo "/nonexistent/vol"
      else
        printf '{"oc.pgcfg":"%s"}\n' '$1'
      fi ;;
    "run --rm") printf '%s\n' "versioned-root" "19" "docker" ;;
    "container exists"|"container inspect") return 1 ;;
  esac
  return 0
}
STATE=$T/state POD=oc PGC=oc-postgres PGVOL=oc-pg PGSECRET=oc-pg-password PG_INIT=$(printf '%q' "${2:-$T/none}") INST= ILABEL=default
PGHBASECRET=oc-pg-hba PGPASSSECRET=oc-pg-passfile PORTS=() AGENT_IMG=oc-agent LEVEL=s0:c7,c9
PG_IMAGE=img PG_USER=app PG_DB=db PG_PASSWORD=pw
ensure_postgres
EOF
  bash "$T/pgm.sh" 2>&1 >/dev/null
}
legacy=$(printf '%s|%s|%s|%s' app pw db "" | sha256sum | cut -c1-16)
out=$(pgmsg "$legacy")
check "legacy-volume hint keeps -i default"   grep -q -- '-i default -d && podman volume rm oc-pg' <<<"$out"
out=$(pgmsg mismatch)
check "settings-mismatch hint keeps -i default" grep -q -- '-i default -d && podman volume rm oc-pg' <<<"$out"
check "no hint suggests a bare -d"            ! grep -qE '\.sh -d && podman' <<<"$out$(pgmsg "$legacy")"
mkdir -p "$T/directory-init/empty-subdirectory"
directory_sig=$({ cat "$T/state/pg-sig.key"; printf '|app|pw|db|abcfa6a9d4df344d'; } | sha256sum | cut -c1-16)
check "existing volume keeps its directory-only Postgres init signature" \
  pgmsg "k1:$directory_sig" "$T/directory-init"

# ================================================================================================
echo "host bridge (oc-bridge.py)"
SB=$T/sb V=$T/victim B=$T/bin
mkdir -p "$SB/construct/dir" "$SB/.bridge/requests" "$V/requests" "$B"
echo hello > "$SB/construct/a.txt"; echo inner > "$SB/construct/dir/x"
echo "$SECRET" > "$V/secret"; echo "$SECRET" > "$V/requests/precious"; echo "$SECRET" > "$V/f"
ln -s ../../victim "$SB/construct/link"                        # resolves to $V on the host
ln -s ../../../victim/secret "$SB/construct/dir/evil"          # symlink inside a snapshotted dir
cat > "$B/launch" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done; shift; exec "$@"
EOF
cat > "$B/tool" <<EOF
#!/bin/sh
# fake VS Code / Beyond Compare: record what it was given, optionally act like the agent or an edit
pwd -P > $T/tool.cwd
for a in "\$@"; do case \$a in --*|-solo) ;; *)
  printf '%s\n' "\$a" >> $T/tool.relative
  a=\$(realpath -s -- "\$a")
  printf '%s\n' "\$a" >> $T/tool.args
  if [ -f "\$a" ]; then cat "\$a" >> $T/tool.seen; elif [ -d "\$a" ]; then find "\$a" >> $T/tool.seen; cat \$(find "\$a" -type f) >> $T/tool.seen 2>/dev/null; fi
  [ -n "\${FAKE_AGENT:-}" ] && sh -c "\$FAKE_AGENT"
  [ -n "\${FAKE_EDIT:-}" ] && [ -f "\$a" ] && printf '%s\n' "\$FAKE_EDIT" > "\$a"
  if [ -n "\${FAKE_ATOMIC_EDIT:-}" ] && [ -f "\$a" ]; then
    printf '%s\n' "\$FAKE_ATOMIC_EDIT" > "\$a.tmp" && mv -- "\$a.tmp" "\$a"
  fi
  [ -n "\${FAKE_SAVE_LINK:-}" ] && ln -sf -- "\$FAKE_SAVE_LINK" "\$a"
esac; done; exit 0
EOF
chmod +x "$B/launch" "$B/tool"
export OC_SB=$SB OC_BRIDGE_STAGE=$T/stage OC_CODE_BIN=$B/tool OC_BCOMPARE_BIN=$B/tool OC_BRIDGE_LAUNCH=$B/launch
req() { local id=$1; shift; printf '%s\n' "$@" > "$SB/.bridge/requests/$id.req"; }
bridge() { timeout 20 python3 -I "$BRIDGE" 2>>"$T/bridge.log"; }
victim_ok() { [[ "$(cat "$V/secret" "$V/requests/precious" "$V/f")" == "$SECRET"$'\n'"$SECRET"$'\n'"$SECRET" ]]; }
reset_tool() { rm -f "$T/tool.args" "$T/tool.seen" "$T/tool.cwd" "$T/tool.relative"; }
retire_fixture_stages() {
  # All fixture editors above run synchronously under the scratch launcher.
  find "$T/stage" -mindepth 1 -depth -delete
}

reset_tool; req 1 code /sandbox/construct/a.txt; FAKE_EDIT=edited bridge
check "file opened as a host-owned staged copy" grep -q "^$T/stage/" "$T/tool.args"
check "editor receives a relative staged operand" grep -Fxq './files/1/a.txt' "$T/tool.relative"
check "editor starts from the private stage session" grep -q "^$T/stage/" "$T/tool.cwd"
check "staged copy had the sandbox content" grep -qx hello "$T/tool.seen"
check "saved edit written back into the sandbox" [ "$(cat "$SB/construct/a.txt")" = edited ]
check "staging retained after unqualified editor exit" test -s "$(head -1 "$T/tool.args")"
check "queue drained"                       [ -z "$(ls -A "$SB/.bridge/requests")" ]
retire_fixture_stages

reset_tool
echo '{}' > "$SB/construct/test.code-workspace"
req workspace code /sandbox/construct/test.code-workspace
{ printf 'code\n/sandbox/construct/a.txt\n'; head -c 8192 /dev/zero | tr '\0' a; } > "$SB/.bridge/requests/over.req"
bridge
check 'workspace definitions and oversized requests never reach the host editor' [ ! -e "$T/tool.args" ]
check 'bridge drains rejected requests' [ -z "$(ls -A "$SB/.bridge/requests")" ]
req failed-launch code /sandbox/construct/a.txt
OC_BRIDGE_LAUNCH=/usr/bin/false bridge
check 'uncertain session submission keeps the stage private' test -n "$(ls -A "$T/stage")"
retire_fixture_stages

reset_tool; req 2 code /sandbox/construct/dir /etc/passwd /sandbox/../victim/secret \
  /sandbox/construct/link/secret /sandbox/construct/./a.txt; bridge
check "folders, escapes, symlink components refused" [ ! -e "$T/tool.args" ]

reset_tool; req 3 bcompare /sandbox/construct/dir /sandbox/construct/a.txt; bridge
check "bcompare folder snapshot copied regular files" grep -qx inner "$T/tool.seen"
check "symlink inside a folder snapshot skipped" ! grep -q evil "$T/tool.seen"

reset_tool; mkfifo "$SB/.bridge/requests/fifo.req"; ln -s ../../../victim/secret "$SB/.bridge/requests/link.req"
mkdir "$SB/.bridge/requests/dir.req"; ln -s ../../../victim "$SB/.bridge/requests/linkdir"
bridge; rc=$?
check "FIFO / symlinked requests do not hang" [ $rc -ne 124 ]
check "FIFO / symlinked requests not passed to the tool" [ ! -e "$T/tool.args" ]
check "FIFO / symlinked requests leave host targets intact" victim_ok
check "drain removed all request entries" [ -z "$(ls -A "$SB/.bridge/requests")" ]
check "drain leaves request targets intact" victim_ok

mkdir -p "$SB/.bridge/requests/stuck/nested"
ln -s "$V" "$SB/.bridge/tmp"
bridge
check 'nonempty junk leaves the watched queue even with a substituted tmp' test ! -e "$SB/.bridge/requests/stuck"
check 'quarantining junk keeps the substituted target intact' victim_ok
unlink "$SB/.bridge/tmp"
for (( entry=0; entry<1300; entry++ )); do : > "$SB/.bridge/requests/junk-$entry"; done
for (( batch=0; batch<6; batch++ )); do bridge; done
check 'queue backlog drains in bounded batches' [ -z "$(ls -A "$SB/.bridge/requests")" ]
reset_tool; req after-backlog code /sandbox/construct/a.txt; bridge
check 'bridge still handles requests after backlog' test -s "$T/tool.args"
check 'bridge timer starts and rearms without following a sandbox path' bash -c \
  'grep -qxF "OnActiveSec=2s" "$1" && grep -qxF "OnUnitInactiveSec=2s" "$1" &&
   grep -qxF "AccuracySec=100ms" "$1" && ! grep -qF "DirectoryNotEmpty=" "$1"' _ "$SCRIPT"

missing_editor_reclaims_slots() {
  local entry remaining
  retire_fixture_stages
  for (( entry=1; entry<=9; entry++ )); do
    req "missing-editor-$entry" code /sandbox/construct/a.txt
    OC_CODE_BIN="$B/not-installed" OC_BRIDGE_LAUNCH="$B/submit" bridge
  done
  remaining=$(ls -A "$T/stage")
  if [[ -n $remaining ]]; then
    find "$T/stage" -type f -delete
    find "$T/stage" -mindepth 1 -type d -depth -delete
    return 1
  fi
  reset_tool
  req after-missing-editor code /sandbox/construct/a.txt
  bridge && test -s "$T/tool.args"
}
cat > "$B/submit" <<'EOF'
#!/bin/sh
# Simulate successful transient submission regardless of the service's later exit.
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
shift
"$@" || :
EOF
chmod +x "$B/submit"
check 'nine missing editor launches do not retain never-opened slots' missing_editor_reclaims_slots

mv "$SB/.bridge" "$T/bridge.real"; ln -s ../victim "$SB/.bridge"     # $SB/.bridge -> $V (has requests/)
bridge
check ".bridge symlink: target directory untouched" victim_ok
check ".bridge symlink: link removed"       [ ! -L "$SB/.bridge" ]
check ".bridge symlink: path is absent"      [ ! -e "$SB/.bridge" ]
mv "$T/bridge.real" "$SB/.bridge"; rmdir "$SB/.bridge/requests"; ln -s ../../victim/requests "$SB/.bridge/requests"
bridge
check "requests symlink: target untouched"  victim_ok
check "requests symlink: link removed"      [ ! -e "$SB/.bridge/requests" ]
mkdir "$SB/.bridge/requests"

# agent swaps the opened file for a symlink to a host file while the editor is open
reset_tool; echo orig > "$SB/construct/b.txt"; req 4 code /sandbox/construct/b.txt
FAKE_AGENT="rm $SB/construct/b.txt; ln -s ../../victim/secret $SB/construct/b.txt" FAKE_EDIT=mine bridge
check "swapped-in symlink leaves the host target intact" victim_ok
check "write-back preserves the sandbox symlink entry" [ -L "$SB/construct/b.txt" ]
check "conflicting edit saved as .host-edit"  [ "$(cat "$SB/construct/b.txt.host-edit" 2>/dev/null)" = mine ]

echo original > "$SB/construct/saved.txt"; req 5 code /sandbox/construct/saved.txt
FAKE_ATOMIC_EDIT=replaced bridge
check "atomic editor save written back as a regular file" grep -qx replaced "$SB/construct/saved.txt"

echo unrelated > "$T/staged-save-control"; req 6 code /sandbox/construct/saved.txt
FAKE_SAVE_LINK="$T/staged-save-control" bridge
check "staged save symlink refused before write-back" grep -qx replaced "$SB/construct/saved.txt"

# Session fixtures use the same metadata as the queue and a fake editor in scratch.
make_session() {
  local session=$T/stage/$1 fixture_tool=$2 manifest_padding=$3
  mkdir -m 700 "$session"
  mkdir -m 700 -p "$session/files/1"
  printf 'fixture\n' > "$session/files/1/session.txt"
  python3 -I - "$session" "$fixture_tool" "$manifest_padding" <<'PY'
import json
from pathlib import Path
import sys

session = Path(sys.argv[1])
staged = session / "files/1/session.txt"
st = staged.stat()
entry = {"kind": "file", "parts": ["construct", "session.txt"], "slot": 1,
         "mode": 0o600, "target": [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns],
         "seen": [st.st_ino, st.st_size, st.st_mtime_ns]}
manifest = json.dumps({"version": 3, "tool": sys.argv[2], "entries": [entry]})
(session / "manifest.json").write_text(manifest + " " * int(sys.argv[3]), encoding="utf-8")
PY
}
run_fixture_session() {
  local fixture_name=$1
  timeout 20 python3 -I "$BRIDGE" session "$T/stage/$fixture_name" 2>>"$T/bridge.log"
}
session_refused() {
  local fixture_name=$1
  run_fixture_session "$fixture_name"
  [[ $? -eq 2 && ! -e "$T/tool.args" ]]
}

reset_tool; make_session unknown-tool unknown 0
check "unknown session tool rejected before editor launch" session_refused unknown-tool

reset_tool; make_session oversized code 262144
check "oversized session manifest rejected before editor launch" session_refused oversized

reset_tool; make_session non-regular code 0
ln -sf -- "$T/staged-save-control" "$T/stage/non-regular/files/1/session.txt"
check "non-regular staged input rejected before editor launch" session_refused non-regular

mkdir "$SB/construct/save-recovery"
echo original > "$SB/construct/save-recovery/a.txt"; req 7 code /sandbox/construct/save-recovery/a.txt
FAKE_AGENT="mv '$SB/construct/save-recovery' '$SB/construct/recovery-original'" FAKE_EDIT=recover-me bridge
retained_edit() {
  local path
  for path in "$T/stage"/*/files/1/a.txt; do
    if [[ -f $path ]] && grep -qx recover-me "$path"; then return 0; fi
  done
  return 1
}
check "failed write-back retains the staged edit" retained_edit
check "failed write-back preserves the sandbox file" grep -qx original "$SB/construct/recovery-original/a.txt"

bridge_copy_regressions() {
  timeout 20 python3 -I - "$BRIDGE" "$T" <<'PY'
import errno
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

bridge_path, scratch = sys.argv[1:]
base, edit = b"before", b"host edit with more bytes"
real_write = os.write


class CopyTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=scratch)))
        sandbox, stage = root / "sandbox", root / "stage"
        sandbox.mkdir()
        self.target = sandbox / "edit.txt"
        self.target.write_bytes(base)
        self.enterContext(patch.dict(os.environ, OC_SB=str(sandbox), OC_BRIDGE_STAGE=str(stage),
                                     OC_BRIDGE_BLOCKING_TOOLS="code,bcompare"))
        self.bridge = runpy.run_path(bridge_path)["run_session"].__globals__

    def stage(self):
        session = Path(self.bridge["stage_request"]("code", ["/sandbox/edit.txt"]))
        staged = session / "files/1/edit.txt"
        self.assertEqual(staged.read_bytes(), base)
        return session, staged

    def test_short_staging_writes(self):
        with patch.object(os, "write", side_effect=lambda fd, data: real_write(fd, data[:2])):
            self.stage()

    def test_bounded_directory_and_session_staging(self):
        tree = self.target.parent / "tree"
        (tree / "a" / "b").mkdir(parents=True)
        for limits in ({"MAX_TREE_DEPTH": 2}, {"MAX_TREE_FILES": 1}):
            with self.subTest(limits=limits), patch.dict(self.bridge, limits):
                with self.assertRaises(self.bridge["Refused"]):
                    self.bridge["stage_request"]("bcompare", ["/sandbox/tree"])
                self.assertEqual(list(Path(self.bridge["STAGE"]).iterdir()), [])
        other = self.target.with_name("more.txt")
        other.write_bytes(base)
        with patch.dict(self.bridge, MAX_SESSION_BYTES=len(base)):
            with self.assertRaises(self.bridge["Refused"]):
                self.bridge["stage_request"]("code", ["/sandbox/edit.txt", "/sandbox/more.txt"])
        with patch.dict(self.bridge, MAX_STAGE_SESSIONS=1):
            self.stage()
            with self.assertRaises(self.bridge["Refused"]):
                self.stage()

    def test_save_does_not_replace_existing_conflict_copy_or_concurrent_edit(self):
        session, staged = self.stage()
        staged.write_bytes(edit)
        conflict = self.target.with_name("edit.txt.host-edit")
        conflict.write_bytes(b"older host save")
        fsync = os.fsync

        def edited_during_copy(fd):
            fsync(fd)
            self.target.write_bytes(b"agent updated during copy")

        with patch.object(os, "fsync", side_effect=edited_during_copy):
            self.assertFalse(self.sync(session))
        self.assertEqual(self.target.read_bytes(), b"agent updated during copy")
        self.assertEqual(conflict.read_bytes(), b"older host save")
        self.assertEqual(staged.read_bytes(), edit)

    def test_label_failure_preserves_target_and_staged_edit(self):
        session, staged = self.stage()
        staged.write_bytes(edit)
        with patch.dict(self.bridge, SELINUX_LEVEL='s0:c7,c9'), \
                patch.object(os, 'setxattr', side_effect=PermissionError('fixture')):
            self.assertFalse(self.sync(session))
        self.assert_preserved(staged)

    def test_short_save_writes(self):
        session, staged = self.stage()
        staged.write_bytes(edit)
        with patch.object(os, "write", side_effect=lambda fd, data: real_write(fd, data[:2])):
            self.assertTrue(self.sync(session))
        self.assertEqual(self.target.read_bytes(), edit)

    def test_pending_save_name_is_private(self):
        session, staged = self.stage()
        staged.write_bytes(edit)
        fsync = os.fsync

        def during_copy(fd):
            fsync(fd)
            self.assertEqual(list(self.target.parent.glob(".oc-bridge-*")), [])

        with patch.object(os, "fsync", side_effect=during_copy):
            self.assertTrue(self.sync(session))
        self.assertEqual(self.target.read_bytes(), edit)

    def test_replaced_publication_keeps_private_save(self):
        for changed in (False, True):
            with self.subTest(conflict=changed):
                self.target.write_bytes(base)
                session, staged = self.stage()
                staged.write_bytes(edit)
                dest = self.target
                operation = "rename"
                if changed:
                    self.target.write_bytes(b"concurrent edit")
                    dest = self.target.with_name("edit.txt.host-edit")
                    operation = "link"
                publish = getattr(os, operation)

                def replace_published_inode(*args, **kwargs):
                    publish(*args, **kwargs)
                    replacement = dest.with_name("other-inode")
                    replacement.write_bytes(b"replacement")
                    os.replace(replacement, dest)

                with patch.object(os, operation, side_effect=replace_published_inode):
                    self.assertFalse(self.sync(session))
                self.assertEqual(dest.read_bytes(), b"replacement")
                self.assertEqual(staged.read_bytes(), edit)

    def test_cross_mount_preserves_private_save(self):
        session, staged = self.stage()
        observations = iter((None, None, None, 0))
        saves = iter((edit, b"next host edit", b"latest host edit"))
        errors = StringIO()
        with patch("subprocess.Popen", return_value=SimpleNamespace(poll=lambda: next(observations))), \
                patch("time.sleep", side_effect=lambda _: staged.write_bytes(next(saves))), \
                patch.object(os, "rename", side_effect=OSError(errno.EXDEV, "fixture")) as publish, \
                patch.object(sys, "stderr", errors):
            self.bridge["run_session"](str(session))
        self.assertEqual(publish.call_count, 1)
        self.assert_preserved(staged, expected=b"latest host edit")
        self.assertEqual(errors.getvalue().count("must share a mount"), 1)
        self.assertEqual(errors.getvalue().count(str(session)), 1)

    def test_abandoned_prepared_save_is_retained(self):
        session, staged = self.stage()

        def editor(*args, **kwargs):
            staged.write_bytes(edit)
            return SimpleNamespace(poll=lambda: 0)

        with patch("subprocess.Popen", side_effect=editor), \
                patch.object(os, "rename", side_effect=OSError(errno.EXDEV, "fixture")), \
                patch.object(os, "unlink", side_effect=PermissionError("interrupted cleanup fixture")):
            self.bridge["run_session"](str(session))
        self.assertEqual(len(list(session.glob(".oc-bridge-*"))), 1)
        os.utime(session, (1, 1))
        self.bridge["process_queue"]()
        self.assertEqual(list(session.parent.iterdir()), [session])

    def test_exit_at_conventional_editor_path_retains_staged_edits(self):
        session, staged = self.stage()

        def forward(*_args, **_options):
            staged.write_bytes(edit)
            return SimpleNamespace(poll=lambda: 0)

        with patch.dict(self.bridge["TOOLS"], code="/usr/bin/code"), patch("subprocess.Popen", side_effect=forward):
            self.bridge["run_session"](str(session))
        self.assertEqual(self.target.read_bytes(), edit)
        late_save = b"save after launcher exit"
        staged.write_bytes(late_save)
        self.assertEqual(staged.read_bytes(), late_save)
        self.assertFalse((session / "recovery").exists())

    def test_existing_closed_recovery_does_not_consume_active_capacity(self):
        session, staged = self.stage()
        staged.write_bytes(edit)
        (session / "recovery").touch(mode=0o600)
        with patch.dict(self.bridge, MAX_STAGE_SESSIONS=1, MAX_RETAINED_SESSIONS=2):
            try:
                self.stage()
            except self.bridge["OverBudget"]:
                self.fail("closed recovery consumed the active staging allowance")
            with self.assertRaises(self.bridge["OverBudget"]):
                self.stage()
        self.assert_preserved(staged)

    def test_unreadable_snapshot_entries_produce_one_batch_diagnostic(self):
        sandbox = self.target.parent
        queue = sandbox / ".bridge" / "requests"
        queue.mkdir(parents=True)
        (queue / "snapshot.req").write_text("bcompare\n/sandbox/tree\n", encoding="utf-8")
        tree = sandbox / "tree"
        tree.mkdir()
        for number in range(50):
            (tree / f"unreadable-{number}.txt").write_text("fixture", encoding="utf-8")
        inspect = os.stat

        def unreadable(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith("unreadable-"):
                raise PermissionError("fixture")
            return inspect(path, *args, **kwargs)

        errors = StringIO()
        with patch.object(os, "stat", side_effect=unreadable), patch("subprocess.run"), patch.object(sys, "stderr", errors):
            self.bridge["process_queue"]()
        self.assertEqual(errors.getvalue().splitlines(), ["oc-bridge: bridge batch: 50 snapshot entries"])

    def test_write_back_diagnostics_are_bounded_and_escape_paths(self):
        original = self.target.rename(self.target.with_name("ordinary\tname.txt"))
        session = Path(self.bridge["stage_request"]("code", ["/sandbox/" + original.name]))
        staged = session / "files/1/selection.txt"
        staged.write_bytes(edit)
        errors = StringIO()
        with (session / "manifest.json").open() as manifest:
            entry = json.load(manifest)["entries"][0]
        failure = Mock(side_effect=PermissionError("fixture\tmessage"))
        with patch.dict(self.bridge, write_back=failure), patch.object(sys, "stderr", errors):
            for _ in range(30):
                self.assertFalse(self.sync(session, entry))
        report = errors.getvalue()
        self.assertIn(r"ordinary\tname.txt", report)
        self.assertNotIn("\t", report)
        self.assertEqual(report.count("write-back of"), 1)

    def sync(self, session, entry=None):
        if entry is None:
            with (session / "manifest.json").open() as manifest:
                entry = json.load(manifest)["entries"][0]
        session_fd = os.open(session, os.O_RDONLY | os.O_DIRECTORY)
        try:
            files_fd = os.open("files", os.O_RDONLY | os.O_DIRECTORY, dir_fd=session_fd)
            try:
                return self.bridge["sync"](session_fd, files_fd, [entry], set())
            finally:
                os.close(files_fd)
        finally:
            os.close(session_fd)

    def assert_preserved(self, staged, expected=edit):
        self.assertEqual(self.target.read_bytes(), base)
        self.assertEqual(staged.read_bytes(), expected)
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])

    def test_incomplete_writes_keep_recovery(self):
        for error in (None, OSError(errno.ENOSPC, "test disk full"), InterruptedError()):
            with self.subTest(error=error):
                self.target.write_bytes(base)
                session, staged = self.stage()

                def editor(*args, **kwargs):
                    staged.write_bytes(edit)
                    return SimpleNamespace(poll=lambda: 0)

                def write(fd, data):
                    if len(data) == len(edit):
                        return real_write(fd, data[:2])
                    if error is None:
                        return 0
                    raise error

                with patch("subprocess.Popen", side_effect=editor), patch.object(os, "write", side_effect=write):
                    self.bridge["run_session"](str(session))
                self.assert_preserved(staged)

    def test_periodic_failure_retries_same_save(self):
        session, staged = self.stage()
        observations = iter((None, 0))

        def editor(*args, **kwargs):
            staged.write_bytes(edit)
            return SimpleNamespace(poll=lambda: next(observations))

        def write(fd, data):
            if not attempted:
                attempted.append(True)
                raise OSError(errno.ENOSPC, "test disk full")
            return real_write(fd, data)

        attempted = []
        with patch("subprocess.Popen", side_effect=editor), patch("time.sleep"), patch.object(os, "write", side_effect=write):
            self.bridge["run_session"](str(session))
        self.assertEqual(self.target.read_bytes(), edit)
        self.assertEqual(staged.read_bytes(), edit)

    def test_oversized_save_keeps_recovery(self):
        session, staged = self.stage()
        staged.write_bytes(edit)
        with patch.dict(self.bridge, MAX_FILE=len(base)):
            self.assertFalse(self.sync(session))
        self.assert_preserved(staged)

    def test_source_change_during_copy_keeps_recovery(self):
        for changed in (edit.upper(), edit + b"more"):
            with self.subTest(changed=changed):
                self.target.write_bytes(base)
                session, staged = self.stage()
                staged.write_bytes(edit)

                def write(fd, data):
                    staged.write_bytes(changed)
                    return real_write(fd, data)

                with patch.dict(self.bridge, MAX_FILE=len(edit)), patch.object(os, "write", side_effect=write):
                    self.assertFalse(self.sync(session))
                self.assert_preserved(staged, changed)

    def test_replaced_stage_refused_before_editor(self):
        session, staged = self.stage()
        replacement = staged.with_suffix(".replacement")
        replacement.write_bytes(base)
        replacement.replace(staged)
        self.assert_launch_refused(session)

    def test_duplicate_path_refused_before_editor(self):
        session, _ = self.stage()
        manifest = session / "manifest.json"
        data = json.loads(manifest.read_bytes())
        data["entries"] *= 2
        manifest.write_text(json.dumps(data), encoding="utf-8")
        self.assert_launch_refused(session)

    def assert_launch_refused(self, session):
        with patch("subprocess.Popen") as launch:
            launch.return_value.poll.return_value = 0
            with self.assertRaises(self.bridge["Refused"]):
                self.bridge["run_session"](str(session))
        launch.assert_not_called()
        self.assertTrue(session.exists())


unittest.main(argv=[sys.argv[0]])
PY
}
check "bounded bridge copies preserve and retry incomplete saves" bridge_copy_regressions
check "bridge isolates editor selections and filters staged metadata" \
  timeout 20 python3 -IB "$REPO/tests/bridge-staging-isolated.py" "$BRIDGE"

# race: a directory on the path flips between a real directory and a symlink to the host, as fast as
# possible, while requests (with edits) are processed
mkdir -p "$SB/construct/d"; echo ok > "$SB/construct/d/f"; ln -s ../../victim "$SB/construct/d.link"
swap() {  # dir name: flip DIR/NAME between the real directory and the symlink NAME.link, forever
  exec python3 -I -c 'import os, sys
os.chdir(sys.argv[1]); n = sys.argv[2]
steps = [(n, n + ".tmp"), (n + ".link", n), (n, n + ".link"), (n + ".tmp", n)]
while True:                      # keep flipping even when the code under test recreated or removed n
    for a, b in steps:
        try: os.rename(a, b)
        except OSError: pass' "$@"
}
swap "$SB/construct" d & swapper=$!
retire_fixture_stages
reset_tool
for i in $(seq 1 150); do req "r$i" code /sandbox/construct/d/f; FAKE_EDIT="race-$i" bridge; done
kill $swapper; wait $swapper 2>/dev/null || true
check "race: host file never shown to the tool ($(grep -c . "$T/tool.args" 2>/dev/null || echo 0) opened)" \
  ! grep -q "$SECRET" "$T/tool.seen" 2>/dev/null
check "race: host file never written"       victim_ok
check "race: at least one save was published or retained privately" \
  [ -n "$(find "$SB/construct" "$T/stage" \( -name f -o -name f.host-edit \) -type f -exec grep -l '^race-' {} +)" ]

# ================================================================================================
# Every run of the real script below goes through stubs: Podman, systemctl, pkexec, sudo and
# distrobox-host-exec only log their arguments, and HOME is a scratch directory. A regression (an
# argument that should be refused but is not) then deletes nothing real.
mkdir -p "$T/stub" "$T/dhome"
printf '%s' '{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read","keyctl"],"action":"SCMP_ACT_ALLOW"}]}' \
  > "$T/seccomp-default.json"
cat > "$T/stub/podman" <<EOF
#!/bin/sh
# The launcher's seccomp derivation asks for the host default profile; answer with a fixture, unlogged.
if [ "\${0##*/}" = podman ] && [ "\$*" = 'info --format {{.Host.Security.SECCOMPProfilePath}}' ]; then
  printf '%s\n' "$T/seccomp-default.json"; exit 0
fi
if [ "\${0##*/}" = podman ] && [ "\${1:-}" = --remote=false ]; then
  printf '%s\n' 'host-local Podman' >> "$T/stub.log"
  shift
fi
echo "\${0##*/} \$*" >> "$T/stub.log"
if [ "\${0##*/}" = podman ] && [ -n "\${STUB_ROLLBACK:-}" ]; then
  /usr/bin/python3 -IB "$REPO/tests/managed-launch-podman-fixture.py" "\$@"
  rc=\$?
  [ "\$rc" -eq 100 ] || exit "\$rc"
fi
list_volume_fixture() {
  mode=\$1 target=\${2:-}
  count=\$(grep -c '^podman volume ls -q\$' "$T/stub.log")
  if [ "\$mode" = names ]; then
    [ -n "\${STUB_VOLUME_LS_FAIL:-}" ] && return 125
    [ "\${STUB_VOLUME_LS_FAIL_AT:-}" = "\$count" ] && return 125
  else
    [ -n "\${STUB_VOLUME_INSPECT_FAIL:-}" ] && return 125
  fi
  printf '%b' "\${STUB_VOLUME_ROWS:-}" | while IFS= read -r row; do
    name=\${row%% *}
    if [ "\${STUB_VOLUME_DISAPPEARS:-}" = "\$name" ] && [ "\$count" -gt 1 ]; then continue; fi
    if [ "\${STUB_STORAGE_STAYS:-}" != "\$name" ] && [ "\${STUB_VOLUME_REMOVE_FAIL:-}" != "\$name" ] &&
       [ "\${STUB_VOLUME_IN_USE:-}" != "\$name" ] &&
       grep -Fqx "podman volume rm -- \$name" "$T/stub.log"; then continue; fi
    case "\$mode:\$target" in
      names:) printf '%s\n' "\$name" ;;
      metadata:--all|metadata:\$name) printf '%s\n' "\$row" ;;
    esac
  done
}
list_secret_fixture() {
  count=\$(grep -c '^podman secret ls --format {{.ID}} ' "$T/stub.log")
  [ -n "\${STUB_SECRET_LS_FAIL:-}" ] && return 125
  [ "\${STUB_SECRET_LS_FAIL_AT:-}" = "\$count" ] && return 125
  rows=\${STUB_SECRET_ROWS:-}
  if [ "\$count" -ge 3 ]; then rows=\$rows\${STUB_SECRET_LATE_ROWS:-}; fi
  printf '%b' "\$rows" | while read -r id name marker owner; do
    if [ "\${STUB_STORAGE_STAYS:-}" != "\$id" ] && [ "\${STUB_SECRET_REMOVE_FAIL:-}" != "\$id" ] &&
       grep -Fqx "podman secret rm -- \$id" "$T/stub.log"; then continue; fi
    printf '%s %s\n' "\$id" "\$name"
  done
}
# Optional lifecycle integration stub: every image/volume/pod operation stays in scratch.
if [ -n "\${STUB_SETUP:-}" ]; then
  setup_dir=\${STUB_SETUP_DIR:-"$T/lifecycle"}
  if [ "\$1 \${2:-} \${3:-} \${4:-}" = 'run -d --name oc-headless-chromium' ]; then
    printf '%s\\n' "\$*" > "\$setup_dir/headless.args"
  fi
  case "\$1 \${2:-}" in
    "pod ls")
      case "\$*" in *--format\ json*) echo "[]"; exit 0;; esac
      [ -s "\$setup_dir/builds" ] || exit 0;;
    "pod inspect")
      case "\$*" in *InfraContainerID*) echo "1111111111111111111111111111111111111111111111111111111111111111"; exit 0;; esac
      exit 0;;
    "image inspect")
      case "\$4" in *RepoTags*) echo 1; exit 0;; esac
      name=\$5; record="\$setup_dir/images/\$name"
      [ -f "\$record" ] || exit 125
      hash=\$(cat "\$record")
      epoch=""
      [ -f "\$record.epoch" ] && epoch=\$(cat "\$record.epoch")
      case "\$name" in oc-agent) id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;;
        *) id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;; esac
      case "\$4" in *oc.hash*) printf '%s %s %s\n' "\$id" "\$hash" "\$epoch";; *) echo "\$id";; esac
      exit 0;;
    "pod exists") exit 1;;
    "container inspect")
      case "\$*" in
        *State.Pid*) echo "4242"; exit 0;;
        *SandboxKey*) echo "/run/user/1000/netns/stub"; exit 0;;
        *1111111111111111111111111111111111111111111111111111111111111111*) echo "running"; exit 0;;
      esac
      exit 1;;
    "pod create")
      if [ -n "\${STUB_HOLD_POD:-}" ]; then
        : > "\$setup_dir/entered"
        while [ ! -e "\$setup_dir/release" ]; do sleep .05; done
      fi
      exit 0;;
    "pod rm") [ -n "\${STUB_DELETE_SIGNAL:-}" ] && : > "\$setup_dir/deleted"; exit 0;;
  esac
  if [ "\$1" = build ]; then
    shift; tag= hash= epoch=
    while [ \$# -gt 0 ]; do
      case "\$1" in
        -t) tag=\$2; shift 2;;
        --label)
          case "\$2" in
            oc.hash=*) hash=\${2#oc.hash=};;
            oc.built_epoch=*) epoch=\${2#oc.built_epoch=};;
          esac
          shift 2;;
        *) shift;;
      esac
    done
    echo "\$tag" >> "\$setup_dir/builds"
    sleep .3
    printf '%s\n' "\$hash" > "\$setup_dir/images/\$tag"
    printf '%s\n' "\$epoch" > "\$setup_dir/images/\$tag.epoch"
    exit 0
  fi
fi
case "\${0##*/}" in
  semodule)
    [ -n "\${STUB_SEMODULE_LIST_FAIL:-}" ] && exit 1
    printf '%b' "\${STUB_MODULES-400 oc_chromium cil\\n}"; exit 0 ;;
  pkexec|sudo)
    if [ "\$1" = semodule ] && [ "\$2" = -lfull ]; then
      [ -n "\${STUB_ELEV_LIST_FAIL:-}" ] && exit 1
      printf '%b' "\${STUB_MODULES-400 oc_chromium cil\\n}"; exit 0
    fi
    if [ "\$1" = semodule ]; then [ -n "\${STUB_REMOVE_FAIL:-}" ] && exit 1; exit 0; fi ;;
esac
case "\$1 \$2" in
  "pod ls")
    [ -n "\${STUB_LIST_PODS_FAIL:-}" ] && exit 125
    if [ "\${3:-}" = --format ]; then printf '%b' "\${STUB_UNLABELLED_PODS:-}"; fi
    [ -n "\${STUB_PODS_ABSENT:-}" ] && exit 0
    for name in oc oc-other; do
      if [ -n "\${STUB_POD_REMAINS:-}" ] || ! grep -Fqx "podman pod rm --ignore -f -- \$name" "$T/stub.log"; then
        printf '%s\\n' "\$name"
      fi
    done ;;
  "pod exists")
    [ -n "\${STUB_POD_EXISTS_FAIL:-}" ] && exit 125
    [ -n "\${STUB_PODS_ABSENT:-}" ] && exit 1
    if [ -z "\${STUB_POD_REMAINS:-}" ] && grep -Fqx "podman pod rm --ignore -f -- \$3" "$T/stub.log"; then exit 1; fi ;;
  "pod rm") [ -n "\${STUB_POD_REMOVE_FAIL:-}" ] && exit 125 ;;
  "volume exists"|"secret exists")
    [ "\${STUB_STORAGE_STAYS:-}" = "\$3" ] && exit 0
    if grep -Fqx "podman \$1 rm \$3" "$T/stub.log" || \
       grep -Fqx "podman \$1 rm -f \$3" "$T/stub.log"; then exit 1; fi ;;
  "volume rm")
    [ "\${STUB_VOLUME_REMOVE_FAIL:-}" = "\${4:-}" ] && exit 125
    if [ "\${3:-}" = -- ] && [ "\${STUB_VOLUME_IN_USE:-}" = "\${4:-}" ]; then exit 2; fi ;;
  "volume ls")
    if [ "\${4:-}" = --filter ]; then
      [ -n "\${STUB_VOLUME_LS_FAIL:-}" ] && exit 125
      printf '%b' "\${STUB_VOLUME_ROWS:-}" | awk '\$2 == 1 { print \$1 }'
    elif [ "\${STUB_VOLUME_ROWS+x}" ]; then list_volume_fixture names; exit \$?
    else printf '%b' "\${STUB_LEGACY_VOLUMES:-}"; fi ;;
  "volume inspect")
    if [ "\${5:-}" = --all ]; then list_volume_fixture metadata --all; else list_volume_fixture metadata "\${6:-}"; fi
    exit \$? ;;
  "secret rm") [ "\${STUB_SECRET_REMOVE_FAIL:-}" = "\${4:-\${3:-}}" ] && exit 125 ;;
  "secret ls")
    if [ "\${4:-}" = '{{.Name}}' ]; then
      [ -n "\${STUB_SECRET_LS_FAIL:-}" ] && exit 125; printf '%b' "\${STUB_SECRETS:-}"
    else list_secret_fixture; exit \$?; fi ;;
  "secret inspect")
    [ -n "\${STUB_SECRET_INSPECT_FAIL:-}" ] && exit 125
    printf '%b' "\${STUB_SECRET_ROWS:-}\${STUB_SECRET_LATE_ROWS:-}" | while read -r id name marker owner; do
      [ "\$id" = "\${6:-}" ] && printf '%s %s %s %s\n' "\$id" "\$name" "\$marker" "\$owner"
    done; exit 0 ;;
  "image inspect")  # STUB_IDS="name=id ...": the image each tag points to; images have no tags left
    case "\$*" in *RepoTags*) echo 0; exit 0 ;; esac
    for m in \${STUB_IDS:-}; do [ "\${m%%=*}" = "\$5" ] && { echo "\${m#*=}"; exit 0; }; done; exit 125 ;;
esac
if [ "\${0##*/}" = systemctl ]; then
  OC_TEST_BRIDGE_LOG="$T/stub.log" exec /usr/bin/bash "$REPO/tests/bridge-manager-fixture.sh" "\$@"
fi
exit 0
EOF
chmod +x "$T/stub/podman"
for c in systemctl pkexec sudo semodule; do ln -s podman "$T/stub/$c"; done
cat > "$T/stub/mv" <<EOF
#!/bin/sh
if [ -n "\${STUB_BRIDGE_PUBLISH_FAIL:-}" ]; then
  for arg in "\$@"; do last=\$arg; done
  case "\$last" in
    */oc-bridge.service) printf '%s\n' 'fixture bridge publication failed' >> "$T/stub.log"; exit 1 ;;
  esac
fi
exec /usr/bin/mv "\$@"
EOF
chmod +x "$T/stub/mv"
cat > "$T/stub/distrobox-host-exec" <<'EOF'
#!/usr/bin/env bash
set -eu
if [[ $1 == /usr/bin/bash ]]; then
  args=("$@")
  # Model a shared-looking path that points into the sandbox on the host only.
  if [[ ${args[-1]} == "$HOME/guest-only-path" ]]; then
    args[-1]="$HOME/opencode-sandbox/host-path"
  fi
  if [[ ${args[-2]} == bridge-stage && -n ${STUB_HOST_STAGE_PATH:-} ]]; then
    args[-1]=$STUB_HOST_STAGE_PATH
  fi
  if [[ ${args[-1]} == "$HOME/.config/systemd/user" && -n ${STUB_HOST_UNITS_PATH:-} ]]; then
    args[-1]=$STUB_HOST_UNITS_PATH
  fi
  exec "${args[@]}"
fi
if [[ -n ${STUB_ROLLBACK_STUB_PATH:-} ]]; then
  export PATH="$STUB_ROLLBACK_STUB_PATH:/usr/bin:/bin"
  if [[ $1 == timeout && ${2:-} == -k && ${3:-} == 5s &&
        ${4:-} == 70s && ${5:-} == podman ]]; then
    shift 5
    exec podman "$@"
  fi
  if [[ $1 == /usr/bin/python3 && ${3:-} == */oc-launch-recovery.py &&
        ${4:-} == run && ${STUB_ROLLBACK_DELAY_HOST:-} == 1 ]]; then
    (
      : > "$HOME/transport-dispatched"
      for _ in {1..400}; do
        if [[ -e $HOME/transport-continue ]]; then
          "$@"
          : > "$HOME/transport-finished"
          exit
        fi
        sleep .02
      done
    ) </dev/null >/dev/null 2>&1 &
    exit 124
  fi
fi
case $1 in
  cat|env|podman|systemctl|/usr/bin/python3) exec "$@" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$T/stub/distrobox-host-exec"
write_dns_stub() {
  local dst_tools=$1
  mkdir -p "$dst_tools"
  cat > "$dst_tools/oc_dns.py" <<PYEOF
import os, sys
cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
with open(${T@Q} + "/stub.log", "a", encoding="utf-8") as fh:
    fh.write("oc-dns " + " ".join(sys.argv[1:]) + "\n")
if cmd == "ensure-route" and os.environ.get("STUB_DNS_ENSURE_FAIL") == "1":
    raise SystemExit(1)
if cmd == "teardown-route" and os.environ.get("STUB_DNS_TEARDOWN_FAIL") == "1":
    raise SystemExit(1)
if cmd == "route-needs-elevation":
    print(os.environ.get("STUB_DNS_NEEDS_ELEV", "no"))
elif cmd == "ensure-route":
    print(os.environ.get("STUB_DNS_ENSURE_RESULT", "already-active"))
elif cmd == "teardown-route":
    print("removed")
PYEOF
  chmod 0644 "$dst_tools/oc_dns.py"
  printf '# stub route helper\n' > "$dst_tools/oc_dns_route.py"
  chmod 0644 "$dst_tools/oc_dns_route.py"
  cat > "$dst_tools/oc_elevate.py" <<PYEOF
import os, sys
sub = sys.argv[1] if len(sys.argv) > 1 else ""
log_path = ${T@Q} + "/stub.log"
if sub == "semodule-list":
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write("pkexec semodule -lfull\n")
    if os.environ.get("STUB_ELEV_LIST_FAIL") == "1":
        raise SystemExit(1)
    mods = os.environ.get("STUB_MODULES", "400 oc_chromium cil")
    if mods:
        print(mods)
    raise SystemExit(0)
if sub == "semodule-remove":
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write("pkexec semodule -X 400 -r oc_chromium\n")
    if os.environ.get("STUB_ELEV_DECLINE") == "1":
        raise SystemExit(10)
    if os.environ.get("STUB_REMOVE_FAIL") == "1":
        raise SystemExit(1)
    raise SystemExit(0)
if sub == "semodule-install":
    cils = [a for a in sys.argv[2:] if a.endswith(".cil")]
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write("pkexec semodule -i " + " ".join(cils) + "\n")
    if os.environ.get("STUB_ELEV_DECLINE") == "1":
        raise SystemExit(10)
    if os.environ.get("STUB_INSTALL_FAIL") == "1":
        raise SystemExit(1)
    raise SystemExit(0)
raise SystemExit(2)
PYEOF
  chmod 0644 "$dst_tools/oc_elevate.py"
}
mkdir -p "$T/stub-repo"
cp -r "$REPO"/oc-*.py "$REPO"/oc_*/ "$REPO/README.md" "$REPO/tools" "$T/stub-repo/"
launcher_copy "$T/stub-repo/oc-sandbox"
write_dns_stub "$T/stub-repo/tools"
STUB_SCRIPT="$T/stub-repo/oc-sandbox"
stubbed() { env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/stub:$PATH" "$STUB_SCRIPT" "$@"; }
seed_default_binding() {  # known fake installation used by deletion tests
  local state="$T/dhome/.local/share/oc-sandbox" directory="$T/dhome/.config/systemd/user/.oc-sandbox"
  (umask 077; mkdir -p "$directory"; printf '%s\n%s\n' "$state" "$state/bridge-stage" > "$directory/binding")
}
del() {  # args... -> log of stubbed commands
  seed_default_binding
  : > "$T/stub.log"
  stubbed "$@" >/dev/null 2>&1 </dev/null
  cat "$T/stub.log"
}

echo "argument validation (stubbed podman/systemctl; nothing real is touched)"
argfail() {  # expected-message-fragment args...: must exit 2 with that message
  local want=$1 out rc; shift
  out=$(stubbed "$@" 2>&1 </dev/null); rc=$?
  [[ $rc -eq 2 && $out == *"$want"* ]]
}
check "refuses publishing DevTools 9222"   argfail "refusing to publish pod port 9222" -P 18080:9222
check "refuses publishing Postgres 5432"   argfail "refusing to publish pod port 5432" -P 18080:5432
# The script refuses host ports below the host's ip_unprivileged_port_start; where that is 0 or 1
# every port is bindable and there is nothing to refuse. (The stubbed run reads this kernel's value.)
low=$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null || echo 1024)
if (( low > 1 )); then
  check "refuses privileged host port ($((low - 1)) < $low)" argfail "below" -P "$((low - 1)):80"
else echo "  skip  privileged host port (ip_unprivileged_port_start=$low: every port is bindable)"; fi
check "refuses duplicate host port"        argfail "given twice" -P 18080:80,18080:81
check "refuses malformed mapping"          argfail "is not PORT or HOSTPORT:PODPORT" -P bad:80
check "refuses out-of-range port"          argfail "ports are 1-65535" -P 18080:70000
check "refuses bad instance name"          argfail "invalid instance name" -i Bad
check "refuses reserved instance name"     argfail "invalid instance name" -i agent
check "refuses openai-relay instance name" argfail "invalid instance name" -i openai-relay
check "refuses openai-home instance name"  argfail "invalid instance name" -i openai-home
check "refuses -C with .."                 argfail "plain relative path" -C ../x
check "refuses absolute -C"                argfail "plain relative path" -C /etc
check "refuses -W with .."                 argfail "plain relative path" -W a/../b
check "refuses setup flags with -d"        argfail "only apply when setting up" -d -P 18080:80
check "refuses stray arguments"            argfail "unexpected argument" -i ok extra
check "refuses empty -i (no global -d)"    argfail "-i needs an instance name" -i "" -d -a -y

echo "host state outside the sandbox (stubbed)"
# The agent controls everything under $SB; host state (the image ledger above all) must not be there.
# The launcher names the distrobox dispatcher for host Python by its installed path, so a stand-in on
# PATH cannot replace it. Runs that model a distrobox use a scratch copy of the launcher that differs
# only in the account home and in that one binding, which points at the stand-in dispatcher.
mkdir "$T/fixture-launcher"
cp -r "$REPO"/oc-*.py "$REPO"/oc_*/ "$REPO/README.md" "$REPO/tools" "$T/fixture-launcher/"
write_dns_stub "$T/fixture-launcher/tools"
launcher_copy "$T/fixture-launcher/oc-sandbox" "$T/stub/distrobox-host-exec"
check "distrobox fixture launcher differs from the launcher only in the account home and the dispatcher binding" \
  test "$(diff "$SCRIPT" "$T/fixture-launcher/oc-sandbox" | grep -c '^[<>]')" = 4
pathrun() {  # VAR=value... -- script-args...: stderr+rc of a stubbed run with these variables
  local envs=() rc=0 out next_setting=$1 default_binding=1 option launcher=$STUB_SCRIPT
  while [[ $next_setting != -- ]]; do
    envs+=("$next_setting")
    case $next_setting in HOME=*|XDG_DATA_HOME=*) default_binding=0 ;; esac
    case $next_setting in CONTAINER_ID=*) launcher=$T/fixture-launcher/oc-sandbox ;; esac
    shift
    next_setting=$1
  done
  shift
  if (( default_binding )); then
    for option in "$@"; do [[ $option != -d ]] || { seed_default_binding; break; }; done
  fi
  : > "$T/stub.log"
  out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/stub:$PATH" "${envs[@]}" \
        "$launcher" "$@" 2>&1 </dev/null) || rc=$?
  printf '%s\nrc=%s\n' "$out" "$rc"
}
DSB=$T/dhome/opencode-sandbox; mkdir -p "$DSB/st/oc-sandbox" "$T/outer/oc-sandbox/h"
mkdir -p "$T/helper-repo"
cp "$SCRIPT" "$T/helper-repo/oc-sandbox"
printf 'open("%s", "w").write("executed")\n' "$T/helper-executed" > "$DSB/lock-helper.py"
ln -s "$DSB/lock-helper.py" "$T/helper-repo/oc-setup-lock.py"
helper_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/stub:$PATH" \
  bash "$T/helper-repo/oc-sandbox" -d -a -y 2>&1 </dev/null || true)
check "sandbox-linked lock helper refused" grep -q 'missing or unsafe oc-setup-lock.py' <<<"$helper_out"
check "sandbox-linked lock helper never executed" test ! -e "$T/helper-executed"
ln -s "$DSB/lock-helper.py" "$T/helper-repo/oc-bridge.py"
helper_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/stub:$PATH" \
  bash "$T/helper-repo/oc-sandbox" -n 2>&1 </dev/null || true)
check 'sandbox-linked bridge helper refused before setup' grep -q 'missing or unsafe oc-bridge.py' <<<"$helper_out"
out=$(pathrun OC_CODE_BIN="$DSB/editor" -- -n)
check 'sandbox-side editor executable refused' grep -q 'OC_CODE_BIN must be an absolute path outside the sandbox' <<<"$out"
out=$(pathrun OC_BCOMPARE_BIN=$'/host/editor\nextra' -- -n)
check 'newline in editor executable refused' grep -q 'OC_BCOMPARE_BIN must be an absolute path outside the sandbox' <<<"$out"
out=$(pathrun CONTAINER_ID=fixture OC_CODE_BIN="$T/dhome/guest-only-path" -- -n)
check 'editor path is refused when it enters the sandbox on the host only' \
  grep -q 'OC_CODE_BIN must be an absolute path outside the sandbox' <<<"$out"
out=$(pathrun CONTAINER_ID=fixture OC_PG_IMAGE=fixture OC_PG_USER=fixture \
  OC_PG_PASSWORD=fixture OC_PG_DB=fixture OC_PG_INIT_DIR="$T/dhome/guest-only-path" -- -p -n)
check 'Postgres init path is refused when it enters the sandbox on the host only' \
  grep -q 'refusing unsafe host Postgres init directory' <<<"$out"
out=$(pathrun CONTAINER_ID=fixture STUB_HOST_STAGE_PATH="$DSB/host-stage" -- -n)
check 'setup refuses staging that enters the sandbox on the host only' \
  grep -q 'unsafe host bridge staging directory' <<<"$out"
check 'unsafe stage is refused before systemd' ! grep -q '^systemctl' "$T/stub.log"
out=$(pathrun CONTAINER_ID=fixture STUB_HOST_STAGE_PATH="$DSB/host-stage" -- -d -a -y)
check 'global teardown refuses staging that enters the sandbox on the host only' \
  grep -q 'unsafe host bridge staging directory' <<<"$out"
check 'unsafe stage is refused before teardown removes pods' ! grep -q '^podman pod rm' "$T/stub.log"
mkdir -m 700 "$T/other-host-stage"
out=$(pathrun CONTAINER_ID=fixture STUB_HOST_STAGE_PATH="$T/other-host-stage" -- -n)
check 'setup refuses different launcher and host staging directory identities' \
  grep -q 'launcher and host see different bridge staging directories' <<<"$out"
mkdir -m 0777 "$T/unprotected-host-stage"
out=$(pathrun CONTAINER_ID=fixture STUB_HOST_STAGE_PATH="$T/unprotected-host-stage" -- -n)
check 'setup refuses an unprotected host staging directory' \
  grep -q 'unsafe host bridge staging directory' <<<"$out"
ln -s "$T/outer"$'\n' "$T/path-linebreak"
out=$(pathrun XDG_DATA_HOME="$T/path-linebreak" -- -l)
check 'line break in symlink target refused before path splitting' grep -q 'refusing to use' <<<"$out"
mkdir -p "$T/hid/hidraw0" "$T/usb/a/b"
ln -s "$T/usb/a/b" "$T/hid/hidraw0/device"
printf '\006\320\361' > "$T/usb/a/b/report_descriptor"
printf 'Vendor|\033\302\233\nother-device\n' > "$T/usb/manufacturer"
printf 'Product\r' > "$T/usb/product"
printf '0102' > "$T/usb/idVendor"
printf '0304' > "$T/usb/idProduct"
cat > "$T/check-hid.sh" <<EOF
set -euo pipefail
H=()
$(fn detect_keys | sed "s|/sys/class/hidraw|$T/hid|g")
detect_keys
EOF
check 'FIDO display metadata stays on the detected device record' \
  test "$(bash "$T/check-hid.sh")" = '/dev/hidraw0|Vendorother-device Product|0102:0304'
printf 'Vendor\302|\233\302\001\233\302\302\233\233' > "$T/usb/manufacturer"
check 'FIDO filtering cannot join bytes into terminal controls' \
  test "$(bash "$T/check-hid.sh")" = '/dev/hidraw0|Vendor Product|0102:0304'
if [[ -n $(fn fido_device_nodes) ]]; then
  check 'device argument selection accepts only hidraw paths' test \
    "$(eval "$(fn fido_device_nodes)"; fido_device_nodes <<< $'/dev/hidraw0|legitimate\nnot-a-device|text\n/dev/hidraw1 extra|text')" \
    = '/dev/hidraw0'
fi
A=$(printf 'a%.0s' {1..64})
printf '%s\n' "$A" > "$DSB/st/oc-sandbox/built-images"                 # forged by the agent
echo "$SECRET" > "$T/victim-file"; ln -s "$T/victim-file" "$DSB/st/oc-sandbox/built-images.new"
ln -sfn "$DSB" "$T/dlink"
out=$(pathrun XDG_DATA_HOME="$DSB/st" STUB_IDS="oc-agent=$A" -- -d -a -y)
check "state dir inside the sandbox: refused"         grep -qx 'rc=2' <<<"$out"
check "...before any podman call (forged ledger unused)" [ ! -s "$T/stub.log" ]
check "...planted ledger symlink target untouched"   grep -qx "$SECRET" "$T/victim-file"
sandbox_path_refusal='leads into the sandbox directory'
check "state dir reaching the sandbox via a symlink: refused" grep -q "$sandbox_path_refusal" \
  <<<"$(pathrun XDG_DATA_HOME="$T/dlink/st" -- -l)"
check "config dir inside the sandbox: refused"        grep -q "$sandbox_path_refusal" \
  <<<"$(pathrun XDG_CONFIG_HOME="$DSB/cfg" -- -l)"
# Reverse: an agent-owned symlink that points OUT of the sandbox when checked (and can be swapped
# later); a host symlink into the sandbox that hops back out; a '..' walk through the sandbox.
mkdir -p "$T/outside" "$T/outside2"; ln -sfn "$T/outside" "$DSB/xdg"; ln -sfn "$T/outside2" "$DSB/hop"
ln -sfn "$DSB/hop" "$T/hostlink"
check "agent symlink pointing outside: refused"       grep -q "$sandbox_path_refusal" \
  <<<"$(pathrun XDG_DATA_HOME="$DSB/xdg" -- -l)"
check "config via agent symlink pointing outside: refused" grep -q "$sandbox_path_refusal" \
  <<<"$(pathrun XDG_CONFIG_HOME="$DSB/xdg" -- -l)"
check "host link -> sandbox link -> outside: refused" grep -q "$sandbox_path_refusal" \
  <<<"$(pathrun XDG_DATA_HOME="$T/hostlink" -- -l)"
check "'..' through the sandbox: refused"             grep -q "$sandbox_path_refusal" \
  <<<"$(pathrun XDG_DATA_HOME="$DSB/../.local/share" -- -l)"
check "relative XDG_DATA_HOME: refused"               grep -qx 'rc=2' <<<"$(pathrun XDG_DATA_HOME=rel/share -- -l)"
ln -sfn "$T/outside" "$T/hostonly"
check "host-only symlink outside the sandbox: accepted" ! grep -qE 'refusing to use|rc=2' \
  <<<"$(pathrun XDG_DATA_HOME="$T/hostonly" -- -l)"
check "state dir containing the sandbox: refused"     grep -q 'sandbox directory .* is inside it' \
  <<<"$(pathrun HOME="$T/outer/oc-sandbox/h" XDG_DATA_HOME="$T/outer" -- -l)"
check "state dir outside the sandbox: accepted"       ! grep -qE 'refusing to use|rc=2' \
  <<<"$(pathrun XDG_DATA_HOME="$T/dhome/.local/share" -- -l)"

echo "delete scope (stubbed)"
inst_default_secret=1111111111111111111111111
inst_other_secret=2222222222222222222222222
inst_vol_rows=$'oc-pg 1 "default"\noc-dind 1 "default"\noc-dind-run 1 "default"\noc-other-pg 1 "other"\n'
inst_sec_rows="$inst_default_secret \"oc-pg-password\" 1 \"default\"
$inst_other_secret \"oc-other-pg-password\" 1 \"other\"
"
out=$(STUB_VOLUME_ROWS="$inst_vol_rows" STUB_SECRET_ROWS="$inst_sec_rows" del -i default -d -a -y)
check "-i default -d -a removes pod oc"                 grep -qx 'podman pod rm --ignore -f -- oc' <<<"$out"
check "-i default -d -a leaves other instances"         ! grep -q 'oc-other' <<<"$out"
check "-i default -d -a leaves bridge, images, login"   ! grep -qE '^systemctl|rmi|oc-home|semodule' <<<"$out"
check "-i default -d -a removes owned default volume without -f" grep -qx 'podman volume rm -- oc-pg' <<<"$out"
check "-i default -d -a never force-removes volumes"    ! grep -q '^podman volume rm -f ' <<<"$out"
check "-i default -d -a removes oc-dind-run before oc-dind" awk '
  /^podman volume rm -- oc-dind-run$/ {run = NR}
  /^podman volume rm -- oc-dind$/ {dind = NR}
  END {exit !(run && dind && run < dind)}
' <<<"$out"
check "-i default -d -a removes owned default secret by ID" grep -qx "podman secret rm -- $inst_default_secret" <<<"$out"
check "-i default -d -a leaves other instance secret"   ! grep -q "$inst_other_secret" <<<"$out"
out=$(STUB_BRIDGE_LOADED=oc-bridge.service del -d)
check "bare -d still removes every instance pod"        grep -qx 'podman pod rm --ignore -f -- oc-other' <<<"$out"
check 'bare -d stops the active bridge service' grep -qx 'systemctl --user stop oc-bridge.service' <<<"$out"
DSTATE=$T/dhome/.local/share/oc-sandbox
mkdir -m 700 -p "$DSTATE/bridge-stage/retained"
printf 'private edit\n' > "$DSTATE/bridge-stage/retained/save.txt"
out=$(pathrun -- -d)
check 'global teardown refuses a retained bridge session before removing pods' \
  grep -q 'staged editor sessions remain' <<<"$out"
check 'retained session prevents Podman removals' ! grep -q 'podman pod rm' "$T/stub.log"
check 'global teardown keeps the retained edit' grep -qx 'private edit' "$DSTATE/bridge-stage/retained/save.txt"
legacy_unit="$T/dhome/.config/systemd/user/oc-bridge.path"
printf '[Unit]\nDescription=Legacy bridge fixture\n' > "$legacy_unit"
mkdir -p "$T/bridge-install/images"
bridge_install_fixture() {
  pathrun STUB_SETUP=1 STUB_SETUP_DIR="$T/bridge-install" \
    OC_CHROMIUM_MODE=headless OC_OPENCODE_VERSION=keep "$@" -- -n
}
out=$(bridge_install_fixture STUB_BRIDGE_LOADED=oc-bridge.service)
check 'legacy watcher migration refuses while an old stage can have a live runner' \
  grep -q 'staged editor sessions remain' <<<"$out"
check 'blocked migration keeps the old unit file' test -f "$legacy_unit"
check 'blocked migration stops the drain before returning' \
  grep -qx 'systemctl --user stop oc-bridge.service' "$T/stub.log"
check 'blocked migration does not activate a new trigger' \
  ! grep -qE 'systemctl --user (enable --now|start) oc-bridge\.timer' "$T/stub.log"
unlink "$legacy_unit"
out=$(bridge_install_fixture 'STUB_BRIDGE_LOADED=oc-bridge.path oc-bridge.service')
check 'manager-loaded legacy bridge still requires recovery if its file is missing' \
  grep -q 'staged editor sessions remain' <<<"$out"
check 'missing legacy file does not bypass drain stop' \
  grep -qx 'systemctl --user stop oc-bridge.service' "$T/stub.log"
check 'unresolved missing-file migration preserves the retained edit' \
  grep -qx 'private edit' "$DSTATE/bridge-stage/retained/save.txt"

for fault in STUB_BRIDGE_STAYS_ACTIVE=1 STUB_BRIDGE_PENDING=oc-bridge.timer STUB_BRIDGE_MANAGER_FAIL=1; do
  out=$(bridge_install_fixture "$fault")
  check "bridge replacement fails closed on $fault" grep -Eq 'could not (quiesce|inspect)' <<<"$out"
  check "bridge remains disarmed on $fault" \
    ! grep -qE 'systemctl --user (enable --now|start) oc-bridge\.timer' "$T/stub.log"
done
out=$(bridge_install_fixture STUB_BRIDGE_STAYS_ACTIVE=1)
check 'active not-found record is refused before any stop' \
  ! grep -q '^systemctl --user stop ' "$T/stub.log"

out=$(bridge_install_fixture 'STUB_BRIDGE_LOADED=oc-bridge.timer oc-bridge.service' \
  STUB_BRIDGE_ACTIVE_TIMER=oc-bridge.timer STUB_BRIDGE_PUBLISH_FAIL=1)
check 'failed bridge publication happens after quiescing the active timer' awk '
  FNR == 1 {timer = drain = failure = 0}
  /^systemctl --user stop oc-bridge.timer$/ {timer = FNR}
  /^systemctl --user stop oc-bridge.service$/ {drain = FNR}
  /^fixture bridge publication failed$/ {failure = FNR}
  END {exit !(timer && timer < drain && drain < failure)}
' "$T/stub.log"
check 'timer is disabled before failed publication' grep -qE '^systemctl --user disable --quiet oc-bridge\.timer$' "$T/stub.log"
check 'partial publication does not rearm the timer' \
  ! grep -qE 'systemctl --user (enable (--quiet )?--now|start) oc-bridge\.timer' "$T/stub.log"
check 'partial publication preserves retained staged bytes' grep -qx 'private edit' "$DSTATE/bridge-stage/retained/save.txt"
for fault in STUB_BRIDGE_WRONG_FRAGMENT=oc-bridge.service STUB_BRIDGE_DROPIN=oc-bridge.service \
             STUB_BRIDGE_STOP_HOOK=fixture STUB_BRIDGE_STAGE="$T/foreign-stage"; do
  out=$(bridge_install_fixture STUB_BRIDGE_LOADED=oc-bridge.service "$fault")
  check "foreign or modified service refuses setup before stop on $fault" \
    grep -q 'could not quiesce' <<<"$out"
  check "unexpected unit is never stopped on $fault" ! grep -q '^systemctl --user stop ' "$T/stub.log"
done
ln -s "$DSTATE/bridge-stage" "$DSB/fixture-stage-alias"
out=$(bridge_install_fixture STUB_BRIDGE_LOADED=oc-bridge.service STUB_BRIDGE_STAGE="$DSB/fixture-stage-alias")
check 'untrusted alias to the installed stage cannot authorize service stop' grep -q 'could not quiesce' <<<"$out"
check 'untrusted alias is refused before any stop' ! grep -q '^systemctl --user stop ' "$T/stub.log"
unlink "$DSB/fixture-stage-alias"
for enablement in enabled enabled-runtime; do
  out=$(bridge_install_fixture STUB_BRIDGE_LOADED=oc-bridge.timer \
    STUB_BRIDGE_STILL_ENABLED=oc-bridge.timer STUB_BRIDGE_ENABLEMENT="$enablement")
  check "disable is insufficient when the timer remains $enablement" \
    grep -q 'activation remains enabled' <<<"$out"
  check "replacement checks fresh enablement after disable for $enablement" \
    grep -qx 'systemctl --user is-enabled oc-bridge.timer' "$T/stub.log"
done
out=$(bridge_install_fixture 'STUB_BRIDGE_LOADED=oc-bridge.timer oc-bridge.service' \
  STUB_BRIDGE_UPHOLD_AFTER_DISABLE=oc-bridge.service)
check 'new drain activation dependency after disable prevents publication' \
  grep -q 'activation remains enabled' <<<"$out"
check 'drain activation dependency prevents rearming the timer' \
  ! grep -qE '^systemctl --user enable (--quiet )?--now ' "$T/stub.log"
legacy_pre='STUB_BRIDGE_PRE_HOOK={ path=/usr/bin/sleep ; argv[]=/usr/bin/sleep 1 ; ignore_errors=no ; pid=0 }'
out=$(bridge_install_fixture 'STUB_BRIDGE_LOADED=oc-bridge.timer oc-bridge.service' \
  "$legacy_pre" STUB_BRIDGE_PUBLISH_FAIL=1)
check 'trusted historical pre-start passes the old drain recheck' \
  grep -qx 'fixture bridge publication failed' "$T/stub.log"
out=$(bridge_install_fixture 'STUB_BRIDGE_LOADED=oc-bridge.timer oc-bridge.service' "$legacy_pre")
check 'replacement with a historical hook is inspected after reload' \
  grep -qx 'systemctl --user daemon-reload' "$T/stub.log"
check 'replacement still rejects a pre-start hook' grep -q 'could not install the host bridge' <<<"$out"
check 'replacement with a pre-start hook is never activated' \
  ! grep -qE '^systemctl --user enable (--quiet )?--now ' "$T/stub.log"
global_units="$T/global-units"
for relation in wants requires upholds; do
  directory="$global_units/default.target.$relation"
  mkdir -p "$directory"
  ln -s "$T/absent.timer" "$directory/oc-bridge.timer"
  out=$(bridge_install_fixture STUB_BRIDGE_GLOBAL_UNITS="$global_units")
  check "dangling global $relation link blocks bridge publication" \
    grep -q 'activation remains enabled' <<<"$out"
  unlink "$directory/oc-bridge.timer"
done
out=$(pathrun STUB_BRIDGE_LOADED=oc-bridge.timer STUB_BRIDGE_STILL_ENABLED=oc-bridge.timer -- -d)
check 'global teardown refuses a timer that remains effectively enabled' \
  grep -q 'activation remains enabled' <<<"$out"
check 'enabled timer prevents Podman removal during teardown' ! grep -q '^podman pod rm' "$T/stub.log"
out=$(bridge_install_fixture STUB_BRIDGE_ENABLE_FAIL=1)
check 'replacement reports failed activation' grep -q 'could not install the host bridge' <<<"$out"
check 'failed enablement does not fall back to a direct start' \
  ! grep -qx 'systemctl --user start oc-bridge.timer' "$T/stub.log"
unlink "$DSTATE/bridge-stage/retained/save.txt"
rmdir "$DSTATE/bridge-stage/retained"
sym_real_root="$T/var-home"
sym_real_home="$sym_real_root/u"
mkdir -m 700 -p "$sym_real_home"
ln -s "$sym_real_root" "$T/sym-home"
sym_home="$T/sym-home/u"
out=$(bridge_install_fixture HOME="$sym_home" STUB_PODS_ABSENT=1)
check 'bridge install succeeds when HOME sits behind a symlink' \
  grep -qE '^systemctl --user enable --quiet --now oc-bridge\.timer$' "$T/stub.log"
check 'bridge install under symlink HOME writes canonical OC_BRIDGE_STAGE' \
  grep -qxF "Environment=\"OC_BRIDGE_STAGE=$sym_real_home/.local/share/oc-sandbox/bridge-stage\"" \
    "$sym_real_home/.config/systemd/user/oc-bridge.service"
check 'bridge install under symlink HOME writes canonical OC_SB' \
  grep -qxF "Environment=\"OC_SB=$sym_real_home/opencode-sandbox\"" \
    "$sym_real_home/.config/systemd/user/oc-bridge.service"
fixture_show=$(HOME="$sym_home" /usr/bin/bash "$REPO/tests/bridge-manager-fixture.sh" \
  --user show --all --property=Id oc-bridge.service)
check 'bridge fixture reports resolved OC_BRIDGE_STAGE from unit file' \
  grep -qF "OC_BRIDGE_STAGE=\"$sym_real_home/.local/share/oc-sandbox/bridge-stage\"" <<<"$fixture_show"
check 'bridge fixture expands %h runner with caller HOME spelling' \
  grep -qF "path=$sym_home/.local/bin/oc-bridge ; argv[]=$sym_home/.local/bin/oc-bridge" <<<"$fixture_show"
out=$(bridge_install_fixture HOME="$sym_home" STUB_PODS_ABSENT=1)
check 'repeated bridge install succeeds with existing unit under symlink HOME' \
  grep -qE '^systemctl --user enable --quiet --now oc-bridge\.timer$' "$T/stub.log"
out=$(bridge_install_fixture HOME="$sym_real_home" STUB_PODS_ABSENT=1)
check 'bridge install succeeds on canonical HOME relaunch after symlink HOME install' \
  grep -qE '^systemctl --user enable --quiet --now oc-bridge\.timer$' "$T/stub.log"
mkdir -m 700 -p "$T/other-bin" "$T/foreign"
cp "$sym_real_home/.local/bin/oc-bridge" "$T/other-bin/oc-bridge"
ln -s "$sym_real_home/.local/bin/oc-bridge" "$sym_real_home/opencode-sandbox/oc-bridge"
for bad_runner in "$T/foreign/other-runner" "$T/other-bin/oc-bridge" \
                  "$sym_home/opencode-sandbox/oc-bridge" "$sym_real_home/opencode-sandbox/oc-bridge"; do
  out=$(bridge_install_fixture HOME="$sym_home" STUB_PODS_ABSENT=1 STUB_BRIDGE_RUNNER="$bad_runner")
  check "bridge refuses unexpected runner ($bad_runner)" grep -q 'could not quiesce' <<<"$out"
  check "unexpected runner is refused before any stop ($bad_runner)" ! grep -q '^systemctl --user stop ' "$T/stub.log"
done
unlink "$sym_real_home/opencode-sandbox/oc-bridge"
for fault in STUB_LIST_PODS_FAIL STUB_POD_REMOVE_FAIL STUB_POD_REMAINS STUB_BRIDGE_STAYS_ACTIVE; do
  mkdir -p "$DSB/.bridge" "$DSTATE/build"
  : > "$DSB/.bridge/keep"
  out=$(pathrun "$fault=1" -- -d -a -y)
  check "teardown preserves bridge data on $fault" test -f "$DSB/.bridge/keep"
  check "teardown reports failure on $fault" ! grep -qx 'rc=0' <<<"$out"
  check "teardown preserves build state on $fault" test -d "$DSTATE/build"
done
mkdir -m 700 -p "$DSTATE/worktrees"
(umask 077; printf 'wt/repo/other\nrepo\nother\n' > "$DSTATE/worktrees/other")
other_vol_rows=$'oc-other-pg 1 "other"\noc-other-dind 1 "other"\noc-other-dind-run 1 "other"\n'
other_sec_id=3333333333333333333333333
other_sec_rows="$other_sec_id \"oc-other-pg-password\" 1 \"other\""$'\n'
for fault in STUB_VOLUME_REMOVE_FAIL=oc-other-pg STUB_VOLUME_IN_USE=oc-other-pg \
             STUB_SECRET_REMOVE_FAIL="$other_sec_id"; do
  out=$(pathrun STUB_VOLUME_ROWS="$other_vol_rows" STUB_SECRET_ROWS="$other_sec_rows" \
    "$fault" -- -i other -d -a -y)
  check "partial instance purge ($fault) reports failure" grep -q 'instance storage cleanup incomplete' <<<"$out"
  check "partial instance purge ($fault) retains selection" test -f "$DSTATE/worktrees/other"
done
for bad_owner in '0 ""' '1 "default"'; do
  out=$(pathrun STUB_VOLUME_ROWS=$'oc-other-pg '"$bad_owner"$'\n' -- -i other -d -a -y)
  check "instance -d -a refuses volume with ownership ($bad_owner)" \
    grep -q 'instance storage cleanup incomplete' <<<"$out"
  check "instance -d -a leaves unverified volume ($bad_owner) untouched" \
    ! grep -q '^podman volume rm ' "$T/stub.log"
  check "instance -d -a retains selection on unverified volume ($bad_owner)" \
    test -f "$DSTATE/worktrees/other"
  out=$(pathrun STUB_SECRET_ROWS="$other_sec_id \"oc-other-pg-password\" $bad_owner"$'\n' \
    -- -i other -d -a -y)
  check "instance -d -a refuses secret with ownership ($bad_owner)" \
    grep -q 'instance storage cleanup incomplete' <<<"$out"
  check "instance -d -a leaves unverified secret ($bad_owner) untouched" \
    ! grep -q '^podman secret rm ' "$T/stub.log"
  check "instance -d -a retains selection on unverified secret ($bad_owner)" \
    test -f "$DSTATE/worktrees/other"
done
out=$(pathrun STUB_VOLUME_ROWS=$'oc-other-dind 1 "other"\noc-other-dind-run 0 ""\n' \
  -- -i other -d -a -y)
check 'instance -d -a refuses prefix-colliding oc-other-dind when oc-other-dind-run stays' \
  grep -q 'instance storage cleanup incomplete' <<<"$out"
check 'instance -d -a never removes oc-other-dind when oc-other-dind-run is unverified' \
  ! grep -q '^podman volume rm ' "$T/stub.log"
out=$(pathrun STUB_VOLUME_ROWS="$other_vol_rows" STUB_SECRET_ROWS="$other_sec_rows" -- -i other -d -a -y)
check 'instance -d -a removes owned other volumes and secrets before clearing selection' \
  bash -c 'grep -qx "podman volume rm -- oc-other-dind-run" "$1" && grep -qx "podman volume rm -- oc-other-dind" "$1" && grep -qx "podman secret rm -- $2" "$1"' \
  _ "$T/stub.log" "$other_sec_id"
check 'instance -d -a clears only the stale selection record' test ! -e "$DSTATE/worktrees/other"
check 'clearing the selection record succeeds' grep -qx 'rc=0' <<<"$out"
out=$(pathrun STUB_POD_EXISTS_FAIL=1 -- -l)
check 'instance listing reports incomplete inventory' grep -q 'could not list instance pods' <<<"$out"
check 'instance listing prints no successful table on inventory failure' ! grep -q '^INSTANCE' <<<"$out"
echo 'global storage teardown (Podman stubbed; scratch HOME)'
volume_rows=$'oc-home 1 "shared"\noc-dind 1 "default"\noc-dind-run 1 "default"\noc-team-pg 1 "team"\nother 0 ""\n'
secret_default=aaaaaaaaaaaaaaaaaaaaaaaaa secret_team=bbbbbbbbbbbbbbbbbbbbbbbbb secret_other=ccccccccccccccccccccccccc
secret_rows="$secret_default \"oc-pg-password\" 1 \"default\"
$secret_team \"oc-team-pg-passfile\" 1 \"team\"
$secret_other \"other\" 0 \"\"
"
for name in empty owned; do
  mkdir -p "$DSTATE/build"
  if [[ $name == owned ]]; then
    out=$(pathrun STUB_VOLUME_ROWS="$volume_rows" STUB_SECRET_ROWS="$secret_rows" \
      STUB_SECRETS=$'oc-pg-password\noc-team-pg-passfile\nother\n' -- -d -a -y)
  else
    out=$(pathrun -- -d -a -y)
  fi
  check "-d -a ($name) completes" grep -qx 'rc=0' <<<"$out"
  check "-d -a ($name) retains the persistent setup lock" [ -f "$DSTATE/setup.lock" ]
  check "-d -a ($name) retains the lifecycle barrier" [ -f "$DSTATE/lifecycle.lock" ]
  check "-d -a ($name) removes other state"    [ ! -e "$DSTATE/build" ]
  check "-d -a ($name) removes SELinux module" grep -q 'semodule -X 400 -r oc_chromium' "$T/stub.log"
done
check 'global purge removes owned volumes by exact name without force, longer names first' \
  test "$(grep '^podman volume rm ' "$T/stub.log")" = $'podman volume rm -- oc-dind-run\npodman volume rm -- oc-team-pg\npodman volume rm -- oc-dind\npodman volume rm -- oc-home'
check 'global purge removes only owned secrets and uses full IDs' \
  test "$(grep '^podman secret rm ' "$T/stub.log")" = "$(printf 'podman secret rm -- %s\n' "$secret_default" "$secret_team")"
check 'global purge uses metadata only for secrets' ! grep -q -- --showsecret "$T/stub.log"
# Volumes and secrets hold logins and database passwords. Global -d -a must not report success or
# clear its records while one may remain: without the installation binding, no later run can remove
# what was left. The rest of the cleanup still runs, and the same command can be retried.
volume_one=$'oc-home 1 "shared"\n'
secret_one="$secret_default \"oc-pg-password\" 1 \"default\""$'\n'
for fault in STUB_VOLUME_REMOVE_FAIL=oc-home STUB_VOLUME_IN_USE=oc-home STUB_SECRET_REMOVE_FAIL="$secret_default" \
             STUB_STORAGE_STAYS=oc-home STUB_STORAGE_STAYS="$secret_default" \
             STUB_VOLUME_LS_FAIL=1 STUB_SECRET_LS_FAIL=1 \
             STUB_VOLUME_LS_FAIL_AT=3 STUB_SECRET_LS_FAIL_AT=3; do
  mkdir -p "$DSTATE/build" "$DSB/.bridge"
  : > "$DSB/.bridge/keep"
  out=$(pathrun "$fault" STUB_VOLUME_ROWS="$volume_one" STUB_SECRET_ROWS="$secret_one" \
    STUB_SECRETS=$'oc-pg-password\n' -- -d -a -y)
  check "global purge ($fault) returns failure" grep -qx 'rc=1' <<<"$out"
  check "global purge ($fault) reports incomplete cleanup" grep -q 'Cleanup incomplete; state retained' <<<"$out"
  check "global purge ($fault) retains state for retry" test -d "$DSTATE/build"
  check "global purge ($fault) retains the installation binding" \
    test -f "$T/dhome/.config/systemd/user/.oc-sandbox/binding"
  check "global purge ($fault) keeps the bridge spool" test -f "$DSB/.bridge/keep"
  check "global purge ($fault) still removes the SELinux module" \
    grep -q 'semodule -X 400 -r oc_chromium' "$T/stub.log"
done
check "a failed volume removal names the volume" \
  grep -q "could not verify removal of volume 'oc-home'" \
    <<<"$(pathrun STUB_VOLUME_ROWS="$volume_one" STUB_VOLUME_REMOVE_FAIL=oc-home -- -d -a -y)"
out=$(pathrun STUB_VOLUME_ROWS="$volume_one" STUB_SECRET_ROWS="$secret_one" -- -d -a -y)
check "global purge succeeds when retried without the fault" grep -qx 'rc=0' <<<"$out"
check "the retried purge clears the retained state" test ! -e "$DSTATE/build"

mkdir -p "$DSTATE/build"
out=$(pathrun STUB_VOLUME_ROWS=$'oc-home 0 ""\noc-pg 1 "team"\noc-team-openai-home 1 "default"\nforeign 1 "shared"\n' \
  STUB_SECRET_ROWS="$secret_default \"oc-pg-password\" 0 \"\"
$secret_team \"oc-team-pg-passfile\" 1 \"default\"
$secret_other \"foreign\" 1 \"shared\"
" STUB_SECRETS=$'oc-pg-password\noc-team-pg-passfile\nforeign\n' -- -d -a -y)
check 'global purge preserves legacy, mismatched and unexpected labelled storage' \
  ! grep -qE '^podman (volume|secret) rm' "$T/stub.log"
check 'unresolved storage prevents completion' grep -qx 'rc=1' <<<"$out"
check 'unresolved storage keeps the installation binding and state' \
  test -d "$DSTATE/build" -a -f "$T/dhome/.config/systemd/user/.oc-sandbox/binding"

secret_alias="$secret_other \"oc-default-pg-password\" 0 \"\""$'\n'
out=$(pathrun STUB_SECRET_ROWS="$secret_alias" STUB_SECRETS=$'oc-default-pg-password\n' -- -d -a -y)
check 'a legacy default-alias secret is kept untouched' ! grep -q '^podman secret rm' "$T/stub.log"
check 'a legacy default-alias secret makes the purge incomplete' grep -qx 'rc=1' <<<"$out"
check 'a legacy default-alias secret keeps the installation binding' \
  test -f "$T/dhome/.config/systemd/user/.oc-sandbox/binding"
mkdir -p "$T/alias-secret-home"
out=$(pathrun HOME="$T/alias-secret-home" STUB_PODS_ABSENT=1 \
  STUB_SECRET_ROWS="$secret_alias" STUB_SECRETS=$'oc-default-pg-password\n' -- -d -a -y)
check 'installation admission recognises the same unbound legacy default-alias secret' \
  grep -q 'legacy sandbox resources remain without an installation binding' <<<"$out"
out=$(pathrun STUB_SECRET_ROWS="$secret_one" STUB_SECRET_LATE_ROWS="$secret_alias" -- -d -a -y)
check 'final inventory detects a legacy alias absent from the initial inventory' grep -qx 'rc=1' <<<"$out"
check 'a final legacy alias retains binding and is never removed' \
  bash -c 'test -f "$1" && ! grep -Fxq "podman secret rm -- $2" "$3"' _ \
  "$T/dhome/.config/systemd/user/.oc-sandbox/binding" "$secret_other" "$T/stub.log"

for disappearance in '' oc-home; do
  out=$(pathrun STUB_VOLUME_ROWS="$volume_one"$'oc-home-foreign 0 ""\n' \
    STUB_VOLUME_DISAPPEARS="$disappearance" -- -d -a -y)
  check "global purge never removes a volume with an ambiguous prefix ($disappearance)" \
    ! grep -q '^podman volume rm' "$T/stub.log"
  check "global purge retains state when a prefix cannot be resolved ($disappearance)" grep -qx 'rc=1' <<<"$out"
done

out=$(pathrun STUB_VOLUME_ROWS="$volume_one"$'malformed\n' \
  STUB_SECRET_ROWS="$secret_one"$'bad-id "other" 0 ""\n' -- -d -a -y)
check 'malformed inventories prevent storage removal' ! grep -qE '^podman (volume|secret) rm' "$T/stub.log"
check 'malformed inventories prevent completion' grep -qx 'rc=1' <<<"$out"
out=$(pathrun STUB_VOLUME_ROWS="$volume_one" STUB_SECRET_ROWS="$secret_one" \
  STUB_VOLUME_LS_FAIL=1 STUB_SECRET_INSPECT_FAIL=1 -- -d -a -y)
check 'failed inventories prevent storage removal' ! grep -qE '^podman (volume|secret) rm' "$T/stub.log"
check 'failed inventories prevent completion' grep -qx 'rc=1' <<<"$out"
out=$(pathrun STUB_VOLUME_ROWS="$volume_one" STUB_VOLUME_INSPECT_FAIL=1 -- -d -a -y)
check 'missing volume inspection prevents removal' ! grep -q '^podman volume rm' "$T/stub.log"
check 'missing volume inspection prevents completion' grep -qx 'rc=1' <<<"$out"
out=$(pathrun STUB_SECRET_ROWS="$secret_one$secret_other \"$secret_default\" 0 \"\""$'\n' \
  STUB_SECRETS=$'oc-pg-password\n' -- -d -a -y)
check 'a secret naming the target ID blocks deletion' ! grep -q '^podman secret rm' "$T/stub.log"
check 'ambiguous secret ID retains state for retry' grep -qx 'rc=1' <<<"$out"

echo "shared setup and teardown barrier (Podman stubbed; scratch HOME)"
LIFE_REPO=$(mktemp -d /tmp/oc-life-sec.XXXXXX) || exit 2
launcher_copy "$LIFE_REPO/oc-sandbox"
cp "$REPO"/oc-*.py "$LIFE_REPO/"
mkdir -p "$LIFE_REPO/tools" "$LIFE_REPO/oc_remote"
cp "$REPO/oc_remote/templates.py" "$LIFE_REPO/oc_remote/"
cp "$REPO/tools/host_tools.py" "$REPO/tools/oc_net.py" "$LIFE_REPO/tools/"
write_dns_stub "$LIFE_REPO/tools"
python3 -B - "$LIFE_REPO/tools/oc_net.py" "$T/stub/podman" <<'PYCODE'
from pathlib import Path
import sys
p = Path(sys.argv[1])
text = p.read_text()
text = text.replace('PODMAN_BIN = "/usr/bin/podman"', f'PODMAN_BIN = {sys.argv[2]!r}', 1)
text = text.replace('CLEAN_ENV_KEYS = (', 'CLEAN_ENV_KEYS = ("STUB_ROLLBACK", "STUB_SETUP", ', 1)
text = text.replace(
    'def _cmd_ensure_netfilter(args: Sequence[str], env: Mapping[str, str]) -> int:',
    'def _cmd_ensure_netfilter(args: Sequence[str], env: Mapping[str, str]) -> int:\n    return 0\n\ndef _orig_cmd_ensure_netfilter(args: Sequence[str], env: Mapping[str, str]) -> int:',
    1,
)
p.write_text(text)
PYCODE
LIFE_SCRIPT="$LIFE_REPO/oc-sandbox"
LHOME=$T/lifecycle/home LSTATE=$T/lifecycle/home/.local/share/oc-sandbox
mkdir -p "$T/lifecycle/images" "$T/lifecycle/runtime" "$LHOME/.oh-my-zsh/custom/plugins/zsh-vi-mode" "$LSTATE/policy"
# Seed only the scratch policy marker, so these tests never invoke host SELinux tools.
sed -n '/^; SELinux type/,/^POL$/p' "$SCRIPT" | sed '$d' | sha256sum | cut -c1-16 > "$LSTATE/policy/installed"
python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); time.sleep(60)' "$T/lifecycle/runtime/wayland-0" &
LSOCK=$!
for _ in $(seq 1 100); do [[ -S $T/lifecycle/runtime/wayland-0 ]] && break; sleep .02; done
life_run() {
  env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME -u OC_CHROMIUM_MODE HOME="$LHOME" PATH="$T/stub:$PATH" \
    XDG_RUNTIME_DIR="$T/lifecycle/runtime" WAYLAND_DISPLAY=wayland-0 OC_OPENCODE_VERSION=keep \
    STUB_SETUP=1 "$@"
}
: > "$T/lifecycle/builds"; : > "$T/stub.log"
life_run timeout 30 "$LIFE_SCRIPT" -n -i first -K > "$T/lifecycle/first.out" 2>&1 </dev/null & P1=$!
life_run timeout 30 "$LIFE_SCRIPT" -n -i second -K > "$T/lifecycle/second.out" 2>&1 </dev/null & P2=$!
r1=0; wait "$P1" || r1=$?; r2=0; wait "$P2" || r2=$?
check "two scratch setups complete" test "$r1:$r2" = 0:0
check "agent image built once across concurrent setups" test "$(grep -c '^oc-agent$' "$T/lifecycle/builds")" = 1
check "chromium image built once across concurrent setups" test "$(grep -c '^oc-chromium$' "$T/lifecycle/builds")" = 1
check "keep skips update containers" ! grep -q 'oc-opencode-update' "$T/stub.log"
check "waiting setup names the holder" grep -qE 'Waiting for setup \(pid=[0-9]+ instance=(first|second)\)' "$T/lifecycle/first.out" "$T/lifecycle/second.out"
check "healthy first start prints no Python traceback" \
  bash -c '! grep -q "Traceback (most recent call last)" "$1" "$2"' _ "$T/lifecycle/first.out" "$T/lifecycle/second.out"
: > "$T/stub.log"
life_run env -u OC_OPENCODE_VERSION timeout 30 "$LIFE_SCRIPT" -n -i baked-default -K > "$T/lifecycle/baked.out" 2>&1 </dev/null
rc=$?
check "default baked mode skips update containers" sh -c \
  "[ '$rc' -eq 0 ] && ! grep -q 'oc-opencode-update' '$T/stub.log' && ! grep -q 'warning: image' '$T/lifecycle/baked.out'"
printf '%s\n' "$(( $(date -u +%s) - 20 * 86400 ))" > "$T/lifecycle/images/oc-chromium.epoch"
life_run env -u OC_OPENCODE_VERSION timeout 30 "$LIFE_SCRIPT" -n -i stale-chrome -K > "$T/lifecycle/stale.out" 2>&1 </dev/null
rc=$?
check "stale Chromium image emits age warning with -r guidance" sh -c \
  "[ '$rc' -eq 0 ] && grep -q \"warning: image 'oc-chromium' is 20 days old\" '$T/lifecycle/stale.out' && grep -q 'oc-sandbox -r' '$T/lifecycle/stale.out'"
printf '%s\n' "$(date -u +%s)" > "$T/lifecycle/images/oc-chromium.epoch"
for mode in '' invalid; do
  : > "$T/stub.log"
  life_run env OC_CHROMIUM_MODE="$mode" "$LIFE_SCRIPT" -n -i invalid-mode > "$T/lifecycle/chrome-mode.out" 2>&1
  rc=$?
  check "invalid Chromium mode ($mode) is refused before Podman" sh -c \
    "[ '$rc' -eq 2 ] && grep -q 'OC_CHROMIUM_MODE must be' '$T/lifecycle/chrome-mode.out' && [ ! -s '$T/stub.log' ]"
done
life_run env WAYLAND_DISPLAY=unused-socket "$LIFE_SCRIPT" -n -i wayland-default > "$T/lifecycle/default.out" 2>&1
rc=$?
check "default Chromium still requires a Wayland socket" sh -c \
  "[ '$rc' -ne 0 ] && grep -q 'No Wayland socket' '$T/lifecycle/default.out'"
: > "$T/lifecycle/headless.args"
life_run env OC_CHROMIUM_MODE=headless WAYLAND_DISPLAY=unused-socket timeout 30 "$LIFE_SCRIPT" -n -i headless \
  > "$T/lifecycle/headless.out" 2>&1
rc=$?
check "headless setup succeeds without a Wayland socket or -K" test "$rc" -eq 0
browser_args=$(cat "$T/lifecycle/headless.args")
check "headless Chromium uses no display or physical keys" sh -c '
    case $1 in (*--headless*) ;; (*) exit 1;; esac
    case $1 in (*WAYLAND_DISPLAY*|*/run/xdg*|*--device*|*/run/udev*) exit 1;; esac
' fixture "$browser_args"
setup_inode=$(stat -c '%d:%i' "$LSTATE/setup.lock" 2>/dev/null || true)
life_inode=$(stat -c '%d:%i' "$LSTATE/lifecycle.lock" 2>/dev/null || true)
life_run env STUB_HOLD_POD=1 timeout 30 "$LIFE_SCRIPT" -n -i third -K > "$T/lifecycle/third.out" 2>&1 </dev/null & P3=$!
for _ in $(seq 1 200); do [[ -e $T/lifecycle/entered ]] && break; sleep .02; done
check "setup reached per-instance pod creation" test -e "$T/lifecycle/entered"
life_run env STUB_DELETE_SIGNAL=1 timeout 30 "$LIFE_SCRIPT" -d -a -y > "$T/lifecycle/delete.out" 2>&1 </dev/null & P4=$!
sleep .4
check "global teardown waits while instance creation is active" test ! -e "$T/lifecycle/deleted"
touch "$T/lifecycle/release"
r3=0; wait "$P3" || r3=$?; r4=0; wait "$P4" || r4=$?
check "setup and subsequent teardown complete" test "$r3:$r4" = 0:0
check "teardown proceeds after instance creation" test -e "$T/lifecycle/deleted"
check "setup lock inode survives global teardown" test "$setup_inode" = "$(stat -c '%d:%i' "$LSTATE/setup.lock" 2>/dev/null || true)"
check "lifecycle lock inode survives global teardown" test "$life_inode" = "$(stat -c '%d:%i' "$LSTATE/lifecycle.lock" 2>/dev/null || true)"
kill "$LSOCK" 2>/dev/null || true; wait "$LSOCK" 2>/dev/null || true
rm -rf "$LIFE_REPO"

echo "new pod rollback on failed managed launch (Podman stubbed; scratch HOME)"
MANAGED_REPO=$(mktemp -d /tmp/oc-managed-launch.XXXXXX) || exit 2
launcher_copy "$MANAGED_REPO/oc-sandbox" "$T/stub/distrobox-host-exec"
cp "$REPO"/oc-*.py "$MANAGED_REPO/"
mkdir -p "$MANAGED_REPO/tools" "$MANAGED_REPO/oc_remote"
cp "$REPO/oc_remote/templates.py" "$MANAGED_REPO/oc_remote/"
cp "$REPO/tools/host_tools.py" "$REPO/tools/oc_net.py" "$MANAGED_REPO/tools/"
write_dns_stub "$MANAGED_REPO/tools"
python3 -B - "$MANAGED_REPO/tools/oc_net.py" "$T/stub/podman" <<'PYCODE'
from pathlib import Path
import sys
p = Path(sys.argv[1])
text = p.read_text()
text = text.replace('PODMAN_BIN = "/usr/bin/podman"', f'PODMAN_BIN = {sys.argv[2]!r}', 1)
text = text.replace('CLEAN_ENV_KEYS = (', 'CLEAN_ENV_KEYS = ("STUB_ROLLBACK", "STUB_SETUP", ', 1)
text = text.replace(
    'def _cmd_ensure_netfilter(args: Sequence[str], env: Mapping[str, str]) -> int:',
    'def _cmd_ensure_netfilter(args: Sequence[str], env: Mapping[str, str]) -> int:\n    return 0\n\ndef _orig_cmd_ensure_netfilter(args: Sequence[str], env: Mapping[str, str]) -> int:',
    1,
)
p.write_text(text)
PYCODE
if [[ -f $MANAGED_REPO/oc-launch-recovery.py ]]; then
  python3 -B - "$MANAGED_REPO/oc-launch-recovery.py" "$T/stub/podman" <<'PYCODE'
from pathlib import Path
import sys

source = Path(sys.argv[1])
code = source.read_text()
pin = f"\ndef _trusted_podman():\n    return {sys.argv[2]!r}\n\n"
fault = """
if os.environ.get("STUB_ANCESTOR_SYNC_FAILURE") == "1":
    real_sync = os.fsync

    def fixture_sync(fd):
        if os.readlink(f"/proc/self/fd/{fd}").endswith("/.local/share"):
            raise OSError("fixture ancestor sync failure")
        real_sync(fd)

    os.fsync = fixture_sync

"""
source.write_text(code.replace('if __name__ == "__main__":', pin + fault + 'if __name__ == "__main__":'))
PYCODE
fi
cat > "$MANAGED_REPO/oc-openai-session.py" <<'PYCODE'
import json, os, pathlib, signal, sys, time

home = pathlib.Path(os.environ["HOME"])
(home / "launcher-pid").write_text(str(os.getppid()))
mode = (home / "rollback-mode").read_text().strip()
with os.fdopen(3, "rb") as owner:
    json.loads(owner.readline())
    if mode == "early-failure":
        sys.exit(19)
    os.write(4, b"ADMITTED\n")
    placement = owner.readline()
    if not placement:
        sys.exit(19)
    (home / "placement-arrived").write_bytes(placement)
    if mode == "ambiguous":
        sys.exit(19)
    if mode == "guard-lost":
        lock = home / ".local/share/oc-sandbox/worktrees/default.lock"
        guard = int(lock.read_text().split("guard=", 1)[1].strip())
        try:
            pidfd = os.pidfd_open(guard)
        except ProcessLookupError:
            pass  # Previous launchers release this guard before reaching the fixture.
        else:
            try:
                process = pathlib.Path(f"/proc/{guard}")
                parent = int((process / "stat").read_text().rpartition(") ")[2].split()[1])
                command = (process / "cmdline").read_bytes().split(b"\0")
                if (parent == os.getppid() and b"worktree" in command
                        and os.fsencode(pathlib.Path(__file__).with_name("oc-setup-lock.py")) in command):
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
            finally:
                os.close(pidfd)
    if mode == "created":
        os.write(4, b"CREATED\n")
        os.close(4)
        time.sleep(.25)
        sys.exit(23)
    child_failure = b"FAILED_SAFE\n" if mode != "malformed" else b"FAILED_SAFE\nEXTRA"
    os.write(4, child_failure)
    os.close(4)
    owner.read()
    print("fixture: session lock failure after placement", file=sys.stderr)
    sys.exit(19)
PYCODE

rollback_case() {
  local name=$1 mode=$2 rc=0; shift 2
  local -a transport=()
  if [[ -n ${STUB_ROLLBACK_PATH_TRAP:-} ]]; then
    transport=(PATH="$T/rollback-path-trap:$T/stub:$PATH" STUB_SETUP_PODMAN="$T/stub/podman")
  fi
  if [[ -n ${STUB_ROLLBACK_DELAY_HOST:-} ]]; then
    transport=(CONTAINER_ID=fixture STUB_ROLLBACK_STUB_PATH="$T/stub")
  fi
  local scratch="$T/managed-homes/$name" state="$T/managed-homes/$name/.local/share/oc-sandbox"
  mkdir -p "$scratch/.oh-my-zsh/custom/plugins/zsh-vi-mode" "$state/policy" "$scratch/.config/oc-sandbox"
  sed -n '/^; SELinux type/,/^POL$/p' "$SCRIPT" | sed '$d' | sha256sum | cut -c1-16 > "$state/policy/installed"
  printf '# Fixture enables managed launch without a provider flag.\n' > "$scratch/.config/oc-sandbox/providers.toml"
  printf '%s\n' "$mode" > "$scratch/rollback-mode"
  : > "$T/stub.log"
  life_run env HOME="$scratch" STUB_ROLLBACK=1 OC_CHROMIUM_MODE=headless "${transport[@]}" \
    OC_PG_IMAGE=fixture OC_PG_USER=fixture OC_PG_PASSWORD=fixture OC_PG_DB=fixture OC_PG_INIT_DIR=/nonexistent \
    timeout 35 "$MANAGED_REPO/oc-sandbox" "$@" > "$scratch/launch.out" 2>&1 </dev/null || rc=$?
  printf '%s\n' "$rc" > "$scratch/launch.rc"
}

rollback_case safe safe
safe_home=$T/managed-homes/safe
check 'managed failure reaches accepted placement' test -s "$safe_home/placement-arrived"
check 'managed failure keeps the broker exit status' grep -qx 19 "$safe_home/launch.rc"
check 'managed pre-create broker failure retires the new pod and Chromium' test ! -e "$safe_home/stub-pods/oc.json"
check 'fresh rollback selects Chromium by full ID and launch token' grep -Eq \
  '^podman rm -f --filter id=\^([0-9a-f]{64})\$ --filter label=oc.launch=[0-9a-f]{32}$' "$T/stub.log"
check 'fresh rollback removes only the full-ID pod without force' grep -Eq '^podman pod rm -- [0-9a-f]{64}$' "$T/stub.log"
check 'fresh rollback preserves storage and secrets' ! grep -Eq '^podman (volume|secret|image) rm' "$T/stub.log"
check 'fresh rollback confirms exact absence on host-local Podman' grep -Eq '^podman pod exists -- [0-9a-f]{64}$' "$T/stub.log"
check 'fresh rollback clears the recovery receipt after exact absence' \
  test ! -e "$safe_home/.local/share/oc-sandbox/worktrees/default.launch-rollback"

rollback_case sidecar safe -D
sidecar_home=$T/managed-homes/sidecar
check 'managed failure retires the new pod with Chromium and DinD' test ! -e "$sidecar_home/stub-pods/oc.json"
check 'each newly created sidecar gets its own verified removal' test "$(grep -c '^podman rm -f --filter id=' "$T/stub.log")" -eq 2

rollback_case chromium chromium-failed
chrome_home=$T/managed-homes/chromium
check 'Chromium setup failure never delivers placement' test ! -e "$chrome_home/placement-arrived"
check 'Chromium setup failure keeps the Podman exit status' grep -qx 125 "$chrome_home/launch.rc"
check 'Chromium setup failure retires its partially created pod' test ! -e "$chrome_home/stub-pods/oc.json"

for mode in ambiguous malformed foreign collision guard-lost; do
  rollback_case "$mode" "$mode"
  fixture_home=$T/managed-homes/$mode
  check "managed failure retains the pod on $mode" test -e "$fixture_home/stub-pods/oc.json"
  check "managed failure does not attempt removal on $mode" ! grep -Eq '^podman (rm|pod rm)' "$T/stub.log"
  check "managed failure reports incomplete cleanup on $mode" grep -Fq 'Managed launch cleanup incomplete' "$fixture_home/launch.out"
done

rollback_case remove-failed remove-failed
failed_home=$T/managed-homes/remove-failed
check 'cleanup removal failure and second signal preserve broker status' grep -qx 19 "$failed_home/launch.rc"
check 'failed removal and second signal preserve the labelled pod' test -e "$failed_home/stub-pods/oc.json"
check 'failed removal and second signal still report incomplete cleanup' \
  grep -Fq 'Managed launch cleanup incomplete' "$failed_home/launch.out"

rollback_case inspect inspect-failed
inspect_home=$T/managed-homes/inspect
inspect_hold=$inspect_home/.local/share/oc-sandbox/worktrees/default.launch-rollback
check 'failed post-create inspection retains the durable pre-create intent' test -s "$inspect_hold"
check 'failed inspection makes no cleanup mutation' ! grep -Eq '^podman (rm|pod rm)' "$T/stub.log"
rollback_case inspect safe
check 'relaunch with an unresolved pre-create intent refuses setup' \
  grep -Fq 'unresolved managed launch recovery' "$inspect_home/launch.out"
check 'relaunch with a recovery intent performs no pod create' ! grep -Fq 'podman pod create' "$T/stub.log"
rollback_case inspect empty-inventory -d -a -y
check 'global teardown respects the receipt with an omitted Podman row' \
  grep -Fq 'unresolved managed launch recovery' "$inspect_home/launch.out"
check 'global teardown keeps a receipt despite empty inventory' test -s "$inspect_hold"
check 'global teardown refuses before disarm or Podman mutation' \
  ! grep -Eq '^systemctl|^podman (pod rm|volume rm|secret rm|rmi)' "$T/stub.log"
printf '%s\n' malformed > "$inspect_hold"
rollback_case inspect empty-inventory -d -a -y
check 'global teardown refuses on a malformed receipt' \
  grep -Fq 'unresolved managed launch recovery' "$inspect_home/launch.out"
check 'global teardown retains malformed recovery evidence' grep -qx malformed "$inspect_hold"

rollback_case partial partial -p
partial_home=$T/managed-homes/partial
check 'partial rollback keeps the original broker status' grep -qx 19 "$partial_home/launch.rc"
check 'partial rollback removes only Chromium before Postgres fails' \
  grep -q 'oc-postgres' "$partial_home/stub-pods/oc.json"
check 'partial rollback no longer has a Chromium member' \
  ! grep -q 'oc-chromium' "$partial_home/stub-pods/oc.json"
check 'completed removal failure retains the recovery hold' \
  test -s "$partial_home/.local/share/oc-sandbox/worktrees/default.launch-rollback"
rollback_case partial safe -i default -d -y
check 'named teardown respects the partial rollback hold' \
  grep -Fq 'unresolved managed launch recovery' "$partial_home/launch.out"

mkdir "$T/rollback-path-trap"
cat > "$T/rollback-path-trap/podman" <<'EOF'
#!/usr/bin/bash
if [[ ${1:-} == --remote=false ]]; then
  touch "$HOME/path-cleanup-invoked"
  exit 87
fi
exec "$STUB_SETUP_PODMAN" "$@"
EOF
chmod +x "$T/rollback-path-trap/podman"
STUB_ROLLBACK_PATH_TRAP=1 rollback_case pinned-path retained-pod
pinned_home=$T/managed-homes/pinned-path
check 'cleanup uses verified host Podman despite a conflicting PATH entry'   test -s "$pinned_home/placement-arrived" -a -e "$pinned_home/pod-remove-attempted"     -a ! -e "$pinned_home/path-cleanup-invoked"
check 'pinned Podman reports a surviving full ID and preserves the recovery hold'   test -s "$pinned_home/.local/share/oc-sandbox/worktrees/default.launch-rollback"

rollback_case retained retained-pod
retained_home=$T/managed-homes/retained
check 'a surviving full ID retains recovery after reported pod removal success' \
  test -s "$retained_home/.local/share/oc-sandbox/worktrees/default.launch-rollback"

STUB_ANCESTOR_SYNC_FAILURE=1 rollback_case ancestor safe
ancestor_home=$T/managed-homes/ancestor
check 'ancestor fsync failure prevents Podman pod create and cleanup'   ! grep -Eq '^podman (pod create|pod rm|rm -f --filter)' "$T/stub.log"
check 'ancestor fault reaches receipt durability before creating a pod'   grep -Fq 'fixture ancestor sync failure' "$ancestor_home/launch.out"
check 'ancestor fault leaves the new receipt directory in place'   test -d "$ancestor_home/.local/share/oc-sandbox/worktrees"
rollback_case ancestor created
check 'removing ancestor fault lets the same installation start' grep -qx 23 "$ancestor_home/launch.rc"
check 'retry creates the pod and reaches CREATED after syncing the existing directories'   test -s "$ancestor_home/placement-arrived"

group_home=$T/managed-homes/group
mkdir -p "$group_home/.oh-my-zsh/custom/plugins/zsh-vi-mode" "$group_home/.config/oc-sandbox"   "$group_home/.local/share/oc-sandbox/policy"
sed -n '/^; SELinux type/,/^POL$/p' "$SCRIPT" | sed '$d' | sha256sum | cut -c1-16   > "$group_home/.local/share/oc-sandbox/policy/installed"
touch "$group_home/.config/oc-sandbox/providers.toml"
printf '%s\n' group-signal > "$group_home/rollback-mode"
group_signal_rollback() {
  life_run env HOME="$group_home" STUB_ROLLBACK=1 OC_CHROMIUM_MODE=headless     python3 -B - "$MANAGED_REPO/oc-sandbox" <<'PYCODE'
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

home = Path(os.environ["HOME"])
state = home / ".local/share/oc-sandbox"

def wait_marker(marker, timeout):
    deadline = time.monotonic() + timeout
    while not (home / marker).exists() and time.monotonic() < deadline:
        time.sleep(.02)
    assert (home / marker).exists(), f"missing {marker}"

def child_holds(parent, path, mode):
    """A direct child of parent holds this lock itself. The waiting launch shares
    the lifecycle lock, so trying to take the lock would not show who has it."""
    wanted = path.stat()
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if int((proc / "stat").read_text().rpartition(") ")[2].split()[1]) != parent:
                continue
            for entry in (proc / "fd").iterdir():
                if not os.path.samestat(entry.stat(), wanted):
                    continue
                for line in (proc / "fdinfo" / entry.name).read_text().splitlines():
                    fields = line.split()
                    if fields[:1] == ["lock:"] and fields[2:6] == ["FLOCK", "ADVISORY", mode, proc.name]:
                        return True
        except (OSError, ValueError, IndexError):
            continue
    return False

def assert_guards_held():
    for path, mode in ((state / "lifecycle.lock", "READ"), (state / "worktrees/default.lock", "WRITE")):
        assert child_holds(launch.pid, path, mode), f"guard released during cleanup: {path.name}"

with (home / "launch.out").open("w") as log:
    launch = subprocess.Popen([sys.argv[1]], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                              start_new_session=True)
    launchers = [launch]
    try:
        wait_marker("chromium-started", 12)
        # The simulated cleanup below pauses for seven seconds only. The same launch goes
        # through the complete shared setup first, so it starts while this one still holds
        # the worktree lock; the simulated browser start keeps it there for 30 seconds.
        with (home / "same-launch.out").open("w") as same_log:
            same = subprocess.Popen(
                [sys.argv[1], "-n"], env={**os.environ, "STUB_SAME_INSTANCE": "1"},
                stdin=subprocess.DEVNULL, stdout=same_log, stderr=same_log, start_new_session=True,
            )
        launchers.append(same)
        deadline = time.monotonic() + 20
        while "Waiting for worktree" not in (home / "same-launch.out").read_text():
            assert same.poll() is None, f"same launch ended with status {same.returncode} before the worktree lock"
            assert time.monotonic() < deadline, "same launch did not reach the worktree lock in time"
            time.sleep(.02)
        os.killpg(launch.pid, signal.SIGTERM)
        wait_marker("cleanup-started", 8)
        assert_guards_held()
        with (home / "other-launch.out").open("w") as other_log:
            other = subprocess.Popen(
                [sys.argv[1], "-n", "-i", "parallel"], stdin=subprocess.DEVNULL,
                stdout=other_log, stderr=other_log, start_new_session=True,
            )
            launchers.append(other)
            wait_marker("other-create-attempt", 6)
            assert same.poll() is None
            assert not (home / "same-create-attempt").exists()
            assert (home / "stub-pods/oc.json").exists(), "rollback is no longer paused"
            os.kill(launch.pid, signal.SIGTERM)
            assert_guards_held()
            (home / "cleanup-continue").touch()
            assert launch.wait(timeout=10) == 143
            assert same.wait(timeout=10) == 38
            assert other.wait(timeout=10) == 0
            assert (home / "same-create-attempt").exists()
            assert not (home / "stub-pods/oc.json").exists()
            assert (home / "stub-pods/oc-parallel.json").exists()
    finally:
        for process in launchers:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
PYCODE
}
check 'public launches serialize by instance during group-signal rollback' group_signal_rollback

STUB_ROLLBACK_DELAY_HOST=1 rollback_case delayed safe
delayed_home=$T/managed-homes/delayed
delayed_hold=$delayed_home/.local/share/oc-sandbox/worktrees/default.launch-rollback
check 'timeout in distrobox leaves a dispatched host mutation and holds recovery' \
  test -e "$delayed_home/transport-dispatched" -a -s "$delayed_hold"
check 'timeout in distrobox retains original broker status' grep -qx 19 "$delayed_home/launch.rc"
rollback_case delayed safe
check 'late host mutation is fenced from new launches' \
  grep -Fq 'unresolved managed launch recovery' "$delayed_home/launch.out"
rollback_case delayed empty-inventory -d -a -y
check 'late host mutation is fenced from global teardown' \
  grep -Fq 'unresolved managed launch recovery' "$delayed_home/launch.out"
touch "$delayed_home/transport-continue"
for _ in {1..100}; do [[ -e $delayed_home/transport-finished ]] && break; sleep .02; done
check 'a late host command cannot clear the hold on its own' \
  test -e "$delayed_home/transport-finished" -a -s "$delayed_hold"

LAUNCH_TOKEN=forged NEW_POD_CONFIRMED=1 MANAGED_QUIESCENT=1 MANAGED_FAILED_SAFE=1 \
  PLACEMENT_SENT=1 MANAGED_PHASE_ERROR=forged rollback_case inherited early-failure
check 'inherited phase state cannot dispatch pod mutation after admission failure' \
  ! grep -Eq '^podman (pod create|pod rm|rm -f --filter)' "$T/stub.log"

rollback_case created created
created_home=$T/managed-homes/created
check 'successful handoff keeps later worker exit status' grep -qx 23 "$created_home/launch.rc"
check 'successful handoff retains the prepared pod on later worker exit' test -e "$created_home/stub-pods/oc.json"

rollback_case reused safe -n
reuse_home=$T/managed-homes/reused
check 'managed setup-only still succeeds and keeps its pod' grep -qx 0 "$reuse_home/launch.rc"
reuse_pod=$(< "$reuse_home/stub-pods/oc.json")
rollback_case reused safe
check 'broker failure does not alter an existing pod or Chromium config' \
  test "$(cat "$reuse_home/stub-pods/oc.json")" = "$reuse_pod"
check 'failed worker launch never rolls back an existing pod' ! grep -Eq '^podman (rm|pod rm)' "$T/stub.log"

echo "SELinux module teardown (all calls stubbed; scratch HOME)"
# No privileged mutation or real -d/-a occurs in these cases.
for vars in 'STUB_MODULES=' 'STUB_MODULES=200 oc_chromium cil'; do
  out=$(pathrun "$vars" -- -d -a -y)
  check "absent priority-400 module succeeds ($vars)" grep -qx 'rc=0' <<<"$out"
  check "absent module: no escalation ($vars)" ! grep -qE '^(pkexec|sudo) ' "$T/stub.log"
  check "absent module: no removal claim ($vars)" ! grep -q 'Removing SELinux module' <<<"$out"
done
out=$(pathrun 'STUB_MODULES=400 oc_chromium cil' -- -d -a -y)
check "present module removal succeeds" grep -qx 'rc=0' <<<"$out"
check "present module: remove only priority 400" grep -qx 'pkexec semodule -X 400 -r oc_chromium' "$T/stub.log"
out=$(pathrun STUB_SEMODULE_LIST_FAIL=1 STUB_MODULES= -- -d -a -y)
check "private store: elevated listing finds absence" grep -qx 'rc=0' <<<"$out"
check "private store: no removal for absent module" ! grep -q ' -r oc_chromium' "$T/stub.log"
mkdir -p "$DSTATE"
out=$(pathrun STUB_SEMODULE_LIST_FAIL=1 STUB_ELEV_LIST_FAIL=1 -- -d -a -y)
check "listing failure returns failure" grep -qx 'rc=1' <<<"$out"
check "listing failure identifies incomplete cleanup" grep -q 'could not list SELinux modules' <<<"$out"
check "listing failure does not try sudo" ! grep -q '^sudo ' "$T/stub.log"
check "listing failure retains state for retry" [ -d "$DSTATE" ]
mkdir -p "$DSB/.bridge"
: > "$DSB/.bridge/keep"
out=$(pathrun STUB_REMOVE_FAIL=1 -- -d -a -y)
check 'SELinux cleanup failure keeps the bridge spool for retry' test -f "$DSB/.bridge/keep"
check "removal failure returns failure" grep -qx 'rc=1' <<<"$out"
check "removal failure reports incomplete cleanup" grep -q 'could not remove SELinux module' <<<"$out"
check "removal failure does not retry with sudo" ! grep -q '^sudo ' "$T/stub.log"
check "removal failure retains state for retry" [ -d "$DSTATE" ]
binding_home=$T/binding-home
binding_stage="$binding_home/.local/share/oc-sandbox/bridge-stage"
binding_units="$binding_home/.config/systemd/user"
mkdir -p "$binding_stage/edit" "$binding_units" "$T/alternate-data"
printf 'unsaved fixture' > "$binding_stage/edit/save"
printf '[Service]\nEnvironment="OC_BRIDGE_STAGE=%s"\n' "$binding_stage" > "$binding_units/oc-bridge.service"
out=$(pathrun HOME="$binding_home" XDG_DATA_HOME="$T/alternate-data" -- -d -a -y)
check 'purge refuses a caller root different from the installed legacy stage' \
  grep -q 'installed bridge stage differs' <<<"$out"
check 'legacy stage mismatch is refused before resource removal' \
  ! grep -qE '^podman (pod|volume) rm|^systemctl' "$T/stub.log"
check 'legacy stage mismatch preserves the installed service' test -f "$binding_units/oc-bridge.service"
out=$(pathrun HOME="$binding_home" -- -d -a -y)
check 'matching legacy stage protects its outstanding save' grep -q 'staged editor sessions remain' <<<"$out"
check 'refused purge retains the installation binding' test -f "$binding_units/.oc-sandbox/binding"
out=$(pathrun HOME="$binding_home" XDG_DATA_HOME="$T/alternate-data" -- -d -a -y)
check 'retry with a different root is refused after dispatcher removal' \
  grep -q 'installed state or bridge stage differs' <<<"$out"
check 'different-root retry is refused before resource removal' \
  ! grep -qE '^podman (pod|volume) rm|^systemctl' "$T/stub.log"
check 'different-root retry leaves the outstanding save intact' grep -qx 'unsaved fixture' "$binding_stage/edit/save"
unlink "$binding_stage/edit/save"
rmdir "$binding_stage/edit"
out=$(pathrun HOME="$binding_home" -- -d -a -y)
check 'successful matching purge releases the installation binding' test ! -e "$binding_units/.oc-sandbox/binding"
alias_home=$T/units-alias-home
mkdir -p "$alias_home" "$T/caller-config/systemd/user" "$T/host-config/systemd/user"
ln -s "$T/caller-config" "$alias_home/.config"
out=$(pathrun CONTAINER_ID=fixture HOME="$alias_home" STUB_HOST_UNITS_PATH="$T/host-config/systemd/user" -- -d -a -y)
check 'teardown independently resolves the original systemd user path on the host' \
  grep -q 'launcher and host see different systemd user directories' <<<"$out"
check 'systemd namespace mismatch is refused before resource removal' \
  ! grep -qE '^podman (pod|volume) rm|^systemctl' "$T/stub.log"
legacy_home=$T/legacy-no-unit
legacy_stage="$legacy_home/.local/share/oc-sandbox/bridge-stage"
mkdir -p "$legacy_stage/edit"
printf 'legacy unsaved fixture' > "$legacy_stage/edit/save"
out=$(pathrun HOME="$legacy_home" XDG_DATA_HOME="$T/alternate-data" STUB_PODS_ABSENT=1 \
  STUB_LEGACY_VOLUMES=$'oc-home\n' -- -d -a -y)
check 'teardown refuses legacy volumes without a unit or binding' \
  grep -q 'legacy sandbox resources remain without an installation binding' <<<"$out"
check 'unbound legacy teardown is refused before resource removal' \
  ! grep -qE '^podman (pod|volume) rm|^systemctl' "$T/stub.log"
check 'unbound legacy teardown preserves the original staged edit' grep -qx 'legacy unsaved fixture' "$legacy_stage/edit/save"
check 'unbound legacy teardown does not create a binding' test ! -e "$legacy_home/.config/systemd/user/.oc-sandbox/binding"
out=$(pathrun HOME="$legacy_home" XDG_DATA_HOME="$T/alternate-data" STUB_PODS_ABSENT=1 \
  STUB_LEGACY_VOLUMES=$'oc-team-pg\n' -- -i team -d -a -y)
check 'teardown refuses an unlabelled named volume without an installation binding' \
  grep -q 'legacy sandbox resources remain without an installation binding' <<<"$out"
check 'unbound named volume produces no binding or removal' \
  bash -c 'test ! -e "$1" && ! grep -qE "^podman (pod|volume) rm|^systemctl" "$2"' _ \
    "$legacy_home/.config/systemd/user/.oc-sandbox/binding" "$T/stub.log"
legacy_pod_home=$T/legacy-named-pod
mkdir -p "$legacy_pod_home"
out=$(pathrun HOME="$legacy_pod_home" XDG_DATA_HOME="$T/alternate-data" STUB_PODS_ABSENT=1 \
  STUB_UNLABELLED_PODS=$'oc-team\n' -- -i team -d -a -y)
check 'teardown refuses an unlabelled named pod without an installation binding' \
  grep -q 'legacy sandbox resources remain without an installation binding' <<<"$out"
check 'unbound named pod produces no binding or removal' \
  bash -c 'test ! -e "$1" && ! grep -qE "^podman (pod|volume) rm|^systemctl" "$2"' _ \
    "$legacy_pod_home/.config/systemd/user/.oc-sandbox/binding" "$T/stub.log"
unrelated_home=$T/unrelated-pod-home
mkdir -p "$unrelated_home"
out=$(pathrun HOME="$unrelated_home" STUB_PODS_ABSENT=1 \
  STUB_UNLABELLED_PODS=$'oc-default\noc-chromium\n' -- -i team -d)
check 'unrelated unlabelled pods allow an initial binding' grep -qx 'rc=0' <<<"$out"
check 'the default alias is not removed as an unlabelled pod' ! grep -q '^podman pod rm .*oc-default$' "$T/stub.log"
unrelated_home=$T/unrelated-volume-home
mkdir -p "$unrelated_home"
out=$(pathrun HOME="$unrelated_home" STUB_PODS_ABSENT=1 \
  STUB_LEGACY_VOLUMES=$'oc-default-pg\noc-agent-pg\n' -- -i team -d -a -y)
check 'unrelated unlabelled volumes allow an initial binding' grep -qx 'rc=0' <<<"$out"
check 'the default alias is not removed as an unlabelled volume' ! grep -q '^podman volume rm .*oc-default-pg$' "$T/stub.log"
mkdir -p "$DSTATE/bridge-stage/edit"
printf 'unsaved fixture' > "$DSTATE/bridge-stage/edit/save"
out=$(pathrun -- -d -a -y)
check 'global purge refuses while staged edits remain' grep -q 'staged editor sessions remain' <<<"$out"
check 'global purge preserves staged edit' grep -qx 'unsaved fixture' "$DSTATE/bridge-stage/edit/save"
check 'global purge does not remove volumes with staged edits' ! grep -q '^podman volume rm' "$T/stub.log"
unlink "$DSTATE/bridge-stage/edit/save"
rmdir "$DSTATE/bridge-stage/edit"
# -d -a with a recorded build on oc-agent and a foreign image on oc-chromium
A=$(printf 'a%.0s' {1..64}) B=$(printf 'b%.0s' {1..64})
mkdir -p "$DSTATE"; printf '%s\n' "$A" > "$DSTATE/built-images"; : > "$T/stub.log"
seed_default_binding
env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME STUB_IDS="oc-agent=$A oc-chromium=$B" HOME="$T/dhome" \
  PATH="$T/stub:$PATH" "$STUB_SCRIPT" -d -a -y >/dev/null 2>&1 </dev/null
check "-d -a: our build untagged and removed"   sh -c "grep -qx 'podman untag $A localhost/oc-agent:latest' '$T/stub.log' \
  && grep -qx 'podman rmi $A' '$T/stub.log'"
check "-d -a: foreign image on our tag kept"    ! grep -q "$B" <(grep -E 'untag|rmi' "$T/stub.log")
check "-d -a: never removes images by force or by tag" ! grep -qE 'rmi -f|rmi .*oc-(agent|chromium)|image prune' "$T/stub.log"

echo "remote CLI flag validation and early dispatch"
remote_out=$(pathrun -- --remote -d -a)
check "--remote refuses -d -a" grep -q -- '--remote does not support -d -a' <<<"$remote_out"
check "--remote -d -a never touches local podman" ! grep -q '^podman ' "$T/stub.log"
remote_out=$(pathrun -- --remote -d)
check "--remote -d requires -i NAME" grep -q -- '--remote -d requires -i NAME' <<<"$remote_out"
remote_out=$(pathrun -- --remote --mini)
check "--remote refuses --mini" grep -q -- '--remote does not support --mini' <<<"$remote_out"
remote_out=$(pathrun -- --remote -p)
check "--remote refuses -p" grep -q -- '--remote does not support -p, -D, -P or -W' <<<"$remote_out"
remote_out=$(pathrun -- --remote -D)
check "--remote refuses -D" grep -q -- '--remote does not support -p, -D, -P or -W' <<<"$remote_out"
remote_out=$(pathrun -- --remote -P 3000)
check "--remote refuses -P" grep -q -- '--remote does not support -p, -D, -P or -W' <<<"$remote_out"
remote_out=$(pathrun -- --remote -W repo)
check "--remote refuses -W" grep -q -- '--remote does not support -p, -D, -P or -W' <<<"$remote_out"
remote_out=$(pathrun -- --remote -n)
check "--remote refuses -n" grep -q -- '--remote does not support -n, -k, -K or -r' <<<"$remote_out"
remote_out=$(pathrun -- --remote -y)
check "--remote refuses -y without --build-images" grep -q -- '--remote only supports -y with --build-images' <<<"$remote_out"
remote_out=$(pathrun -- --remote --preflight -l)
check "--remote refuses conflicting action flags" grep -q -- '--remote accepts at most one of --preflight, --build-images, -l, -x, -d, pull-patch or pull-files' <<<"$remote_out"
remote_out=$(pathrun -- --remote --preflight --provider openai)
check "--remote --preflight refuses --provider" grep -q -- '--provider cannot be combined with --preflight' <<<"$remote_out"
remote_out=$(pathrun -- --remote --provider claude/work)
check "--remote refuses --provider claude when live route closed" bash -c 'grep -q "Claude is not available yet: required protections are still missing." <<<"$1" && ! grep -q "^podman " "$2"' _ "$remote_out" "$T/stub.log"
stage0_home=$T/stage0-remote-home
mkdir -p "$stage0_home/.config/oc-sandbox" "$stage0_home/opencode-sandbox"
chmod 700 "$stage0_home" "$stage0_home/.config" "$stage0_home/.config/oc-sandbox" "$stage0_home/opencode-sandbox"
printf 'authorized = true\nremote_authorized = true\n' > "$stage0_home/.config/oc-sandbox/claude-stage0.toml"
chmod 600 "$stage0_home/.config/oc-sandbox/claude-stage0.toml"
remote_local_only=$(HOME=$stage0_home XDG_CONFIG_HOME=$stage0_home/.config XDG_DATA_HOME=$stage0_home/.local/share PATH=$T/bin:/usr/bin:/bin \
  "$SCRIPT" --remote --provider claude/work 2>&1 || true)
check "--remote refuses --provider claude even when claude-stage0.toml enables both flags" bash -c 'grep -q "Claude is not available yet: required protections are still missing." <<<"$1"' _ "$remote_local_only"
stage0_broken=$T/stage0-broken-script
mkdir -p "$stage0_broken/oc_claude"
cp "$SCRIPT" "$stage0_broken/oc-sandbox"
chmod 755 "$stage0_broken/oc-sandbox"
: > "$stage0_broken/oc_claude/__init__.py"
printf 'raise RuntimeError("boom")\n' > "$stage0_broken/oc_claude/live_route.py"
remote_broken=$(HOME=$stage0_home XDG_CONFIG_HOME=$stage0_home/.config XDG_DATA_HOME=$stage0_home/.local/share PATH=$T/bin:/usr/bin:/bin \
  "$stage0_broken/oc-sandbox" --remote --provider claude/work 2>&1 || true)
check "--remote distinguishes broken live-route check from closed refusal" bash -c 'grep -q "availability check failed" <<<"$1" && ! grep -q "Claude is not available yet" <<<"$1" && ! grep -q "RuntimeError" <<<"$1"' _ "$remote_broken"
check "run_remote_mode uses env -i without forwarding XDG_RUNTIME_DIR or DBUS_SESSION_BUS_ADDRESS" bash -c '
  body=$(sed -n "/^run_remote_mode()/,/^}\$/p" "$1")
  grep -q "/usr/bin/env -i " <<<"$body" && ! grep -qE "XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS" <<<"$body"
' _ "$SCRIPT"
remote_out=$(pathrun -- --remote --preflight -C app)
check "--remote --preflight refuses -C" grep -q -- '-C only applies when launching a remote instance' <<<"$remote_out"
remote_out=$(pathrun -- --remote -C ../escape)
check "--remote -C rejects path traversal" grep -q -- "must be a plain relative path" <<<"$remote_out"
remote_out=$(pathrun -- --purge-workspace -d)
check "--purge-workspace requires --remote and -d" grep -q -- '--purge-workspace requires --remote and -d' <<<"$remote_out"
remote_out=$(pathrun -- --preflight)
check "--preflight requires --remote" grep -q -- '--preflight requires --remote' <<<"$remote_out"
remote_out=$(pathrun -- --push-workspace app)
check "--push-workspace requires --remote" grep -q -- '--push-workspace requires --remote' <<<"$remote_out"
remote_out=$(pathrun -- --dest /tmp/out)
check "--dest requires --remote pull-files" grep -q -- '--dest requires --remote pull-files' <<<"$remote_out"
remote_out=$(pathrun -- --compress)
check "--compress requires --remote pull-files" grep -q -- '--compress requires --remote pull-files' <<<"$remote_out"
remote_out=$(pathrun -- --remote=)
check "--remote= requires a profile name" grep -q -- '--remote= needs a profile name' <<<"$remote_out"
remote_out=$(pathrun -- --remote=../bad)
check "--remote= rejects traversal profile names" grep -q -- 'invalid --remote profile name' <<<"$remote_out"
remote_out=$(pathrun -- --remote --remote=work)
check "--remote refuses duplicate specification" grep -q -- '--remote may only be specified once' <<<"$remote_out"
remote_out=$(pathrun -- --remote --push-workspace app --push-workspace other)
check "--remote refuses duplicate --push-workspace" grep -q -- '--push-workspace may only be specified once' <<<"$remote_out"
remote_out=$(pathrun -- --remote --push-workspace ../escape)
check "--remote --push-workspace rejects relative traversal" grep -q -- 'must be a plain relative path' <<<"$remote_out"
remote_out=$(pathrun -- --remote --push-workspace app -l)
check "--remote refuses --push-workspace with -l" grep -q -- '--push-workspace only applies when launching a remote instance' <<<"$remote_out"
remote_out=$(pathrun -- --remote -i dev1 pull-patch --provider openai)
check "--remote pull-patch refuses --provider" grep -q -- '--provider cannot be combined with pull-patch' <<<"$remote_out"
remote_out=$(pathrun -- --remote -i dev1 pull-patch --dest /tmp/out)
check "--remote pull-patch refuses --dest" grep -q -- '--dest requires --remote pull-files' <<<"$remote_out"
remote_out=$(pathrun -- --remote -i dev1 -C app pull-patch)
check "--remote pull-patch refuses -C" grep -q -- '-C only applies when launching a remote instance' <<<"$remote_out"
remote_out=$(pathrun -- --remote -i dev1 pull-files)
check "--remote pull-files requires --dest" grep -q -- 'pull-files requires --dest NEW_DIR' <<<"$remote_out"
remote_out=$(pathrun -- --remote -i dev1 pull-files --dest /tmp/a --dest /tmp/b)
check "--remote pull-files refuses duplicate --dest" grep -q -- '--dest may only be specified once' <<<"$remote_out"
remote_out=$(pathrun -- --remote -i dev1 pull-patch extra)
check "--remote pull-patch refuses trailing positional args" grep -q -- 'unexpected argument: extra' <<<"$remote_out"
remote_out=$(pathrun -- --remote=work --preflight)
check "--remote fails closed without falling back to local podman" bash -c 'grep -q "Remote SSH profile error" <<<"$1" && ! grep -q "^podman " "$2"' _ "$remote_out" "$T/stub.log"
remote_out=$(pathrun -- --remote=work --push-workspace app -C sub)
check "--remote --push-workspace -C dispatches to remote mode without local podman" bash -c 'grep -q "Remote SSH profile error" <<<"$1" && ! grep -q "^podman " "$2"' _ "$remote_out" "$T/stub.log"
remote_out=$(pathrun -- --remote=work -i dev1 pull-patch)
check "--remote pull-patch dispatches to remote mode without local podman" bash -c 'grep -q "Remote SSH profile error" <<<"$1" && ! grep -q "^podman " "$2"' _ "$remote_out" "$T/stub.log"
remote_out=$(pathrun -- --remote=work -i dev1 pull-files --dest /tmp/oc-nonexistent-dest --compress)
check "--remote pull-files dispatches to remote mode without local podman" bash -c 'grep -q "Remote SSH profile error" <<<"$1" && ! grep -q "^podman " "$2"' _ "$remote_out" "$T/stub.log"
# Relative --dest resolves against caller physical cwd (never $SCRIPT_DIR), preserving '..' for Python refusal
R_DEST_REPO=$(mktemp -d /tmp/oc-rdest-repo.XXXXXX) || exit 2
R_DEST_CALLER=$(mktemp -d /tmp/oc-rdest-caller.XXXXXX) || exit 2
mkdir -p "$T/rdest-home/opencode-sandbox"
chmod 700 "$R_DEST_REPO" "$R_DEST_CALLER" "$T/rdest-home" "$T/rdest-home/opencode-sandbox"
cp "$SCRIPT" "$R_DEST_REPO/oc-sandbox"
chmod +x "$R_DEST_REPO/oc-sandbox"
cat > "$R_DEST_REPO/oc-openai-session.py" <<'PY'
import json, os, sys
raw = os.read(3, 65536).decode("utf-8").strip()
os.write(4, b"ok\n")
print("INTENT_PULL_DEST=" + str(json.loads(raw).get("pull_dest")))
PY
chmod 600 "$R_DEST_REPO/oc-openai-session.py"
rel_dest_out=$(cd "$R_DEST_CALLER" && env -u CONTAINER_ID HOME="$T/rdest-home" PATH=/usr/bin:/bin "$R_DEST_REPO/oc-sandbox" --remote -i dev1 pull-files --dest my-out 2>&1 </dev/null || true)
check "--remote pull-files resolves relative --dest against caller cwd" test "$rel_dest_out" = "INTENT_PULL_DEST=$R_DEST_CALLER/my-out"
dotdot_dest_out=$(cd "$R_DEST_CALLER" && env -u CONTAINER_ID HOME="$T/rdest-home" PATH=/usr/bin:/bin "$R_DEST_REPO/oc-sandbox" --remote -i dev1 pull-files --dest ../escape 2>&1 </dev/null || true)
check "--remote pull-files keeps '..' in relative --dest for Python refusal" test "$dotdot_dest_out" = "INTENT_PULL_DEST=$R_DEST_CALLER/../escape"
rm -rf "$R_DEST_REPO" "$R_DEST_CALLER"

echo "sandbox tree, worktrees and relabelling (in containers)"
if [[ -n ${OC_TEST_NO_PODMAN:-} ]]; then echo "  skip  (OC_TEST_NO_PODMAN)"; else
  if [[ -n ${CONTAINER_ID:-} ]] && command -v distrobox-host-exec >/dev/null; then H=(distrobox-host-exec); else H=(); fi
  if ! "${H[@]}" podman image exists "$TEST_AGENT_IMG" 2>/dev/null; then echo "  skip  (no test agent image; run oc-sandbox -n first or supply OC_TEST_AGENT_IMAGE)"; else
    delimited_update_image() {
      local id output
      id=$("${H[@]}" podman create --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges \
        --entrypoint python3 -- "$TEST_AGENT_IMG" -I -c 'print("update image operand accepted")') || return
      [[ $id =~ ^[0-9a-f]{64}$ ]] || return 1
      if ! output=$("${H[@]}" podman start -a "$id"); then
        "${H[@]}" podman rm -f "$id" >/dev/null 2>&1 || true
        return 1
      fi
      [[ $output == 'update image operand accepted' ]]
    }
    check "real Podman accepts the delimited updater image operand" delimited_update_image
    real_opencode_managed_launch_smoke() {
      python3 -IB "$REPO/tests/opencode_launch_smoke.py" --image "$TEST_AGENT_IMG" </dev/null
    }
    if [[ $TEST_AGENT_IMG == oc-agent ]] || "${H[@]}" podman run --rm --network=none --cap-drop=ALL \
      --security-opt=no-new-privileges --entrypoint sh -- "$TEST_AGENT_IMG" \
      -c 'test -x /usr/local/bin/opencode && test -f /usr/local/bin/oc-opencode-run' >/dev/null 2>&1; then
      check "real: managed-launch OpenCode starts in Full and Mini modes offline" real_opencode_managed_launch_smoke
    else
      echo "  skip  (OC_TEST_AGENT_IMAGE lacks OpenCode / oc-opencode-run)"
    fi
    real_bridge_mcs() {
      local fixture=$T/bridge-mcs
      mkdir -p "$fixture/sandbox" "$fixture/stage"
      printf 'old' > "$fixture/sandbox/file"
      "${H[@]}" python3 -I - "$BRIDGE" "$fixture" <<'PYCODE'
import os
from pathlib import Path
import runpy
import sys

script, directory = sys.argv[1:]
root = Path(directory)
os.environ.update(OC_SB=str(root / "sandbox"), OC_BRIDGE_STAGE=str(root / "stage"),
                  OC_BRIDGE_SELINUX_LEVEL="s0:c7,c9")
bridge = runpy.run_path(script)
target = root / "sandbox" / "file"
for conflict in (False, True):
    identity = bridge["ident"](target.stat())
    if conflict:
        target.write_bytes(b"changed source")
    with (root / "stage" / "edit").open("w+b") as edit:
        edit.write(b"saved bytes")
        edit.seek(0)
        stage_fd = os.open(root / "stage", os.O_RDONLY | os.O_DIRECTORY)
        try:
            bridge["write_back"]({"parts": ["file"], "target": identity},
                                 (edit.fileno(), os.fstat(edit.fileno())), stage_fd)
        finally:
            os.close(stage_fd)
    destination = target.with_name("file.host-edit") if conflict else target
    assert destination.read_bytes() == b"saved bytes"
    assert os.getxattr(destination, "security.selinux").rstrip(b"\0") == b"system_u:object_r:container_file_t:s0:c7,c9"
PYCODE
    }
    check "real SELinux bridge saves keep the sandbox MCS label" real_bridge_mcs
    VOL=oc-sectest-$$
    cat > "$T/lib.sh" <<EOF
H=(${H[*]}); pm() { "\${H[@]}" podman "\$@"; }
AGENT_IMG=$TEST_AGENT_IMG AGENT_MEM=512m HOMEVOL=$VOL LEVEL=\${TEST_LEVEL:-s0:c7,c9} MANAGED_MODE=\${TEST_MANAGED_MODE:-0} SB=\$1; shift
STATE=$T/real-state; readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec; SECCOMP=""
$(fn host_python)
$(fn atomic_host_file)
$(sed -n "/^SECCOMP_PY='/,/^sys.stdout.write.*'\$/p" "$SCRIPT")
$(sed -n "/^SECCOMP_CHECK_PY='/,/sys\.exit(4)'\$/p" "$SCRIPT")
$(sed -n "/^SECCOMP_WRITE_PY='/,/^os.close(handle)'\$/p" "$SCRIPT")
$(sed -n '/^SECCOMP="" SECCOMP_DIGEST=""/,/^}/p' "$SCRIPT")
$(fn safe_run)
$(fn tree_run)
$(sed -n "/^SANDBOX_TREE_PY=/,/os.makedirs(dest, exist_ok=True)'$/p" "$SCRIPT")
$(fn init_sandbox_tree)
$(fn init_bridge_spool)
$(sed -n "/^RELABEL_PY=/,/file=sys.stderr)'\$/p" "$SCRIPT")
$(fn relabel_shared)
if [[ \$1 == init_sandbox_tree ]] && declare -F tree_run >/dev/null; then
  safe_run --cap-add=FOWNER --entrypoint python3 "\$AGENT_IMG" \
    -I -c "\$RELABEL_PY" "system_u:object_r:container_file_t:\$LEVEL" /sandbox || exit 1
fi
"\$@"
EOF
    mkdir -m 700 -p "$T/real-state"
    lib() { bash "$T/lib.sh" "$@"; }
    inbox() {
      local shell_code=$1
      "${H[@]}" podman run --rm --network=none --security-opt=label=disable -v "$T/isb":/sandbox -w /sandbox \
        --entrypoint sh "$TEST_AGENT_IMG" -c "$shell_code"
    }
    mk() { rm -rf "$T/isb" "$T/iv"; mkdir -p "$T/isb" "$T/iv"; echo "$SECRET" > "$T/iv/keep"; }
    mk; lib "$T/isb" init_bridge_spool >/dev/null 2>&1
    lib "$T/isb" init_sandbox_tree construct >/dev/null 2>&1
    check "working directory created" [ -d "$T/isb/construct" ]
    check "bridge request spool created" [ -d "$T/isb/.bridge/requests" ]
    real_keyring_refused() {
      local out
      out=$(lib "$T/isb" safe_run --entrypoint sh "$TEST_AGENT_IMG" -c 'ulimit -c; python3 -I -c "
import ctypes, os, platform
numbers = {\"x86_64\": (250, 248, 249), \"aarch64\": (219, 217, 218)}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)
for number in numbers:  # keyctl, add_key, request_key
    print(libc.syscall(number, 0, 0, 0, 0, 0), os.strerror(ctypes.get_errno()))
"' 2>&1) || return 1
      [[ $out == $'0\n-1 Function not implemented\n-1 Function not implemented\n-1 Function not implemented' ]]
    }
    check "real: sandbox containers refuse the keyring calls and have a core limit of 0" real_keyring_refused
    for target in "$T/iv" ../iv; do
      mk; ln -s "$target" "$T/isb/construct"; lib "$T/isb" init_sandbox_tree construct/sub >/dev/null 2>&1
      check "cwd construct -> $target: nothing written on the host" [ "$(ls -A "$T/iv")" = keep ]
    done
    mk; mkdir "$T/isb/construct"; ln -s ../iv "$T/isb/construct.link"
    swap "$T/isb" construct & sw=$!
    for _ in 1 2 3 4 5; do lib "$T/isb" init_sandbox_tree construct/sub >/dev/null 2>&1; done
    kill $sw; wait $sw 2>/dev/null || true
    check "construct swapped during init: host untouched" [ "$(ls -A "$T/iv")" = keep ]

    mk; inbox 'set -e; mkdir repo; cd repo; git init -q -b main; git -c user.email=t@t -c user.name=t commit -q --allow-empty -m i
      printf "#!/bin/sh\ntouch /sandbox/HOOK-RAN\n" > .git/hooks/post-checkout; chmod +x .git/hooks/post-checkout' >/dev/null 2>&1
    lib "$T/isb" init_sandbox_tree wt/x repo feature >/dev/null 2>&1
    check "worktree created on a new branch"  inbox '[ "$(git -C wt/x branch --show-current)" = feature ]'
    check "worktree link is relative"         grep -q '^gitdir: \.\./\.\./repo/' "$T/isb/wt/x/.git"
    check "agent-planted git hook not run"    [ ! -e "$T/isb/HOOK-RAN" ]
    mk; ln -s "$T/iv" "$T/isb/repo"; lib "$T/isb" init_sandbox_tree wt/y repo b >/dev/null 2>&1
    check "-W repo symlinked to the host leaves the host target intact" [ "$(ls -A "$T/iv")" = keep ]
    check "-W repo symlinked to the host creates no worktree git link" [ ! -e "$T/isb/wt/y/.git" ]

    mk; echo data > "$T/isb/f"; ln -s "$T/iv/keep" "$T/isb/link-to-host"; ln -s ../iv "$T/isb/rel-link"
    before=$(stat -c %C "$T/iv/keep")
    "${H[@]}" podman volume create "$VOL" >/dev/null
    lib "$T/isb" relabel_shared >/dev/null 2>&1
    "${H[@]}" podman volume rm -f "$VOL" >/dev/null
    check "relabel: sandbox file gets the agents' level" [ "$(stat -c %C "$T/isb/f")" = system_u:object_r:container_file_t:s0:c7,c9 ]
    check "relabel: symlink targets on the host untouched" [ "$(stat -c %C "$T/iv/keep")" = "$before" ]
    # Managed workers have a separate per-instance home. A shared legacy volume may still
    # exist from earlier launches; changing its SELinux label also changes its ctime.
    "${H[@]}" podman volume create "$VOL" >/dev/null
    "${H[@]}" podman run --rm --network=none --security-opt=label=disable \
      -v "$VOL":/home-vol --entrypoint python3 "$TEST_AGENT_IMG" -I -c \
      'from pathlib import Path; Path("/home-vol/legacy-marker").write_bytes(b"fixture")' >/dev/null
    lib "$T/isb" relabel_shared >/dev/null 2>&1
    legacy_identity() {
      "${H[@]}" podman run --rm --network=none --security-opt=label=disable \
        -v "$VOL":/home-vol:ro --entrypoint python3 "$TEST_AGENT_IMG" -I -c '
import hashlib, os
p = "/home-vol/legacy-marker"
s = os.stat(p)
print(s.st_ino, s.st_ctime_ns, os.getxattr(p, "security.selinux").rstrip(b"\0").decode(),
      hashlib.sha256(open(p, "rb").read()).hexdigest())'
    }
    legacy_before=$(legacy_identity)
    managed_relabel_output=$(TEST_MANAGED_MODE=1 TEST_LEVEL=s0:c8,c10 lib "$T/isb" relabel_shared 2>&1)
    legacy_after=$(legacy_identity)
    check "managed relabel has no warnings" ! grep -q 'relabel:' <<< "$managed_relabel_output"
    check "managed relabel leaves legacy home marker identity unchanged" [ "$legacy_before" = "$legacy_after" ]
    check "managed relabel still updates sandbox contents" [ "$(stat -c %C "$T/isb/f")" = system_u:object_r:container_file_t:s0:c8,c10 ]
    "${H[@]}" podman volume rm -f "$VOL" >/dev/null
  fi
fi

echo "per-instance loopback networking and infra-only start (podman stubbed)"
NET_REPO=$(mktemp -d /tmp/oc-net-sec.XXXXXX) || exit 2
NET_HOME=$T/net-bad-home
NET_STATE=$NET_HOME/.local/share/oc-sandbox
mkdir -p "$NET_HOME/.oh-my-zsh/custom/plugins/zsh-vi-mode" "$NET_STATE/policy" "$NET_HOME/opencode-sandbox" "$T/net-lifecycle/images"
sed -n '/^; SELinux type/,/^POL$/p' "$SCRIPT" | sed '$d' | sha256sum | cut -c1-16 > "$NET_STATE/policy/installed"
launcher_copy "$NET_REPO/oc-sandbox"
cp "$REPO"/oc-*.py "$NET_REPO/"
mkdir -p "$NET_REPO/tools" "$NET_REPO/oc_remote"
write_dns_stub "$NET_REPO/tools"
ln -s "$NET_HOME/opencode-sandbox/templates.py" "$NET_REPO/oc_remote/templates.py"
: > "$NET_HOME/opencode-sandbox/templates.py"
tpl_sandbox_rc=0
tpl_sandbox_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$NET_HOME" PATH="$T/stub:$PATH" \
  OC_CHROMIUM_MODE=headless OC_OPENCODE_VERSION=keep STUB_SETUP=1 STUB_SETUP_DIR="$T/net-lifecycle" \
  "$NET_REPO/oc-sandbox" -n -K -i tplbad 2>&1 </dev/null) || tpl_sandbox_rc=$?
check "sandbox-linked oc_remote/templates.py refused" bash -c '[ "$1" -ne 0 ] && grep -q "missing or unsafe oc_remote/templates.py" <<<"$2"' _ "$tpl_sandbox_rc" "$tpl_sandbox_out"
rm -f "$NET_REPO/oc_remote/templates.py" "$NET_HOME/opencode-sandbox/templates.py"
cp "$REPO/oc_remote/templates.py" "$NET_REPO/oc_remote/"
ln -s "$NET_HOME/opencode-sandbox/oc_net.py" "$NET_REPO/tools/oc_net.py"
: > "$NET_HOME/opencode-sandbox/oc_net.py"
net_sandbox_rc=0
net_sandbox_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$NET_HOME" PATH="$T/stub:$PATH" \
  OC_CHROMIUM_MODE=headless OC_OPENCODE_VERSION=keep STUB_SETUP=1 STUB_SETUP_DIR="$T/net-lifecycle" \
  "$NET_REPO/oc-sandbox" -n -K -i netbad 2>&1 </dev/null) || net_sandbox_rc=$?
check "sandbox-linked tools/oc_net.py refused" bash -c '[ "$1" -ne 0 ] && grep -q "missing or unsafe tools/oc_net.py" <<<"$2"' _ "$net_sandbox_rc" "$net_sandbox_out"
rm -f "$NET_REPO/tools/oc_net.py"
cp "$REPO/tools/host_tools.py" "$REPO/tools/oc_net.py" "$NET_REPO/tools/"
net_ctrl_out=$(bash -c '
  set -euo pipefail
  SCRIPT_DIR=$1 SB=$2
  sb_real=$(/usr/bin/realpath -m -- "$SB")
  '"$(fn in_sb)"'
  '"$(fn trusted_path)"'
  '"$(fn trusted_file)"'
  '"$(fn oc_net_helper)"'
  oc_net_helper
' _ "$NET_REPO" "$NET_HOME/opencode-sandbox" 2>&1)
check "regular tools/oc_net.py accepted by helper resolver" test "$net_ctrl_out" = "$(/usr/bin/realpath -e -- "$NET_REPO/tools/oc_net.py")"

mkdir -p "$T/net-bin"
cat > "$T/net-bin/podman" <<EOF
#!/usr/bin/bash
printf '%s|%s\n' "\${CONTAINERS_CONF_OVERRIDE:-NONE}" "\$*" >> "$T/net-pm.log"
case "\$1 \${2:-}" in
  "pod inspect") echo "infra123" ;;
  "container inspect")
    if [[ "\$*" == *State.Pid* ]]; then echo "4242"
    elif [[ "\$*" == *SandboxKey* ]]; then echo "/run/user/1000/netns/stub"
    fi ;;
  *) exit 0 ;;
esac
EOF
chmod +x "$T/net-bin/podman"
cat > "$T/net-unit.sh" <<EOF
set -euo pipefail
H=()
die() { echo "die: \$*" >&2; exit 2; }
$(grep "^pm()" "$SCRIPT")
$(fn pm_pod)
$(fn podcfg_excl_csv)
$(fn verify_pod_network)
POD=oc-t1 SB=$T/dhome/opencode-sandbox
# 1. pm_pod fails closed without POD_PASTA_CONF
POD_PASTA_CONF=""
if ( pm_pod pod ls >/dev/null 2>&1 ); then echo "UNEXPECTED_PM_POD_OK"; exit 1; fi
# 2. pm_pod scopes CONTAINERS_CONF_OVERRIDE strictly to pm_pod, never plain pm
PATH="$T/net-bin:/usr/bin:/bin"
POD_PASTA_CONF="$T/pasta-oc-t1.conf"
pm info >/dev/null
pm_pod start infra123 >/dev/null
pm info >/dev/null
# 3. podcfg_excl_csv extracts excl list from v2 and rejects v1
excl=\$(podcfg_excl_csv "v2|addr=127.0.1.2|excl=5432,9222|18080:3000")
[[ \$excl == "5432,9222" ]]
! podcfg_excl_csv "v1|18080:3000"
# 4. verify_pod_network failure stops the pod fail-closed
oc_net_run() { return 1; }
if verify_pod_network oc-t1 127.0.1.2 5432,9222 ""; then echo "UNEXPECTED_VERIFY_OK"; exit 1; fi
EOF
: > "$T/net-pm.log"
bash "$T/net-unit.sh" > "$T/net-unit.out" 2>&1; net_rc=$?
check "pm_pod scoping and fail-closed verify_pod_network" [ "$net_rc" -eq 0 ]
check "plain pm never sees CONTAINERS_CONF_OVERRIDE" sh -c "grep -qx 'NONE|info' '$T/net-pm.log'"
check "pm_pod exports per-instance CONTAINERS_CONF_OVERRIDE" sh -c "grep -qx '$T/pasta-oc-t1.conf|start infra123' '$T/net-pm.log'"
check "verify_pod_network stops pod on mismatch" sh -c "grep -qx 'NONE|pod stop -t 5 oc-t1' '$T/net-pm.log'"

# 5. Source-level and stubbed -x attach + infra-only start + cold v1 migration checks
check "oc-sandbox starts only INFRA_ID before verification (no pod start)" \
  sh -c "grep -q 'pm_pod start \"\$INFRA_ID\"' '$SCRIPT' && ! grep -q 'pm_pod pod start' '$SCRIPT'"
check "oc-sandbox recreates legacy v1 pod without -P" \
  sh -c "grep -q 'elif \[\[ \$have_podcfg != \"\$want_podcfg\" \]\]; then recreate=' '$SCRIPT'"
check "oc-sandbox -x attach verifies pod network before podman exec" \
  sh -c "python3 -c 's=open(\"$SCRIPT\").read(); b=s[s.index(\"if (( EXEC )); then\"):]; b=b[:b.index(\"\\nfi\\n\")]; assert b.index(\"verify_pod_network\") < b.index(\"podman exec -it\")'"
check "oc-sandbox foreground agent start scopes CONTAINERS_CONF_OVERRIDE" \
  sh -c "grep -q '\"\\\${H\[@\]}\" env CONTAINERS_CONF_OVERRIDE=\"\$POD_PASTA_CONF\" podman start -ai \"\$agent_id\"' '$SCRIPT'"

# 6. Stubbed -l shows ADDRESS and NAME columns
cat > "$T/stub-list-podman" <<'STUBLP'
#!/usr/bin/bash
case "$1 ${2:-}" in
  "pod ls") printf 'oc\noc-feat\n' ;;
  "pod exists") exit 0 ;;
  "pod inspect")
    if [[ "$*" == *oc.addr* ]]; then
      if [[ "$*" == *" oc "* ]]; then echo "127.0.1.2"; else echo "127.0.1.3"; fi
    elif [[ "$*" == *oc.ports* ]]; then echo ""
    fi ;;
  "container inspect") exit 1 ;;
  *) exit 0 ;;
esac
STUBLP
chmod +x "$T/stub-list-podman"
mkdir -p "$T/lbin"
cp "$T/stub-list-podman" "$T/lbin/podman"
for c in systemctl pkexec sudo semodule; do ln -sf "$T/stub/$c" "$T/lbin/$c"; done
list_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/lbin:$PATH" "$SCRIPT" -l 2>&1 </dev/null || true)
check "-l header includes ADDRESS and NAME" grep -q 'ADDRESS.*NAME' <<<"$list_out"
check "-l shows default address and oc-sandbox.internal" grep -q 'default.*127\.0\.1\.2.*oc-sandbox\.internal' <<<"$list_out"
check "-l shows named instance address and hostname" grep -q 'feat.*127\.0\.1\.3.*feat\.oc-sandbox\.internal' <<<"$list_out"

# 7. Stubbed -x attach refuses legacy v1 pod, inconsistent oc.podcfg, and published sensitive ports
cat > "$T/stub-exec-podman" <<EOF
#!/usr/bin/bash
printf '%s\n' "\$*" >> "$T/exec-pm.log"
case "\$1 \${2:-}" in
  "info --format")
    printf '%s\n' "$T/stub-seccomp.json" ;;
  "container inspect")
    if [[ "\$*" == *State.Status* ]]; then echo "running"
    elif [[ "\$*" == *oc.hardening* ]]; then
      /usr/bin/python3 -I -c 'import glob, json, os, sys
matches = sorted(glob.glob(os.path.join(os.path.realpath(sys.argv[1]), "seccomp-*.json")))
if len(matches) != 1:
    sys.exit(f"stub-exec-podman expected 1 stored seccomp profile, found {len(matches)}: {matches}")
p = matches[0]
h = os.path.basename(p)[len("seccomp-"):-len(".json")]
print(f"seccomp-{h}-core0")
print(json.dumps(["no-new-privileges", "label=level:s0:c1,c2", f"seccomp={p}"]))
print(json.dumps([{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}]))' "$T/dhome/.local/share/oc-sandbox"
    fi ;;
  "pod inspect")
    if [[ "\$*" == *oc.addr* ]]; then printf '%s\n' "\${STUB_EXEC_ADDR:-}"
    elif [[ "\$*" == *oc.podcfg* ]]; then printf '%s\n' "\${STUB_EXEC_PODCFG:-v1|}"
    elif [[ "\$*" == *oc.ports* ]]; then printf '%s\n' "\${STUB_EXEC_PORTS:-}"
    elif [[ "\$*" == *PortBindings* ]]; then printf '%s\n' "\${STUB_EXEC_BINDINGS:-null}"
    fi ;;
  *) exit 0 ;;
esac
EOF
chmod +x "$T/stub-exec-podman"
printf '{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}\n' > "$T/stub-seccomp.json"
mkdir -p "$T/ebin"
cp "$T/stub-exec-podman" "$T/ebin/podman"
for c in systemctl pkexec sudo semodule; do ln -sf "$T/stub/$c" "$T/ebin/$c"; done
: > "$T/exec-pm.log"
rm -f "$T/dhome/.local/share/oc-sandbox"/seccomp-*.json
exec_rc=0
exec_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/ebin:$PATH" "$SCRIPT" -x 2>&1 </dev/null) || exec_rc=$?
check "-x refuses legacy v1 pod without oc.addr" [ "$exec_rc" -ne 0 ]
check "-x explains missing v2 loopback configuration" grep -q 'missing or invalid v2 loopback configuration' <<<"$exec_out"
check "-x stops unverified pod before refusing" grep -qx 'pod stop -t 5 oc' "$T/exec-pm.log"
: > "$T/exec-pm.log"
rm -f "$T/dhome/.local/share/oc-sandbox"/seccomp-*.json
exec_rc=0
exec_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/ebin:$PATH" \
  STUB_EXEC_ADDR="127.0.1.2" \
  STUB_EXEC_PODCFG="v2|addr=127.0.1.9|excl=5432,8401,8402,8403,8404,8405,8406,8407,8408,8409,8410,8411,8412,8413,8414,8415,8416,9222|" \
  STUB_EXEC_PORTS="" STUB_EXEC_BINDINGS="null" \
  "$SCRIPT" -x 2>&1 </dev/null) || exec_rc=$?
check "-x refuses inconsistent oc.podcfg addr mismatch" [ "$exec_rc" -ne 0 ]
check "-x stops pod on inconsistent oc.podcfg" grep -qx 'pod stop -t 5 oc' "$T/exec-pm.log"
: > "$T/exec-pm.log"
rm -f "$T/dhome/.local/share/oc-sandbox"/seccomp-*.json
exec_rc=0
exec_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/ebin:$PATH" \
  STUB_EXEC_ADDR="127.0.1.2" \
  STUB_EXEC_PODCFG="v2|addr=127.0.1.2|excl=5432,8401,8402,8403,8404,8405,8406,8407,8408,8409,8410,8411,8412,8413,8414,8415,8416,9222|18080:9222" \
  STUB_EXEC_PORTS="18080:9222" \
  STUB_EXEC_BINDINGS='{"9222/tcp":[{"HostIp":"127.0.0.1","HostPort":"18080"}]}' \
  "$SCRIPT" -x 2>&1 </dev/null) || exec_rc=$?
check "-x refuses pod with published DevTools port 9222" [ "$exec_rc" -ne 0 ]
check "-x reports unsafe published port bindings" grep -q 'unsafe published port bindings' <<<"$exec_out"
check "-x stops pod with published DevTools port 9222" grep -qx 'pod stop -t 5 oc' "$T/exec-pm.log"
: > "$T/exec-pm.log"
rm -f "$T/dhome/.local/share/oc-sandbox"/seccomp-*.json
exec_rc=0
exec_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/ebin:$PATH" \
  STUB_EXEC_ADDR="127.0.1.2" \
  STUB_EXEC_PODCFG="v2|addr=127.0.1.2|excl=5432,8401,8402,8403,8404,8405,8406,8407,8408,8409,8410,8411,8412,8413,8414,8415,8416,9222|18080:8080" \
  STUB_EXEC_PORTS="18080:8080" \
  STUB_EXEC_BINDINGS='{"08080/tcp":[{"HostIp":"127.0.0.1","HostPort":"18080"}]}' \
  "$SCRIPT" -x 2>&1 </dev/null) || exec_rc=$?
check "-x refuses leading-zero PortBindings key 08080/tcp" [ "$exec_rc" -ne 0 ]
check "-x stops pod on leading-zero PortBindings key" grep -qx 'pod stop -t 5 oc' "$T/exec-pm.log"
: > "$T/exec-pm.log"
rm -f "$T/dhome/.local/share/oc-sandbox"/seccomp-*.json
exec_rc=0
exec_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$T/dhome" PATH="$T/ebin:$PATH" \
  STUB_EXEC_ADDR="127.0.1.2" \
  STUB_EXEC_PODCFG="v2|addr=127.0.1.2|excl=5432,8401,8402,8403,8404,8405,8406,8407,8408,8409,8410,8411,8412,8413,8414,8415,8416,9222|18080:80" \
  STUB_EXEC_PORTS="18080:80" \
  STUB_EXEC_BINDINGS=$'{"\u0668\u0660/tcp":[{"HostIp":"127.0.0.1","HostPort":"18080"}]}' \
  "$SCRIPT" -x 2>&1 </dev/null) || exec_rc=$?
check "-x refuses non-ASCII digit PortBindings key" [ "$exec_rc" -ne 0 ]
check "-x stops pod on non-ASCII digit PortBindings key" grep -qx 'pod stop -t 5 oc' "$T/exec-pm.log"
rm -rf "$NET_REPO"

echo "image ledger under parallel use (podman stubbed)"
cat > "$T/ledger.sh" <<EOF
set -euo pipefail
IMAGE_LOG=$T/ledger/built-images
$(fn owned_image); $(fn ledger_locked); $(fn _ledger_add); $(fn record_image); $(fn _prune); $(fn prune_images)
pm() { sleep 0.01; echo 1; }   # every recorded image still tagged: a rewrite must keep them all
for i in 1 2 3 4 5; do record_image "\$(printf '%064x' \$((\$1 * 100 + i)))"; prune_images; done
EOF
rm -rf "$T/ledger"; mkdir -p "$T/ledger"; : > "$T/ledger/built-images"
pids=(); for w in 1 2 3 4 5 6 7 8; do bash "$T/ledger.sh" $w > "$T/ledger/out.$w" 2>&1 & pids+=($!); done
lrc=0; for pid in "${pids[@]}"; do wait "$pid" || lrc=1; done
check "parallel ledger updates: all succeed"          [ $lrc -eq 0 ]
check "parallel ledger updates: no ID lost (40)"      [ "$(sort -u "$T/ledger/built-images" | grep -c .)" -eq 40 ]
check "parallel ledger updates: no temp files left"   [ -z "$(find "$T/ledger" -name 'built-images.?*' ! -name '*.lock')" ]
check "parallel ledger updates: no warnings"          ! grep -q . "$T"/ledger/out.*

echo "image ownership (real Podman, throwaway images FROM scratch)"
if [[ -n ${OC_TEST_NO_PODMAN:-} ]]; then echo "  skip  (OC_TEST_NO_PODMAN)"; else
  if [[ -n ${CONTAINER_ID:-} ]] && command -v distrobox-host-exec >/dev/null; then H=(distrobox-host-exec); else H=(); fi
  IT=localhost/oc-imgtest-$$ L=io.github.gorban.opencode-sandbox.image
  mkdir -p "$T/ib"; printf 'FROM scratch\n' > "$T/ib/Containerfile.t"
  cat > "$T/img.sh" <<EOF
set -euo pipefail
H=(${H[*]}); pm() { "\${H[@]}" podman "\$@"; }
IMAGE_LOG=$T/built-images OWNER_LABEL=$L
$(fn owned_image); $(fn ledger_locked); $(fn _ledger_add); $(fn record_image); $(fn _prune); $(fn prune_images)
$(sed -n "/^BUILD_TEE_PY='/,/os\.close(fd)'\$/p" "$SCRIPT")
$(fn create_build_log)
$(fn run_logged_build)
$(fn build_one_image)
log() { :; }
PULL=() BUILD=$T/ib STATE=$T/ib-state VERBOSE=0
build_image() { BUILD_LOG_FILE=\$(create_build_log); build_one_image "\$@" 1 1; }
"\$@"
EOF
  img() { bash "$T/img.sh" "$@" 2>&1 >/dev/null; }
  iid() { local image_reference=$1; "${H[@]}" podman image inspect --format '{{.Id}}' "$image_reference" 2>/dev/null; }
  has() { local image_reference=$1; "${H[@]}" podman image exists "$image_reference"; }
  pbuild() { "${H[@]}" podman build -q "$@" -f "$T/ib/Containerfile.t" "$T/ib"; }
  # an unrelated image on our tag, even one carrying our labels
  foreign=$(pbuild --label oc.hash=x --label "$L=agent" -t "$IT")
  out=$(img build_image "$IT" Containerfile.t h1 agent); ours1=$(iid "$IT")
  check "real: foreign image on our tag (with our labels) kept" has "$foreign"
  check "real: user told about the foreign image"   grep -q 'not built by this oc-sandbox' <<<"$out"
  img build_image "$IT" Containerfile.t h2 agent >/dev/null; ours2=$(iid "$IT")
  check "real: our superseded build removed"        sh -c "[ '$ours1' != '$ours2' ] && ! ${H[*]} podman image exists '$ours1'"
  # an untagged image derived from ours (inherits every label) and an unrelated dangling oc.hash image
  printf 'FROM %s\n' "$IT" > "$T/ib/Containerfile.d"
  derived=$("${H[@]}" podman build -q --label mine=1 -f "$T/ib/Containerfile.d" "$T/ib")
  dangling=$(pbuild --label oc.hash=y)
  img prune_images >/dev/null
  check "real: untagged image derived from ours kept" has "$derived"
  check "real: unrelated dangling oc.hash image kept" has "$dangling"
  # a build of ours you tagged yourself, and one a container uses
  "${H[@]}" podman tag "$ours2" "$IT-backup"
  img build_image "$IT" Containerfile.t h3 agent >/dev/null; ours3=$(iid "$IT")
  check "real: our build with your own tag kept"    has "$ours2"
  ctr=$("${H[@]}" podman create "$ours3" /none 2>/dev/null)
  img build_image "$IT" Containerfile.t h4 agent >/dev/null
  check "real: our build used by a container kept"  has "$ours3"
  check "real: each of the four builds made its own image" [ "$(printf '%s\n' "$ours1" "$ours2" "$ours3" "$(iid "$IT")" | grep -E '^[0-9a-f]{64}$' | sort -u | wc -l)" -eq 4 ]
  "${H[@]}" podman rm -f "$ctr" >/dev/null 2>&1; img prune_images >/dev/null
  check "real: ...and removed once it is unused"    ! has "$ours3"
  "${H[@]}" podman rmi "$IT" "$IT-backup" "$foreign" "$derived" "$dangling" >/dev/null 2>&1 || true
fi

echo "per-instance host DNS responder and teardown (stubbed; scratch HOME)"
# 1. validate_host_state refuses symlinked or unsafe DNS artifacts
dns_h=$T/dns-host-home
mkdir -p "$dns_h/.local/bin" "$dns_h/.config/systemd/user" "$dns_h/.local/share/oc-sandbox/dns"
chmod 700 "$dns_h/.local/share/oc-sandbox" "$dns_h/.local/share/oc-sandbox/dns"
ln -s /bin/true "$dns_h/.local/bin/oc-dns"
out=$(pathrun "HOME=$dns_h" -- -l)
check "validate_host_state refuses symlinked ~/.local/bin/oc-dns" grep -q 'unsafe host state' <<<"$out"
rm -f "$dns_h/.local/bin/oc-dns"
ln -s /etc/hosts "$dns_h/.config/systemd/user/oc-dns.socket"
out=$(pathrun "HOME=$dns_h" -- -l)
check "validate_host_state refuses symlinked oc-dns.socket" grep -q 'unsafe host state' <<<"$out"
rm -f "$dns_h/.config/systemd/user/oc-dns.socket"
printf '{}\n' > "$dns_h/.local/share/oc-sandbox/dns/route-installed.json"
chmod 644 "$dns_h/.local/share/oc-sandbox/dns/route-installed.json"
out=$(pathrun "HOME=$dns_h" -- -l)
check "validate_host_state refuses non-0600 route-installed.json" grep -q 'unsafe host state' <<<"$out"
chmod 600 "$dns_h/.local/share/oc-sandbox/dns/route-installed.json"
printf '{}\n' > "$dns_h/.local/share/oc-sandbox/dns/user-units.json"
chmod 644 "$dns_h/.local/share/oc-sandbox/dns/user-units.json"
out=$(pathrun "HOME=$dns_h" -- -l)
check "validate_host_state refuses non-0600 user-units.json" grep -q 'unsafe host state' <<<"$out"
chmod 600 "$dns_h/.local/share/oc-sandbox/dns/user-units.json"
ln -s /tmp "$dns_h/.local/share/oc-sandbox/dns/pending-backup"
out=$(pathrun "HOME=$dns_h" -- -l)
check "validate_host_state refuses symlinked dns/pending-backup" grep -q 'unsafe host state' <<<"$out"
rm -f "$dns_h/.local/share/oc-sandbox/dns/pending-backup"
mkdir -p "$dns_h/.local/share/oc-sandbox/dns/pending-backup"
chmod 700 "$dns_h/.local/share/oc-sandbox/dns/pending-backup"
printf 'bak\n' > "$dns_h/.local/share/oc-sandbox/dns/pending-backup/unit"
chmod 644 "$dns_h/.local/share/oc-sandbox/dns/pending-backup/unit"
out=$(pathrun "HOME=$dns_h" -- -l)
check "validate_host_state refuses non-0600 file in dns/pending-backup" grep -q 'unsafe host state' <<<"$out"
chmod 600 "$dns_h/.local/share/oc-sandbox/dns/pending-backup/unit"

# 1b. install_dns restarts active oc-dns.service only when units changed, and respects DNS_MODE
dns_restart_log=$(bash -c '
  set -euo pipefail
  HOME=/tmp/h SB=/tmp/sb STATE=/tmp/st DNS_MODE=host
  services_changed=(); need_pol_elev=0; ELEV_TWO_STEPS=0
  log() { :; }
  format_invoked_prog() { printf "%s" oc-sandbox; }
  log_file=$(mktemp)
  trap "rm -f \"\$log_file\"" EXIT
  oc_dns_helper() { echo /tmp/oc_dns.py; }
  oc_dns_route_helper() { echo /tmp/oc_dns_route.py; }
  oc_dns_run() { printf "dns %s\n" "$1" >> "$log_file"; [[ $1 == install-user-units ]] && echo changed; return 0; }
  sc() { printf "sc %s\n" "$*" >> "$log_file"; [[ ${1:-} == is-active ]] && return 0; return 0; }
  '"$(fn install_dns)"'
  install_dns
  cat "$log_file"
')
check "install_dns restarts active oc-dns.service when units changed" grep -qE '^sc restart --quiet oc-dns\.service$' <<<"$dns_restart_log"
check "install_dns invokes ensure-route in host DNS_MODE" grep -q '^dns ensure-route$' <<<"$dns_restart_log"
dns_unchanged_log=$(bash -c '
  set -euo pipefail
  HOME=/tmp/h SB=/tmp/sb STATE=/tmp/st DNS_MODE=host
  services_changed=(); need_pol_elev=0; ELEV_TWO_STEPS=0
  log() { :; }
  format_invoked_prog() { printf "%s" oc-sandbox; }
  log_file=$(mktemp)
  trap "rm -f \"\$log_file\"" EXIT
  oc_dns_helper() { echo /tmp/oc_dns.py; }
  oc_dns_route_helper() { echo /tmp/oc_dns_route.py; }
  oc_dns_run() { printf "dns %s\n" "$1" >> "$log_file"; [[ $1 == install-user-units ]] && echo unchanged; return 0; }
  sc() { printf "sc %s\n" "$*" >> "$log_file"; [[ ${1:-} == is-active ]] && return 0; return 0; }
  '"$(fn install_dns)"'
  install_dns
  cat "$log_file"
')
check "install_dns skips restart when active oc-dns.service units are unchanged" bash -c '! grep -qE "^sc restart (--quiet )?oc-dns\.service$" <<<"$1"' _ "$dns_unchanged_log"
dns_no_restart_log=$(bash -c '
  set -euo pipefail
  HOME=/tmp/h SB=/tmp/h/opencode-sandbox STATE=/tmp/h/.local/share/oc-sandbox DNS_MODE=isolated
  services_changed=(); need_pol_elev=0; ELEV_TWO_STEPS=0
  log() { :; }
  format_invoked_prog() { printf "%s" oc-sandbox; }
  log_file=$(mktemp)
  trap "rm -f \"\$log_file\"" EXIT
  oc_dns_helper() { echo /tmp/oc_dns.py; }
  oc_dns_route_helper() { echo /tmp/oc_dns_route.py; }
  oc_dns_run() { printf "dns %s\n" "$1" >> "$log_file"; [[ $1 == install-user-units ]] && echo changed; return 0; }
  sc() { printf "sc %s\n" "$*" >> "$log_file"; [[ ${1:-} == is-active ]] && return 3; return 0; }
  '"$(fn verify_isolated_dns_mode)"'
  '"$(fn install_dns)"'
  install_dns
  cat "$log_file"
')
check "install_dns skips restart when oc-dns.service is inactive" bash -c '! grep -qE "^sc restart (--quiet )?oc-dns\.service$" <<<"$1"' _ "$dns_no_restart_log"
check "install_dns skips ensure-route in isolated DNS_MODE" bash -c '! grep -q "^dns ensure-route$" <<<"$1"' _ "$dns_no_restart_log"
dns_iso_rec_calls=$(bash -c '
  set -euo pipefail
  td=$(mktemp -d)
  trap "rm -rf \"\$td\"" EXIT
  HOME=$td/h SB=$td/h/opencode-sandbox STATE=$td/h/.local/share/oc-sandbox DNS_MODE=isolated
  mkdir -p "$STATE/dns"
  printf "{}\n" > "$STATE/dns/route-installed.json"
  log=$td/calls.log; : > "$log"
  oc_dns_helper() { echo /tmp/oc_dns.py; }
  oc_dns_route_helper() { echo /tmp/oc_dns_route.py; }
  oc_dns_run() { printf "dns %s\n" "$1" >> "$log"; echo changed; return 0; }
  sc() { printf "sc %s\n" "$*" >> "$log"; return 0; }
  '"$(fn verify_isolated_dns_mode)"'
  '"$(fn install_dns)"'
  if install_dns >/dev/null 2>&1; then echo UNEXPECTED_OK; else echo REFUSED; fi
  cat "$log"
')
check "install_dns refuses isolated DNS_MODE when route-installed.json exists without calling oc_dns_run or sc" \
  [ "$dns_iso_rec_calls" = REFUSED ]
dns_iso_home_calls=$(bash -c '
  set -euo pipefail
  td=$(mktemp -d)
  trap "rm -rf \"\$td\"" EXIT
  acct=$(/usr/bin/getent passwd "$EUID" | cut -d: -f6)
  HOME=$acct SB=$acct/opencode-sandbox STATE=$td/st-no-route DNS_MODE=isolated
  log=$td/calls.log; : > "$log"
  oc_dns_helper() { echo /tmp/oc_dns.py; }
  oc_dns_route_helper() { echo /tmp/oc_dns_route.py; }
  oc_dns_run() { printf "dns %s\n" "$1" >> "$log"; echo changed; return 0; }
  sc() { printf "sc %s\n" "$*" >> "$log"; return 0; }
  '"$(fn verify_isolated_dns_mode)"'
  '"$(fn install_dns)"'
  if install_dns >/dev/null 2>&1; then echo UNEXPECTED_OK; else echo REFUSED; fi
  cat "$log"
')
check "install_dns refuses isolated DNS_MODE on real account HOME without calling oc_dns_run or sc" \
  [ "$dns_iso_home_calls" = REFUSED ]
dns_iso_xdg_calls=$(bash -c '
  set -euo pipefail
  td=$(mktemp -d)
  trap "rm -rf \"\$td\"" EXIT
  HOME=$td/priv-home SB=$td/priv-home/opencode-sandbox STATE=$td/other-xdg/oc-sandbox DNS_MODE=isolated
  log=$td/calls.log; : > "$log"
  oc_dns_helper() { echo /tmp/oc_dns.py; }
  oc_dns_route_helper() { echo /tmp/oc_dns_route.py; }
  oc_dns_run() { printf "dns %s\n" "$1" >> "$log"; echo changed; return 0; }
  sc() { printf "sc %s\n" "$*" >> "$log"; return 0; }
  '"$(fn verify_isolated_dns_mode)"'
  '"$(fn install_dns)"'
  if install_dns >/dev/null 2>&1; then echo UNEXPECTED_OK; else echo REFUSED; fi
  cat "$log"
')
check "install_dns refuses isolated DNS_MODE when STATE escapes private HOME (XDG_DATA_HOME alias)" \
  [ "$dns_iso_xdg_calls" = REFUSED ]
out=$(pathrun "HOME=$dns_h" "OC_DNS_MODE=bogus" -- -l)
check "OC_DNS_MODE rejects unknown mode fail-closed" grep -q 'OC_DNS_MODE must be host or isolated' <<<"$out"
# Early startup refusal: OC_DNS_MODE=isolated with aliased XDG_DATA_HOME/XDG_CONFIG_HOME refuses BEFORE podman/systemctl!
iso_early_priv=$T/iso-early-priv
iso_early_stub=$T/iso-early-stub
iso_early_log=$T/iso-early.log
mkdir -p "$iso_early_priv/opencode-sandbox" "$iso_early_stub"
: > "$iso_early_log"
for cmd in podman systemctl; do
  cat > "$iso_early_stub/$cmd" <<'SH'
#!/usr/bin/bash
printf '%s %s\n' "$(basename "$0")" "$*" >> "$ISO_EARLY_LOG"
exit 99
SH
  chmod +x "$iso_early_stub/$cmd"
done
iso_early_rc=0
iso_early_out=$(env -u CONTAINER_ID -u XDG_CONFIG_HOME HOME="$iso_early_priv" XDG_DATA_HOME="$dns_h/.local/share" \
  ISO_EARLY_LOG="$iso_early_log" PATH="$iso_early_stub:$T/stub:$PATH" OC_DNS_MODE=isolated "$SCRIPT" -n -K -i isoearly 2>&1 </dev/null) || iso_early_rc=$?
check "OC_DNS_MODE=isolated refuses XDG_DATA_HOME outside private HOME at early startup without calling podman/systemctl" \
  bash -c '[ "$1" -ne 0 ] && grep -q "refused outside a private test home" <<<"$2" && [ ! -s "$3" ]' _ "$iso_early_rc" "$iso_early_out" "$iso_early_log"
iso_cfg_rc=0
iso_cfg_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME HOME="$iso_early_priv" XDG_CONFIG_HOME="$dns_h/.config" \
  ISO_EARLY_LOG="$iso_early_log" PATH="$iso_early_stub:$T/stub:$PATH" OC_DNS_MODE=isolated "$SCRIPT" -n -K -i isoearly 2>&1 </dev/null) || iso_cfg_rc=$?
check "OC_DNS_MODE=isolated refuses XDG_CONFIG_HOME outside private HOME at early startup without calling podman/systemctl" \
  bash -c '[ "$1" -ne 0 ] && grep -q "refused outside a private test home" <<<"$2" && [ ! -s "$3" ]' _ "$iso_cfg_rc" "$iso_cfg_out" "$iso_early_log"
# Inert contract test: global teardown (-d -a -y) under OC_DNS_MODE=isolated MUST fail and retain receipts/binding!
mkdir -p "$dns_h/.config/systemd/user/.oc-sandbox"
printf 'binding-sentinel\n' > "$dns_h/.config/systemd/user/.oc-sandbox/binding"
chmod 600 "$dns_h/.config/systemd/user/.oc-sandbox/binding"
iso_del_rc=0
iso_del_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$dns_h" PATH="$T/stub:$PATH" \
  OC_DNS_MODE=isolated "$SCRIPT" -d -a -y 2>&1 </dev/null) || iso_del_rc=$?
check "OC_DNS_MODE=isolated refuses global teardown (-d -a)" \
  bash -c '[ "$1" -ne 0 ] && grep -q "cannot be used with global teardown" <<<"$2"' _ "$iso_del_rc" "$iso_del_out"
check "OC_DNS_MODE=isolated global teardown refusal retains route-installed.json" \
  [ -f "$dns_h/.local/share/oc-sandbox/dns/route-installed.json" ]
check "OC_DNS_MODE=isolated global teardown refusal retains installation binding" \
  [ -f "$dns_h/.config/systemd/user/.oc-sandbox/binding" ]
fix_rc=0
/usr/bin/bash "$REPO/tests/bridge-manager-fixture.sh" is-active -q oc-sandbox-dns-route.service >/dev/null 2>&1 || fix_rc=$?
check "bridge-manager-fixture does not false-pass system is-active" [ "$fix_rc" -eq 3 ]
par_rc=0
OC_PTEST_ISOLATED=1 OC_PTEST_HOST_DNS=1 /usr/bin/bash "$REPO/tests/parallel.sh" >/dev/null 2>&1 || par_rc=$?
check "parallel.sh refuses conflicting isolated and host-dns modes" [ "$par_rc" -eq 2 ]
par_stub=$T/par-stub
mkdir -p "$par_stub"
cat > "$par_stub/podman" <<'SH'
#!/usr/bin/bash
if [[ ${1:-} == pod && ${2:-} == exists && ${3:-} == oc-dnsprobe1 ]]; then exit 0; fi
exit 1
SH
chmod +x "$par_stub/podman"
par_way_rc=0
par_way_out=$(env -u CONTAINER_ID -u OC_PTEST_ISOLATED PATH="$par_stub:/usr/bin:/bin" \
  OC_PTEST_HOST_DNS=1 OC_CHROMIUM_MODE=wayland /usr/bin/bash "$REPO/tests/parallel.sh" 2>&1) || par_way_rc=$?
check "parallel.sh OC_PTEST_HOST_DNS=1 with OC_CHROMIUM_MODE=wayland hits dnsprobe guard (not Wayland ptest1)" \
  bash -c '[ "$1" -eq 2 ] && grep -q "refusing to overwrite existing pod oc-dnsprobe1" <<<"$2" && ! grep -q "Wayland smoke" <<<"$2"' _ "$par_way_rc" "$par_way_out"
cat > "$par_stub/podman" <<'SH'
#!/usr/bin/bash
if [[ ${1:-} == volume && ${2:-} == exists && ${3:-} == oc-dnsprobe1-chrome ]]; then exit 0; fi
exit 1
SH
chmod +x "$par_stub/podman"
par_vol_rc=0
par_vol_out=$(env -u CONTAINER_ID -u OC_PTEST_ISOLATED PATH="$par_stub:/usr/bin:/bin" \
  OC_PTEST_HOST_DNS=1 /usr/bin/bash "$REPO/tests/parallel.sh" 2>&1) || par_vol_rc=$?
check "parallel.sh OC_PTEST_HOST_DNS=1 refuses pre-existing oc-dnsprobe1-chrome volume" \
  bash -c '[ "$1" -eq 2 ] && grep -q "refusing to overwrite existing volume oc-dnsprobe1-chrome" <<<"$2"' _ "$par_vol_rc" "$par_vol_out"
cat > "$par_stub/podman" <<'SH'
#!/usr/bin/bash
if [[ ${1:-} == container && ${2:-} == exists && ${3:-} == dnsprobe1-echo ]]; then exit 0; fi
exit 1
SH
chmod +x "$par_stub/podman"
par_ctr_rc=0
par_ctr_out=$(env -u CONTAINER_ID -u OC_PTEST_ISOLATED PATH="$par_stub:/usr/bin:/bin" \
  OC_PTEST_HOST_DNS=1 /usr/bin/bash "$REPO/tests/parallel.sh" 2>&1) || par_ctr_rc=$?
check "parallel.sh OC_PTEST_HOST_DNS=1 refuses pre-existing dnsprobe1-echo container" \
  bash -c '[ "$1" -eq 2 ] && grep -q "refusing to overwrite existing container dnsprobe1-echo" <<<"$2"' _ "$par_ctr_rc" "$par_ctr_out"
# Inert stubbed real-host acceptance cleanup-failure test: passing DNS checks + leftover pod MUST fail!
par_clean_dir=$T/par-clean-harness
mkdir -p "$par_clean_dir/tests" "$par_clean_dir/bin" "$par_clean_dir/state"
cp "$REPO/tests/parallel.sh" "$par_clean_dir/tests/parallel.sh"
chmod +x "$par_clean_dir/tests/parallel.sh"
cat > "$par_clean_dir/oc-sandbox" <<'SH'
#!/usr/bin/bash
st=$PAR_STUB_STATE
if [[ $1 == -n && $2 == -K && $3 == -i ]]; then
  touch "$st/pod-oc-$4" "$st/vol-oc-$4-chrome" "$st/up-$4"
  exit 0
fi
if [[ $1 == -d && $2 == -i ]]; then
  if [[ $3 == dnsprobe2 && ${PAR_FAIL_CLEANUP_2:-0} == 1 ]]; then
    exit 1
  fi
  rm -f "$st/pod-oc-$3" "$st/vol-oc-$3-chrome" "$st/up-$3" "$st/ctr-$3-echo"
  exit 0
fi
exit 0
SH
chmod +x "$par_clean_dir/oc-sandbox"
cat > "$par_clean_dir/bin/podman" <<'SH'
#!/usr/bin/bash
st=$PAR_STUB_STATE
case "${1:-}:${2:-}" in
  pod:exists) [[ -f "$st/pod-$3" ]]; exit ;;
  volume:exists) [[ -f "$st/vol-$3" ]]; exit ;;
  container:exists) [[ -f "$st/ctr-$3" ]]; exit ;;
  pod:inspect)
    if [[ $3 == oc-dnsprobe1 ]]; then echo 127.0.1.21; else echo 127.0.1.22; fi ;;
  pod:stop|pod:kill)
    name=${!#}
    rm -f "$st/up-${name#oc-}" ;;
  run:*)
    for a in "$@"; do
      case $a in dnsprobe1-echo|dnsprobe2-echo) touch "$st/ctr-$a" ;; esac
    done ;;
esac
exit 0
SH
cat > "$par_clean_dir/bin/systemctl" <<'SH'
#!/usr/bin/bash
exit 0
SH
cat > "$par_clean_dir/bin/resolvectl" <<'SH'
#!/usr/bin/bash
printf 'Default Route: no\n~oc-sandbox.internal\n'
SH
cat > "$par_clean_dir/bin/getent" <<'SH'
#!/usr/bin/bash
st=$PAR_STUB_STATE
case "${2:-}" in
  dnsprobe1.oc-sandbox.internal) [[ -f "$st/up-dnsprobe1" ]] && echo "127.0.1.21 STREAM" || exit 2 ;;
  dnsprobe2.oc-sandbox.internal)
    [[ ${PAR_FAIL_DNS2:-0} == 1 ]] && exit 2
    [[ -f "$st/up-dnsprobe2" ]] && echo "127.0.1.22 STREAM" || exit 2 ;;
  *) exit 2 ;;
esac
SH
cat > "$par_clean_dir/bin/curl" <<'SH'
#!/usr/bin/bash
case "${!#}" in
  *dnsprobe1*) echo dnsprobe1 ;;
  *dnsprobe2*) echo dnsprobe2 ;;
esac
SH
cat > "$par_clean_dir/bin/sleep" <<'SH'
#!/usr/bin/bash
exit 0
SH
chmod +x "$par_clean_dir/bin"/*
par_cf_rc=0
par_cf_out=$(env -u CONTAINER_ID -u OC_PTEST_ISOLATED HOME="$par_clean_dir" PATH="$par_clean_dir/bin:/usr/bin:/bin" \
  PAR_STUB_STATE="$par_clean_dir/state" PAR_FAIL_CLEANUP_2=1 OC_PTEST_HOST_DNS=1 \
  /usr/bin/bash "$par_clean_dir/tests/parallel.sh" 2>&1) || par_cf_rc=$?
check "parallel.sh OC_PTEST_HOST_DNS=1 fails when dnsprobe2 cleanup leaves pod behind" \
  bash -c '[ "$1" -ne 0 ] && grep -q "cleanup: pod oc-dnsprobe2 still exists" <<<"$2" && grep -q "FAIL  real-host split-DNS probe cleanup verified complete" <<<"$2"' _ "$par_cf_rc" "$par_cf_out"
rm -f "$par_clean_dir/state"/*
par_both_rc=0
par_both_out=$(env -u CONTAINER_ID -u OC_PTEST_ISOLATED HOME="$par_clean_dir" PATH="$par_clean_dir/bin:/usr/bin:/bin" \
  PAR_STUB_STATE="$par_clean_dir/state" PAR_FAIL_DNS2=1 PAR_FAIL_CLEANUP_2=1 OC_PTEST_HOST_DNS=1 \
  /usr/bin/bash "$par_clean_dir/tests/parallel.sh" 2>&1) || par_both_rc=$?
check "parallel.sh OC_PTEST_HOST_DNS=1 preserves both DNS failure and cleanup failure" \
  bash -c '[ "$1" -ne 0 ] && grep -q "FAIL  host DNS resolves dnsprobe2" <<<"$2" && grep -q "FAIL  real-host split-DNS probe cleanup verified complete" <<<"$2"' _ "$par_both_rc" "$par_both_out"
rm -f "$par_clean_dir/state"/*
par_ok_rc=0
par_ok_out=$(env -u CONTAINER_ID -u OC_PTEST_ISOLATED HOME="$par_clean_dir" PATH="$par_clean_dir/bin:/usr/bin:/bin" \
  PAR_STUB_STATE="$par_clean_dir/state" OC_PTEST_HOST_DNS=1 \
  /usr/bin/bash "$par_clean_dir/tests/parallel.sh" 2>&1) || par_ok_rc=$?
check "parallel.sh OC_PTEST_HOST_DNS=1 verifies SIGKILL stale-entry recovery and passes clean teardown" \
  bash -c '[ "$1" -eq 0 ] && grep -q "ok    killed dnsprobe2.oc-sandbox.internal stops resolving" <<<"$2" && grep -q "ok    ...and restores host DNS after SIGKILL" <<<"$2"' _ "$par_ok_rc" "$par_ok_out"

# 2. Sandbox-linked tools/oc_dns.py and tools/oc_dns_route.py refused
DNS_REPO=$(mktemp -d /tmp/oc-dns-sec.XXXXXX) || exit 2
DNS_BAD_HOME=$T/dns-bad-home
DNS_BAD_STATE=$DNS_BAD_HOME/.local/share/oc-sandbox
mkdir -p "$DNS_BAD_HOME/.oh-my-zsh/custom/plugins/zsh-vi-mode" "$DNS_BAD_STATE/policy" "$DNS_BAD_HOME/opencode-sandbox" "$T/dns-lifecycle/images"
sed -n '/^; SELinux type/,/^POL$/p' "$SCRIPT" | sed '$d' | sha256sum | cut -c1-16 > "$DNS_BAD_STATE/policy/installed"
launcher_copy "$DNS_REPO/oc-sandbox"
cp "$REPO"/oc-*.py "$DNS_REPO/"
mkdir -p "$DNS_REPO/tools" "$DNS_REPO/oc_remote"
cp "$REPO/oc_remote/templates.py" "$DNS_REPO/oc_remote/"
cp "$REPO/tools/host_tools.py" "$REPO/tools/oc_net.py" "$REPO/tools/oc_elevate.py" "$DNS_REPO/tools/"
: > "$DNS_BAD_HOME/opencode-sandbox/oc_dns.py"
ln -s "$DNS_BAD_HOME/opencode-sandbox/oc_dns.py" "$DNS_REPO/tools/oc_dns.py"
dns_sb_rc=0
dns_sb_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$DNS_BAD_HOME" PATH="$T/stub:$PATH" \
  OC_CHROMIUM_MODE=headless OC_OPENCODE_VERSION=keep STUB_SETUP=1 STUB_SETUP_DIR="$T/dns-lifecycle" \
  "$DNS_REPO/oc-sandbox" -n -K -i dnsbad 2>&1 </dev/null) || dns_sb_rc=$?
check "sandbox-linked tools/oc_dns.py refused" bash -c '[ "$1" -ne 0 ] && grep -q "could not configure per-instance host DNS" <<<"$2"' _ "$dns_sb_rc" "$dns_sb_out"
rm -f "$DNS_REPO/tools/oc_dns.py"
cp "$REPO/tools/oc_dns.py" "$DNS_REPO/tools/"
chmod 0644 "$DNS_REPO/tools/oc_dns.py" "$DNS_REPO/tools/oc_elevate.py"
dns_ctrl_out=$(bash -c '
  set -euo pipefail
  SCRIPT_DIR=$1 SB=$2
  SCRIPT_REAL=$(/usr/bin/realpath -e -- "$SCRIPT_DIR/oc-sandbox")
  CALLER_PHYSICAL=$SCRIPT_DIR
  sb_real=$(/usr/bin/realpath -m -- "$SB")
  die() { echo "$*" >&2; exit 1; }
  '"$(fn in_sb)"'
  '"$(fn trusted_path)"'
  '"$(fn trusted_file)"'
  '"$(fn verify_openai_helper)"'
  '"$(fn oc_dns_helper)"'
  '"$(fn oc_elevate_helper)"'
  oc_dns_helper
  oc_elevate_helper
' "$DNS_REPO/oc-sandbox" "$DNS_REPO" "$DNS_BAD_HOME/opencode-sandbox" 2>&1)
check "regular tools/oc_dns.py and tools/oc_elevate.py accepted by helper resolvers" \
  bash -c 'grep -Fxq "$2" <<<"$1" && grep -Fxq "$3" <<<"$1"' _ "$dns_ctrl_out" \
    "$(/usr/bin/realpath -e -- "$DNS_REPO/tools/oc_dns.py")" \
    "$(/usr/bin/realpath -e -- "$DNS_REPO/tools/oc_elevate.py")"
rm -rf "$DNS_REPO"

# 3. Plain -d preserves DNS route; -d -a runs teardown-route and retains $STATE on failure
plain_del_log=$(del -d)
check "plain -d does not run teardown-route" bash -c '! grep -q "oc-dns teardown-route" <<<"$1"' _ "$plain_del_log"
all_del_log=$(del -d -a -y)
check "-d -a invokes teardown-route" grep -q 'oc-dns teardown-route' <<<"$all_del_log"
seed_default_binding
mkdir -p "$T/dhome/.local/share/oc-sandbox/dns"
chmod 700 "$T/dhome/.local/share/oc-sandbox" "$T/dhome/.local/share/oc-sandbox/dns"
printf '{"version":2}\n' > "$T/dhome/.local/share/oc-sandbox/dns/route-installed.json"
chmod 600 "$T/dhome/.local/share/oc-sandbox/dns/route-installed.json"
out=$(pathrun "STUB_DNS_TEARDOWN_FAIL=1" -- -d -a -y)
check "-d -a teardown-route failure exits non-zero" grep -q 'Cleanup incomplete; state retained' <<<"$out"
check "-d -a teardown-route failure retains route-installed.json" test -f "$T/dhome/.local/share/oc-sandbox/dns/route-installed.json"

# 4. Real tools/oc_dns.py install-user-units in scratch HOME writes hardened user units
real_dns_h=$T/real-dns-home
mkdir -p "$real_dns_h/opencode-sandbox"
chmod 700 "$real_dns_h" "$real_dns_h/opencode-sandbox"
python3 -IB "$REPO/tools/oc_dns.py" install-user-units \
  --home "$real_dns_h" --sandbox-home "$real_dns_h/opencode-sandbox" --script-src "$REPO/tools/oc_dns.py"
check "real oc_dns.py installs 0755 ~/.local/bin/oc-dns" test "$(stat -c %a "$real_dns_h/.local/bin/oc-dns")" = 755
check "real oc_dns.py installs hardened oc-dns.socket" grep -q 'SocketMode=0600' "$real_dns_h/.config/systemd/user/oc-dns.socket"
check "real oc_dns.py installs hardened oc-dns.service without [Install]" \
  sh -c "grep -q 'TimeoutStopSec=5' '$real_dns_h/.config/systemd/user/oc-dns.service' && ! grep -q '^\[Install\]' '$real_dns_h/.config/systemd/user/oc-dns.service'"

# 5. Google CLI allowlist for disconnect --local-only and cleanup [--local-only]
G_CLI_REPO=$(mktemp -d /tmp/oc-google-cli-sec.XXXXXX) || exit 2
mkdir -p "$G_CLI_REPO/oc_google" "$T/gcli-home"
chmod 700 "$G_CLI_REPO" "$G_CLI_REPO/oc_google" "$T/gcli-home"
cp "$SCRIPT" "$G_CLI_REPO/oc-sandbox"
chmod +x "$G_CLI_REPO/oc-sandbox"
cat > "$G_CLI_REPO/oc_google/cli_entry.py" <<'PY'
import sys
print("DISPATCH:" + "|".join(sys.argv[1:]))
PY
chmod 600 "$G_CLI_REPO/oc_google/cli_entry.py"
g_run() {
  env -u CONTAINER_ID HOME="$T/gcli-home" PATH=/usr/bin:/bin "$G_CLI_REPO/oc-sandbox" "$@" 2>&1 </dev/null
}
check "google disconnect LABEL --local-only allowed" test "$(g_run google disconnect personal --local-only)" = "DISPATCH:local|disconnect|personal|--local-only"
check "google cleanup allowed" test "$(g_run google cleanup)" = "DISPATCH:local|cleanup"
check "google cleanup --local-only allowed" test "$(g_run google cleanup --local-only)" = "DISPATCH:local|cleanup|--local-only"
for bad_g in "connect personal --local-only" "status --local-only" "recover-hold personal --local-only" "disconnect personal --force" "cleanup --force" "cleanup personal"; do
  g_rc=0
  # shellcheck disable=SC2086
  g_out=$(g_run google $bad_g) || g_rc=$?
  check "google CLI rejects: $bad_g" test "$g_rc" -eq 2
done
rm -rf "$G_CLI_REPO"

# 6. Launch messages, dns setup subcommand, seccomp rc 3/4/1, build logs, and post-exit line (stubbed)
echo "Launch messages, dns setup, seccomp check, build logs, and post-exit line"

# 6a. --help documents dns setup, -v/--verbose, and -d vs -d -a data retention wording
help_out=$(stubbed -h 2>&1 || true)
check "--help lists dns setup subcommand" grep -q 'dns setup' <<<"$help_out"
check "--help lists -v, --verbose" grep -q -- '-v, --verbose' <<<"$help_out"
check "--help explains -d preserves data and -d -a deletes everything" \
  bash -c 'grep -q "Keeps browser profile" <<<"$1" && grep -q "Also delete browser profile" <<<"$1"' _ "$help_out"

# 6b. oc-sandbox dns setup validation, --remote -v refusal, and OC_DNS_MODE=isolated refusal
dns_bad_rc=0
dns_bad_out=$(stubbed dns setup extra 2>&1 </dev/null) || dns_bad_rc=$?
check "dns setup rejects extra arguments" bash -c '[ "$1" -ne 0 ] && grep -q "usage: oc-sandbox dns setup" <<<"$2"' _ "$dns_bad_rc" "$dns_bad_out"
dns_iso_rc=0
dns_iso_out=$(OC_DNS_MODE=isolated stubbed dns setup 2>&1 </dev/null) || dns_iso_rc=$?
check "dns setup refuses OC_DNS_MODE=isolated" bash -c '[ "$1" -ne 0 ] && grep -q "OC_DNS_MODE=isolated" <<<"$2"' _ "$dns_iso_rc" "$dns_iso_out"
rem_v_rc=0
rem_v_out=$(stubbed --remote -v 2>&1 </dev/null) || rem_v_rc=$?
check "--remote refuses -v/--verbose" bash -c '[ "$1" -ne 0 ] && grep -q -- "--remote does not support -v or --verbose" <<<"$2"' _ "$rem_v_rc" "$rem_v_out"

# 6c. oc-sandbox dns setup invokes ensure-route --force-prompt and reports decline cleanly
dns_setup_home=$T/dns-setup-home
mkdir -m 700 -p "$dns_setup_home/opencode-sandbox" "$dns_setup_home/.local/share/oc-sandbox"
: > "$T/stub.log"
dns_setup_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$dns_setup_home" PATH="$T/stub:$PATH" \
  STUB_DNS_ENSURE_RESULT=declined "$STUB_SCRIPT" dns setup 2>&1 </dev/null)
check "dns setup passes --force-prompt to oc-dns ensure-route" \
  grep -q 'oc-dns ensure-route .*--force-prompt' "$T/stub.log"
check "dns setup prints clear decline message" \
  grep -q "Skipped host DNS route" <<<"$dns_setup_out"

# 6d. validate_host_state rejects unsafe route-declined.json and $STATE/logs
vhs_home=$T/vhs-home
vhs_state=$vhs_home/.local/share/oc-sandbox
mkdir -m 700 -p "$vhs_home/opencode-sandbox" "$vhs_state/dns" "$vhs_state/logs"
printf '{"version":1,"kind":"initial","declined_at_unix":1}\n' > "$vhs_state/dns/route-declined.json"
chmod 644 "$vhs_state/dns/route-declined.json"
vhs_rc=0
vhs_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$vhs_home" PATH="$T/stub:$PATH" \
  "$STUB_SCRIPT" dns setup 2>&1 </dev/null) || vhs_rc=$?
check "validate_host_state refuses world-readable route-declined.json" test "$vhs_rc" -ne 0
chmod 600 "$vhs_state/dns/route-declined.json"
chmod 755 "$vhs_state/logs"
vhs_rc=0
vhs_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$vhs_home" PATH="$T/stub:$PATH" \
  "$STUB_SCRIPT" dns setup 2>&1 </dev/null) || vhs_rc=$?
check "validate_host_state refuses 0755 \$STATE/logs directory" test "$vhs_rc" -ne 0
chmod 700 "$vhs_state/logs"
: > "$vhs_state/logs/build-test.log"
chmod 644 "$vhs_state/logs/build-test.log"
vhs_rc=0
vhs_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$vhs_home" PATH="$T/stub:$PATH" \
  "$STUB_SCRIPT" dns setup 2>&1 </dev/null) || vhs_rc=$?
check "validate_host_state refuses 0644 file inside \$STATE/logs" test "$vhs_rc" -ne 0
chmod 600 "$vhs_state/logs/build-test.log"

# 6e. SECCOMP_CHECK_PY exit codes: 3=missing silent, 4=stale digest silent, 1=unsafe loud stderr
sec_dir=$T/seccomp-unit
mkdir -m 700 -p "$sec_dir"
cat > "$T/seccomp-unit.sh" <<EOF
set -euo pipefail
$(sed -n "/^SECCOMP_CHECK_PY='/,/sys\.exit(4)'\$/p" "$SCRIPT")
python3 -IB -c "\$SECCOMP_CHECK_PY" "\$@"
EOF
sc_rc=0; sc_err=$(bash "$T/seccomp-unit.sh" "$sec_dir/missing.json" "deadbeef" 2>&1) || sc_rc=$?
check "SECCOMP_CHECK_PY missing file returns rc=3 silently" bash -c '[ "$1" -eq 3 ] && [ -z "$2" ]' _ "$sc_rc" "$sc_err"
printf '{"defaultAction":"SCMP_ACT_ERRNO"}\n' > "$sec_dir/stale.json"
chmod 644 "$sec_dir/stale.json"
sc_rc=0; sc_err=$(bash "$T/seccomp-unit.sh" "$sec_dir/stale.json" "00000000" 2>&1) || sc_rc=$?
check "SECCOMP_CHECK_PY stale digest returns rc=4 silently" bash -c '[ "$1" -eq 4 ] && [ -z "$2" ]' _ "$sc_rc" "$sc_err"
ln -s /etc/passwd "$sec_dir/sym.json"
sc_rc=0; sc_err=$(bash "$T/seccomp-unit.sh" "$sec_dir/sym.json" "00000000" 2>&1) || sc_rc=$?
check "SECCOMP_CHECK_PY symlink returns rc=1 loudly on stderr" \
  bash -c '[ "$1" -eq 1 ] && grep -q "unsafe seccomp profile:" <<<"$2"' _ "$sc_rc" "$sc_err"

# 6f. format_invoked_prog sanitization and print_still_running_notice behavior
cat > "$T/exit-line-unit.sh" <<EOF
set -euo pipefail
ILABEL="work"
SB="/tmp/example-sb"
pod_exists() { [[ \${TEST_POD_EXISTS:-1} == 1 ]]; }
$(fn format_invoked_prog)
$(fn print_still_running_notice)
case "\$1" in
  prog) format_invoked_prog "\$2" ;;
  notice) prog_override=\$2; format_invoked_prog() { printf '%s' "\$prog_override"; }; print_still_running_notice ;;
esac
EOF
check "format_invoked_prog keeps clean command bare" test "$(bash "$T/exit-line-unit.sh" prog "oc-sandbox")" = "oc-sandbox"
check "format_invoked_prog quotes spaces safely" test "$(bash "$T/exit-line-unit.sh" prog "/my dir/oc-sandbox")" = "/my\\ dir/oc-sandbox"
check "format_invoked_prog falls back to oc-sandbox on leading hyphen" test "$(bash "$T/exit-line-unit.sh" prog "-bad")" = "oc-sandbox"
check "format_invoked_prog falls back to oc-sandbox on ESC control char" \
  test "$(bash "$T/exit-line-unit.sh" prog $'oc\x1b[31m')" = "oc-sandbox"
check "format_invoked_prog falls back to oc-sandbox on C1 control char" \
  test "$(bash "$T/exit-line-unit.sh" prog $'oc\xc2\x9b31m')" = "oc-sandbox"
check "format_invoked_prog falls back to oc-sandbox on newline" \
  test "$(bash "$T/exit-line-unit.sh" prog $'oc\nsandbox')" = "oc-sandbox"
notice_out=$(bash "$T/exit-line-unit.sh" notice "./oc-sandbox")
check "print_still_running_notice prints exact two-line post-exit notice" \
  bash -c 'grep -Fxq "The browser and services of '\''work'\'' are still running. To stop them: ./oc-sandbox -i work -d" <<<"$1" && grep -Fxq "This keeps your browser profile, conversations and files." <<<"$1"' _ "$notice_out"
notice_gone=$(TEST_POD_EXISTS=0 bash "$T/exit-line-unit.sh" notice "oc-sandbox")
check "print_still_running_notice suppressed when pod no longer exists" test -z "$notice_gone"

# 6g. Build logging: 0600 log file, pruning to 5, silent non-verbose vs streaming -v, failure tail with control-char sanitization
blog_state=$T/blog-state
mkdir -p "$blog_state/logs"
chmod 700 "$blog_state/logs"
for n in 1 2 3 4 5 6; do
  printf 'old\n' > "$blog_state/logs/build-20260101T00000${n}Z-0000000${n}.log"
  chmod 600 "$blog_state/logs/build-20260101T00000${n}Z-0000000${n}.log"
done
cat > "$T/blog-unit.sh" <<EOF
set -euo pipefail
STATE="$blog_state"; VERBOSE=\${TEST_VERBOSE:-0}; BUILD_LOG_FILE=""
log() { printf '[oc] %s\n' "\$*"; }
die() { echo "\$*" >&2; exit 1; }
$(fn create_build_log)
$(sed -n "/^BUILD_TEE_PY='/,/os\.close(fd)'\$/p" "$SCRIPT")
$(sed -n "/^BUILD_TAIL_PY='/,/sys\.stderr\.flush()'$/p" "$SCRIPT")
$(fn run_logged_build)
pm() {
  echo "STEP 1: mock build output"
  if [[ \${TEST_BUILD_FAIL:-0} == 1 ]]; then
    printf 'ERROR: simulated \033[31mbuild\033[0m failure line\n'
    return 1
  fi
  return 0
}
BUILD_LOG_FILE=\$(create_build_log)
run_logged_build "agent" 1 1 build --tag mock
EOF
blog_quiet=$(bash "$T/blog-unit.sh" 2>&1)
check "quiet build hides raw podman output and prints step progress" \
  bash -c 'grep -q "Building agent (1/1)..." <<<"$1" && ! grep -q "STEP 1: mock build output" <<<"$1"' _ "$blog_quiet"
blog_count=$(find "$blog_state/logs" -maxdepth 1 -name 'build-*.log' | wc -l)
check "build log pruner keeps at most 5 build logs" test "$blog_count" -le 5
newest_blog=$(ls -1t "$blog_state/logs"/build-*.log | head -n 1)
check "build log file is mode 0600" test "$(stat -c %a "$newest_blog")" = "600"
check "build log captures raw podman build output" grep -q "STEP 1: mock build output" "$newest_blog"
blog_verb=$(TEST_VERBOSE=1 bash "$T/blog-unit.sh" 2>&1)
check "verbose build streams raw podman output to terminal" grep -q "STEP 1: mock build output" <<<"$blog_verb"
blog_fail_rc=0
blog_fail=$(TEST_BUILD_FAIL=1 bash "$T/blog-unit.sh" 2>&1) || blog_fail_rc=$?
check "failed build exits non-zero, sanitizes ESC control chars on stderr, and prints log path" \
  bash -c '[ "$1" -ne 0 ] && grep -q "\\\\x1b\[31mbuild" <<<"$2" && ! grep -q $'\''\033'\'' <<<"$2" && grep -q "Full build log:" <<<"$2"' _ "$blog_fail_rc" "$blog_fail"

# 6h. -d -a browser SELinux rule decline exits non-zero and reports plainly what was removed vs left and finishing command
out=$(pathrun STUB_ELEV_DECLINE=1 -- -d -a -y)
check "-d -a SELinux decline exits non-zero and reports what was removed and what remains" \
  bash -c 'grep -qx "rc=1" <<<"$1" && grep -q "Removed: pods, host bridge, images" <<<"$1" && grep -q "Still present: .*browser SELinux rule (oc_chromium)" <<<"$1" && grep -q "Finish removal with:" <<<"$1" && ! grep -q "Done. Deleted" <<<"$1"' _ "$out"

# 6i. Scene (h): dns setup reports auth-failed and no-agent plainly without writing route-declined.json
for auth_res in auth-failed no-agent; do
  auth_out=$(env -u CONTAINER_ID -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$dns_setup_home" PATH="$T/stub:$PATH" \
    STUB_DNS_ENSURE_RESULT="$auth_res" "$STUB_SCRIPT" dns setup 2>&1 </dev/null)
  check "dns setup reports $auth_res plainly with nothing changed" \
    bash -c 'grep -q "nothing was changed" <<<"$1" && grep -q "dns setup" <<<"$1"' _ "$auth_out"
done

# 6j. H3 & H4 (background services): real install_bridge + install_dns print one plain line when units
# changed, suppress raw systemctl stdout (including daemon-reload) while keeping stderr visible,
# require --quiet, and print nothing when unchanged.
h3_home=$T/h3-home
(umask 077; mkdir -p "$h3_home/.local/share/oc-sandbox/build" "$h3_home/.local/bin" "$h3_home/.config/systemd/user" "$h3_home/opencode-sandbox")
printf '#!/bin/sh\nexit 0\n' > "$h3_home/bridge-src"
h3_sc_log=$T/h3-sc.log
cat > "$T/h3-unit.sh" <<EOF
set -euo pipefail
HOME="$h3_home"; SB="$h3_home/opencode-sandbox"; STATE="$h3_home/.local/share/oc-sandbox"
BUILD="$h3_home/.local/share/oc-sandbox/build"; BIN="$h3_home/.local/bin"; UNITS="$h3_home/.config/systemd/user"
BRIDGE_SRC="$h3_home/bridge-src"
DNS_MODE=host; need_pol_elev=0; ELEV_TWO_STEPS=0; ILABEL=default
log() { printf '[oc] %s\n' "\$*"; }
die() { echo "\$*" >&2; exit 1; }
format_invoked_prog() { printf '%s' oc-sandbox; }
bridge_service_file() { printf '[Unit]\nDescription=stub\n'; }
bridge_timer_file() { printf '[Timer]\nOnActiveSec=2s\n'; }
disarm_bridge() { :; }
atomic_host_file() { cat > "\$1"; chmod "\$2" "\$1"; }
bridge_unit_state() { printf 'ok\n'; }
verify_bridge_disarmed() { return 0; }
oc_dns_helper() { printf '%s\n' /tmp/oc_dns.py; }
oc_dns_route_helper() { printf '%s\n' /tmp/oc_dns_route.py; }
oc_dns_run() {
  case "\$1" in
    install-user-units) printf '%s\n' "\${TEST_DNS_UNIT_STATUS:-changed}" ;;
    ensure-route) printf 'already-active\n' ;;
  esac
}
sc() {
  printf 'sc %s\n' "\$*" >> "$h3_sc_log"
  if [[ \${1:-} == is-active ]]; then return 3; fi
  if [[ \${TEST_SC_FAIL:-0} == 1 && \${1:-} == daemon-reload ]]; then
    printf 'systemctl-stderr: %s\n' "\$*" >&2
    return 1
  fi
  printf 'systemctl-stdout: %s\n' "\$*"
  return 0
}
$(sed -n '/^install_bridge() (/,/^)$/p' "$SCRIPT")
$(fn install_dns)
if [[ \${TEST_RUN_BRIDGE:-0} == 1 ]]; then
  bridge_before=\$(cat "\$UNITS/oc-bridge.service" "\$UNITS/oc-bridge.timer" 2>/dev/null || true)
  install_bridge
  bridge_after=\$(cat "\$UNITS/oc-bridge.service" "\$UNITS/oc-bridge.timer" 2>/dev/null || true)
  services_changed=()
  if [[ \$bridge_before != "\$bridge_after" ]]; then services_changed+=("host bridge"); fi
else
  services_changed=()
fi
if [[ \${TEST_RUN_DNS:-1} == 1 ]]; then install_dns; fi
EOF
: > "$h3_sc_log"
h3_changed_out=$(TEST_RUN_BRIDGE=1 TEST_RUN_DNS=1 TEST_DNS_UNIT_STATUS=changed bash "$T/h3-unit.sh" 2>&1 </dev/null)
check "install_bridge and install_dns print plain background-services summary and suppress raw systemctl stdout" \
  bash -c 'grep -qF "Set up background services: host bridge, local DNS responder." <<<"$1" && ! grep -q "systemctl-stdout:" <<<"$1" && grep -qx "sc daemon-reload" "$2" && grep -qx "sc enable --quiet --now oc-bridge.timer" "$2" && grep -qx "sc enable --quiet --now oc-dns.socket" "$2"' _ "$h3_changed_out" "$h3_sc_log"
h3_err_rc=0
h3_err_out=$(TEST_RUN_BRIDGE=1 TEST_RUN_DNS=0 TEST_SC_FAIL=1 bash "$T/h3-unit.sh" 2>&1 </dev/null) || h3_err_rc=$?
check "install_bridge keeps systemctl stderr visible on error" \
  bash -c '[ "$1" -ne 0 ] && grep -q "systemctl-stderr: daemon-reload" <<<"$2"' _ "$h3_err_rc" "$h3_err_out"
: > "$h3_sc_log"
h4_svc_out=$(TEST_RUN_BRIDGE=1 TEST_RUN_DNS=1 TEST_DNS_UNIT_STATUS=unchanged bash "$T/h3-unit.sh" 2>&1 </dev/null)
check "unchanged second start prints no background-services summary" \
  bash -c '! grep -q "Set up background services:" <<<"$1" && ! grep -q "systemctl-stdout:" <<<"$1"' _ "$h4_svc_out"

# 6k. H1 & H4 (image builds): real oc-sandbox image-build block prints upfront summary before the
# first podman build, and an unchanged second start runs no podman build and prints no build lines.
h1_home=$T/h1-home
h1_state=$h1_home/.local/share/oc-sandbox
mkdir -m 700 -p "$h1_state/build" "$h1_state/logs"
h1_events=$T/h1-events.log
cat > "$T/h1-unit.sh" <<EOF
set -euo pipefail
HOME="$h1_home"; STATE="$h1_state"; BUILD="$h1_state/build"
VERBOSE=0; REBUILD=0; MANAGED_MODE=0; BUILD_LOG_FILE=""
AGENT_IMG=oc-agent; CHROME_IMG=oc-chromium; RELAY_IMG=oc-relay
OWNER_LABEL=oc.owner; OHMYZSH_BUILD_DIR=omz; agent_build_args=()
agent_hash=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
chrome_hash=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
relay_hash=""
log() { printf 'LOG: %s\n' "\$*" >> "$h1_events"; printf '[oc] %s\n' "\$*"; }
die() { echo "\$*" >&2; exit 1; }
check_image_age() { :; }
owned_image() { [[ -n \${1:-} ]]; }
record_image() { :; }
prune_images() { :; }
pm() {
  if [[ \${1:-} == image && \${2:-} == inspect ]]; then
    local target=\${*: -1}
    if [[ \${TEST_IMAGES_CURRENT:-0} == 1 ]]; then
      if [[ \$* == *'oc.hash'* ]]; then
        if [[ \$target == "\$AGENT_IMG" ]]; then printf 'id-agent %s 1700000000\n' "\$agent_hash"
        elif [[ \$target == "\$CHROME_IMG" ]]; then printf 'id-chrome %s 1700000000\n' "\$chrome_hash"; fi
      else
        printf 'id-%s\n' "\$target"
      fi
    elif [[ \$* != *'oc.hash'* ]]; then
      printf 'new-%s\n' "\$target"
    fi
    return 0
  fi
  if [[ \${1:-} == build ]]; then
    printf 'PM_BUILD: %s\n' "\$*" >> "$h1_events"
    echo "STEP 1: fake podman build output"
    return 0
  fi
  return 0
}
$(fn create_build_log)
$(sed -n "/^BUILD_TEE_PY='/,/os\.close(fd)'\$/p" "$SCRIPT")
$(sed -n "/^BUILD_TAIL_PY='/,/sys\.stderr\.flush()'$/p" "$SCRIPT")
$(fn run_logged_build)
$(fn image_needs_build)
$(fn build_one_image)
$(sed -n '/^PULL=();/,/^ensure_volume()/p' "$SCRIPT" | sed '$d')
EOF
: > "$h1_events"
h1_out=$(TEST_IMAGES_CURRENT=0 bash "$T/h1-unit.sh" 2>&1 </dev/null)
check "first launch prints upfront image-build summary before first podman build" \
  bash -c '
    grep -qF "Building 2 container image(s): oc-agent (sandbox shell and OpenCode), oc-chromium (sandbox browser). This happens once per version and can take several minutes; later starts reuse them." <<<"$1" &&
    awk "
      /^LOG: Building 2 container image\\(s\\): .*This happens once per version and can take several minutes; later starts reuse them\\.$/ { if (!sum) sum = NR }
      /^LOG: Building oc-agent \\(1\\/2\\)\\.\\.\\.$/ { if (!step1) step1 = NR }
      /^PM_BUILD:/ { builds++; if (!first_build) first_build = NR }
      END { exit !(sum > 0 && step1 > sum && first_build > step1 && builds == 2) }
    " "$2" &&
    ! grep -q "STEP 1: fake podman build output" <<<"$1"
  ' _ "$h1_out" "$h1_events"
h4_logs_before=$(find "$h1_state/logs" -maxdepth 1 -name 'build-*.log' | wc -l)
: > "$h1_events"
h4_build_out=$(TEST_IMAGES_CURRENT=1 bash "$T/h1-unit.sh" 2>&1 </dev/null)
h4_logs_after=$(find "$h1_state/logs" -maxdepth 1 -name 'build-*.log' | wc -l)
check "unchanged second start runs no podman build and prints no build summary or log" \
  bash -c '[ "$3" -eq "$4" ] && ! grep -q "^PM_BUILD:" "$2" && ! grep -qE "Building |once per version|Build log:|Built " <<<"$1"' _ "$h4_build_out" "$h1_events" "$h4_logs_before" "$h4_logs_after"

echo; echo "$pass passed, $fail failed"
(( fail == 0 ))
