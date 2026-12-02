#!/usr/bin/env bash
# Regression test for run.sh staging: a symlink (committed, untracked, a directory link or a typechange)
# under a staged path, or as one of its parent directories, must make run.sh exit non-zero before Podman
# runs, never be skipped or followed.
#
# Run: docs/prds/spikes/m/ui-contract/harness/test_run_stage.sh [path/to/run.sh]
#
# With no argument it tests the run.sh beside it. The script under test is copied into a scratch
# repository, so a regression run against an older run.sh (for example `git show HEAD:...run.sh >
# /some/file`) never sees the real checkout. Podman is a stub that records a call and exits 97, so no
# container ever starts; the cache is scratch, so nothing is installed. The scratch directory is under
# $TMPDIR, else ~/.cache (this devbox's /tmp is owned by nobody), and is removed on exit.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
under_test=$(readlink -f -- "${1:-$here/run.sh}")
[[ -f $under_test ]] || { echo "test_run_stage.sh: no such script: $under_test" >&2; exit 2; }
# The parent is $TMPDIR when set, else ~/.cache (this devbox's /tmp is owned by nobody). An existing parent keeps
# its mode; mktemp -d makes the scratch directory itself 0700.
parent=${TMPDIR:-$HOME/.cache}
mkdir -p -- "$parent"
scratch=$(mktemp -d "$parent/oc-uic-stage-test.XXXXXX")
trap 'chmod -R u+rwX -- "$scratch" 2>/dev/null || true; rm -rf -- "$scratch"' EXIT

rel=docs/prds/spikes/m/ui-contract/harness
repo=$scratch/repo
fx=apps/dashboard/src/lib/fixtures
cg=apps/dashboard/src/lib/contract/generated
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1
g() {
  local -a git_args=("$@")
  git -C "$repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null "${git_args[@]}"
}

mkdir -p "$repo/$rel" "$repo/$fx" "$repo/$cg" "$scratch/bin" "$scratch/cache/node_modules"
cp "$under_test" "$repo/$rel/run.sh"
cp "$here/package-lock.json" "$here/package.json" "$repo/$rel/"
printf '{\n  "a": 1\n}\n' > "$repo/$fx/ok.json"
printf 'export type T = string;\n' > "$repo/$cg/types.ts"
mkdir -p "$repo/docs/prds/spikes/m/ui-contract"
printf '# walkthrough\n' > "$repo/docs/prds/spikes/m/ui-contract/WALKTHROUGH.md"
printf '{\r\n  "a": 1\r\n}\r\n' > "$scratch/outside.json"
sha256sum "$here/package-lock.json" | cut -c1-64 > "$scratch/cache/lockhash"
printf '#!/bin/sh\necho "called $*" >> "%s/podman.calls"\nexit 97\n' "$scratch" > "$scratch/bin/podman"
chmod +x "$scratch/bin/podman"
git -C "$repo" init -q .
g add -A
g commit -q -m base

pass=0 fail=0
# attempt [ARGUMENT...]: run `run.sh ARGUMENT...` (default test); leaves its status in $status, stderr in $scratch/err, podman calls in $scratch/podman.calls.
attempt() {
  rm -f "$scratch/podman.calls"
  status=0
  PATH="$scratch/bin:$PATH" OC_UIC_CACHE="$scratch/cache" timeout 120 bash "$repo/$rel/run.sh" "${@:-test}" \
    >"$scratch/out" 2>"$scratch/err" </dev/null || status=$?
}
ok() {
  local name=$1
  pass=$((pass + 1)); echo "ok   $name"
}
bad() {
  local name=$1
  fail=$((fail + 1)); echo "FAIL $name"; sed 's/^/     | /' "$scratch/err"
}
# expect_refused NAME MESSAGE [COMMAND]: run.sh must exit non-zero before podman and print MESSAGE, so each case pins its own check.
expect_refused() {
  local name=$1 message=$2 command=${3:-test}
  attempt "$command"
  if ((status != 0)) && [[ ! -e $scratch/podman.calls ]] && grep -qF -- "$message" "$scratch/err"; then ok "$name"; else
    bad "$name (status $status, wanted \"$message\", podman called: $([[ -e $scratch/podman.calls ]] && echo yes || echo no))"; fi
}

# Control: a clean tree reaches Podman, so the refusals below are the staging check and not a setup error.
attempt
if [[ -e $scratch/podman.calls ]] && ! grep -q refusing "$scratch/err"; then ok "clean tree reaches podman"; else bad "clean tree reaches podman (status $status)"; fi
! compgen -G "$scratch/cache/stage.*" >/dev/null || { echo "FAIL a stage directory was left behind"; fail=$((fail + 1)); }

# 1. A committed symlink to a file outside the checkout.
ln -s ../../../../../../outside.json "$repo/$fx/linked.json"
g add -A && g commit -q -m "commit a symlink"
expect_refused "committed symlink is refused before podman" "run.sh: refusing to stage a symlink"
g rm -q -f "$fx/linked.json" && g commit -q -m "drop it"

# 2. An untracked symlink.
ln -s ../../../../../../outside.json "$repo/$fx/untracked-link.json"
expect_refused "untracked symlink is refused before podman" "run.sh: refusing to stage a symlink"
rm -f "$repo/$fx/untracked-link.json"

# 3. A tracked regular file replaced by a symlink in the working tree (index still says 100644).
rm -f "$repo/$fx/ok.json" && ln -s ../../../../../../outside.json "$repo/$fx/ok.json"
expect_refused "tracked file turned into a symlink is refused before podman" "run.sh: refusing to stage a symlink"
rm -f "$repo/$fx/ok.json" && g checkout -q -- "$fx/ok.json"

# 4. A symlinked directory.
mkdir "$scratch/outdir" && printf '{}\n' > "$scratch/outdir/x.json"
ln -s ../../../../../../outdir "$repo/$fx/dirlink"
expect_refused "untracked directory symlink is refused before podman" "run.sh: refusing to stage a symlink"
rm -f "$repo/$fx/dirlink"

# 5. A tracked directory replaced by a symlink whose own name is ignored. git ls-files -c still lists the files
# under it, the leaf is not a link, and `-f` follows through the parent.
mkdir -p "$repo/$fx/sub" && printf '{}\n' > "$repo/$fx/sub/x.json"
g add -A && g commit -q -m "sub dir"
printf 'sub\n' > "$repo/.git/info/exclude"
swap_sub() { rm -rf "$repo/$fx/sub" && ln -s ../../../../../../outdir "$repo/$fx/sub"; }
restore_sub() { rm -rf "$repo/$fx/sub"; g checkout -q -- "$fx/sub"; : > "$repo/.git/info/exclude"; }
swap_sub
expect_refused "ignored symlinked parent directory is refused before podman" "run.sh: refusing to stage through a symlinked directory"
restore_sub

# 6. A staged root (apps/dashboard) replaced by an ignored symlink to a copy of itself.
mv "$repo/apps/dashboard" "$repo/apps/dashboard.real"
ln -s dashboard.real "$repo/apps/dashboard"
printf '/apps/dashboard\n' > "$repo/.git/info/exclude"
expect_refused "ignored symlinked staged root is refused before podman" "run.sh: refusing to stage through a symlinked directory"
rm -f "$repo/apps/dashboard"; mv "$repo/apps/dashboard.real" "$repo/apps/dashboard"; : > "$repo/.git/info/exclude"

# 7. A parent swapped for a link after the check and before rsync runs (the race). The rsync stub makes the swap
# and then runs the real rsync, so only a check after the copy can refuse it.
real_rsync=$(command -v rsync)
cat > "$scratch/bin/rsync" <<STUB
#!/bin/sh
rm -rf "$repo/$fx/sub" && ln -s ../../../../../../outdir "$repo/$fx/sub"
exec "$real_rsync" "\$@"
STUB
chmod +x "$scratch/bin/rsync"
printf 'sub\n' > "$repo/.git/info/exclude"
expect_refused "a parent swapped for a link during the copy is refused before podman" "run.sh: refusing to stage through a symlinked directory"
rm -f "$scratch/bin/rsync"; restore_sub

# 8. The install inputs. `install` is the only networked command, and its stubbed Podman must never be reached with a
# linked package.json or package-lock.json. Control first: clean inputs do reach it.
attempt install
if [[ -e $scratch/podman.calls ]] && ! grep -q refusing "$scratch/err"; then ok "install with plain inputs reaches podman"; else bad "install with plain inputs reaches podman (status $status)"; fi
for input in package.json package-lock.json; do
  cp "$repo/$rel/$input" "$scratch/linked-$input"
  rm -f "$repo/$rel/$input" && ln -s "$scratch/linked-$input" "$repo/$rel/$input"
  expect_refused "install refuses a symlinked $input before podman" "run.sh: refusing to use $input" install
  expect_refused "test refuses a symlinked $input before podman" "run.sh: refusing to use $input" test
  rm -f "$repo/$rel/$input" && g checkout -q -- "$rel/$input"
done

# 9. package.json swapped for a link after the top-level input check and before the copy in install_deps. The first command
# run.sh executes between the two checks is sha256sum (the lock hash), so a stub there makes the swap and then runs the
# real one; only the second check, right before the copy, can refuse it.
real_sha256sum=$(command -v sha256sum)
cat > "$scratch/bin/sha256sum" <<STUB
#!/bin/sh
rm -f "$repo/$rel/package.json" && ln -s "$scratch/linked-package.json" "$repo/$rel/package.json"
exec "$real_sha256sum" "\$@"
STUB
chmod +x "$scratch/bin/sha256sum"
expect_refused "install refuses package.json swapped for a link before the copy" "run.sh: refusing to use package.json" install
rm -f "$scratch/bin/sha256sum" "$repo/$rel/package.json" && g checkout -q -- "$rel/package.json"

# 10. The walkthrough, a staged single file, replaced by a link: the refusal names a file, not a directory, and Podman is never reached.
walk=docs/prds/spikes/m/ui-contract/WALKTHROUGH.md
rm -f "$repo/$walk" && ln -s ../../../../../outside.json "$repo/$walk"
expect_refused "a symlinked WALKTHROUGH.md is refused before podman, as a symlinked file" "run.sh: refusing to stage through a symlinked file: $walk"
attempt
if ! grep -qF -- "symlinked directory" "$scratch/err"; then ok "the symlinked file is not called a directory"; else bad "the symlinked file is not called a directory"; fi
rm -f "$repo/$walk" && g checkout -q -- "$walk"

# The volume arguments (-v) of the last podman call: the tmpfs options hold rw, so only these say what is writable.
mounts() { grep -oE -- '-v [^ ]+' "$scratch/podman.calls" 2>/dev/null || true; }

# 11. The generated-code writers (write-validators, write-types). Extra arguments are refused before Podman. `--check` is read-only: the
# podman command line holds no read-write mount at all. Writing binds exactly one, the generated/ directory copy, read-write.
for writer in write-validators write-types; do
  for args in "extra" "--check --x" "--check extra" "--bogus"; do
    # shellcheck disable=SC2086 # the words of ARGS are the arguments under test
    attempt "$writer" $args
    if ((status == 2)) && [[ ! -e $scratch/podman.calls ]] && grep -qF -- "run.sh: $writer takes no arguments or exactly --check" "$scratch/err"; then
      ok "$writer $args exits 2 before podman"; else bad "$writer $args exits 2 before podman (status $status)"; fi
  done
  kind=${writer#write-}
  attempt "$writer" --check
  if [[ -e $scratch/podman.calls ]] && grep -qF -- "codegen.cli.ts $kind --check" "$scratch/podman.calls" && ! mounts | grep -qE -- ':rw|,rw'; then
    ok "$writer --check reaches podman with no read-write mount"; else bad "$writer --check reaches podman with no read-write mount ($(mounts))"; fi
  attempt "$writer"
  if [[ -e $scratch/podman.calls ]] && [[ $(mounts | grep -cE -- ':rw|,rw') == 1 ]] && ! grep -qF -- '--check' "$scratch/podman.calls" &&
    mounts | grep -qE -- ":/work/repo/apps/dashboard/src/lib/contract/generated:rw,Z\$"; then
    ok "$writer binds only generated/ read-write"; else bad "$writer binds only generated/ read-write ($(mounts))"; fi
done

# 12. The broad fixture writer (write-broad-fixture), built like the two above: extra arguments are refused before Podman, `--check` binds no read-write mount, and
# writing binds exactly one, a copy of harness/broad-fixture/. A link inside or at that directory is a staging refusal like any other.
bf=$rel/broad-fixture
mkdir -p "$repo/$bf/schema" "$repo/$bf/generated"
printf 'x\n' > "$repo/$bf/schema/DIGEST"
printf 'export type T = string;\n' > "$repo/$bf/generated/types.ts.txt"
g add -A && g commit -q -m "broad fixture"
for args in "extra" "--check --x" "--check extra" "--bogus" "--check --check"; do
  # shellcheck disable=SC2086 # the words of ARGS are the arguments under test
  attempt write-broad-fixture $args
  if ((status == 2)) && [[ ! -e $scratch/podman.calls ]] && grep -qF -- "run.sh: write-broad-fixture takes no arguments or exactly --check" "$scratch/err"; then
    ok "write-broad-fixture $args exits 2 before podman"; else bad "write-broad-fixture $args exits 2 before podman (status $status)"; fi
done
attempt write-broad-fixture --check
if [[ -e $scratch/podman.calls ]] && grep -qF -- "broad-fixture.cli.ts --check" "$scratch/podman.calls" && ! mounts | grep -qE -- ':rw|,rw'; then
  ok "write-broad-fixture --check reaches podman with no read-write mount"; else bad "write-broad-fixture --check reaches podman with no read-write mount ($(mounts))"; fi
attempt write-broad-fixture
if [[ -e $scratch/podman.calls ]] && [[ $(mounts | grep -cE -- ':rw|,rw') == 1 ]] && ! grep -qF -- '--check' "$scratch/podman.calls" &&
  mounts | grep -qF -- ":/work/repo/$bf:rw,Z" && grep -qF -- "broad-fixture.cli.ts" "$scratch/podman.calls"; then
  ok "write-broad-fixture binds only broad-fixture/ read-write"; else bad "write-broad-fixture binds only broad-fixture/ read-write ($(mounts))"; fi
rm -f "$repo/$bf/generated/types.ts.txt"; ln -s "$scratch/outside.json" "$repo/$bf/generated/types.ts.txt"
expect_refused "a symlink at a broad fixture file is refused for write-broad-fixture" "refusing to stage a symlink" write-broad-fixture
rm -f "$repo/$bf/generated/types.ts.txt" && g checkout -q -- "$bf/generated/types.ts.txt"
mv "$repo/$bf/generated" "$scratch/real-generated"; ln -s "$scratch/real-generated" "$repo/$bf/generated"
expect_refused "a symlinked directory inside broad-fixture/ is refused for write-broad-fixture" "refusing to stage through a symlinked directory" write-broad-fixture
rm -f "$repo/$bf/generated"; mv "$scratch/real-generated" "$repo/$bf/generated"
mv "$repo/$bf" "$scratch/real-bf"; ln -s "$scratch/real-bf" "$repo/$bf"
expect_refused "a symlinked broad-fixture/ is refused for write-broad-fixture" "refusing to stage through a symlinked directory" write-broad-fixture
rm -f "$repo/$bf"; mv "$scratch/real-bf" "$repo/$bf"

# 13. The copy-back is bound to its own run: copy_back.py gets the stage's lock as fd 9. The stub Podman succeeds this time, so
# `write-fixtures` reaches copy_back, and a stub copy_back.py records whether the fd 9 it inherited is the stage's .lock (same
# device and inode). The control passes it; a run.sh that has lost fd 9 before the copy-back refuses and never calls it.
mkdir -p "$scratch/bin-ok"
printf '#!/bin/sh\nexit 0\n' > "$scratch/bin-ok/podman"
chmod +x "$scratch/bin-ok/podman"
cat > "$repo/$rel/copy_back.py" <<STUB
import os, sys
lock = os.path.join(os.path.dirname(os.getcwd()), ".lock")
try:
    held = os.fstat(9)
    verdict = "same" if (held.st_dev, held.st_ino) == (os.stat(lock).st_dev, os.stat(lock).st_ino) else "different"
except OSError:
    verdict = "closed"
with open("$scratch/copy_back.seen", "w") as out:
    out.write(verdict + " " + " ".join(sys.argv[1:]) + "\n")
STUB
attempt_writer() {
  rm -f "$scratch/copy_back.seen"
  status=0
  PATH="$scratch/bin-ok:$PATH" OC_UIC_CACHE="$scratch/cache" timeout 120 bash "$repo/$rel/run.sh" write-fixtures \
    >"$scratch/out" 2>"$scratch/err" </dev/null || status=$?
}
attempt_writer
if ((status == 0)) && [[ $(cat "$scratch/copy_back.seen" 2>/dev/null) == "same fixtures" ]]; then ok "copy_back.py inherits the stage's lock as fd 9"; else
  bad "copy_back.py inherits the stage's lock as fd 9 (status $status, saw: $(cat "$scratch/copy_back.seen" 2>/dev/null || echo nothing))"; fi
# the same run.sh with fd 9 closed just before the copy-back, as if something had replaced it
# shellcheck disable=SC2016 # the pattern and replacement are literal text for sed, not expansions
sed 's|^  local mode=\$1$|  local mode=$1; exec 9>\&-|' "$under_test" > "$repo/$rel/run.sh"
grep -qF 'exec 9>&-' "$repo/$rel/run.sh" || { echo "FAIL the fd 9 mutant was not made"; fail=$((fail + 1)); }
attempt_writer
if ((status != 0)) && [[ ! -e $scratch/copy_back.seen ]] && grep -qF "run.sh: fd 9 is not this stage's lock" "$scratch/err"; then ok "a run.sh that lost fd 9 refuses before copy_back.py"; else
  bad "a run.sh that lost fd 9 refuses before copy_back.py (status $status, saw: $(cat "$scratch/copy_back.seen" 2>/dev/null || echo nothing))"; fi
cp "$under_test" "$repo/$rel/run.sh"
rm -f "$repo/$rel/copy_back.py" "$scratch/copy_back.seen"

# 14. The corpus directory is staged. apps/dashboard is a staged root, so a tracked and an untracked file under
# fixtures/conformance/ (hand-written, and read by conformance.spec.ts) must be in the tree that the container mounts. The
# Podman stub lists that directory in the mounted copy before it exits.
mkdir -p "$repo/$fx/conformance"
printf '{}\n' > "$repo/$fx/conformance/tracked.json"
g add -A && g commit -q -m "corpus"
printf '{}\n' > "$repo/$fx/conformance/untracked.json"
cat > "$scratch/bin/podman" <<STUB
#!/bin/sh
for arg in "\$@"; do case "\$arg" in */tree:/work/repo:*) tree=\${arg%%:/work/repo:*};; esac; done
ls "\$tree/$fx/conformance" > "$scratch/staged.list"
echo called >> "$scratch/podman.calls"
exit 97
STUB
chmod +x "$scratch/bin/podman"
attempt
if [[ -e $scratch/podman.calls ]] && [[ "$(cat "$scratch/staged.list" 2>/dev/null)" == $'tracked.json\nuntracked.json' ]]; then ok "tracked and untracked files under fixtures/conformance/ are staged"; else bad "tracked and untracked files under fixtures/conformance/ are staged (status $status, staged: $(tr '\n' ' ' < "$scratch/staged.list" 2>/dev/null))"; fi
printf '#!/bin/sh\necho called >> "%s/podman.calls"\nexit 97\n' "$scratch" > "$scratch/bin/podman"
rm -rf "$repo/$fx/conformance"; g add -A && g commit -q -m "drop the corpus"

# Control again: after removing everything, the tree is accepted.
attempt
if [[ -e $scratch/podman.calls ]] && ! grep -q refusing "$scratch/err"; then ok "clean tree reaches podman again"; else bad "clean tree reaches podman again (status $status)"; fi

echo "$pass passed, $fail failed"
((fail == 0))
