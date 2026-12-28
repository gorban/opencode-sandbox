#!/usr/bin/env bash
# Draft-only harness for the Shared UI contract lane (Gap M3.6).
#
# Node tooling runs in a digest-pinned Podman container, and the tests run
# third-party code, so the container gets as little as possible and SELinux
# confinement stays on:
#   - each run copies only the paths the specs and the generator read
#     (apps/dashboard, this harness, the walkthrough whose 2.2 allowlist a spec compares, oc_address.py
#     whose reserved names a spec compares, and the two spike fixture sources),
#     tracked and untracked but not ignored, without .git, into a private 0700 staging directory, and
#     mounts that copy read-only with a private SELinux label; the checkout itself is never mounted;
#     a symlink as a file or as any parent directory on a path makes the run fail, never skip or follow;
#   - the dependency cache is an overlay, so writes are discarded;
#   - HOME and /tmp are nosuid,nodev,noexec tmpfs, the root filesystem is
#     read-only, every capability is dropped, no-new-privileges is set, and
#     process count and memory are capped;
#   - every run except `install` has no network, and a missing or stale
#     dependency cache is an error, never an implicit install.
# The writers also mount the staged tree read-only. Only one host-made
# output directory (a copy of the fixtures, schema, generated or broad-fixture directory) is bound
# read-write over its place in the tree, so the container cannot replace any
# ancestor. After the container exits, copy_back.py (host Python, isolated
# mode) normalises and checks that output without following links, refuses
# any entry that is not a regular file or a directory, and copies back only
# the expected outputs: manifest.json and the fixture files it lists,
# schema/index.json and schema/DIGEST, the closed names of generated/ (the
# three validators-*.ts files, or types.ts), or the closed names of the broad
# fixture (harness/broad-fixture/: its schema/ and generated/ files, the
# generated .ts files stored with .txt added so no scanner reads them as source).
#
# Usage: run.sh install | test | cover | typecheck | exec <cmd...>
#        run.sh write-fixtures | write-schema-index [--check]
#        run.sh write-validators [--check] | write-types [--check] | write-broad-fixture [--check]
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../../../.." && pwd)
rel_harness=docs/prds/spikes/m/ui-contract/harness
rel_lib=apps/dashboard/src/lib
image='docker.io/library/node:24-alpine@sha256:61cf3202592df80f42ff3a595636e97039b351d1bd2a1c475f897f328e4870ed'
cache=${OC_UIC_CACHE:-$HOME/.cache/oc-ui-contract-harness}
# The install inputs must be plain files of this directory: the lockfile is hashed, and both are copied into
# the container that has network access. Checked before the cache is touched and again right before the copy.
refuse_linked_inputs() {
  local f
  for f in package.json package-lock.json; do
    [[ -e "$here/$f" || -L "$here/$f" ]] || { echo "run.sh: $f is required" >&2; exit 2; }
    if [[ -L "$here/$f" || ! -f "$here/$f" ]]; then
      echo "run.sh: refusing to use $f: it is a symlink or not a regular file; nothing was run" >&2; exit 2
    fi
  done
}
refuse_linked_inputs
install -d -m 0700 "$cache" "$cache/node_modules"
lockhash=$(sha256sum "$here/package-lock.json" | cut -c1-64)
name="oc-uic-harness-$$-$RANDOM"
remove_dir() {
  local dir=$1
  chmod -R u+rwX -- "$dir" 2>/dev/null || true
  rm -rf -- "$dir" 2>/dev/null || true
}
# Remove staging directories left by killed runs. A live run holds a flock on
# its stage's .lock file, which works across PID namespaces.
for old in "$cache"/stage.*; do
  if [[ ! -d "$old" || -L "$old" ]]; then continue; fi
  if [[ -f "$old/.lock" ]]; then
    flock -n "$old/.lock" true 2>/dev/null && remove_dir "$old"
  elif [[ -n "$(find "$old" -maxdepth 0 -mmin +1440 2>/dev/null)" ]]; then
    remove_dir "$old"
  fi
done
# Lock the stage before it gets its .lock name, so no cleaner can see it unlocked.
stage=$(mktemp -d "$cache/stage.XXXXXXXX")
exec 9>"$stage/.lock.new"
flock -n 9
mv -- "$stage/.lock.new" "$stage/.lock"
trap 'remove_dir "$stage"' EXIT
staged_paths=(apps/dashboard "$rel_harness" docs/prds/spikes/m/ui-contract/WALKTHROUGH.md
  docs/prds/spikes/m/oc_address.py docs/prds/spikes/m/dashboard-design/brief/fixtures docs/prds/spikes/m/web-ui/fixtures)

# Refuse, rather than skip or follow, anything the copy below would drop or redirect:
#   - a symlink leaf (committed, untracked or a typechange of a tracked file), a mode-120000 index
#     entry, a gitlink, or any other entry that is not a regular file. rsync would only log a skip, and
#     a spec that walks the staged tree would then never see the entry;
#   - a symlink as any ancestor directory of a listed file, or as a staged root. `git ls-files -c` lists
#     index paths even when a directory was replaced by a link whose own name is ignored, `[[ -f ]]` on
#     the leaf follows the link, and rsync --files-from would copy through it. Each ancestor is tested
#     with `-L`, once per distinct directory.
# It is called before the copy and again after it, so a link still present after the copy is refused.
# A parent swapped to a link and back during the copy is not detected: an accepted residual, since
# anything able to do that can already write the checkout, and the bytes still face every spec.
refuse_nonregular() {
  local rec path dir rest part prefix kind bad=0
  local -A seen=()
  check_chain() { # check_chain DIR: refuse a symlink at DIR or at any ancestor below the repository root
    local chain=$1
    rest=$chain prefix=''
    while [[ -n $rest ]]; do
      part=${rest%%/*}
      if [[ $rest == */* ]]; then rest=${rest#*/}; else rest=''; fi
      prefix=${prefix:+$prefix/}$part
      [[ -z ${seen["$prefix"]:-} ]] || continue
      seen["$prefix"]=1
      if [[ -L "$repo/$prefix" ]]; then
        # A staged root can be a single file (WALKTHROUGH.md); a link to anything that is not a directory is named a file.
        kind="file"
        if [[ -d "$repo/$prefix" ]]; then kind="directory"; fi
        printf 'run.sh: refusing to stage through a symlinked %s: %q\n' "$kind" "$prefix" >&2; bad=1
      fi
    done
  }
  for path in "${staged_paths[@]}"; do check_chain "$path"; done
  while IFS= read -r -d '' rec; do
    if [[ ${rec%% *} == 120000 ]]; then
      printf 'run.sh: refusing to stage a symlink in the index: %q\n' "${rec#*$'\t'}" >&2; bad=1
    fi
  done < <(cd "$repo" && git ls-files -s -z -- "${staged_paths[@]}")
  while IFS= read -r -d '' path; do
    dir=${path%/*}
    [[ $dir == "$path" ]] || check_chain "$dir"
    if [[ -L "$repo/$path" ]]; then
      printf 'run.sh: refusing to stage a symlink: %q\n' "$path" >&2; bad=1
    elif [[ -e "$repo/$path" && ! -f "$repo/$path" ]]; then
      printf 'run.sh: refusing to stage a non-regular entry: %q\n' "$path" >&2; bad=1
    fi
  done < <(cd "$repo" && git ls-files -co --exclude-standard -z -- "${staged_paths[@]}")
  ((bad == 0)) || { echo "run.sh: remove the entries above; nothing was run and no container was started" >&2; exit 2; }
}

# Copy the staged paths, without .git, into the stage. Symlinks are copied as links so that the checks
# after the copy can refuse them. The stage is never mounted, and stage_tree never returns, before they pass.
stage_tree() {
  refuse_nonregular
  (cd "$repo" && git ls-files -co --exclude-standard -z -- "${staged_paths[@]}") |
    rsync -r --links --times --from0 --files-from=- --ignore-missing-args --exclude=.git \
      "$repo/" "$stage/tree/"
  refuse_nonregular # a link still present after the copy (a swap and back during it is an accepted residual)
  if [[ -n "$(find "$stage/tree" ! -type f ! -type d -print -quit)" ]]; then
    echo "run.sh: a non-regular entry appeared while staging; nothing was run" >&2; exit 2
  fi
}

# Make a writable copy of one staged directory for a writer to fill.
stage_out() {
  local rel=$1
  install -d -m 0700 "$stage/out"
  rsync -r --times --no-links "$stage/tree/$rel/" "$stage/out/"
}

# Copy a writer's checked outputs back into the checkout (see copy_back.py).
# It runs from inside the output directory and derives its target itself. copy_back.py refuses unless its
# inherited fd 9 is the stage's .lock (same device and inode), which proves the caller is the run that holds it,
# not just that some run does. fd 9 has been that lock since the stage was created, and the subshell below passes it
# on; the check here refuses first if anything has since replaced fd 9 or the lock file.
copy_back() {
  local mode=$1
  [[ /proc/self/fd/9 -ef "$stage/.lock" ]] || { echo "run.sh: fd 9 is not this stage's lock; refusing to copy back" >&2; exit 2; }
  (cd "$stage/out" && umask 022 && python3 -I -B "$here/copy_back.py" "$mode")
}

# run NETWORK TREE_MODE NODE_MODULES_MODE [extra podman args...] -- command...
run() {
  local net=$1 tree=$2 nm=$3; shift 3
  local -a args=("$@") extra=() container_cmd=()
  local arg found=0
  for arg in "${args[@]}"; do
    if ((found)); then container_cmd+=("$arg"); elif [[ $arg == -- ]]; then found=1; else extra+=("$arg"); fi
  done
  ((found)) || { echo "run.sh: internal error: run() needs -- before the command" >&2; exit 2; }
  podman run --rm --name "$name" --network="$net" --http-proxy=false --userns=keep-id \
    --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=512 --memory=4g \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=1g --tmpfs /h:rw,nosuid,nodev,noexec,size=256m \
    -e HOME=/h -e npm_config_update_notifier=false -e npm_config_fund=false -e npm_config_audit=false \
    -v "$stage/tree:/work/repo:$tree" -v "$cache/node_modules:/work/node_modules:$nm" "${extra[@]}" \
    -w "/work/repo/$rel_harness" "$image" "${container_cmd[@]}"
}

install_deps() {
  # Install exactly the committed lockfile into the cache, never running package scripts.
  refuse_linked_inputs
  install -d -m 0700 "$stage/tree/$rel_harness"
  cp "$here/package.json" "$here/package-lock.json" "$stage/tree/$rel_harness/"
  run bridge ro,Z rw,Z -- sh -c 'mkdir -p /tmp/i && cp package.json package-lock.json /tmp/i/ &&
    cd /tmp/i && npm ci --ignore-scripts &&
    find /work/node_modules -mindepth 1 -maxdepth 1 -exec rm -rf {} + && cp -a node_modules/. /work/node_modules/'
  printf '%s\n' "$lockhash" > "$cache/lockhash"
}

cmd=${1:-test}; shift || true
if [[ $cmd == install ]]; then install_deps; exit 0; fi
if [[ ! -f "$cache/lockhash" || "$(cat "$cache/lockhash")" != "$lockhash" ]]; then
  echo "run.sh: dependencies are missing or stale; run '$0 install' first" >&2; exit 2
fi
stage_tree
vitest=(node /work/node_modules/vitest/vitest.mjs run --config ./vitest.config.ts)
tsx=(node /work/node_modules/tsx/dist/cli.mjs)
case $cmd in
  test) run none ro,Z O -- "${vitest[@]}" "$@" ;;
  cover) run none ro,Z O -- "${vitest[@]}" --coverage "$@" ;;
  typecheck) run none ro,Z O -- node /work/node_modules/typescript/bin/tsc -p ./tsconfig.json "$@" ;;
  exec) run none ro,Z O -- "$@" ;;
  write-fixtures)
    (($# == 0)) || { echo "run.sh: write-fixtures takes no arguments" >&2; exit 2; }
    stage_out "$rel_lib/fixtures"
    run none ro,Z O -v "$stage/out:/work/repo/$rel_lib/fixtures:rw,Z" -- \
      node "/work/repo/$rel_lib/fixtures/generate/main.mjs"
    copy_back fixtures ;;
  write-schema-index)
    if (($# == 1)) && [[ $1 == --check ]]; then
      run none ro,Z O -- "${tsx[@]}" "/work/repo/$rel_lib/contract/schema-index.cli.ts" --check
    elif (($# == 0)); then
      stage_out "$rel_lib/contract/schema"
      run none ro,Z O -v "$stage/out:/work/repo/$rel_lib/contract/schema:rw,Z" -- \
        "${tsx[@]}" "/work/repo/$rel_lib/contract/schema-index.cli.ts"
      copy_back schema
    else
      echo "run.sh: write-schema-index takes no arguments or exactly --check" >&2; exit 2
    fi ;;
  write-validators | write-types)
    kind=${cmd#write-}
    if (($# == 1)) && [[ $1 == --check ]]; then
      run none ro,Z O -- "${tsx[@]}" "/work/repo/$rel_lib/contract/codegen.cli.ts" "$kind" --check
    elif (($# == 0)); then
      stage_out "$rel_lib/contract/generated"
      run none ro,Z O -v "$stage/out:/work/repo/$rel_lib/contract/generated:rw,Z" -- \
        "${tsx[@]}" "/work/repo/$rel_lib/contract/codegen.cli.ts" "$kind"
      copy_back "$kind"
    else
      echo "run.sh: $cmd takes no arguments or exactly --check" >&2; exit 2
    fi ;;
  write-broad-fixture)
    if (($# == 1)) && [[ $1 == --check ]]; then
      run none ro,Z O -- "${tsx[@]}" "/work/repo/$rel_lib/contract/broad-fixture.cli.ts" --check
    elif (($# == 0)); then
      stage_out "$rel_harness/broad-fixture"
      run none ro,Z O -v "$stage/out:/work/repo/$rel_harness/broad-fixture:rw,Z" -- \
        "${tsx[@]}" "/work/repo/$rel_lib/contract/broad-fixture.cli.ts"
      copy_back broad
    else
      echo "run.sh: write-broad-fixture takes no arguments or exactly --check" >&2; exit 2
    fi ;;
  *) echo "usage: run.sh install|test|cover|typecheck|exec <cmd...>|write-fixtures|write-schema-index [--check]|write-validators [--check]|write-types [--check]|write-broad-fixture [--check]" >&2; exit 2 ;;
esac
