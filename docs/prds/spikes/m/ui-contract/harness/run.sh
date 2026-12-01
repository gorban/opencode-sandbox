#!/usr/bin/env bash
# Draft-only harness for the Shared UI contract lane (Gap M3.6).
#
# Node tooling runs in a digest-pinned Podman container, and the tests run
# third-party code, so the container gets as little as possible and SELinux
# confinement stays on:
#   - each run copies only the paths the specs and the generator read
#     (apps/dashboard, this harness, and the two spike fixture sources),
#     tracked and untracked but not ignored, without .git or symlinks, into a
#     private 0700 staging directory, and mounts that copy read-only with a
#     private SELinux label; the checkout itself is never mounted;
#   - the dependency cache is an overlay, so writes are discarded;
#   - HOME and /tmp are nosuid,nodev,noexec tmpfs, the root filesystem is
#     read-only, every capability is dropped, no-new-privileges is set, and
#     process count and memory are capped;
#   - every run except `install` has no network, and a missing or stale
#     dependency cache is an error, never an implicit install.
# The two writers also mount the staged tree read-only. Only one host-made
# output directory (a copy of the fixtures or schema directory) is bound
# read-write over its place in the tree, so the container cannot replace any
# ancestor. After the container exits, copy_back.py (host Python, isolated
# mode) normalises and checks that output without following links, refuses
# any entry that is not a regular file or a directory, and copies back only
# the expected outputs: manifest.json and the fixture files it lists, or
# schema/index.json and schema/DIGEST.
#
# Usage: run.sh install | test | cover | typecheck | exec <cmd...>
#        run.sh write-fixtures | write-schema-index [--check]
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../../../.." && pwd)
rel_harness=docs/prds/spikes/m/ui-contract/harness
rel_lib=apps/dashboard/src/lib
image='docker.io/library/node:24-alpine@sha256:61cf3202592df80f42ff3a595636e97039b351d1bd2a1c475f897f328e4870ed'
cache=${OC_UIC_CACHE:-$HOME/.cache/oc-ui-contract-harness}
[[ -f "$here/package-lock.json" ]] || { echo "run.sh: package-lock.json is required" >&2; exit 2; }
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
staged_paths=(apps/dashboard "$rel_harness" docs/prds/spikes/m/dashboard-design/brief/fixtures
  docs/prds/spikes/m/web-ui/fixtures)

# Copy the staged paths, without .git and without symlinks, into the stage.
stage_tree() {
  (cd "$repo" && git ls-files -co --exclude-standard -z -- "${staged_paths[@]}") |
    rsync -r --times --from0 --files-from=- --ignore-missing-args --no-links --exclude=.git \
      "$repo/" "$stage/tree/"
}

# Make a writable copy of one staged directory for a writer to fill.
stage_out() {
  local rel=$1
  install -d -m 0700 "$stage/out"
  rsync -r --times --no-links "$stage/tree/$rel/" "$stage/out/"
}

# Copy a writer's checked outputs back into the checkout (see copy_back.py).
# It runs from inside the output directory and derives its target itself.
copy_back() {
  local mode=$1
  (cd "$stage/out" && umask 022 && python3 -I -B "$here/copy_back.py" "$mode")
}

# run NETWORK TREE_MODE NODE_MODULES_MODE [extra podman args...] -- command...
run() {
  local net=$1 tree=$2 nm=$3; shift 3
  local extra=() arg found=0
  while (($#)); do
    arg=$1; shift
    if [[ $arg == -- ]]; then found=1; break; fi
    extra+=("$arg")
  done
  ((found)) || { echo "run.sh: internal error: run() needs -- before the command" >&2; exit 2; }
  podman run --rm --name "$name" --network="$net" --http-proxy=false --userns=keep-id \
    --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=512 --memory=4g \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=1g --tmpfs /h:rw,nosuid,nodev,noexec,size=256m \
    -e HOME=/h -e npm_config_update_notifier=false -e npm_config_fund=false -e npm_config_audit=false \
    -v "$stage/tree:/work/repo:$tree" -v "$cache/node_modules:/work/node_modules:$nm" "${extra[@]}" \
    -w "/work/repo/$rel_harness" "$image" "$@"
}

install_deps() {
  # Install exactly the committed lockfile into the cache, never running package scripts.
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
  *) echo "usage: run.sh install|test|cover|typecheck|exec <cmd...>|write-fixtures|write-schema-index [--check]" >&2; exit 2 ;;
esac
