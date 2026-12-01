#!/usr/bin/env bash
# Draft-only harness for the Shared UI contract lane (Gap M3.6).
#
# Node tooling runs in a digest-pinned Podman container, and the tests run
# third-party code, so the container gets as little as possible and SELinux
# confinement stays on:
#   - each run copies the working tree (git-tracked and untracked files, no
#     .git) into a private staging directory and mounts that copy read-only
#     with a private SELinux label; the checkout itself is never mounted;
#   - the dependency cache is an overlay, so writes are discarded;
#   - HOME and /tmp are nosuid,nodev,noexec tmpfs, the root filesystem is
#     read-only, every capability is dropped, no-new-privileges is set, and
#     process count and memory are capped;
#   - every run except `install` has no network, and a missing or stale
#     dependency cache is an error, never an implicit install.
# The two writers run on a writable staging copy, and the host copies back
# only their expected outputs: the fixture JSON files for `write-fixtures`,
# and schema/index.json and schema/DIGEST for `write-schema-index`.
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
[ -f "$here/package-lock.json" ] || { echo "run.sh: package-lock.json is required" >&2; exit 2; }
install -d -m 0700 "$cache" "$cache/node_modules"
lockhash=$(sha256sum "$here/package-lock.json" | cut -c1-64)
name="oc-uic-harness-$$-$RANDOM"
stage=$(mktemp -d "$cache/stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

# Copy the working tree, without .git and without symlinks, into the stage.
stage_tree() {
  (cd "$repo" && git ls-files -co --exclude-standard -z) |
    rsync -r --times --from0 --files-from=- --no-links --exclude=.git "$repo/" "$stage/tree/"
}

# run NETWORK TREE_MODE NODE_MODULES_MODE -- command...
run() {
  local net=$1 tree=$2 nm=$3; shift 4
  podman run --rm --name "$name" --network="$net" --http-proxy=false --userns=keep-id \
    --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=512 --memory=4g \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=1g --tmpfs /h:rw,nosuid,nodev,noexec,size=256m \
    -e HOME=/h -e npm_config_update_notifier=false -e npm_config_fund=false -e npm_config_audit=false \
    -v "$stage/tree:/work/repo:$tree" -v "$cache/node_modules:/work/node_modules:$nm" \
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
if [ "$cmd" = install ]; then install_deps; exit 0; fi
if [ ! -f "$cache/lockhash" ] || [ "$(cat "$cache/lockhash")" != "$lockhash" ]; then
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
    run none rw,Z O -- node "/work/repo/$rel_lib/fixtures/generate/main.mjs" "$@"
    out=$stage/tree/$rel_lib/fixtures
    if [ -n "$(find "$out" -type l -print -quit)" ]; then echo "run.sh: generator output holds a symlink; nothing copied" >&2; exit 1; fi
    # Copy back only JSON files; delete JSON files the generator no longer writes.
    rsync -r --checksum --no-links --delete --include='*/' --include='*.json' --exclude='*' \
      "$out/" "$repo/$rel_lib/fixtures/" ;;
  write-schema-index)
    if [ "${1:-}" = --check ]; then
      run none ro,Z O -- "${tsx[@]}" "/work/repo/$rel_lib/contract/schema-index.cli.ts" --check
    else
      run none rw,Z O -- "${tsx[@]}" "/work/repo/$rel_lib/contract/schema-index.cli.ts" "$@"
      for f in index.json DIGEST; do
        src=$stage/tree/$rel_lib/contract/schema/$f
        [ -f "$src" ] && [ ! -L "$src" ] || { echo "run.sh: $f missing from output" >&2; exit 1; }
        cp -- "$src" "$repo/$rel_lib/contract/schema/$f"
      done
    fi ;;
  *) echo "usage: run.sh install|test|cover|typecheck|exec <cmd...>|write-fixtures|write-schema-index [--check]" >&2; exit 2 ;;
esac
