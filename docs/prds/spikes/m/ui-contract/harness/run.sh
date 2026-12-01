#!/usr/bin/env bash
# Draft-only harness for the Shared UI contract lane (Gap M3.6).
#
# Node tooling runs in a digest-pinned Podman container. Third-party test
# code runs inside it, so the container is given as little as possible:
#   - the repository is mounted read-only, with no SELinux relabelling;
#   - the dependency cache is an overlay, so writes (vite's .vite-temp) are
#     discarded when the container exits;
#   - HOME and /tmp are tmpfs, the root filesystem is read-only, every
#     capability is dropped and no-new-privileges is set;
#   - every run except `install` has no network.
# Only the two writers mount one directory read-write: `write-fixtures` the
# fixtures directory, and `write-schema-index` the schema directory.
#
# Usage: run.sh test|cover|typecheck|install|exec <cmd...>
#        run.sh write-fixtures | write-schema-index [--check]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../../../.." && pwd)
lib=$repo/apps/dashboard/src/lib
image='docker.io/library/node:24-alpine@sha256:61cf3202592df80f42ff3a595636e97039b351d1bd2a1c475f897f328e4870ed'
cache=${OC_UIC_CACHE:-$HOME/.cache/oc-ui-contract-harness}
[ -f "$here/package-lock.json" ] || { echo "run.sh: package-lock.json is required" >&2; exit 2; }
mkdir -p "$cache/node_modules"
lockhash=$(sha256sum "$here/package-lock.json" | cut -c1-64)
name="oc-uic-harness-$$-$RANDOM"

# run NETWORK NODE_MODULES_MODE [extra podman args...] -- command...
run() {
  local net=$1 nm=$2; shift 2
  local extra=()
  while [ "$1" != -- ]; do extra+=("$1"); shift; done
  shift
  podman run --rm --name "$name" --network="$net" --userns=keep-id \
    --cap-drop=ALL --security-opt=no-new-privileges --security-opt=label=disable \
    --read-only --tmpfs /tmp:rw,size=1g --tmpfs /h:rw,size=256m \
    -e HOME=/h -e npm_config_update_notifier=false -e npm_config_fund=false -e npm_config_audit=false \
    -v "$repo:/work/repo:ro" -v "$cache/node_modules:/work/node_modules:$nm" \
    "${extra[@]}" \
    -w /work/repo/docs/prds/spikes/m/ui-contract/harness "$image" "$@"
}

install() {
  # Install exactly the committed lockfile into the cache, never running package scripts.
  run bridge rw -- sh -c 'mkdir -p /tmp/i && cp package.json package-lock.json /tmp/i/ &&
    cd /tmp/i && npm ci --ignore-scripts &&
    find /work/node_modules -mindepth 1 -maxdepth 1 -exec rm -rf {} + && cp -a node_modules/. /work/node_modules/'
  printf '%s\n' "$lockhash" > "$cache/lockhash"
}

cmd=${1:-test}; shift || true
if [ "$cmd" = install ] || [ ! -f "$cache/lockhash" ] || [ "$(cat "$cache/lockhash")" != "$lockhash" ]; then install; fi
vitest=(node /work/node_modules/vitest/vitest.mjs run --config ./vitest.config.ts)
tsx=(node /work/node_modules/tsx/dist/cli.mjs)
case $cmd in
  install) ;;
  test) run none O -- "${vitest[@]}" "$@" ;;
  cover) run none O -- "${vitest[@]}" --coverage "$@" ;;
  typecheck) run none O -- node /work/node_modules/typescript/bin/tsc -p ./tsconfig.json "$@" ;;
  exec) run none O -- "$@" ;;
  write-fixtures)
    run none O -v "$lib/fixtures:/work/repo/apps/dashboard/src/lib/fixtures:rw" -- \
      node /work/repo/apps/dashboard/src/lib/fixtures/generate/main.mjs "$@" ;;
  write-schema-index)
    run none O -v "$lib/contract/schema:/work/repo/apps/dashboard/src/lib/contract/schema:rw" -- \
      "${tsx[@]}" /work/repo/apps/dashboard/src/lib/contract/schema-index.cli.ts "$@" ;;
  *) echo "usage: run.sh test|cover|typecheck|install|exec <cmd...>|write-fixtures|write-schema-index [--check]" >&2; exit 2 ;;
esac
