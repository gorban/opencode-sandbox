#!/usr/bin/env bash
# Draft-only harness for the Shared UI contract lane (Gap M3.6).
# Runs Node tooling in a Podman container with an empty HOME, so the host's
# npm configuration is never read. Installs need the network; every other run
# uses --network=none. Usage: run.sh test | cover | typecheck | install | exec <cmd...>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../../../.." && pwd)
image='docker.io/library/node:24-alpine@sha256:61cf3202592df80f42ff3a595636e97039b351d1bd2a1c475f897f328e4870ed'
cache=${OC_UIC_CACHE:-$HOME/.cache/oc-ui-contract-harness}
mkdir -p "$cache/node_modules" "$cache/home"
lockhash=$(sha256sum "$here/package-lock.json" 2>/dev/null | cut -c1-64 || true)
name="oc-uic-harness-$$-$RANDOM"
run() {
  local net=$1; shift
  podman run --rm --name "$name" --network="$net" --userns=keep-id \
    -e HOME=/h -e npm_config_update_notifier=false -e npm_config_fund=false -e npm_config_audit=false \
    -v "$cache/home:/h:Z" -v "$repo:/work/repo:z" -v "$cache/node_modules:/work/node_modules:Z" \
    -w /work/repo/docs/prds/spikes/m/ui-contract/harness "$image" "$@"
}
install() {
  # Install into /work/node_modules (outside the repo), never running package scripts.
  run bridge sh -c 'mkdir -p /tmp/i && cp package.json package-lock.json /tmp/i/ 2>/dev/null || cp package.json /tmp/i/;
    cd /tmp/i && if [ -f package-lock.json ]; then npm ci --ignore-scripts; else npm install --ignore-scripts --package-lock-only && npm ci --ignore-scripts && cp package-lock.json /work/repo/docs/prds/spikes/m/ui-contract/harness/; fi &&
    rm -rf /work/node_modules/* /work/node_modules/.[!.]* 2>/dev/null; cp -a node_modules/. /work/node_modules/'
  sha256sum "$here/package-lock.json" | cut -c1-64 > "$cache/lockhash"
}
cmd=${1:-test}; shift || true
if [ "$cmd" = install ] || [ ! -f "$cache/lockhash" ] || [ "$(cat "$cache/lockhash")" != "$lockhash" ]; then install; fi
case $cmd in
  install) ;;
  test) run none node /work/node_modules/vitest/vitest.mjs run --config ./vitest.config.ts "$@" ;;
  cover) run none node /work/node_modules/vitest/vitest.mjs run --config ./vitest.config.ts --coverage "$@" ;;
  typecheck) run none node /work/node_modules/typescript/bin/tsc -p ./tsconfig.json "$@" ;;
  exec) run none "$@" ;;
  *) echo "usage: run.sh test|cover|typecheck|install|exec <cmd...>" >&2; exit 2 ;;
esac
