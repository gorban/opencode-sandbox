#!/usr/bin/env bash
# Acceptance test for parallel instances, port mapping, per-instance Postgres, docker-in-docker and
# worktrees, against the real host (Podman, SELinux and headless Chromium).
# Creates instances ptest1/ptest2 and $SB/.oc-ptest-repo, and removes them again (also on failure).
# Run through tests/parallel-isolated.py (isolated private store) or with
# OC_PTEST_HOST_DNS=1 (real-host split-DNS acceptance); direct execution is refused.
set -uo pipefail
if [[ ${OC_PTEST_ISOLATED:-} != 1 && ${OC_PTEST_HOST_DNS:-} != 1 ]]; then
  echo "Use tests/parallel-isolated.py --run or OC_PTEST_HOST_DNS=1 tests/parallel.sh; direct execution is unsafe" >&2
  exit 2
fi
if [[ ${OC_PTEST_ISOLATED:-} == 1 && ${OC_PTEST_HOST_DNS:-} == 1 ]]; then
  echo "OC_PTEST_ISOLATED and OC_PTEST_HOST_DNS are mutually exclusive" >&2
  exit 2
fi
REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
OCS=$REPO/oc-sandbox SB=$HOME/opencode-sandbox
if [[ -n ${CONTAINER_ID:-} ]] && command -v distrobox-host-exec >/dev/null; then H=(distrobox-host-exec); else H=(); fi
host_podman() { "${H[@]}" podman "$@"; }
LEVEL=$(cat "${XDG_DATA_HOME:-$HOME/.local/share}/oc-sandbox/sb-level" 2>/dev/null || true)
T=$(mktemp -d "${TMPDIR:-/tmp}/oc-ptest.XXXXXX")
pass=0 fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$*"; }
check() {
  local description=$1 expected=0 result
  shift
  local first_argument=$1
  if [[ $first_argument == '!' ]]; then expected=1; shift; fi
  if "$@" >/dev/null 2>&1; then result=0; else result=1; fi
  if (( result == expected )); then ok "$description"; else bad "$description"; fi
}
inbox() {  # run a fixed command in a throwaway container that sees only $SB (never touch $SB from the host)
  host_podman run --rm -i --network=none --cap-drop=ALL --security-opt=no-new-privileges --security-opt=label=disable \
    -v "$SB":/sandbox -w /sandbox --entrypoint sh "${OC_PTEST_INBOX_IMAGE:-oc-agent}" -c "$@"; }
# the test's Postgres settings (environment wins over postgres.env; no init scripts)
export OC_PG_IMAGE=${OC_PTEST_PG_IMAGE:-docker.io/library/postgres:17} OC_PG_USER=ptest OC_PG_PASSWORD=ptest-pw \
       OC_PG_DB=ptest OC_PG_INIT_DIR=/nonexistent
cleanup() {
  if [[ ${OC_PTEST_ISOLATED:-} == 1 ]]; then
    echo "stopping acceptance-test jobs; private store cleanup follows"
  else
    echo "stopping real-host split-DNS probe jobs; probe cleanup follows"
  fi
  local pid
  for pid in $(jobs -p); do kill "$pid" 2>/dev/null || true; done
  for pid in $(jobs -p); do wait "$pid" 2>/dev/null || true; done
  rm -rf "$T"
}
trap cleanup EXIT

if [[ ${OC_PTEST_HOST_DNS:-} == 1 ]]; then
  echo "real-host split-DNS acceptance (default user Podman store; instances dnsprobe1/dnsprobe2)"
  for p in oc-dnsprobe1 oc-dnsprobe2; do
    if host_podman pod exists "$p" >/dev/null 2>&1; then
      echo "refusing to overwrite existing pod $p" >&2
      exit 2
    fi
  done
  for v in oc-dnsprobe1-chrome oc-dnsprobe2-chrome; do
    if host_podman volume exists "$v" >/dev/null 2>&1; then
      echo "refusing to overwrite existing volume $v" >&2
      exit 2
    fi
  done
  for c in dnsprobe1-echo dnsprobe2-echo; do
    if host_podman container exists "$c" >/dev/null 2>&1; then
      echo "refusing to overwrite existing container $c" >&2
      exit 2
    fi
  done
  export OC_CHROMIUM_MODE=headless OC_DNS_MODE=host
  host_dns_cleanup_done=0
  host_dns_teardown_and_verify() {
    local cfail=0 i
    for i in dnsprobe1 dnsprobe2; do
      if host_podman pod exists "oc-$i" >/dev/null 2>&1 || host_podman volume exists "oc-$i-chrome" >/dev/null 2>&1; then
        if ! "$OCS" -d -i "$i" -a -y >/dev/null 2>&1; then
          echo "FAIL  cleanup: $OCS -d -i $i -a -y failed" >&2
          cfail=1
        fi
      fi
      if host_podman pod exists "oc-$i" >/dev/null 2>&1; then
        echo "FAIL  cleanup: pod oc-$i still exists" >&2
        cfail=1
      fi
      if host_podman container exists "$i-echo" >/dev/null 2>&1; then
        echo "FAIL  cleanup: container $i-echo still exists" >&2
        cfail=1
      fi
      if host_podman volume exists "oc-$i-chrome" >/dev/null 2>&1; then
        echo "FAIL  cleanup: volume oc-$i-chrome still exists" >&2
        cfail=1
      fi
    done
    host_dns_cleanup_done=1
    return "$cfail"
  }
  host_dns_cleanup() {
    local orig_rc=$? clean_rc=0
    if (( ! host_dns_cleanup_done )); then
      host_dns_teardown_and_verify || clean_rc=$?
    fi
    cleanup
    if (( orig_rc == 0 && clean_rc != 0 )); then
      exit 1
    fi
  }
  trap host_dns_cleanup EXIT
  "$OCS" -n -K -i dnsprobe1 > "$T/dnsprobe1.log" 2>&1 || { tail -n 80 "$T/dnsprobe1.log"; exit 1; }
  "$OCS" -n -K -i dnsprobe2 > "$T/dnsprobe2.log" 2>&1 || { tail -n 80 "$T/dnsprobe2.log"; exit 1; }
  addr1=$(host_podman pod inspect oc-dnsprobe1 --format '{{index .Labels "oc.addr"}}')
  addr2=$(host_podman pod inspect oc-dnsprobe2 --format '{{index .Labels "oc.addr"}}')
  check "dnsprobe1 assigned 127.0.1.N ($addr1)" bash -c '[[ $1 =~ ^127\.0\.1\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]]' _ "$addr1"
  check "dnsprobe2 assigned distinct 127.0.1.N ($addr2)" bash -c '[[ $1 =~ ^127\.0\.1\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ && $1 != "$2" ]]' _ "$addr2" "$addr1"
  for i in dnsprobe1 dnsprobe2; do
    host_podman run -d --rm --pod "oc-$i" --name "$i-echo" --entrypoint python3 oc-agent -c "
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'$i')
    def log_message(self, *a): pass
socketserver.TCPServer(('127.0.0.1', 3000), H).serve_forever()" >/dev/null 2>&1 || true
  done
  sleep 2
  check "oc-sandbox-dns-route.service is active" "${H[@]}" systemctl is-active -q oc-sandbox-dns-route.service
  check "oc-dns.socket is active" "${H[@]}" systemctl --user is-active -q oc-dns.socket
  check "oc-dns0 has Default Route: no and ~oc-sandbox.internal" \
    sh -c "${H[*]} resolvectl status oc-dns0 | grep -q 'Default Route: no' && ${H[*]} resolvectl status oc-dns0 | grep -q '~oc-sandbox.internal'"
  check "host DNS resolves dnsprobe1.oc-sandbox.internal -> $addr1" \
    sh -c "${H[*]} getent ahostsv4 dnsprobe1.oc-sandbox.internal | awk '{print \$1}' | grep -qx '$addr1'"
  check "host DNS resolves dnsprobe2.oc-sandbox.internal -> $addr2" \
    sh -c "${H[*]} getent ahostsv4 dnsprobe2.oc-sandbox.internal | awk '{print \$1}' | grep -qx '$addr2'"
  check "host curl reaches http://dnsprobe1.oc-sandbox.internal:3000" \
    [ "$("${H[@]}" curl -s -m 3 "http://dnsprobe1.oc-sandbox.internal:3000")" = dnsprobe1 ]
  check "host curl reaches http://dnsprobe2.oc-sandbox.internal:3000" \
    [ "$("${H[@]}" curl -s -m 3 "http://dnsprobe2.oc-sandbox.internal:3000")" = dnsprobe2 ]
  check "unknown name under oc-sandbox.internal fails resolution" \
    ! "${H[@]}" getent ahostsv4 nonexistent-dnsprobe.oc-sandbox.internal
  host_podman pod stop -t 2 oc-dnsprobe2 >/dev/null 2>&1 || true
  sleep 2
  check "stopped dnsprobe2.oc-sandbox.internal stops resolving" \
    ! "${H[@]}" getent ahostsv4 dnsprobe2.oc-sandbox.internal
  "$OCS" -n -K -i dnsprobe2 > "$T/dnsprobe2.recover.log" 2>&1
  rec_rc=$?
  check "restarted dnsprobe2 succeeds" [ "$rec_rc" -eq 0 ]
  check "...preserves dnsprobe2 address ($addr2)" \
    [ "$(host_podman pod inspect oc-dnsprobe2 --format '{{index .Labels "oc.addr"}}')" = "$addr2" ]
  sleep 2
  check "...and restores host DNS for dnsprobe2.oc-sandbox.internal" \
    sh -c "${H[*]} getent ahostsv4 dnsprobe2.oc-sandbox.internal | awk '{print \$1}' | grep -qx '$addr2'"
  host_podman pod kill oc-dnsprobe2 >/dev/null 2>&1 || true
  sleep 2
  check "killed dnsprobe2.oc-sandbox.internal stops resolving" \
    ! "${H[@]}" getent ahostsv4 dnsprobe2.oc-sandbox.internal
  "$OCS" -n -K -i dnsprobe2 > "$T/dnsprobe2.kill-recover.log" 2>&1
  kill_rec_rc=$?
  check "restarted dnsprobe2 after SIGKILL succeeds" [ "$kill_rec_rc" -eq 0 ]
  check "...preserves dnsprobe2 address after SIGKILL ($addr2)" \
    [ "$(host_podman pod inspect oc-dnsprobe2 --format '{{index .Labels "oc.addr"}}')" = "$addr2" ]
  sleep 2
  check "...and restores host DNS after SIGKILL for dnsprobe2.oc-sandbox.internal" \
    sh -c "${H[*]} getent ahostsv4 dnsprobe2.oc-sandbox.internal | awk '{print \$1}' | grep -qx '$addr2'"
  "$OCS" -d -i dnsprobe1 -a -y >/dev/null 2>&1
  sleep 2
  check "removed dnsprobe1.oc-sandbox.internal stops resolving" \
    ! "${H[@]}" getent ahostsv4 dnsprobe1.oc-sandbox.internal
  check "dnsprobe2.oc-sandbox.internal still resolves after dnsprobe1 removal" \
    sh -c "${H[*]} getent ahostsv4 dnsprobe2.oc-sandbox.internal | awk '{print \$1}' | grep -qx '$addr2'"
  cleanup_rc=0
  host_dns_teardown_and_verify || cleanup_rc=$?
  if (( cleanup_rc != 0 )); then
    bad "real-host split-DNS probe cleanup verified complete"
  else
    ok "real-host split-DNS probe cleanup verified complete"
  fi
  echo "note: probe cleanup removes only dnsprobe1/dnsprobe2 (-d -i); global DNS route remains active (use -d -a separately to verify global teardown)"
  echo; echo "$pass passed, $fail failed"
  (( fail == 0 && cleanup_rc == 0 ))
  exit
fi

if [[ ${OC_PTEST_ISOLATED:-} == 1 && ${OC_CHROMIUM_MODE:-} == wayland ]]; then
  echo "Wayland smoke: one visible Chromium window"
  "$OCS" -n -K -i ptest1 > "$T/wayland.log" 2>&1 || {
    tail -n 80 "$T/wayland.log"; exit 1;
  }
  for _ in $(seq 1 15); do
    if host_podman exec oc-ptest1-chromium curl -sf --max-time 2 http://127.0.0.1:9222/json/list \
        | grep -F '"title": "oc ptest1"' >/dev/null; then
      echo "Wayland Chromium and its named DevTools tab verified."
      exit 0
    fi
    sleep 1
  done
  echo "Wayland Chromium's expected DevTools tab did not appear" >&2
  exit 1
fi

[[ ${OC_CHROMIUM_MODE:-} == headless ]] || { echo "Missing isolated Chromium mode" >&2; exit 2; }

echo "prepare: test repository inside the sandbox (with a hook that must NOT run)"
OC_PTEST_INBOX_IMAGE=docker.io/alpine/git:latest inbox 'test -d /sandbox' || { echo "bootstrap container or sandbox mount failed" >&2; exit 1; }
OC_PTEST_INBOX_IMAGE=docker.io/alpine/git:latest inbox 'd=$(mktemp -d "${TMPDIR:-/tmp}/oc-git-check.XXXXXX") || exit 1; trap '\''rm -rf "$d"'\'' EXIT; mkdir "$d/repo" || exit 1; git -C "$d/repo" init -q || exit 1; git -C "$d/repo" -c user.name=Test -c user.email=test@example.invalid -c core.hooksPath=/dev/null commit --allow-empty -qm init || exit 1; git -C "$d/repo" -c core.hooksPath=/dev/null worktree add -q --relative-paths -b oc-test "$d/wt" || exit 1; IFS= read -r link < "$d/wt/.git" || exit 1; case "$link" in "gitdir: ../repo/.git/worktrees/"*) ;; *) exit 1;; esac' || { echo "could not verify bootstrap Git relative-worktree support" >&2; exit 1; }
OC_PTEST_INBOX_IMAGE=docker.io/alpine/git:latest inbox 'set -e; rm -rf .oc-ptest-repo wt/ptest1 wt/ptest2; mkdir .oc-ptest-repo; cd .oc-ptest-repo
  git init -q -b main; git config user.email t@t; git config user.name t
  cat > echo.py <<EOF
import http.server, os
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = ("<title>instance " + os.environ["OC_INSTANCE"] + "</title>" + os.environ["OC_INSTANCE"] + "\n").encode()
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 3000), H).serve_forever()
EOF
  git add echo.py; git commit -qm init
  printf "#!/bin/sh\ntouch /sandbox/.oc-ptest-repo/HOOK-RAN\n" > .git/hooks/post-checkout; chmod +x .git/hooks/post-checkout' || { echo "repository preparation failed" >&2; exit 1; }

echo "setup: two instances (each: own pod, Chromium, Postgres; ptest1 also docker-in-docker)"
"$OCS" -n -K -i ptest1 -P 18181:3000 -p -D -W .oc-ptest-repo > "$T/ptest1.log" 2>&1 & setup1=$!
"$OCS" -n -K -i ptest2 -P 18182:3000,18192:80 -p -W .oc-ptest-repo:other > "$T/ptest2.log" 2>&1 & setup2=$!
wait "$setup1"; r1=$?; wait "$setup2"; r2=$?
check "shared agent image built once" [ "$(grep -hcF '==> Building oc-agent' "$T/ptest1.log" "$T/ptest2.log" | awk '{n+=$1} END{print n+0}')" -eq 1 ]
check "shared Chromium image built once" [ "$(grep -hcF '==> Building oc-chromium' "$T/ptest1.log" "$T/ptest2.log" | awk '{n+=$1} END{print n+0}')" -eq 1 ]
check "setup ptest1" [ $r1 -eq 0 ]; check "setup ptest2" [ $r2 -eq 0 ]
(( r1 == 0 && r2 == 0 )) || { tail -n 80 -- "$T/ptest1.log" "$T/ptest2.log"; exit 1; }
# The named-removal test needs a default pod. Keep the bootstrap store empty
# until setup has recorded its installation binding.
host_podman pod create --name oc >/dev/null || { echo "could not create private default-pod sentinel" >&2; exit 1; }
LEVEL=$(cat "${XDG_DATA_HOME:-$HOME/.local/share}/oc-sandbox/sb-level")

echo "worktrees"
check "ptest1 worktree on branch ptest1" inbox '[ "$(git -C wt/ptest1 branch --show-current)" = ptest1 ]'
check "ptest2 worktree on branch other"  inbox '[ "$(git -C wt/ptest2 branch --show-current)" = other ]'
check "worktree link is relative"        inbox 'grep -q "^gitdir: \.\./\.\./\.oc-ptest-repo/" wt/ptest1/.git'
check "repository hooks did not run"     inbox '[ ! -e .oc-ptest-repo/HOOK-RAN ]'

echo "real agents, launched in parallel (pseudo-terminals)"
for i in ptest1 ptest2; do
  ( exec script -qec "$OCS -K -i $i" /dev/null >$T/$i.agent.log 2>&1 ) & sleep 1
done
for _ in $(seq 1 60); do
  [[ $(host_podman container inspect -f '{{.State.Status}}' oc-ptest1-agent 2>/dev/null) == running &&
     $(host_podman container inspect -f '{{.State.Status}}' oc-ptest2-agent 2>/dev/null) == running ]] && break; sleep 1
done
check "both agents running at once" [ "$(host_podman ps --filter name='^oc-ptest[12]-agent$' -q | wc -l)" -eq 2 ]
agent_shell() {
  local instance=$1 script=$2
  host_podman exec "oc-${instance}-agent" sh -c "$script"
}
check "ptest1 agent cwd is its worktree" [ "$(host_podman container inspect -f '{{.Config.WorkingDir}}' oc-ptest1-agent)" = /sandbox/wt/ptest1 ]
check "agents share one SELinux level"   [ "$(agent_shell ptest1 'cat /proc/self/attr/current' | tr -d '\0')" = "system_u:system_r:container_t:$LEVEL" ]
check "both agents write the sandbox"    agent_shell ptest1 'echo one > /sandbox/wt/ptest1/w1 && cat /sandbox/wt/ptest2/echo.py >/dev/null'
check "...concurrently"                  agent_shell ptest2 'echo two > /sandbox/wt/ptest2/w2 && cat /sandbox/wt/ptest1/w1 | grep -q one'
check "agent still allowed after the other started" agent_shell ptest1 'cat /sandbox/wt/ptest2/w2 | grep -q two'
check "Chromium MCP config present"      agent_shell ptest1 'grep -q chrome-devtools "$OPENCODE_CONFIG"'
check "instance name in agent env"       [ "$(agent_shell ptest2 'echo $OC_INSTANCE')" = ptest2 ]

echo "same app, same port, both instances"
addr1=$(host_podman pod inspect oc-ptest1 --format '{{index .Labels "oc.addr"}}')
addr2=$(host_podman pod inspect oc-ptest2 --format '{{index .Labels "oc.addr"}}')
check "ptest1 assigned 127.0.1.N ($addr1)" bash -c '[[ $1 =~ ^127\.0\.1\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]]' _ "$addr1"
check "ptest2 assigned distinct 127.0.1.N ($addr2)" bash -c '[[ $1 =~ ^127\.0\.1\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ && $1 != "$2" ]]' _ "$addr2" "$addr1"
for i in ptest1 ptest2; do agent_shell $i "cd /sandbox/wt/$i && nohup python3 echo.py >/dev/null 2>&1 &"; done; sleep 2
check "ptest1 agent sees its own app"    [ "$(agent_shell ptest1 'curl -s 127.0.0.1:3000' | sed 's|.*>||')" = ptest1 ]
check "ptest2 agent sees its own app"    [ "$(agent_shell ptest2 'curl -s 127.0.0.1:3000' | sed 's|.*>||')" = ptest2 ]
check "ptest1 --add-host works in pod"   [ "$(agent_shell ptest1 'curl -s http://ptest1.oc-sandbox.internal:3000' | sed 's|.*>||')" = ptest1 ]
check "ptest2 --add-host works in pod"   [ "$(agent_shell ptest2 'curl -s http://ptest2.oc-sandbox.internal:3000' | sed 's|.*>||')" = ptest2 ]
check "host $addr1:3000 -> ptest1 (no -P)" [ "$("${H[@]}" curl -s -m 3 "http://$addr1:3000" | sed 's|.*>||')" = ptest1 ]
check "host $addr2:3000 -> ptest2 (no -P)" [ "$("${H[@]}" curl -s -m 3 "http://$addr2:3000" | sed 's|.*>||')" = ptest2 ]
check "isolated user DNS units and receipt staged" \
  sh -c '[ -f "$HOME/.local/bin/oc-dns" ] && [ -f "$HOME/.config/systemd/user/oc-dns.socket" ] && [ -f "$HOME/.config/systemd/user/oc-dns.service" ] && [ -f "${XDG_DATA_HOME:-$HOME/.local/share}/oc-sandbox/dns/user-units.json" ]'
check "isolated systemctl fixture reports route inactive" ! "${H[@]}" systemctl is-active -q oc-sandbox-dns-route.service
check "in-pod sibling $addr2:3000 rejected from ptest1 (no self-redirect)" ! agent_shell ptest1 "curl -s -m 2 http://$addr2:3000"
check "host :18181 -> ptest1"            [ "$("${H[@]}" curl -s -m 3 127.0.0.1:18181 | sed 's|.*>||')" = ptest1 ]
check "host :18182 -> ptest2"            [ "$("${H[@]}" curl -s -m 3 127.0.0.1:18182 | sed 's|.*>||')" = ptest2 ]
check "host cannot reach pod port 3000 directly" ! "${H[@]}" curl -s -m 2 127.0.0.1:3000
lan=$("${H[@]}" sh -c "ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'")
check "mapped port not on the LAN ($lan)" ! "${H[@]}" curl -s -m 2 "$lan:18181"
check "auto-forwarded port not on the LAN ($lan:3000)" ! "${H[@]}" curl -s -m 2 "$lan:3000"
# Sensitive port exclusion proof on $addr1 (9222 DevTools, 5432 Postgres, 8401 & 8416 relays)
agent_shell ptest1 'python3 -c "import http.server, socketserver, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b\"relay\")
    def log_message(self, *a): pass
for p in (8401, 8416):
    s = socketserver.TCPServer((\"127.0.0.1\", p), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
import time; time.sleep(60)" >/dev/null 2>&1 &'
sleep 2
check "in-pod 127.0.0.1:8401 positive control answers" [ "$(agent_shell ptest1 'curl -s -m 2 127.0.0.1:8401')" = relay ]
check "in-pod 127.0.0.1:8416 positive control answers" [ "$(agent_shell ptest1 'curl -s -m 2 127.0.0.1:8416')" = relay ]
check "host $addr1:9222 DevTools refused" ! "${H[@]}" curl -s -m 2 "http://$addr1:9222/json/version"
check "host $addr1:5432 Postgres refused" ! "${H[@]}" bash -c "exec 3<>/dev/tcp/$addr1/5432" 2>/dev/null
check "host $addr1:8401 relay port refused" ! "${H[@]}" curl -s -m 2 "http://$addr1:8401"
check "host $addr1:8416 relay port refused" ! "${H[@]}" curl -s -m 2 "http://$addr1:8416"
check "positive control $addr1:3000 still answers" [ "$("${H[@]}" curl -s -m 3 "http://$addr1:3000" | sed 's|.*>||')" = ptest1 ]
check "Chromium 9222 and Postgres 5432 listen on 127.0.0.1 only" \
  agent_shell ptest1 'python3 -c "
rows = open(\"/proc/net/tcp\").read().splitlines()[1:]
ports = {}
for r in rows:
    cols = r.split()
    if cols[3] != \"0A\": continue
    ip, p = cols[1].split(\":\")
    ports.setdefault(int(p, 16), set()).add(ip)
assert ports.get(9222) == {\"0100007F\"}, ports.get(9222)
assert ports.get(5432) == {\"0100007F\"}, ports.get(5432)
"'
headless_configuration() {
  host_podman container inspect "$1" | python3 -c '
import json, sys
browser, = json.load(sys.stdin)
env = {item.split("=", 1)[0] for item in browser["Config"]["Env"]}
mounts = {item["Destination"] for item in browser["Mounts"]}
valid = ("--headless" in browser["Config"]["Cmd"] and mounts == {"/profile"}
         and not browser["HostConfig"].get("Devices")
         and not env & {"DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"})
raise SystemExit(0 if valid else 1)
'
}
for i in ptest1 ptest2; do
  check "$i Chromium has no display or hardware device exposure" headless_configuration "oc-$i-chromium"
  host_podman exec "oc-$i-chromium" curl -s -X PUT "http://127.0.0.1:9222/json/new?http://${i}.oc-sandbox.internal:3000/" >/dev/null
done; sleep 3
check "ptest1 Chromium loads its own app by hostname" sh -c "${H[*]} podman exec oc-ptest1-chromium curl -s 127.0.0.1:9222/json/list | grep -q '\"title\": \"instance ptest1\"'"
check "ptest2 Chromium loads its own app by hostname" sh -c "${H[*]} podman exec oc-ptest2-chromium curl -s 127.0.0.1:9222/json/list | grep -q '\"title\": \"instance ptest2\"'"
check "port 80 in pod (ptest2, no extra capability)" agent_shell ptest2 'python3 -c "import socket; s=socket.socket(); s.bind((\"127.0.0.1\", 80))"'

echo "Postgres data is per instance"
postgres_query() {
  local instance=$1 sql=$2
  host_podman exec "oc-${instance}-postgres" psql -qtA -U ptest -d ptest -c "$sql"
}
postgres_query ptest1 'create table only_in_ptest1(x int)' >/dev/null
check "table exists in ptest1"           [ "$(postgres_query ptest1 "select to_regclass('only_in_ptest1') is not null")" = t ]
check "table absent in ptest2"           [ "$(postgres_query ptest2 "select to_regclass('only_in_ptest1') is not null")" = f ]
check "agent reaches its Postgres"       agent_shell ptest1 'psql -h 127.0.0.1 -U ptest -d ptest -qtAc "select 1" | grep -qx 1'

echo "docker-in-docker (ptest1 only)"
check "docker CLI talks to the sidecar"  agent_shell ptest1 'docker version --format "{{.Server.Version}}"'
check "docker compose available"         agent_shell ptest1 'docker compose version'
agent_shell ptest1 'docker run -d -q --name whoami --network host docker.io/traefik/whoami --port 3001' >/dev/null 2>&1; sleep 3
check "nested echo server reachable from the agent" agent_shell ptest1 'curl -s -m 3 127.0.0.1:3001 | grep -q "^Hostname"'
check "...and from ptest1's Chromium"    host_podman exec oc-ptest1-chromium curl -s -m 3 127.0.0.1:3001
check "...but not from ptest2"           ! agent_shell ptest2 'curl -s -m 2 127.0.0.1:3001'
check "nested default network works"     agent_shell ptest1 'docker run --rm -q docker.io/library/alpine:3.22 wget -qO- -T 5 http://example.com | grep -qi example'
check "nested containers can read the sandbox" agent_shell ptest1 'docker run --rm -q -v /sandbox/wt/ptest1:/w docker.io/library/alpine:3.22 cat /w/echo.py'
check "ptest2 has no docker"             ! agent_shell ptest2 'docker version'

echo "management"
"$OCS" -l > $T/ptest.list 2>&1
check "-l lists both with ports"         sh -c "grep -q '^ptest1 .*18181->3000' $T/ptest.list && grep -q '^ptest2 .*18182->3000,18192->80' $T/ptest.list"
check "-l lists both with loopback address and hostname" \
  sh -c "grep -q '^ptest1 .*$addr1 .*ptest1\.oc-sandbox\.internal' '$T/ptest.list' && grep -q '^ptest2 .*$addr2 .*ptest2\.oc-sandbox\.internal' '$T/ptest.list'"
"$OCS" -n -K -i ptest1 -P 18183:3000 > $T/ptest.refuse 2>&1; rc=$?
check "port change refused while agent runs" sh -c "[ $rc -ne 0 ] && grep -q 'OpenCode is running' $T/ptest.refuse"
OC_HOST_EXCLUDED_PORTS=1716,3389,5355,4444 "$OCS" -n -K -i ptest1 > $T/ptest.excl-refuse 2>&1; rc=$?
check "excluded-port list change refused while agent runs" sh -c "[ $rc -ne 0 ] && grep -q 'OpenCode is running' $T/ptest.excl-refuse"
chrome_before=$(host_podman container inspect --format '{{.Id}}' oc-ptest2-chromium)
"$OCS" -n -K -i ptest2 > $T/ptest.rerun 2>&1; rc=$?
check "rerun without -P keeps the mapping" sh -c "[ $rc -eq 0 ] && ${H[*]} curl -s -m 3 127.0.0.1:18182 | grep -q ptest2"
check "rerun keeps the headless Chromium container" bash -c '[[ -n $1 && $1 == "$2" ]]' fixture \
  "$chrome_before" "$(host_podman container inspect --format '{{.Id}}' oc-ptest2-chromium)"
# Deliberate netfilter mismatch (extra rogue table in pod netns) must be detected & refused by -x
p2_infra=$(host_podman pod inspect --format '{{.InfraContainerID}}' oc-ptest2)
p2_pid=$(host_podman container inspect --format '{{.State.Pid}}' "$p2_infra")
"${H[@]}" podman unshare /usr/bin/nsenter -t "$p2_pid" -n /usr/bin/nft add table ip rogue
"$OCS" -i ptest2 -x > "$T/ptest2.tamper" 2>&1 </dev/null; tamper_rc=$?
check "-x attach refuses tampered netfilter ruleset" [ "$tamper_rc" -ne 0 ]
check "-x attach stops pod on netfilter mismatch" [ "$(host_podman container inspect -f '{{.State.Status}}' oc-ptest2-agent 2>/dev/null || echo stopped)" != running ]
# Stop + start via -n re-applies and verifies nft + pasta while preserving ptest2's address
host_podman pod stop -t 2 oc-ptest2 >/dev/null 2>&1 || true
"$OCS" -n -K -i ptest2 > "$T/ptest2.recover" 2>&1; rec_rc=$?
check "pod stop + start re-applies and verifies netfilter" [ "$rec_rc" -eq 0 ]
check "...preserves ptest2 loopback address ($addr2)" [ "$(host_podman pod inspect oc-ptest2 --format '{{index .Labels "oc.addr"}}')" = "$addr2" ]
host_podman run -d --rm --pod oc-ptest2 --name ptest2-probe --entrypoint python3 oc-agent -c '
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"ptest2-back")
    def log_message(self, *a): pass
socketserver.TCPServer(("127.0.0.1", 3000), H).serve_forever()' >/dev/null 2>&1 || true
sleep 2
check "...and restores forwarding on $addr2:3000" [ "$("${H[@]}" curl -s -m 3 "http://$addr2:3000")" = "ptest2-back" ]
host_podman rm -f ptest2-probe >/dev/null 2>&1 || true
host_podman stop -t 2 oc-ptest1-agent >/dev/null 2>&1
"$OCS" -n -K -i ptest1 -P 18183:3000 > $T/ptest.change 2>&1; rc=$?
check "port change after agent exits"    [ $rc -eq 0 ]
check "...keeps Postgres data"           [ "$(postgres_query ptest1 "select to_regclass('only_in_ptest1') is not null")" = t ]
check "...keeps docker-in-docker"        [ "$(host_podman container inspect -f '{{.State.Status}}' oc-ptest1-dind 2>/dev/null)" = running ]
check "...old host port gone"            ! "${H[@]}" curl -s -m 2 127.0.0.1:18181
"$OCS" -d -i ptest1 > /dev/null 2>&1
check "-d -i removes only that instance" sh -c "! ${H[*]} podman pod exists oc-ptest1 && ${H[*]} podman pod exists oc-ptest2 && ${H[*]} podman pod exists oc"
check "...and cleans ptest1 pasta override" [ ! -e "${XDG_DATA_HOME:-$HOME/.local/share}/oc-sandbox/net/pasta-oc-ptest1.conf" ]
check "...and keeps its volumes"         host_podman volume exists oc-ptest1-pg

echo "note: real-host split-DNS acceptance requires the default user Podman store (run OC_PTEST_HOST_DNS=1 bash tests/parallel.sh)"
echo; echo "$pass passed, $fail failed"
(( fail == 0 ))
