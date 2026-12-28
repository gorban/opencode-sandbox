#!/usr/bin/env python3
"""Isolated Postgres host-authentication check. Requires a serialized Podman test lease.

Uses only a unique test pod, volume, containers and secrets. No global oc-sandbox
setup/teardown, host trust store, systemd, real credentials, or installed checkout.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time

repo = Path(__file__).resolve().parents[1]
source = repo / 'oc-sandbox'
image = 'docker.io/library/postgres:19'
legacy_image = 'docker.io/library/postgres:17'
helper_image = 'python:3.12-alpine'
prefix = 'oc-pgtest-' + secrets.token_hex(8)
fixture_value = 'fixture:password\\value'
user = db = 'pgtest'
host = ['distrobox-host-exec'] if os.environ.get('CONTAINER_ID') else []
checks = 0
containers, pods, secret_ids, volumes = [], [], [], []
volume_owners = {}
_FLACORA_NAME_RE = re.compile(r'^flacora-orch-[0-9a-f]{12}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)

def is_transient_flacora_container(row):
    names = row.get('Names')
    labels = row.get('Labels') or {}
    return (
        isinstance(row.get('Id'), str) and bool(_HEX64_RE.match(row['Id']))
        and isinstance(names, list) and len(names) == 1
        and isinstance(names[0], str) and bool(_FLACORA_NAME_RE.match(names[0]))
        and row.get('Image') == 'localhost/flacora-sandbox:latest'
        and row.get('AutoRemove') is True
        and (row.get('Pod') or '') == ''
        and isinstance(labels, dict)
        and not any(k.startswith('oc.') or 'opencode-sandbox' in k for k in labels)
    )

def real_storage_snapshot():
    raw_ps = json.loads(run(['ps', '-a', '--format', 'json']).stdout or '[]')
    return {
        'containers': sorted(
            (r.get('Id', ''), tuple(r.get('Names') or ()), r.get('Image', ''))
            for r in raw_ps
            if not is_transient_flacora_container(r)
        ),
        'pods': sorted(run(['pod', 'ls', '--format', '{{.Id}} {{.Name}}']).stdout.splitlines()),
        'volumes': sorted(run(['volume', 'ls', '-q']).stdout.splitlines()),
        'secrets': sorted(run(['secret', 'ls', '--format', '{{.ID}} {{.Name}}']).stdout.splitlines()),
        'images': sorted(run(['images', '--format', '{{.ID}} {{.Repository}}:{{.Tag}}']).stdout.splitlines()),
    }

def report_snapshot_diff(before, after):
    diffs = []
    for key in ('containers', 'pods', 'volumes', 'secrets', 'images'):
        b_set, a_set = set(before[key]), set(after[key])
        added = sorted(a_set - b_set)
        removed = sorted(b_set - a_set)
        if added or removed:
            diffs.append((key, added, removed))
    return diffs

def run(args, *, input=None, ok=True, timeout=30):
    r = subprocess.run(host + ['podman'] + args, input=input, text=True, stdin=subprocess.DEVNULL if input is None else None,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if ok and r.returncode:
        raise RuntimeError(f'Podman {args[0]} failed (exit {r.returncode}): ' + r.stderr.replace(fixture_value, '<redacted>'))
    return r

def check(label, result):
    global checks
    if not result:
        raise AssertionError(label)
    checks += 1
    print('PASS ' + label, flush=True)

def secret(name, data, *, owner=None):
    labels = ['--label', 'oc.sandbox=1', '--label', f'oc.instance={owner}'] if owner else []
    r = run(['secret', 'create', *labels, name, '-'], input=data)
    sid = r.stdout.strip()
    if not sid:
        raise RuntimeError('secret creation returned no ID')
    secret_ids.append(sid)
    return sid

def container(args):
    cidfile = test_scratch / f'container-{len(containers)}.id'
    r = run(['run', '-d', '--cidfile', str(cidfile)] + args)
    cid = r.stdout.strip()
    if not cid:
        raise RuntimeError('container creation returned no ID')
    containers.append(cid)
    return cid

def wait_ready(cid):
    for _ in range(60):
        if run(['exec', cid, 'pg_isready', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-q'], ok=False).returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError('Postgres did not become ready')

def source_function(name):
    text = source.read_text()
    start = text.index(name + '() {')
    return text[start:text.index('\n}', start) + 2]

def source_pyvar(name):
    text = source.read_text()
    start = text.index(name + "='")
    end = text.index("'\n", start + len(name) + 2)
    return text[start:end + 1]

def main(scratch):
    for img in (image, legacy_image, helper_image):
        if run(['image', 'exists', img], ok=False).returncode:
            raise RuntimeError('required local image unavailable: ' + img)
    # Confirm our entire random prefix is unused before any creation.
    for args in (['pod', 'ls', '--format', '{{.Name}}'], ['ps', '-a', '--format', '{{.Names}}'],
                 ['volume', 'ls', '--format', '{{.Name}}'], ['secret', 'ls', '--format', '{{.Name}}']):
        if prefix in run(args).stdout:
            raise RuntimeError('test prefix already in use')
    # Host loopback only; bind-and-release a kernel-selected port, then Podman checks it again.
    py = 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
    port = int(subprocess.check_output(host + ['python3', '-c', py], stdin=subprocess.DEVNULL, text=True, timeout=10).strip())
    podfile = scratch / 'pod.id'
    pod = run(['pod', 'create', '--name', prefix + '-pod', '--pod-id-file', str(podfile),
               '--network', 'pasta:--host-lo-to-ns-lo', '--label', f'oc.ports={port}:5432',
               '-p', f'127.0.0.1:{port}:5432']).stdout.strip()
    pods.append(pod)
    bindings = run(['pod', 'inspect', '--format', '{{json .InfraConfig.PortBindings}}', pod]).stdout.strip()
    bindcheck = scratch / 'bindcheck.sh'
    bindcheck.write_text('#!/usr/bin/env bash\n' + source_function('validate_existing_ports') + '\nvalidate_existing_ports "$1" "$2" "$3"\n')
    def validate(label, pg):
        return subprocess.run(['bash', str(bindcheck), bindings, label, pg], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode
    check('actual pod mapping accepted with -p and matching label', validate(f'{port}:5432', '1') == 0)
    check('actual pod mapping rejected without -p', validate(f'{port}:5432', '0') != 0)
    check('hidden actual pod mapping rejected', validate('', '1') != 0)
    good = prefix + '-host-good'; bad = prefix + '-host-bad'
    esc = fixture_value.replace('\\', '\\\\').replace(':', '\\:')
    secret(good, f'127.0.0.1:{port}:{db}:{user}:{esc}\n')
    secret(bad, f'127.0.0.1:{port}:{db}:{user}:wrong-fixture-password\n')
    client = container(['--name', prefix + '-host-client', '--network', 'host',
                        '--tmpfs', '/var/lib/postgresql',
                        '--secret', f'{good},target=/run/secrets/good,mode=0600',
                        '--secret', f'{bad},target=/run/secrets/bad,mode=0600',
                        '--entrypoint', 'sleep', image, '600'])
    def psql(passfile):
        return run(['exec', '-e', 'PGPASSFILE=' + passfile, client, 'psql', '-w', '-X', '-h', '127.0.0.1',
                    '-p', str(port), '-U', user, '-d', db, '-Atqc', 'SELECT 1'], ok=False, timeout=10)
    # Use the actual implementation function, with a pm wrapper that records every
    # created container/secret ID. Inputs and all synthetic passwords stay in stdin/files.
    state = scratch / 'state'; state.mkdir()
    registry = scratch / 'ids'; registry.write_text('')
    script = scratch / 'exercise.sh'
    reserved_line = next(l for l in source.read_text().splitlines() if l.startswith('RESERVED_NAMES='))
    shell_functions = '\n'.join([
        reserved_line,
        *(source_pyvar(v) for v in ('PG_IMAGE_LAYOUT_PY', 'PG_VOL_LABELS_PY', 'PG_VOL_SELINUX_PY', 'PG_VOL_INSPECT_PY')),
        *(source_function(n) for n in (
            'valid_instance', 'host_python', 'in_sb', 'trusted_path', 'host_input', 'inspect_pg_init',
            'secret_name_inventory', 'secret_ownership', 'pg_secret_replace_flag', 'preflight_pg_secrets', 'create_pg_secret',
            'resolve_pg_image_layout', 'inspect_pg_volume_state', 'print_pg_version_mismatch', 'verify_pg_volume_compat',
            'preflight_postgres_compat', 'pg_sig', 'urlenc', 'pgpass_field', 'create_pg_auth_secrets',
            'postgres_container_metadata', 'ensure_postgres',
        )),
    ])
    script.write_text('''#!/usr/bin/env bash
set -euo pipefail
readonly HOST_DISPATCH=/usr/bin/distrobox-host-exec
H=(); if [[ -n ${CONTAINER_ID:-} ]]; then H=(distrobox-host-exec); fi
pm_pod() { pm "$@"; }
pm() {
  case "$1 ${2:-}" in
    'secret create'|'run -d')
      local id; id=$("${H[@]}" podman "$@") || return $?
      printf '%s %s\\n' "$1" "$id" >> "$REGISTRY"
      printf '%s\\n' "$id" ;;
    *) "${H[@]}" podman "$@" ;;
  esac
}
cstate() { pm container inspect --format '{{.State.Status}}' "$1" 2>/dev/null || echo none; }
ensure_seccomp() { SECCOMP=$(pm info --format '{{.Host.Security.SECCOMPProfilePath}}') HARDENING=seccomp-host-core0; }
log() { :; }
''' + shell_functions + '''
STATE=$TEST_STATE POD=$TEST_POD PGC=$TEST_PGC PGVOL=$TEST_VOL
PGSECRET=$TEST_RAW PGPASSSECRET=$TEST_PASS PGHBASECRET=$TEST_HBA
AGENT_IMG=$TEST_HELPER
SB=$STATE/sandbox PG_INIT=$TEST_INIT INST= ILABEL=$TEST_OWNER PG_IMAGE=$TEST_IMAGE
PG_USER=pgtest PG_DB=pgtest PG_PASSWORD='fixture:password\\value' PORTS=("$TEST_PORT:5432")
ensure_postgres
''')
    script.chmod(0o700)
    env = {**os.environ, 'REGISTRY': str(registry), 'TEST_STATE': str(state), 'TEST_POD': pod,
           'TEST_PGC': prefix + '-postgres', 'TEST_VOL': prefix + '-volume', 'TEST_RAW': prefix + '-raw',
           'TEST_PASS': prefix + '-pass', 'TEST_HBA': prefix + '-hba', 'TEST_INIT': str(scratch / 'no-init'),
           'TEST_OWNER': prefix, 'TEST_IMAGE': image, 'TEST_HELPER': helper_image, 'TEST_PORT': str(port)}
    volumes.append(prefix + '-volume')
    def exercise():
        return subprocess.run(['bash', str(script)], env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    def collect_ids():
        for line in registry.read_text().splitlines():
            kind, ident = line.split(' ', 1)
            if kind == 'run' and ident not in containers: containers.append(ident)
            if kind == 'secret' and ident not in secret_ids: secret_ids.append(ident)
    def observed_start():
        samples = []
        stop = threading.Event()
        def monitor():
            while not stop.is_set():
                samples.append(psql('/dev/null').returncode)
                stop.wait(.15)
        t = threading.Thread(target=monitor); t.start()
        try:
            for _ in range(100):
                if samples: break
                time.sleep(.05)
            before = len(samples)
            r = exercise()
            during = len(samples) - before
            time.sleep(1)
            after = len(samples) - before - during
        finally:
            stop.set(); t.join(timeout=15)
        if t.is_alive(): raise RuntimeError('authentication monitor did not stop')
        collect_ids()
        check('no passwordless connection observed during startup', before > 0 and during > 0 and after > 0 and all(x != 0 for x in samples))
        print(f'  no-password probes: {before} before, {during} during, {after} after', flush=True)
        return r
    first = observed_start()
    check('new volume starts with authenticated TCP', first.returncode == 0)
    check('no password rejected after readiness', psql('/dev/null').returncode != 0)
    check('wrong password rejected', psql('/run/secrets/bad').returncode != 0)
    check('correct password succeeds', psql('/run/secrets/good').stdout.strip() == '1')
    check('server uses script-owned HBA', run(['exec', prefix + '-postgres', 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', 'SHOW hba_file']).stdout.strip() == '/run/secrets/oc-pg-hba')
    original_id = run(['container', 'inspect', '--format', '{{.Id}}', prefix + '-postgres']).stdout.strip()
    again = exercise()
    collect_ids()
    same_id = run(['container', 'inspect', '--format', '{{.Id}}', prefix + '-postgres']).stdout.strip()
    check('rerun preserves a running secure Postgres and working passfile', again.returncode == 0 and original_id == same_id and psql('/run/secrets/good').stdout.strip() == '1')
    # Exercise the real plain-relaunch verifier with the fixture server and secret.
    passcheck = scratch / 'passcheck.sh'
    passcheck.write_text("""#!/usr/bin/env bash
set -euo pipefail
H=(); if [[ -n ${CONTAINER_ID:-} ]]; then H=(distrobox-host-exec); fi
pm() { "${H[@]}" podman "$@"; }
cstate() { pm container inspect --format '{{.State.Status}}' "$1" 2>/dev/null || echo none; }
die() { echo "$*" >&2; exit 2; }
ensure_seccomp() { SECCOMP=$(pm info --format '{{.Host.Security.SECCOMPProfilePath}}') HARDENING=seccomp-host-core0; }
""" + source_function('agent_pg_passfile') + """
PG=0; PGC=$TEST_PGC; PGPASSSECRET=$TEST_PASS; ILABEL=$TEST_OWNER; AGENT_IMG=$TEST_HELPER
agent_pg_passfile
""")
    pass_env = {**env, 'TEST_HELPER': helper_image}
    def verify_passfile():
        return subprocess.run(['bash', str(passcheck)], env=pass_env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    check('plain relaunch verifies current managed passfile', verify_passfile().returncode == 0)
    pass_name = prefix + '-pass'
    original_secret = run(['secret', 'inspect', '--format', '{{.ID}}', pass_name]).stdout.strip()
    run(['secret', 'rm', original_secret])
    check('plain relaunch rejects missing passfile secret', verify_passfile().returncode != 0)
    wrong_id = secret(pass_name, '127.0.0.1:5432:pgtest:pgtest:wrong-fixture-password\n')
    check('plain relaunch rejects replaced passfile secret', verify_passfile().returncode != 0)
    run(['secret', 'rm', wrong_id])
    secret(pass_name, f'127.0.0.1:5432:{db}:{user}:{esc}\n', owner=prefix)
    check('plain relaunch accepts restored passfile secret', verify_passfile().returncode == 0)
    run(['exec', prefix + '-postgres', 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-c', 'CREATE TABLE oc_pgtest_marker (id integer)'])
    # Verify the actual private passfile mount and TCP login in a separate container in the pod.
    cfile = scratch / 'client.id'
    r = run(['run', '--rm', '--cidfile', str(cfile), '--name', prefix + '-agent-check', '--pod', pod,
             '--tmpfs', '/var/lib/postgresql',
             '--secret', f'{prefix}-pass,target=/run/secrets/oc-pgpass,mode=0600', '-e', 'PGPASSFILE=/run/secrets/oc-pgpass',
             '--entrypoint', 'sh', image, '-c', 'test "$(stat -c %a "$PGPASSFILE")" = 600 && psql -w -X -h 127.0.0.1 -U pgtest -d pgtest -Atqc "SELECT 1"'])
    check('agent passfile is 0600 and authenticates without a prompt', r.stdout.strip() == '1')
    run(['stop', '-t', '5', prefix + '-postgres'])
    # Place an explicitly insecure old HBA in the stopped volume. It must be ignored.
    run(['run', '--rm', '--cidfile', str(scratch / 'writer.id'), '--network', 'none', '--name', prefix + '-hba-writer',
         '-v', prefix + '-volume:/data:Z', '--entrypoint', 'sh', helper_image, '-c',
         "printf 'local all all trust\\nhost all all 0.0.0.0/0 trust\\n' > /data/19/docker/pg_hba.conf"])
    restarted = observed_start()
    check('existing PG 19 volume with trust HBA starts under enforced HBA', restarted.returncode == 0)
    check('existing trust file does not allow passwordless TCP', psql('/dev/null').returncode != 0)
    check('volume still contains the ignored trust HBA', run(['exec', prefix + '-postgres', 'sh', '-c', 'grep -q "^host all all 0.0.0.0/0 trust$" "$PGDATA/pg_hba.conf"'], ok=False).returncode == 0)
    check('PG 19 data persists across container recreate', run(['exec', prefix + '-postgres', 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', "SELECT to_regclass('oc_pgtest_marker') IS NOT NULL"]).stdout.strip() == 't')
    check('PG 19 server reports major version 19', run(['exec', prefix + '-postgres', 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', 'SHOW server_version_num']).stdout.strip().startswith('19'))
    # Simulate a legacy MD5 verifier on the existing volume without putting the
    # synthetic password in argv or logs. Unix trust is confined to PG's socket.
    sql = "SET password_encryption='md5'; ALTER ROLE pgtest PASSWORD 'fixture:password\\value';\n"
    run(['exec', '-i', prefix + '-postgres', 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-v', 'ON_ERROR_STOP=1', '-f', '-'], input=sql)
    check('test volume now has a legacy MD5 verifier', run(['exec', prefix + '-postgres', 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', "SELECT rolpassword LIKE 'md5%' FROM pg_authid WHERE rolname=current_user"]).stdout.strip() == 't')
    run(['stop', '-t', '5', prefix + '-postgres'])
    failed = observed_start()
    check('legacy MD5 verifier fails closed with a clear error', failed.returncode != 0 and 'SCRAM login failed' in failed.stderr)
    check('failed verifier leaves Postgres stopped', run(['container', 'inspect', '--format', '{{.State.Status}}', prefix + '-postgres']).stdout.strip() != 'running')
    check('existing data volume is retained', run(['volume', 'exists', prefix + '-volume'], ok=False).returncode == 0)
    # Restart only the script-created SCRAM-HBA container to inspect retained data
    # over its private Unix socket; no plaintext-authentication TCP window opens.
    run(['start', prefix + '-postgres']); wait_ready(prefix + '-postgres')
    check('legacy verifier failure preserves existing table', run(['exec', prefix + '-postgres', 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', "SELECT to_regclass('oc_pgtest_marker') IS NOT NULL"]).stdout.strip() == 't')
    check('legacy verifier never opens passwordless TCP', psql('/dev/null').returncode != 0)
    # PG 17 volume safety: PG 17 starts and stays PG 17, while PG 19 refuses and leaves the PG 17 volume byte-identical.
    run(['rm', '-f', '-t', '0', prefix + '-postgres'])
    pg17_vol = prefix + '-volume-pg17'
    pg17_pgc = prefix + '-postgres-pg17'
    volumes.append(pg17_vol)
    env_pg17 = {**env, 'TEST_PGC': pg17_pgc, 'TEST_VOL': pg17_vol, 'TEST_IMAGE': legacy_image}
    r17 = subprocess.run(['bash', str(script)], env=env_pg17, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    collect_ids()
    check('PG 17 starts cleanly on its legacy layout volume', r17.returncode == 0)
    check('PG 17 server reports major version 17', run(['exec', pg17_pgc, 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', 'SHOW server_version_num']).stdout.strip().startswith('17'))
    run(['exec', pg17_pgc, 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-c', 'CREATE TABLE oc_pg17_marker (id integer); INSERT INTO oc_pg17_marker VALUES (17);'])
    pg17_id_before = run(['container', 'inspect', '--format', '{{.Id}}', pg17_pgc]).stdout.strip()
    env_pg19_on_17 = {**env_pg17, 'TEST_IMAGE': image}
    refused_running = subprocess.run(['bash', str(script)], env=env_pg19_on_17, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    collect_ids()
    pg17_id_after = run(['container', 'inspect', '--format', '{{.Id}}', pg17_pgc]).stdout.strip()
    pg17_state_after = run(['container', 'inspect', '--format', '{{.State.Status}}', pg17_pgc]).stdout.strip()
    check('PG 19 refusal leaves a running PG 17 container untouched',
          refused_running.returncode != 0 and pg17_id_before == pg17_id_after and pg17_state_after == 'running')
    run(['stop', '-t', '5', pg17_pgc])
    def volume_digest(vol_name):
        mp = run(['volume', 'inspect', '--format', '{{.Mountpoint}}', vol_name]).stdout.strip()
        sel_py = 'import os, re, sys; raw = os.getxattr(sys.argv[1], "security.selinux", follow_symlinks=False).rstrip(b"\\0").decode("ascii"); m = re.search(r"(s0:c[0-9]+(?:,c[0-9]+)*)$", raw); print(m.group(1) if m else "s0")'
        mcs = subprocess.check_output(host + ['/usr/bin/python3', '-IB', '-c', sel_py, mp], stdin=subprocess.DEVNULL, text=True, timeout=10).strip() or 's0'
        hash_py = 'import hashlib, os; h = hashlib.sha256()\nfor root, dirs, files in os.walk("/vol"):\n  dirs.sort(); files.sort()\n  for d in dirs:\n    p = os.path.join(root, d); h.update(("D:" + os.path.relpath(p, "/vol") + "\\n").encode())\n  for f in files:\n    p = os.path.join(root, f)\n    if os.path.islink(p): h.update(("L:" + os.path.relpath(p, "/vol") + "->" + os.readlink(p) + "\\n").encode()); continue\n    h.update(("F:" + os.path.relpath(p, "/vol") + "\\n").encode())\n    with open(p, "rb") as fh:\n      while chunk := fh.read(65536): h.update(chunk)\nprint(h.hexdigest())'
        return run(['run', '--rm', '--network=none', '--read-only', '--user', '0', '--cap-drop=ALL', '--cap-add=DAC_READ_SEARCH',
                    '--security-opt=no-new-privileges', f'--security-opt=label=level:{mcs}', '--pull=never',
                    '-v', f'{vol_name}:/vol:ro', '--entrypoint', 'python3', helper_image, '-IB', '-c', hash_py]).stdout.strip()
    before_digest = volume_digest(pg17_vol)
    refused = subprocess.run(['bash', str(script)], env=env_pg19_on_17, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    collect_ids()
    after_digest = volume_digest(pg17_vol)
    check('PG 19 refuses existing PG 17 volume with safe guidance', refused.returncode != 0 and pg17_vol in refused.stderr and 'Postgres 17' in refused.stderr and 'umask 077' in refused.stderr)
    check('PG 17 volume is byte-identical after PG 19 refusal', before_digest == after_digest and len(before_digest) == 64)
    r17_again = subprocess.run(['bash', str(script)], env=env_pg17, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    collect_ids()
    check('PG 17 stays PG 17 and keeps its table after refusal', r17_again.returncode == 0 and run(['exec', pg17_pgc, 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', 'SELECT id FROM oc_pg17_marker']).stdout.strip() == '17')
    # Documented backup/restore sequence as printed by the refusal -> fresh PG 19 volume.
    backup_sql = scratch / f'pg-{pg17_vol}-backup.sql'
    dump_cmd = f'(umask 077 && {" ".join(host + ["podman"])} exec {pg17_pgc} pg_dump --clean --if-exists -h /var/run/postgresql -U {user} -d {db} > "{backup_sql}")'
    dumped = subprocess.run(['bash', '-c', dump_cmd], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    check('documented backup command succeeds with mode 0600 outside sandbox',
          dumped.returncode == 0 and backup_sql.is_file() and (backup_sql.stat().st_mode & 0o777) == 0o600)
    run(['rm', '-f', '-t', '0', pg17_pgc])
    pg19_restored_vol = prefix + '-volume-restored'
    pg19_restored_pgc = prefix + '-postgres-restored'
    volumes.append(pg19_restored_vol)
    env_pg19_restored = {**env, 'TEST_PGC': pg19_restored_pgc, 'TEST_VOL': pg19_restored_vol, 'TEST_IMAGE': image}
    r19_new = subprocess.run(['bash', str(script)], env=env_pg19_restored, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    collect_ids()
    check('fresh PG 19 volume starts cleanly for documented restore', r19_new.returncode == 0)
    with backup_sql.open('r', encoding='utf-8') as fh:
        restored = subprocess.run(host + ['podman', 'exec', '-i', pg19_restored_pgc,
                                          'psql', '-v', 'ON_ERROR_STOP=1', '-h', '/var/run/postgresql',
                                          '-U', user, '-d', db],
                                  stdin=fh, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    backup_sql.unlink()
    restored_cfg = run(['container', 'inspect', '--format', '{{index .Config.Labels "oc.pg"}}', pg19_restored_pgc]).stdout.strip()
    check('documented restore command succeeds cleanly under ON_ERROR_STOP=1', restored.returncode == 0 and not backup_sql.exists())
    check('restored PG 19 volume serves PG 17 table over v4:scram PG 19 with SCRAM TCP',
          restored_cfg.startswith('v4:scram:')
          and run(['exec', pg19_restored_pgc, 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', 'SHOW server_version_num']).stdout.strip().startswith('19')
          and run(['exec', pg19_restored_pgc, 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db, '-Atqc', 'SELECT id FROM oc_pg17_marker']).stdout.strip() == '17'
          and psql('/run/secrets/good').stdout.strip() == '1'
          and run(['volume', 'exists', pg17_vol], ok=False).returncode == 0)
    # Scenario 6: Guided major-version migration via the real oc-sandbox --migrate-postgres CLI
    # inside an isolated Podman storage (own graphroot/runroot + read-only additionalimagestores).
    if run(['image', 'exists', 'oc-agent'], ok=False).returncode:
        raise RuntimeError('required local image unavailable: oc-agent')
    run(['rm', '-f', '-v', '-t', '0', pg19_restored_pgc])
    real_before = real_storage_snapshot()
    real_driver = run(['info', '--format', '{{.Store.GraphDriverName}}']).stdout.strip()
    real_graphroot = run(['info', '--format', '{{.Store.GraphRoot}}']).stdout.strip()
    mig_podman = scratch / 'mig-podman'
    mig_graphroot = mig_podman / 'graphroot'
    mig_runroot = mig_podman / 'runroot'
    mig_home = scratch / 'mig-home'
    mig_state = mig_home / '.local' / 'share' / 'oc-sandbox'
    mig_conf = mig_home / '.config' / 'oc-sandbox'
    mig_ctnr_conf_dir = mig_home / '.config' / 'containers'
    mig_bind_dir = mig_home / '.config' / 'systemd' / 'user' / '.oc-sandbox'
    for d in (mig_podman, mig_graphroot, mig_runroot, mig_home, mig_home / 'opencode-sandbox',
              mig_home / '.local', mig_home / '.local' / 'share', mig_state,
              mig_home / '.config', mig_conf, mig_ctnr_conf_dir, mig_home / '.local' / 'bin',
              mig_home / '.config' / 'systemd', mig_home / '.config' / 'systemd' / 'user', mig_bind_dir):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)
    host_realpath_py = 'import os, sys; print(os.path.realpath(sys.argv[1]))'
    host_mig_podman = subprocess.check_output(host + ['/usr/bin/python3', '-IB', '-c', host_realpath_py, str(mig_podman)], stdin=subprocess.DEVNULL, text=True, timeout=10).strip()
    host_mig_state = subprocess.check_output(host + ['/usr/bin/python3', '-IB', '-c', host_realpath_py, str(mig_state)], stdin=subprocess.DEVNULL, text=True, timeout=10).strip()
    host_mig_graphroot = subprocess.check_output(host + ['/usr/bin/python3', '-IB', '-c', host_realpath_py, str(mig_graphroot)], stdin=subprocess.DEVNULL, text=True, timeout=10).strip()
    host_mig_runroot = subprocess.check_output(host + ['/usr/bin/python3', '-IB', '-c', host_realpath_py, str(mig_runroot)], stdin=subprocess.DEVNULL, text=True, timeout=10).strip()
    storage_conf = mig_podman / 'storage.conf'
    storage_conf.write_text(
        f'[storage]\ndriver = "{real_driver}"\ngraphroot = "{host_mig_graphroot}"\nrunroot = "{host_mig_runroot}"\n\n'
        f'[storage.options]\nadditionalimagestores = ["{real_graphroot}"]\n',
        encoding='utf-8',
    )
    storage_conf.chmod(0o600)
    host_storage_conf = subprocess.check_output(host + ['/usr/bin/python3', '-IB', '-c', host_realpath_py, str(storage_conf)], stdin=subprocess.DEVNULL, text=True, timeout=10).strip()
    containers_conf = mig_ctnr_conf_dir / 'containers.conf'
    containers_conf.write_text('[engine]\nlock_type = "file"\n', encoding='utf-8')
    containers_conf.chmod(0o600)
    host_containers_conf = subprocess.check_output(host + ['/usr/bin/python3', '-IB', '-c', host_realpath_py, str(containers_conf)], stdin=subprocess.DEVNULL, text=True, timeout=10).strip()
    binding_file = mig_bind_dir / 'binding'
    binding_file.write_text(f'{host_mig_state}\n{host_mig_state}/bridge-stage\n', encoding='utf-8')
    binding_file.chmod(0o600)
    pg_env_file = mig_conf / 'postgres.env'
    pg_env_file.write_text(
        f"OC_PG_IMAGE={image}\nOC_PG_USER={user}\nOC_PG_DB={db}\nOC_PG_PASSWORD='{fixture_value}'\n",
        encoding='utf-8',
    )
    pg_env_file.chmod(0o600)
    iso_env = {**os.environ, 'CONTAINERS_STORAGE_CONF': host_storage_conf,
               'CONTAINERS_CONF_OVERRIDE': host_containers_conf}
    def run_iso(args, *, input=None, ok=True, timeout=30):
        r = subprocess.run(host + ['podman'] + args, env=iso_env, input=input, text=True,
                           stdin=subprocess.DEVNULL if input is None else None,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        if ok and r.returncode:
            raise RuntimeError(f'Isolated Podman {args[0]} failed (exit {r.returncode}): ' + r.stderr.replace(fixture_value, '<redacted>'))
        return r
    src_inst = 'pgt' + prefix[-6:] + 's'
    dst_plain_inst = 'pgt' + prefix[-6:] + 'p'
    dst_inst = 'pgt' + prefix[-6:] + 'd'
    dst_fail_inst = 'pgt' + prefix[-6:] + 'f'
    src_mig_vol = f'oc-{src_inst}-pg'
    dst_plain_vol = f'oc-{dst_plain_inst}-pg'
    dst_mig_vol = f'oc-{dst_inst}-pg'
    dst_fail_vol = f'oc-{dst_fail_inst}-pg'
    src_mig_pgc = prefix + '-mig-src-pg17'
    dst_plain_pgc = prefix + '-mig-dst-plain-pg19'
    dst_mig_pgc = prefix + '-mig-dst-pg19'
    iso_port = int(subprocess.check_output(host + ['python3', '-c', py], stdin=subprocess.DEVNULL, text=True, timeout=10).strip())
    iso_pod = ''
    iso_client = ''
    iso_good_sec = prefix + '-iso-good'
    iso_registry = scratch / 'iso-ids'
    iso_registry.write_text('')
    try:
        iso_pod = run_iso(['pod', 'create', '--name', prefix + '-iso-pod',
                           '--network', 'pasta:--host-lo-to-ns-lo', '--label', f'oc.ports={iso_port}:5432',
                           '-p', f'127.0.0.1:{iso_port}:5432']).stdout.strip()
        run_iso(['secret', 'create', iso_good_sec, '-'], input=f'127.0.0.1:{iso_port}:{db}:{user}:{esc}\n')
        iso_client = run_iso(['run', '-d', '--name', prefix + '-iso-client', '--network', 'host',
                              '--tmpfs', '/var/lib/postgresql',
                              '--secret', f'{iso_good_sec},target=/run/secrets/good,mode=0600',
                              '--entrypoint', 'sleep', image, '600']).stdout.strip()
        def make_mig_env(inst_name, pgc_name, vol_name, img_ref):
            return {
                **env,
                'CONTAINERS_STORAGE_CONF': host_storage_conf,
                'CONTAINERS_CONF_OVERRIDE': host_containers_conf,
                'REGISTRY': str(iso_registry),
                'TEST_STATE': str(mig_state),
                'TEST_POD': iso_pod,
                'TEST_PORT': str(iso_port),
                'TEST_RAW': f'{inst_name}-raw',
                'TEST_PASS': f'{inst_name}-pass',
                'TEST_HBA': f'{inst_name}-hba',
                'TEST_OWNER': inst_name,
                'TEST_PGC': pgc_name,
                'TEST_VOL': vol_name,
                'TEST_IMAGE': img_ref,
            }

        def check_proc(label, proc, *, expect_zero=True):
            ok_rc = (proc.returncode == 0) if expect_zero else (proc.returncode != 0)
            ok_pw = fixture_value not in proc.stdout and fixture_value not in proc.stderr
            if not (ok_rc and ok_pw):
                print(f'FAIL DETAIL ({label}): rc={proc.returncode}',
                      'stdout=' + proc.stdout.replace(fixture_value, '<redacted>'),
                      'stderr=' + proc.stderr.replace(fixture_value, '<redacted>'), flush=True)
            check(label, ok_rc and ok_pw)

        def iso_query(cid, sql, *, database=db):
            return run_iso(['exec', '-e', f'PGDATABASE={database}', cid, 'psql', '-X', '-h', '/var/run/postgresql', '-U', user, '-Atqc', sql]).stdout.strip()

        env_mig_src = make_mig_env(src_inst, src_mig_pgc, src_mig_vol, legacy_image)
        env_mig_plain = make_mig_env(dst_plain_inst, dst_plain_pgc, dst_plain_vol, image)
        env_mig_dst = make_mig_env(dst_inst, dst_mig_pgc, dst_mig_vol, image)
        # Scenario 6a: Plain brand-new Postgres 17 cluster (default initdb template1 ACL & postgres comment).
        r17_plain = subprocess.run(['bash', str(script)], env=env_mig_src, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        check_proc('plain new PG 17 cluster boots in isolated storage', r17_plain)
        run_iso(['exec', src_mig_pgc, 'psql', '-v', 'ON_ERROR_STOP=1', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db,
                 '-c', 'CREATE TABLE oc_pg17_marker (id int); INSERT INTO oc_pg17_marker VALUES (17);'])
        run_iso(['stop', '-t', '30', src_mig_pgc])
        run_iso(['rm', '-v', src_mig_pgc])
        mig_cli_env = {
            **os.environ,
            'CONTAINERS_STORAGE_CONF': host_storage_conf,
            'CONTAINERS_CONF_OVERRIDE': host_containers_conf,
            'HOME': str(mig_home),
            'XDG_DATA_HOME': str(mig_home / '.local' / 'share'),
            'XDG_CONFIG_HOME': str(mig_home / '.config'),
        }
        mig_plain_res = subprocess.run(
            [str(source), '--migrate-postgres', '--from-instance', src_inst, '--to-instance', dst_plain_inst,
             '--from-image', legacy_image, '--to-image', image, '-y'],
            env=mig_cli_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=180,
        )
        check_proc('real oc-sandbox --migrate-postgres succeeds on plain brand-new PG 17 cluster without leaking password', mig_plain_res)
        r19_plain = subprocess.run(['bash', str(script)], env=env_mig_plain, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        check_proc('migrated plain PG 19 volume boots normally via ensure_postgres', r19_plain)
        check('migrated plain PG 19 volume serves PG 17 marker', iso_query(dst_plain_pgc, 'SELECT id FROM oc_pg17_marker') == '17')
        run_iso(['rm', '-f', '-v', '-t', '0', dst_plain_pgc])
        # Scenario 6b: PG 17 cluster with custom role, quoted/spaced DB, C collation, settings, ACLs, comment, extension, and large object.
        r17_seed = subprocess.run(['bash', str(script)], env=env_mig_src, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        check_proc('PG 17 boots in isolated storage for rich guided migration seeding', r17_seed)
        weird_db = 'extra db"1'
        run_iso(['exec', src_mig_pgc, 'psql', '-v', 'ON_ERROR_STOP=1', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', 'postgres',
                 '-c', 'CREATE ROLE oc_extra_role WITH LOGIN;',
                 '-c', f'GRANT ALL ON DATABASE {db} TO {user};',
                 '-c', 'CREATE DATABASE "extra db""1" WITH OWNER = pgtest TEMPLATE = template0 ENCODING = \'UTF8\' LC_COLLATE = \'C\' LC_CTYPE = \'C\';',
                 '-c', 'ALTER DATABASE "extra db""1" SET work_mem = \'8MB\';',
                 '-c', 'ALTER ROLE oc_extra_role IN DATABASE "extra db""1" SET statement_timeout = \'30s\';',
                 '-c', 'GRANT CONNECT ON DATABASE "extra db""1" TO oc_extra_role;',
                 '-c', 'COMMENT ON DATABASE "extra db""1" IS \'migrated metadata check\';'])
        run_iso(['exec', '-e', f'PGDATABASE={weird_db}', src_mig_pgc, 'psql', '-v', 'ON_ERROR_STOP=1', '-X', '-h', '/var/run/postgresql', '-U', user,
                 '-c', 'CREATE EXTENSION pgcrypto;',
                 '-c', 'CREATE TABLE oc_weird_items (label text); INSERT INTO oc_weird_items VALUES (\'migrated-ok\');',
                 '-c', 'SELECT lo_from_bytea(0, \'lo-payload\'::bytea);'])
        run_iso(['stop', '-t', '30', src_mig_pgc])
        run_iso(['rm', '-v', src_mig_pgc])
        mig_res = subprocess.run(
            [str(source), '--migrate-postgres', '--from-instance', src_inst, '--to-instance', dst_inst,
             '--from-image', legacy_image, '--to-image', image, '-y'],
            env=mig_cli_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=180,
        )
        check_proc('real oc-sandbox --migrate-postgres succeeds on rich PG 17 cluster in isolated storage without leaking password', mig_res)
        dst_vol_labels = run_iso(['volume', 'inspect', '--format',
                                  '{{index .Labels "oc.pg.major"}} {{index .Labels "oc.pg.layout"}} {{index .Labels "oc.instance"}}',
                                  dst_mig_vol]).stdout.strip()
        check('migrated target volume carries expected PG 19 layout and ownership labels',
              dst_vol_labels == f'19 versioned-root {dst_inst}')
        r19_mig = subprocess.run(['bash', str(script)], env=env_mig_dst, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        check_proc('migrated rich PG 19 volume boots normally via ensure_postgres', r19_mig)
        mig_dst_cfg = run_iso(['container', 'inspect', '--format', '{{index .Config.Labels "oc.pg"}}', dst_mig_pgc]).stdout.strip()
        check('migrated rich PG 19 container carries v4:scram label and reports PG 19',
              mig_dst_cfg.startswith('v4:scram:') and iso_query(dst_mig_pgc, 'SHOW server_version_num').startswith('19'))
        check('migrated rich PG 19 serves PG 17 marker and custom role',
              iso_query(dst_mig_pgc, 'SELECT id FROM oc_pg17_marker') == '17'
              and iso_query(dst_mig_pgc, "SELECT 1 FROM pg_roles WHERE rolname='oc_extra_role'", database='postgres') == '1')
        check('migrated rich PG 19 preserves quoted DB collation, comment, and settings',
              iso_query(dst_mig_pgc, "SELECT datcollate || '|' || datctype || '|' || COALESCE(shobj_description(oid, 'pg_database'), '') FROM pg_database WHERE datname = 'extra db\"1'", database='postgres') == 'C|C|migrated metadata check'
              and iso_query(dst_mig_pgc, "SELECT count(*) FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase WHERE d.datname = 'extra db\"1'", database='postgres') == '2')
        check('migrated rich PG 19 preserves extension, large object, and quoted DB table rows',
              iso_query(dst_mig_pgc, "SELECT count(*) FROM pg_extension WHERE extname='pgcrypto'", database=weird_db) == '1'
              and iso_query(dst_mig_pgc, 'SELECT count(*) FROM pg_largeobject_metadata', database=weird_db) == '1'
              and iso_query(dst_mig_pgc, 'SELECT label FROM oc_weird_items', database=weird_db) == 'migrated-ok')
        iso_scram = run_iso(['exec', '-e', 'PGPASSFILE=/run/secrets/good', iso_client, 'psql', '-w', '-X',
                             '-h', '127.0.0.1', '-p', str(iso_port), '-U', user, '-d', db, '-Atqc', 'SELECT 1'], ok=False, timeout=10)
        check_proc('migrated rich PG 19 accepts SCRAM TCP login', iso_scram)
        check('migrated rich PG 19 SCRAM TCP query returns 1', iso_scram.stdout.strip() == '1')
        run_iso(['rm', '-f', '-v', '-t', '0', dst_mig_pgc])
        # Scenario 6c: Deterministic mid-copy failure after target creation and copy start rolls back
        # incomplete target volume, keeps source data intact, and reports actionable next command.
        r17_fail_seed = subprocess.run(['bash', str(script)], env=env_mig_src, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        check_proc('original PG 17 volume boots for mid-copy failure seeding', r17_fail_seed)
        check('original PG 17 volume keeps PG 17 marker before mid-copy failure seeding',
              iso_query(src_mig_pgc, 'SELECT id FROM oc_pg17_marker') == '17')
        run_iso(['exec', src_mig_pgc, 'psql', '-v', 'ON_ERROR_STOP=1', '-X', '-h', '/var/run/postgresql', '-U', user, '-d', db,
                 '-c', "CREATE FUNCTION oc_fail_on_pg19() RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT current_setting('server_version_num')::int < 180000 $$;",
                 '-c', 'CREATE TABLE oc_midcopy_fail (id int CHECK (oc_fail_on_pg19()));',
                 '-c', 'INSERT INTO oc_midcopy_fail VALUES (1);'])
        run_iso(['stop', '-t', '30', src_mig_pgc])
        run_iso(['rm', '-v', src_mig_pgc])
        mig_fail_res = subprocess.run(
            [str(source), '--migrate-postgres', '--from-instance', src_inst, '--to-instance', dst_fail_inst,
             '--from-image', legacy_image, '--to-image', image, '-y'],
            env=mig_cli_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=180,
        )
        check_proc('mid-copy failure aborts non-zero without leaking password', mig_fail_res, expect_zero=False)
        check('mid-copy failure occurs after copy begins, removes incomplete target volume, and preserves source guidance',
              '[3/6]' in mig_fail_res.stdout and '[4/6]' in mig_fail_res.stdout
              and run_iso(['volume', 'exists', dst_fail_vol], ok=False).returncode == 1
              and f'removed incomplete volume {dst_fail_vol}' in mig_fail_res.stderr
              and f"Source volume '{src_mig_vol}': no user data changed; old volume kept (never removed)." in mig_fail_res.stderr
              and f'Next command: inspect the error above; your old instance stays available via oc-sandbox -i {src_inst} -p' in mig_fail_res.stderr)
        r17_after_fail = subprocess.run(['bash', str(script)], env=env_mig_src, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        check_proc('source PG 17 volume boots cleanly after mid-copy rollback', r17_after_fail)
        check('source PG 17 volume keeps all user data unchanged after mid-copy rollback',
              iso_query(src_mig_pgc, 'SELECT id FROM oc_pg17_marker') == '17'
              and iso_query(src_mig_pgc, 'SELECT id FROM oc_midcopy_fail') == '1'
              and iso_query(src_mig_pgc, 'SELECT label FROM oc_weird_items', database=weird_db) == 'migrated-ok')
    finally:
        for cid in (src_mig_pgc, dst_plain_pgc, dst_mig_pgc, iso_client):
            if cid:
                run_iso(['rm', '-f', '-v', '-t', '0', cid], ok=False)
        if iso_pod:
            run_iso(['pod', 'rm', '-f', iso_pod], ok=False)
        for line in iso_registry.read_text().splitlines():
            kind, ident = line.split(' ', 1)
            if kind == 'secret':
                run_iso(['secret', 'rm', ident], ok=False)
        run_iso(['secret', 'rm', iso_good_sec], ok=False)
        for vname, expected_owner in ((src_mig_vol, src_inst), (dst_plain_vol, dst_plain_inst),
                                      (dst_mig_vol, dst_inst), (dst_fail_vol, dst_fail_inst)):
            if run_iso(['volume', 'exists', vname], ok=False).returncode == 0:
                lbl = run_iso(['volume', 'inspect', '--format', '{{index .Labels "oc.instance"}}', vname], ok=False).stdout.strip()
                if lbl == expected_owner:
                    run_iso(['volume', 'rm', vname], ok=False)
        if Path(host_mig_graphroot).parent == Path(host_mig_podman) and Path(host_mig_runroot).parent == Path(host_mig_podman):
            run(['unshare', 'rm', '-rf', '--', host_mig_graphroot, host_mig_runroot], ok=False, timeout=60)
    real_after = real_storage_snapshot()
    check('real Podman storage containers, pods, volumes, secrets, and images are identical before and after Scenario 6',
          real_before == real_after)
    print(f'{checks} passed, 0 failed', flush=True)

# Never remove a resource by a broad filter. The test pod/containers/secrets are
# removed only by IDs recorded when created; the volume name is checked by label.
base = repo / '.scratch'
if base.is_symlink(): raise RuntimeError('scratch is a symlink')
if not base.exists():
    base.mkdir(mode=0o700)
base.chmod(0o700)
start_hash = hashlib.sha256(source.read_bytes()).hexdigest()
print('oc-sandbox sha256:', start_hash, flush=True)
real_start_snapshot = real_storage_snapshot()
cleanup_failed = False
with tempfile.TemporaryDirectory(prefix='postgres-real.', dir=base) as temp:
    scratch = Path(temp).resolve()
    test_scratch = scratch
    print('owned test prefix:', prefix, flush=True)
    try:
        main(scratch)
        if hashlib.sha256(source.read_bytes()).hexdigest() != start_hash:
            raise RuntimeError('source changed during the test')
    finally:
        registry = scratch / 'ids'
        if registry.exists():
            for line in registry.read_text().splitlines():
                kind, ident = line.split(' ', 1)
                if kind == 'run' and ident not in containers: containers.append(ident)
                if kind == 'secret' and ident not in secret_ids: secret_ids.append(ident)
        for idfile in list(scratch.glob('container-*.id')) + [scratch / 'client.id', scratch / 'writer.id']:
            if idfile.exists():
                ident = idfile.read_text().strip()
                if ident and ident not in containers: containers.append(ident)
        podfile = scratch / 'pod.id'
        if podfile.exists():
            ident = podfile.read_text().strip()
            if ident and ident not in pods: pods.append(ident)
        for ident in reversed(containers):
            state = run(['container', 'exists', ident], ok=False)
            if state.returncode == 0:
                if run(['rm', '-f', '-v', '-t', '0', ident], ok=False).returncode: cleanup_failed = True
            elif state.returncode != 1: cleanup_failed = True
        for ident in reversed(pods):
            state = run(['pod', 'exists', ident], ok=False)
            if state.returncode == 0:
                if run(['pod', 'rm', '-f', '-t', '0', ident], ok=False).returncode: cleanup_failed = True
            elif state.returncode != 1: cleanup_failed = True
        secret_list = run(['secret', 'ls', '--format', '{{.ID}}'], ok=False)
        if secret_list.returncode:
            cleanup_failed = True
        else:
            existing = set(secret_list.stdout.split())
            for ident in reversed(secret_ids):
                if ident in existing and run(['secret', 'rm', ident], ok=False).returncode: cleanup_failed = True
        for name in volumes:
            state = run(['volume', 'exists', name], ok=False)
            if state.returncode == 0:
                expected_owner = volume_owners.get(name, prefix)
                label = run(['volume', 'inspect', '--format', '{{index .Labels "oc.instance"}}', name], ok=False)
                if label.returncode or label.stdout.strip() != expected_owner or run(['volume', 'rm', name], ok=False).returncode: cleanup_failed = True
            elif state.returncode != 1: cleanup_failed = True
        print('owned-resource cleanup:', 'FAILED' if cleanup_failed else 'complete', flush=True)
        real_end_snapshot = real_storage_snapshot()
        trace_diffs = report_snapshot_diff(real_start_snapshot, real_end_snapshot)
        if trace_diffs:
            cleanup_failed = True
            print('real Podman inventory drift detected (left untouched for operator inspection):', flush=True)
            for key, added, removed in trace_diffs:
                print(f'  {key}: added={added!r} removed={removed!r}', flush=True)
        else:
            print('real Podman inventory invariance (containers, pods, volumes incl. anonymous, secrets, images): complete', flush=True)
        if cleanup_failed:
            print('test prefix for inspection:', prefix, flush=True)
            raise SystemExit(1)
