# Services

## Chromium

Chromium opens on your Wayland desktop and OpenCode can drive it through Chrome DevTools MCP.
The agent image sets `OPENCODE_CONFIG=/etc/opencode/oc-sandbox.json` with the DevTools MCP
configuration. OpenCode merges it with your own configuration. DevTools listens on
`127.0.0.1:9222` in the pod.

Only FIDO/U2F interfaces of security keys are passed to Chromium. Run `oc-sandbox -k` to list
the keys it detects or start with `oc-sandbox -K` to withhold them. Displayed device labels use
printable ASCII. See the
[browser security limits](security.md#security-model) before signing in.

## Per-instance loopback address (`127.0.1.N`)

Each instance automatically receives a stable IPv4 loopback address in `127.0.1.2..254` and an in-pod
`/etc/hosts` alias (`oc-sandbox.internal` for the default instance, `<instance>.oc-sandbox.internal`
for named instances). Run `oc-sandbox -l` to see each instance's `ADDRESS` and `NAME`.

- Any TCP server listening inside the pod on `127.0.0.1` or `0.0.0.0` (ports `1024..32767`) is
  automatically reachable from the host on `http://127.0.1.N:<port>` without `-P` mappings and
  without LAN exposure.
- Two parallel instances can run servers on the same internal port (for example `:3000`) and each
  answers only on its own `127.0.1.N` address.
- **Excluded from automatic forwarding (enforced in both `pasta` and in-pod `nftables`, verified on
  every start and `-x` attach):**
  - Mandatory sensitive ports `5432` (Postgres), `9222` (Chromium DevTools), and `8401..8416`
    (pod-local provider relays). These cannot be overridden.
  - Default host-service ports `1716`, `3389`, and `5355` (common wildcard-bound desktop daemons).
    Override with `OC_HOST_EXCLUDED_PORTS=port1,port2` or clear with `OC_HOST_EXCLUDED_PORTS=none`
    (mandatory ports remain excluded).
- **Documented limits:**
  - Ports `>= 32768` (ephemeral range) and privileged host ports `< 1024` are not auto-forwarded;
    use `-P` for explicit mappings.
  - `[::1]`-only listeners are not auto-forwarded (listen on `127.0.0.1` or `0.0.0.0`).
  - Newly bound pod listeners take ~0.4–1.0 s to become reachable on `127.0.1.N`.
  - Every forwarded port on `127.0.1.N` is reachable by all local host users, and the app inside
    the pod sees `127.0.0.1` as the client address.

### Host DNS (`oc-sandbox.internal`)

On first setup (with an administrator prompt via `pkexec` or `sudo`, similar to the Chromium SELinux
module), `oc-sandbox` installs a split-DNS route for `~oc-sandbox.internal` so your host browser and
CLI tools can reach running instances by name (`http://oc-sandbox.internal:<port>` for the default
instance, `http://<instance>.oc-sandbox.internal:<port>` for named instances):

- **Unprivileged user responder (`oc-dns.socket` / `oc-dns.service`):** runs as your user on a
  private `0700`/`0600` Unix stream socket (`$XDG_RUNTIME_DIR/oc-sandbox/oc-dns.sock`) and answers
  only `oc-sandbox.internal` queries from live running Podman pods (1-second inventory cache,
  `TTL=1`, `AA=1`, `RA=0`). There are no durable per-instance DNS records; stopped, killed, or
  removed pods return `NXDOMAIN` once the 1-second cache expires, and out-of-zone queries return
  `REFUSED`.
- **Fail-closed split-DNS route (`oc-sandbox-dns-route.service`):** binds `127.0.0.1:15353` into
  systemd PID 1's persistent fdstore (`FileDescriptorStorePreserve=yes`), authenticates every
  upstream request with fd-pinned `O_PATH` + `SO_PEERCRED` + `SO_PASSCRED` (`SCM_CREDENTIALS`), and
  creates a dedicated unmanaged dummy link `oc-dns0` with `DefaultRoute=no`, `DNSSEC=no`,
  `LLMNR=no`, `MulticastDNS=no`, and `Domains=~oc-sandbox.internal` so general internet DNS is
  never touched.
- **Teardown:** plain `oc-sandbox -d` keeps the shared route and user socket active (removed pods
  return `NXDOMAIN` once the 1-second inventory cache expires). Global `oc-sandbox -d -a` stops
  `oc-sandbox-dns-route.service`, verifies `oc-dns0` and its fdstore sockets are gone, removes only
  receipt-verified system files, and then removes the user DNS units and `~/.local/bin/oc-dns`.

## Port mapping (`-P`)

```bash
oc-sandbox -P 8080:80            # host 127.0.0.1:8080 -> pod 127.0.0.1:80
oc-sandbox -P 3000               # shorthand for 3000:3000
oc-sandbox -p -P 5433:5432       # password-authenticated Postgres on host loopback
curl http://127.0.0.1:8080       # on the host
```

- Chromium (and everything else in the pod) uses the app's own port (`http://127.0.0.1/` here); the host
  reaches it **only** through the mapped port, and only on `127.0.0.1` (not your LAN).
- Apps may listen on `127.0.0.1` or `0.0.0.0` inside the pod: pods are created with pasta's
  `--host-lo-to-ns-lo`, so mapped connections arrive on the pod's loopback (from `127.0.0.1`).
- Apps may bind ports below 1024 (80, 443) even though the agent has no capabilities: the pod's network
  namespace sets `net.ipv4.ip_unprivileged_port_start=0` (only there; the host keeps its setting). Host
  ports must be unprivileged (normally >= 1024).
- Repeat `-P` or use commas (`-P 8080:80,8443:443`). Mappings are kept on later runs; `-P none` removes them.
- Ports are fixed when a pod is created, so changing them **recreates the pod** (Chromium restarts;
  Postgres data, docker storage and the profile are kept, and Postgres / docker-in-docker come back).
  That is refused while the instance's OpenCode runs: exit it first.
- **Refused:** pod port 9222 (Chromium DevTools gives full browser control). Publishing pod port 5432
  requires `-p`, which enforces Postgres password authentication. A later plain `-i NAME` launch keeps
  an existing mapping after verifying its managed SCRAM server and password file. Mapped connections
  arrive from `127.0.0.1` and are reachable by every local host user.
- If the app builds absolute URLs, cookies, CORS origins or OAuth callbacks from its port, prefer the
  same number on both sides for the instance you browse from the host (`-P 3000:3000`).

## Postgres configuration (required for `-p`)

There are **no defaults** for the database. `oc-sandbox -p` exits with an error until all four settings
exist. Put them in `~/.config/oc-sandbox/postgres.env` outside the sandbox. For instance-specific
settings, put `postgres.NAME.env` in the same directory. Exported environment values take precedence.
Use a throwaway password and review how the [agent can access Postgres](security.md#security-model).

```ini
# ~/.config/oc-sandbox/postgres.env
OC_PG_IMAGE=docker.io/library/postgres:19   # trusted image with the official docker-entrypoint.sh interface (postgres:17 also supported)
OC_PG_USER=app_owner                        # superuser created on first start
OC_PG_PASSWORD=change-me                    # throwaway password
OC_PG_DB=app_dev                            # initial database
```

A ready-to-copy version is in [`examples/postgres.env.example`](../examples/postgres.env.example).
Lines are `KEY=VALUE` (an `export ` prefix and spaces around `=` are fine). An unquoted value ends at
whitespace followed by `#`, so inline comments work. Quote a value (`"..."` or `'...'`) to take it
literally, for example a password containing ` #`.

**Optional first-start SQL.** Files in `~/.config/oc-sandbox/postgres-init/` (or the directory in
`OC_PG_INIT_DIR`) run once, when the data volume is first created, as the standard
`/docker-entrypoint-initdb.d` mechanism. A relative override is resolved from the calling
directory. Path checks and content hashing run on the Podman host, including when invoked
from Distrobox. Use a dedicated directory outside the sandbox and keep its parent directories under
trusted control so the path cannot be replaced during setup. The init tree must be owned by you
or root, with no group or world write access. Podman applies a private SELinux label to the init
directory on mount. See
[`examples/postgres-init/01-roles.sql.example`](../examples/postgres-init/01-roles.sql.example).

### Data, upgrades and connections

- Each instance has its own data volume (`oc-pg`, `oc-NAME-pg`); data written in one is invisible to
  the others.
- Postgres only reads user, password, database, and init scripts when its data volume is **first
  created**. The script records those settings on the volume and **refuses** to start if they later
  differ. To apply new settings, back up anything you need before deleting the matching data
  volume. Run only the command for the instance you want to reset, on the host.

  **Default instance**

  ```bash
  oc-sandbox -i default -d && podman volume rm oc-pg
  ```

  **Named instance** (substitute the same instance name for both occurrences of `NAME`)

  ```bash
  oc-sandbox -i NAME -d && podman volume rm oc-NAME-pg
  ```

  Launch the reset instance with `-p` again.
- `oc-sandbox` derives the data mount path from the resolved image's own `PG_MAJOR` and `PGDATA`
  metadata rather than from the image tag: Postgres 17 and earlier mount `/var/lib/postgresql/data`,
  while Postgres 18 and later mount `/var/lib/postgresql` (so `PGDATA` such as
  `/var/lib/postgresql/19/docker` persists inside the volume). Images with an unknown or inconsistent
  layout are refused before touching any volume or container.
- New volumes record `oc.pg.major` and `oc.pg.layout`, and existing volumes are inspected read-only
  under SELinux confinement before any container is replaced or started. Changing `OC_PG_IMAGE` within
  the same major version keeps the data volume and recreates the container. Existing Postgres 17
  volumes continue to work without data changes (upgrading `oc-sandbox` recreates a running `v3`
  Postgres 17 container once into `v4` while keeping its data volume). Switching to a different major
  version refuses before modifying the volume or stopping a running server, and prints exact commands
  to stay on the old version, take a mode-`0600` backup outside `~/opencode-sandbox`, or restore into
  a new volume while keeping the old volume intact by default.
- **Guided major-version migration (`--migrate-postgres`):** To upgrade an existing Postgres volume
  (for example from Postgres 17 to Postgres 19) into a brand-new target instance without removing the
  old volume or writing plaintext SQL dumps to host disk, stop both instances and run:

  ```bash
  oc-sandbox --migrate-postgres \
    --from-instance default \
    --to-instance default-pg19 \
    --from-image docker.io/library/postgres:17
  ```

  Add `--to-image <image>` if the target image differs from `OC_PG_IMAGE` in the target instance's
  `postgres.env` / `postgres.<NAME>.env`, and `-y` to skip the interactive confirmation prompt.
  The helper acquires both instance locks in sorted order, verifies free space and image/volume
  compatibility, runs a single read-only preflight before creating any target volume (reporting all
  blockers together: custom tablespaces, custom template databases, changed `template1`, logical
  replication subscriptions, replication slots, `datallowconn=false` or newline-containing database
  names, extensions or procedural languages missing from the target image, standalone C functions
  outside extensions, secondary roles with legacy MD5 passwords, or custom `postgres` database
  settings/privileges/limits/comments/sort order), streams roles and every non-template database
  (preserving collation, locale provider, settings, ACLs, comments, extensions, and large objects
  via `pg_dump --create`) inside an isolated `--network=none` pod over pod-local SCRAM loopback,
  verifies database metadata/settings, roles, extensions, object counts per kind (`pg_class`),
  large-object counts, and target TCP SCRAM-SHA-256 authentication (row counts are not compared),
  shuts down the temporary source server cleanly (`podman stop -t 30`), and **never removes the old
  volume**. No user data in the source volume is changed (`default_transaction_read_only=on`),
  though starting and cleanly stopping the temporary source server still writes runtime/checkpoint
  metadata (`postmaster.pid`/`pg_control`). Migrated data supersedes any `OC_PG_INIT_DIR` scripts on
  the target instance.
- Data persists across restarts and `oc-sandbox -d`. Use `-d -a` to remove the volume as part of teardown.
- Postgres listens on `127.0.0.1` inside the pod and requires SCRAM-SHA-256 for **all TCP** clients,
  including localhost and any `-p -P 5432` host mapping. Unix-socket connections inside the Postgres
  container use `trust`; that socket is not mounted into the agent. The script supplies a script-owned
  HBA file at server startup for new and existing volumes. Volume-local `pg_hba.conf` and custom HBA
  edits are ignored; keep authentication changes out of that file. A pre-existing volume must have a
  compatible SCRAM verifier for the configured password: if authentication fails, startup stops and
  retains the data. Migrate older MD5 verifiers through a trusted local administrative procedure before
  enabling host access; do not put the password on a command line.
- Inside a newly launched agent, `PGPASSFILE` points to a per-instance mode-0600 secret, so
  `psql -h 127.0.0.1 -U <user> -d <db>` authenticates without a prompt. Restart an already-running agent
  before enabling `-p`, because its mounts and environment cannot be changed. For host tools use
  `oc-sandbox -p -P 5433:5432`, then `postgresql://<user>@127.0.0.1:5433/<db>`; enter the password
  through your client. Printed URLs never include it.
- **How the password is handled:** it is read into an unexported shell variable (values that came from
  the environment are un-exported too), sent over stdin into the Podman secret `oc[-NAME]-pg-password`,
  and mounted into the container as `POSTGRES_PASSWORD_FILE`. It never appears in a command line, in the
  container's environment or `podman inspect`, or in the output. A separate per-instance Podman secret
  contains the escaped, mode-0600 agent passfile. The settings record on the volume is a
  hash keyed with a random file (`~/.local/share/oc-sandbox/pg-sig.key`, mode 0600), so it cannot be
  used to guess the password offline. Volumes made by older versions carry an unkeyed hash; they keep
  working, with a notice to recreate them.
- The Postgres client (`psql`, currently from Alpine's `postgresql17-client` package) is included in
  the agent image until the pinned OpenCode base moves to Alpine 3.25+ with a native
  `postgresql19-client` package. When connecting to a Postgres 19 server, interactive `psql` prints a
  major-version warning (`psql (17.x, server 19.x)`): ordinary SQL queries and migrations work as
  expected, while `pg_dump` and `pg_dumpall` from an older client refuse to dump a newer server. Run
  backups inside the server container on the host instead (for example
  `(umask 077 && podman exec <pg-container> pg_dump --clean --if-exists -h /var/run/postgresql -U <user> -d <db> > "$HOME/pg-backup.sql")`,
  always outside `~/opencode-sandbox`; use `pg_dumpall` if you created extra roles or databases).
- The container runs with only the extra capabilities the standard image's entrypoint needs
  (`CHOWN SETUID SETGID FOWNER DAC_OVERRIDE`).

## Docker-in-docker (`-D`)

```bash
oc-sandbox -D                     # then, inside the sandbox:
docker run -d --network host docker.io/traefik/whoami --port 3001
curl 127.0.0.1:3001               # agent, this instance's Chromium, and -P mappings all see it
```

- A sidecar `oc[-NAME]-dind` (image `quay.io/podman/stable`, override with `OC_DIND_IMAGE`) runs rootless
  Podman with its storage in the volume `oc[-NAME]-dind`. The agent talks to its Docker-compatible API
  through a socket in the volume `oc[-NAME]-dind-run` (`DOCKER_HOST`/`CONTAINER_HOST` are set), with the
  `docker` and `docker compose` CLIs in the agent image. Your host's Podman/Docker socket is never mounted.
- `--network host` makes a nested container share the pod's network (`127.0.0.1`, published ports).
  Containers on the default nested network get outbound access; use `--network host` to serve the pod.
- **Bind mounts of the sandbox are read-only in effect:** the sidecar mounts `~/opencode-sandbox`
  read-only at the same path (`/sandbox`), and nested root is not you on the host. Use named volumes or
  `docker cp` for data that containers write. Files must be world-readable to be seen.
- Data in the sidecar (images, containers, volumes) persists in `oc[-NAME]-dind`; `-d -a` deletes it.
- Testcontainers works via `DOCKER_HOST`; if its Ryuk container fails, set `TESTCONTAINERS_RYUK_DISABLED=true`.
- **Weaker isolation than the agent** ([security model](security.md#security-model)), which is why it is opt-in.

## Host bridge

Inside the sandbox, `code FILE...` opens files in your host VS Code and `bcompare A B` opens Beyond
Compare (files or folders). The host tools work on a **copy**:

- When launched from Distrobox, the launcher and the host service must see the same protected
  staging directory. Use a shared host path for the configured data directory.
- Saving in VS Code / Beyond Compare writes the file back into the sandbox within about a second
  when the sandbox and host staging share a mount. If write-back fails, the bridge retains the
  staged save and logs its recovery path.
- Changes the agent makes while the file is open are not shown in the editor. If the agent changed the
  file in the meantime, your save goes to `FILE.host-edit` next to it instead of overwriting the agent's
  version.
- VS Code is asked to wait for you to close the tab (`--wait`). The bridge retains
  staged files after an editor starts because the launcher can exit before the editor closes.
  Beyond Compare folders are read-only snapshots of ordinary files and directories.
- The bridge excludes repository and editor metadata from selections and snapshots. A detached
  file can appear as `selection` with the original extension when its name falls outside the
  staging filename rules. Saves return to the recorded original path.
- Snapshots are limited to 64 MiB per file, 512 MiB and 5000 visited entries per session, and
  64 levels of nesting. The bridge allows up to eight active or uncertain sessions and up to
  sixteen private session directories total, including closed recovery.
- Recovery files have no automatic expiry. Use the private session path in the bridge message
  to copy out the saved files. After confirming any associated editor and bridge session have
  closed, remove that session directory to release capacity. Close or recover sessions before
  upgrading a legacy bridge or performing global teardown.
- Symlinks inside the sandbox are not followed by the host; `code` resolves them inside the sandbox
  first, so links that stay inside the sandbox still work.
- One bridge serves all instances.
- VS Code defaults to `/home/linuxbrew/.linuxbrew/bin/code` and Beyond Compare defaults to
  `/usr/bin/bcompare`. Set `OC_CODE_BIN` or `OC_BCOMPARE_BIN` to an absolute host path. Missing
  tools produce a warning and the corresponding command has no effect.
