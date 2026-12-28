# Security

## Security model

The agent mounts the writable `~/opencode-sandbox` workspace and runs unprivileged with all
capabilities dropped under SELinux. DevTools, Postgres and the Docker sidecar are pod-local by
default. The containers share your host kernel. A microVM runtime such as libkrun
(`--runtime=krun`) can provide stronger isolation and would require a separate setup.

- **Seccomp:** the containers the `oc-sandbox` script starts itself (the agent,
  Chromium, Postgres, the Docker sidecar and short-lived helpers), and the agent and relays of a
  managed provider session, use a seccomp profile derived
  from Podman's own default (the path `podman info` reports) without the kernel keyring calls
  `keyctl`, `add_key` and `request_key`. The launcher refuses to start containers if the host's
  default profile has keys it does not recognise, or has no default profile it can read, so check
  a new Podman release before upgrading. A Postgres, Chromium or Docker sidecar started under
  another profile or core limit is not reused. Chromium is recreated on the next start. A plain
  relaunch refuses such a Postgres or Docker sidecar until `-p` or `-D` recreates it.
- **Crash collection is the host's:** these containers run with a core-file limit of 0, so no
  core file is written inside a container or its volumes. The limit does not stop the host's
  crash collector. When the host's `core_pattern` pipes to a program, the kernel passes that
  program the crashed process's memory whatever the limit. `systemd-coredump` (the Fedora
  default) honours the limit and stores no core image, but it still writes the process's command
  line and environment to the journal. Another collector may keep the whole image. The agent's
  environment holds any provider API key you export (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, …),
  and any process may hold credentials in memory. The provider session supervisor and its relays
  also mark themselves non-dumpable, so the kernel produces no core dump for them at all, and a
  process of your user in the same or a nested user namespace (anything inside the sandbox
  containers) cannot read or trace their memory. A process of your user on the host itself keeps
  that access to the relays, because your user owns the containers' user namespace. For the other
  containers, where it matters, use a collector that honours the limit and keep the journal
  private, or turn host crash collection off.
- **What containers print is not logged:** on this computer the agent and every helper container (Git
  over your files, labels, volume checks, the Postgres upgrade, the OpenCode update) use the log driver
  `none`, so prompts, answers and names of your files do not reach the system journal, whatever log
  driver your Podman uses. The Chromium, Postgres and Docker sidecars keep their logs, because a failed
  start shows their last lines. Postgres writes failing SQL statements there, with the values of the rows
  concerned. These entries stay in the journal after you delete the sandbox. An
  agent that an older version started keeps its log until you exit it; the next launch says so.
- **Shared files:** every agent mounts all of `~/opencode-sandbox` and shares one SELinux
  level and the `oc-home` volume. Each pod has its own network namespace and volumes for
  Chromium, Postgres and the Docker sidecar.
- **Chromium runs with `--no-sandbox`** and its own sandbox is off, so the container is its only sandbox.
  Podman only allows the user-namespace setup Chromium's sandbox needs at the pod level, which would
  change how the agent container runs. The "unsupported flag" warning bar is hidden with the enterprise
  policy `CommandLineFlagSecurityWarningsEnabled`; that hides the message, it does not turn the sandbox on.
- **OpenCode drives that browser**, so anything you sign into there (cookies, saved passwords, extensions,
  a password manager) is reachable by the agent, and by prompt injection from the pages it visits. There is
  no OS keyring in the container, so saved credentials are weakly protected on disk. Use throwaway accounts.
- **SELinux module `oc_chromium`:** a type that applies *only* to the Chromium containers. It lets them use
  the Wayland socket (KWin is unconfined), shared-memory buffers, and the security-key device and udev data.
  No other container gets these rules. `oc-sandbox -d -a` removes it.
- **One SELinux level for all agents:** a random MCS level is chosen once
  (`~/.local/share/oc-sandbox/sb-level`) and every agent runs with it, so several agents can use
  `~/opencode-sandbox` at once (Podman's `:Z` would give each agent a new level and lock the others out).
  The sandbox and `oc-home` are relabelled to that level by a throwaway container that sees only them
  (Python `os.walk`, never following symlinks), not by Podman on the host. Containers at any other level
  (Chromium, Postgres, other containers on your system) cannot read these files.
- **Network:** outbound is open, including your LAN. Services on the host's `127.0.0.1` are unreachable
  from the sandbox, but services bound to `0.0.0.0` are reachable via `host.containers.internal`.
- **Published ports (`-P`)** bind host `127.0.0.1` only, and arrive in the pod as connections from
  `127.0.0.1`. Anything on your host (any local user or process, and web pages in your host browser via
  DNS rebinding) can reach a published app as if it were local to the pod. DevTools is refused; Postgres
  publication requires `-p` and SCRAM authentication. Do not publish services that trust localhost.
- **docker-in-docker (`-D`)** is the weakest part, opt-in. Nested rootless Podman needs the default
  capability set, setuid `newuidmap` (so no `no-new-privileges`), `/dev/fuse`, `/dev/net/tun`, and it runs
  **without SELinux confinement** (`label=disable`, as `spc_t`): confining it with a nested label
  (`label=nested`) does not work on this setup yet. It sees only its own volumes and a read-only view of
  `~/opencode-sandbox`, and it is still an unprivileged user namespace, but kernel attack surface is
  larger than for the agent, and the agent (or prompt injection through it) can run arbitrary containers
  there. Your host's Podman or Docker socket is never exposed.
- **Postgres authentication:** all TCP connections require SCRAM, including host mappings and pod
  loopback. The agent receives the configured database credentials through its private passfile, so
  treat the database as readable and writable by the agent and never load real data into it. SCRAM
  authenticates clients but does not encrypt the database connection.
- **Container and tool supply chain:** `oc-agent`, `oc-chromium`, `oc-openai-relay`, and the default
  `oc-dind` image pin upstream container bases by multi-arch OCI digest. `chrome-devtools-mcp` is
  verified by SHA-512 and SHA-256 and baked into `oc-agent` at build time without running `npm`
  scripts. Fallback `oh-my-zsh` and `zsh-vi-mode` checkouts are pinned by 40-character commit SHA into
  an owner-only (`0700`) receipted cache (`oh-my-zsh-pinned`) separate from legacy host copies.
  Legacy host `~/.oh-my-zsh` copies are staged inside an owner-only enclosing boundary, verify
  effective `0700` / non-group-or-world-writable layout on both staging and cache reuse, and refuse
  linked or non-directory `custom`, `custom/plugins`, or `custom/plugins/zsh-vi-mode` paths
  (including when the plugin already exists through a link). OpenCode defaults to the read-only image-baked
  binary; verified opt-in updates download the direct release tarball without running a remote shell
  installer, verify the expected SHA-256 before first execution and again in the offline promoter, and
  execute a kernel-sealed immutable `memfd` verified at launch. Built images warn when older than
  `OC_IMAGE_MAX_AGE_DAYS` (default `14`). Residual gap: live Alpine `apk` and Fedora `dnf` package
  repositories still resolve current signed distro packages at build time rather than immutable
  per-commit mirrors; see [Pin refresh cadence](development.md#pin-refresh-cadence).
- **Everything in `~/opencode-sandbox` is hostile input for host code**: an agent can replace any file
  or directory there with a symlink at any moment, including between a check and a use.
  - The launcher prepares working directories and the `.bridge/` spool, manages Git worktrees and
    relabels files in throwaway containers. They see only the workspace or agent volume required
    for that operation and run without network, with capabilities dropped except `FOWNER` for
    relabelling. Symlinks resolve inside the container.
  - Git hooks and fsmonitor are disabled for worktree operations. Checkout filters can still
    run in the offline worktree container, which uses the agents' SELinux label and a time limit.
  - Global `-d -a` verifies pod removal and stops the bridge path and service. It stops before
    purging volumes if editor staging directories remain. Successful cleanup removes the `.bridge/`
    spool without following its symlinks. Project files and worktrees are kept. See
    [Uninstall](operations.md#uninstall).
  - The bridge handler (`~/.local/bin/oc-bridge`, Python, outside the sandbox) never resolves a sandbox
    path by name. See below.
- **Host bridge:** requests are text files in `~/opencode-sandbox/.bridge/requests/`. The handler accepts
  only `code` (files) and `bcompare` (files or folders), at most 20 requests per run and 8 paths each. It
  never runs a command taken from a request, and never hands a path inside the sandbox to VS Code or
  Beyond Compare. Instead it:
  - opens every path component with `openat(O_NOFOLLOW)` relative to its parent's descriptor, starting at
    `~/opencode-sandbox`, so a symlink anywhere on the path is refused instead of followed, and a directory
    renamed after it was opened stays inside the sandbox;
  - opens files `O_NONBLOCK` and checks the open descriptor with `fstat`, so FIFOs and devices are refused;
  - copies the content into `~/.local/share/oc-sandbox/bridge-stage/` (host-owned, 0700, not mounted) and
    opens that copy;
  - prepares saved edits in private host staging and applies the sandbox's SELinux label before
    publication. It checks the target before renaming and verifies the published inode. A detected
    conflict gets a new sibling copy, usually `NAME.host-edit`. If the destination exists, its
    identity changes during publication, or publication crosses a mount boundary, the staged save
    remains available for recovery. A concurrent edit can still race the final check and rename;
  - polls on a user-systemd timer and pins `.bridge/requests` before draining it in paced batches.
    The timer starts the service without checking agent-writable file paths. A symlink there is
    unlinked. Invalid nonempty directories are moved out of the queue without traversing their
    contents. The move leaves them under `.bridge/` until sandbox bridge cleanup.
- **Bridge copies:** `code`/`bcompare` on a path outside `/sandbox` copies it into `.bridge/files/` first
  (the host can only see the sandbox directory). Copies older than 7 days are removed automatically.
- **Secrets:** these API key variables are forwarded into the agent if set: `ANTHROPIC_API_KEY`,
  `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`. Use scoped keys with spend
  limits. The script and Postgres config remain outside the mounted directory; `-p` gives the agent its
  per-instance Postgres passfile through a separate Podman secret.
- **Managed OpenCode config confinement:** managed launches mount a host-prepared read-only directory at
  `/etc/opencode-xdg` (containing an empty `opencode/` subdirectory) as `XDG_CONFIG_HOME` for OpenCode,
  alongside read-only `/etc/opencode/opencode.json`, `OPENCODE_CONFIG_PROJECT_DISABLE=true`, and
  `OPENCODE_DISABLE_CLAUDE_CODE=true`. Post-create verification confirms the read-only `/etc/opencode-xdg`
  bind mount and confinement environment variables before the container starts. This ensures the model
  picker, configured providers, and policies come from the host at every launch and prevents OpenCode from
  merging `/root/.config/opencode/{opencode.json,tui.json}`, reading `/root/.opencode/` or
  `/root/.claude/`, or executing `/root/.config/opencode/plugins/*.js` at startup. OpenCode starts with
  `--standalone`: its shared background service would have to write into that read-only directory.
  Child shells spawned by OpenCode restore normal `/root/.config` via `BASH_ENV`/`ENV` (and
  `oc-sandbox -x` restores it for managed agents) so `git`, `gh`, and other CLI tools keep using
  `/root/.config`.
  - **What is not a host boundary:** sandbox code can still read the local worker token, call the relay, or
    persist across sessions through other writable files in `/root` (such as `.gitconfig`, `.npmrc`, shell
    files, stored tool approvals in `/root/.local/share/opencode/opencode.db`, compatibility markdown
    skills under `/root/.agents/skills/` which OpenCode v2.3.0 still discovers for the skill tool without
    changing managed providers, policies, settings, or executing plugins, or `/root/.cache/opencode/bin/rg`
    if system `rg` were absent from `PATH`). Running `opencode` manually from an interactive shell inside
    the container reads `/root/.config/opencode/` again.
  - **User settings ignored in managed mode:** user-global OpenCode settings, themes, `tui.json`, custom
    commands, agents, skills, and plugins under `/root/.config/opencode/` are ignored. Session history and
    favorites/recents under `/root/.local/{share,state}/opencode/` remain available. Non-managed launches
    are unchanged.
